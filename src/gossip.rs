//! Scuttlebutt mesh state for the proxy (docs/remote-protocol.md §2).
//!
//! Every node is the sole writer of its own document; sync is digest → delta,
//! carried over HTTPS POST rather than UDP because a Cloud Run node can dial
//! out but can never receive a datagram. Liveness is judged locally from when
//! a peer's document last changed — no death rumors, so no refutation
//! machinery either.

use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// A peer whose document hasn't changed in this long is down: skipped for
/// redirects and hidden from /v1/proxies. Heartbeats bump every second.
pub const DOWN_AFTER: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct KvEntry {
    pub version: u64,
    /// None is a tombstone.
    // ponytail: tombstones live until the process restarts; the proxy is
    // deliberately forgetful, add timed GC if detach churn ever shows in RSS.
    pub value: Option<String>,
}

/// One node's self-authored state. Doubles as the delta carrier on the wire
/// (kv filtered down to what the receiver lacks).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeDoc {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
    pub node_id: String,
    /// Boot time in ms; a restart outranks every stale version counter.
    pub incarnation: u64,
    /// Public base URL — the host, which is what TLS certs and SNI match.
    pub url: String,
    /// The IP behind it, distributed separately because several hosts can sit
    /// on one IP; a client may dial the IP directly with SNI/Host = url's host.
    pub ip: String,
    pub heartbeat: u64,
    pub max_version: u64,
    pub kv: HashMap<String, KvEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DigestRow {
    pub node_id: String,
    pub incarnation: u64,
    pub max_version: u64,
}

/// Heartbeat-only advancement for a document already held by the receiver.
/// `base_version` is the newest KV version, including tombstones: without it,
/// a lost data delta followed by a pulse could permanently hide a mutation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Pulse {
    pub node_id: String,
    pub incarnation: u64,
    pub base_version: u64,
    pub max_version: u64,
    pub heartbeat: u64,
}

pub struct Cluster {
    admission: Option<std::sync::Arc<crate::admission::Runtime>>,
    pub self_id: String,
    docs: HashMap<String, NodeDoc>,
    last_heard: HashMap<String, Instant>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let d = Sha256::digest(data);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

impl Cluster {
    pub fn new(url: &str, ip: &str) -> Self {
        let self_id = sha256_hex(url.as_bytes())[..16].to_string();
        let doc = NodeDoc {
            certificate: None,
            node_id: self_id.clone(),
            incarnation: now_ms(),
            url: url.to_string(),
            ip: ip.to_string(),
            heartbeat: 0,
            max_version: 0,
            kv: HashMap::new(),
        };
        let mut docs = HashMap::new();
        docs.insert(self_id.clone(), doc);
        Cluster {
            admission: None,
            self_id,
            docs,
            last_heard: HashMap::new(),
        }
    }

    pub fn admitted(url: &str, admission: std::sync::Arc<crate::admission::Runtime>) -> Self {
        let mut cluster = Self::new(url, "");
        let mut doc = cluster.docs.remove(&cluster.self_id).unwrap();
        doc.node_id = admission.node_id.clone();
        doc.incarnation = admission.incarnation;
        doc.certificate = Some(aih_swarm::admission::hex(&admission.certificate));
        cluster.self_id = doc.node_id.clone();
        cluster.docs.insert(doc.node_id.clone(), doc);
        cluster.admission = Some(admission);
        cluster
    }

    fn me(&mut self) -> &mut NodeDoc {
        self.docs.get_mut(&self.self_id).expect("own doc")
    }

    pub fn bump_heartbeat(&mut self) {
        let me = self.me();
        me.heartbeat += 1;
        me.max_version += 1;
    }

    pub fn set(&mut self, key: &str, value: Option<String>) {
        let me = self.me();
        me.max_version += 1;
        let version = me.max_version;
        me.kv.insert(key.to_string(), KvEntry { version, value });
    }

    /// Who to gossip with this round: live peers plus any configured seed,
    /// never ourselves, rotated so successive rounds start elsewhere.
    pub fn targets(&self, seeds: &[String], round: usize) -> Vec<String> {
        let mut out: Vec<String> = self
            .alive()
            .iter()
            .filter(|d| d.node_id != self.self_id)
            .map(|d| d.url.clone())
            .collect();
        let me = &self.docs[&self.self_id].url;
        for s in seeds {
            if s != me && !out.contains(s) {
                out.push(s.clone());
            }
        }
        let n = out.len();
        if n > 0 {
            out.rotate_left(round % n);
        }
        out
    }

    pub fn digest(&self) -> Vec<DigestRow> {
        self.docs
            .values()
            .filter(|d| self.admission.as_ref().is_none_or(|a| a.valid_doc(d)))
            .map(|d| DigestRow {
                node_id: d.node_id.clone(),
                incarnation: d.incarnation,
                max_version: d.max_version,
            })
            .collect()
    }

    /// Exactly the entries `peer` lacks, judged from its digest.
    pub fn delta_for(&self, peer: &[DigestRow]) -> Vec<NodeDoc> {
        let peer: HashMap<&str, (u64, u64)> = peer
            .iter()
            .map(|r| (r.node_id.as_str(), (r.incarnation, r.max_version)))
            .collect();
        self.docs
            .values()
            .filter(|d| self.admission.as_ref().is_none_or(|a| a.valid_doc(d)))
            .filter_map(|d| match peer.get(d.node_id.as_str()) {
                None => Some(d.clone()),
                Some(&(inc, _)) if inc < d.incarnation => Some(d.clone()),
                Some(&(inc, mv)) if inc == d.incarnation && mv < d.max_version => {
                    let mut partial = d.clone();
                    partial.kv.retain(|_, e| e.version > mv);
                    Some(partial)
                }
                _ => None,
            })
            .collect()
    }

    /// Legacy peers receive complete deltas. An explicitly capable peer can
    /// receive just a pulse when its digest proves it already has every KV.
    pub fn delta_with_pulses(
        &self,
        peer: &[DigestRow],
        capable: bool,
    ) -> (Vec<NodeDoc>, Vec<Pulse>) {
        let mut docs = Vec::new();
        let mut pulses = Vec::new();
        let known: HashMap<_, _> = peer.iter().map(|row| (row.node_id.as_str(), row)).collect();
        for doc in self.delta_for(peer) {
            if capable
                && doc.kv.is_empty()
                && known
                    .get(doc.node_id.as_str())
                    .is_some_and(|row| row.incarnation == doc.incarnation)
            {
                let base_version = self.docs[&doc.node_id]
                    .kv
                    .values()
                    .map(|kv| kv.version)
                    .max()
                    .unwrap_or(0);
                pulses.push(Pulse {
                    node_id: doc.node_id,
                    incarnation: doc.incarnation,
                    base_version,
                    max_version: doc.max_version,
                    heartbeat: doc.heartbeat,
                });
            } else {
                docs.push(doc);
            }
        }
        (docs, pulses)
    }

    pub fn apply_pulses(&mut self, pulses: Vec<Pulse>) {
        for pulse in pulses {
            if pulse.node_id == self.self_id {
                continue;
            }
            let Some(doc) = self.docs.get_mut(&pulse.node_id) else {
                continue;
            };
            if self.admission.as_ref().is_some_and(|a| !a.valid_doc(doc)) {
                continue;
            }
            if doc.incarnation != pulse.incarnation
                || doc.max_version < pulse.base_version
                || pulse.base_version > pulse.max_version
                || pulse.heartbeat > pulse.max_version
                || pulse.max_version <= doc.max_version
                || pulse.heartbeat < doc.heartbeat
            {
                continue;
            }
            doc.max_version = pulse.max_version;
            doc.heartbeat = pulse.heartbeat;
            self.last_heard.insert(pulse.node_id, Instant::now());
        }
    }

    pub fn apply(&mut self, delta: Vec<NodeDoc>) {
        for d in delta {
            // Nobody else writes our document; anything claiming to is stale
            // gossip of our own past.
            if d.node_id == self.self_id {
                continue;
            }
            let heard = match self.docs.get_mut(&d.node_id) {
                None => {
                    self.docs.insert(d.node_id.clone(), d.clone());
                    true
                }
                Some(cur) if d.incarnation > cur.incarnation => {
                    *cur = d.clone();
                    true
                }
                Some(cur)
                    if d.incarnation == cur.incarnation && d.max_version > cur.max_version =>
                {
                    cur.heartbeat = d.heartbeat;
                    cur.max_version = d.max_version;
                    cur.url = d.url.clone();
                    cur.ip = d.ip.clone();
                    cur.certificate = d.certificate.clone();
                    for (k, e) in d.kv {
                        if cur.kv.get(&k).is_none_or(|c| e.version > c.version) {
                            cur.kv.insert(k, e);
                        }
                    }
                    true
                }
                _ => false,
            };
            if heard {
                self.last_heard.insert(d.node_id, Instant::now());
            }
        }
    }

    pub fn alive(&self) -> Vec<&NodeDoc> {
        self.docs
            .values()
            .filter(|d| {
                self.admission.as_ref().is_none_or(|a| a.valid_doc(d))
                    && (d.node_id == self.self_id
                        || self
                            .last_heard
                            .get(&d.node_id)
                            .is_some_and(|t| t.elapsed() < DOWN_AFTER))
            })
            .collect()
    }

    /// Any live node holding a non-tombstone entry for `key`. Several may
    /// (a server attaches to more than one proxy); any of them is correct.
    pub fn owner_of(&self, key: &str) -> Option<&NodeDoc> {
        self.alive()
            .into_iter()
            .find(|d| d.kv.get(key).is_some_and(|e| e.value.is_some()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The full syn → synack → ack exchange, as the HTTP loop performs it.
    fn sync(a: &mut Cluster, b: &mut Cluster) {
        let syn = a.digest();
        let synack_delta = b.delta_for(&syn);
        let synack_digest = b.digest();
        a.apply(synack_delta);
        b.apply(a.delta_for(&synack_digest));
    }

    #[test]
    fn negotiated_pulses_preserve_records_and_tombstones() {
        let mut a = Cluster::new("http://a", "");
        let mut b = Cluster::new("http://b", "");
        a.set("reg/live", Some("1".into()));
        a.set("reg/gone", None);
        sync(&mut a, &mut b);
        a.bump_heartbeat();
        let digest = b.digest();
        let (docs, pulses) = a.delta_with_pulses(&digest, true);
        assert!(docs.is_empty());
        assert_eq!(pulses.len(), 1);
        assert_eq!(pulses[0].base_version, 2);
        assert!(!a.delta_with_pulses(&digest, false).0.is_empty());
        b.apply_pulses(pulses);
        assert!(b.owner_of("reg/live").is_some());
        assert!(b.owner_of("reg/gone").is_none());
        assert_eq!(
            b.docs[&a.self_id].max_version,
            a.docs[&a.self_id].max_version
        );
    }

    #[test]
    fn pulse_cannot_skip_a_missing_mutation_and_next_digest_repairs_it() {
        let mut a = Cluster::new("http://a", "");
        let mut b = Cluster::new("http://b", "");
        let mut c = Cluster::new("http://c", "");
        a.set("reg/x", Some("1".into()));
        sync(&mut a, &mut b);
        sync(&mut a, &mut c);
        a.set("reg/x", None);
        sync(&mut a, &mut c); // B misses the tombstone.
        a.bump_heartbeat();
        let (docs, pulses) = a.delta_with_pulses(&c.digest(), true);
        assert!(docs.is_empty());
        b.apply_pulses(pulses); // Delivered against the wrong/stale base.
        assert!(b.owner_of("reg/x").is_some());
        let (repair, pulses) = a.delta_with_pulses(&b.digest(), true);
        assert!(!repair.is_empty());
        assert!(pulses.is_empty());
        b.apply(repair);
        assert!(b.owner_of("reg/x").is_none());
    }

    #[test]
    fn pulses_do_not_create_nodes_cross_incarnations_or_refresh_stale_liveness() {
        let mut a = Cluster::new("http://a", "");
        let mut b = Cluster::new("http://b", "");
        sync(&mut a, &mut b);
        a.bump_heartbeat();
        let (_, pulses) = a.delta_with_pulses(&b.digest(), true);
        let mut empty = Cluster::new("http://empty", "");
        empty.apply_pulses(pulses.clone());
        assert_eq!(empty.docs.len(), 1);
        let mut wrong = pulses.clone();
        wrong[0].incarnation += 1;
        b.apply_pulses(wrong);
        assert_eq!(b.docs[&a.self_id].heartbeat, 0);
        b.apply_pulses(pulses.clone());
        b.last_heard.insert(
            a.self_id.clone(),
            Instant::now() - DOWN_AFTER - Duration::from_secs(1),
        );
        b.apply_pulses(pulses);
        assert_eq!(
            b.alive().len(),
            1,
            "a replay must not revive an expired peer"
        );
        let own = b.docs[&b.self_id].clone();
        b.apply_pulses(vec![Pulse {
            node_id: own.node_id,
            incarnation: own.incarnation,
            base_version: 0,
            max_version: 100,
            heartbeat: 100,
        }]);
        assert_eq!(b.docs[&b.self_id].max_version, 0);
    }

    #[test]
    fn restarted_receiver_requires_a_full_document() {
        let mut a = Cluster::new("http://a", "");
        let mut b = Cluster::new("http://b", "");
        a.set("reg/x", Some("1".into()));
        sync(&mut a, &mut b);
        a.bump_heartbeat();
        let (_, pulses) = a.delta_with_pulses(&b.digest(), true);
        let mut restarted = Cluster::new("http://b", "");
        restarted.apply_pulses(pulses);
        assert!(restarted.owner_of("reg/x").is_none());
        let (docs, pulses) = a.delta_with_pulses(&restarted.digest(), true);
        assert!(pulses.is_empty());
        restarted.apply(docs);
        assert!(restarted.owner_of("reg/x").is_some());
    }

    #[test]
    fn converges_and_routes() {
        let mut a = Cluster::new("http://a", "10.0.0.1");
        let mut b = Cluster::new("http://b", "10.0.0.2");
        a.set("reg/x", Some("1".into()));
        b.set("reg/y", Some("1".into()));
        sync(&mut a, &mut b);
        assert_eq!(a.owner_of("reg/y").unwrap().url, "http://b");
        assert_eq!(b.owner_of("reg/x").unwrap().url, "http://a");
        assert_eq!(b.owner_of("reg/x").unwrap().ip, "10.0.0.1");
    }

    #[test]
    fn targets_exclude_self_however_docs_are_ordered() {
        let mut a = Cluster::new("http://a", "");
        let mut b = Cluster::new("http://b", "");
        sync(&mut a, &mut b);
        let seeds = vec!["http://a".to_string(), "http://c".to_string()];
        for round in 0..4 {
            let t = a.targets(&seeds, round);
            assert!(
                !t.contains(&"http://a".to_string()),
                "gossiped to self: {t:?}"
            );
            assert_eq!(t.len(), 2, "live peer b and seed c, once each: {t:?}");
        }
    }

    #[test]
    fn tombstone_wins_and_spreads() {
        let mut a = Cluster::new("http://a", "");
        let mut b = Cluster::new("http://b", "");
        a.set("reg/x", Some("1".into()));
        sync(&mut a, &mut b);
        assert!(b.owner_of("reg/x").is_some());
        a.set("reg/x", None);
        sync(&mut a, &mut b);
        assert!(b.owner_of("reg/x").is_none());
    }

    #[test]
    fn delta_is_only_what_changed() {
        let mut a = Cluster::new("http://a", "");
        let mut b = Cluster::new("http://b", "");
        a.set("reg/x", Some("1".into()));
        sync(&mut a, &mut b);
        a.set("reg/z", Some("1".into()));
        let delta = a.delta_for(&b.digest());
        assert_eq!(delta.len(), 1);
        assert_eq!(delta[0].kv.len(), 1, "only the new key travels");
        assert!(delta[0].kv.contains_key("reg/z"));
    }

    #[test]
    fn restart_outranks_stale_versions() {
        let mut a = Cluster::new("http://a", "");
        let mut b = Cluster::new("http://b", "");
        for _ in 0..50 {
            a.bump_heartbeat();
        }
        a.set("reg/x", Some("1".into()));
        sync(&mut a, &mut b);
        std::thread::sleep(Duration::from_millis(2));
        // Reboot: same identity, version counter reset, fresh incarnation.
        let mut a2 = Cluster::new("http://a", "");
        a2.set("reg/w", Some("1".into()));
        sync(&mut a2, &mut b);
        assert!(b.owner_of("reg/w").is_some());
        assert!(b.owner_of("reg/x").is_none(), "pre-reboot state replaced");
    }

    #[test]
    fn stale_gossip_about_self_is_ignored() {
        let mut a = Cluster::new("http://a", "");
        a.set("reg/x", Some("1".into()));
        let mut echo = a.docs.get(&a.self_id).unwrap().clone();
        echo.incarnation += 999;
        echo.kv.clear();
        a.apply(vec![echo]);
        assert!(a.owner_of("reg/x").is_some());
    }
}
