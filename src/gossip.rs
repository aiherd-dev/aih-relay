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

pub struct Cluster {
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
            self_id,
            docs,
            last_heard: HashMap::new(),
        }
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
                d.node_id == self.self_id
                    || self
                        .last_heard
                        .get(&d.node_id)
                        .is_some_and(|t| t.elapsed() < DOWN_AFTER)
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
