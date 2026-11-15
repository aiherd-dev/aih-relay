//! Bounded, durable routing hints. Admission floors live in a separate store.
use aih_swarm::{
    admission,
    bootstrap::Swarm,
    discovery::{CertifiedContact, Contact, RoutingTable, MAX_CONTACTS},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

/// Alternate configured and learned origins so neither stale bootstrap nor a
/// stale cache monopolizes the four initial probes. Rotate both between walks.
fn seeds(own: &str, configured: &[String], cached: &[String], round: usize) -> Vec<String> {
    let mut result = Vec::new();
    for i in 0..configured.len().max(cached.len()) {
        for origin in [
            cached.get(i),
            (!configured.is_empty() && i < configured.len())
                .then(|| &configured[(i + round % configured.len()) % configured.len()]),
        ]
        .into_iter()
        .flatten()
        {
            if origin != own && !result.contains(origin) {
                result.push(origin.clone());
                if result.len() == 4 {
                    return result;
                }
            }
        }
    }
    result
}

/// One walk at a time, independent of a blocked synchronous gossip exchange.
/// Existing discovery bounds requests (32), candidates (32), concurrency (3),
/// reply size, per-attempt time (2s), and whole-walk time (15s).
pub async fn refresh(node: Arc<crate::admission::Runtime>, configured: Vec<String>) {
    let jitter = || u64::from_le_bytes(aih_ohttp::rand_bytes::<8>());
    tokio::time::sleep(Duration::from_millis(1000 + jitter() % 9001)).await;
    // Disperse initial seed selection as well as timing. Starting every node
    // at index zero concentrates a large swarm's walks on the same origins.
    let mut round = jitter() as usize;
    let mut walks = 0usize;
    let mut first = true;
    loop {
        let n = node.clone();
        let bootstrap = configured.clone();
        let prepared = tokio::task::spawn_blocking(move || {
            n.own_permission()?;
            let cached = n.peer_seeds(round);
            Ok::<_, String>((seeds(&n.origin, &bootstrap, &cached, round), cached.len()))
        })
        .await;
        let delay = match prepared {
            Ok(Ok((seeds, known))) => {
                // Gossip may already have populated the table. Avoid adding
                // a full walk at every node during initial convergence; empty
                // nodes still start promptly when gossip is blocked.
                if first && known >= 2 {
                    first = false;
                    tokio::time::sleep(Duration::from_millis(60_000 + jitter() % 15_001)).await;
                    continue;
                }
                first = false;
                node.announce_peers(&seeds).await;
                // Close neighbors help routing; random targets refresh other
                // parts of the key space without walking global membership.
                let target = if walks % 2 == 0 {
                    admission::decode_key(&node.node_id).unwrap()
                } else {
                    aih_ohttp::rand_bytes::<32>()
                };
                match node.discover_peers(&seeds, target).await {
                    Ok(found) => {
                        // A full seed bucket must not be the only place this
                        // node introduces itself. Join discovered neighbors too.
                        let mut neighbors = found
                            .peers
                            .iter()
                            .filter(|p| {
                                p.contact.node_id != node.node_id
                                    && !seeds.iter().take(2).any(|u| u == &p.contact.origin)
                            })
                            .collect::<Vec<_>>();
                        let local = admission::decode_key(&node.node_id).unwrap();
                        neighbors.sort_by_key(|p| {
                            aih_swarm::discovery::distance(
                                &local,
                                &admission::decode_key(&p.contact.node_id).unwrap(),
                            )
                        });
                        node.announce_peers(
                            &neighbors
                                .into_iter()
                                .take(2)
                                .map(|p| p.contact.origin.clone())
                                .collect::<Vec<_>>(),
                        )
                        .await;
                        tracing::info!(
                            requests = found.requests,
                            failures = found.failures,
                            peers = found.peers.len(),
                            "relay peer discovery refreshed"
                        );
                        if found
                            .peers
                            .iter()
                            .filter(|p| p.contact.node_id != node.node_id)
                            .count()
                            < 2
                        {
                            10_000
                        } else {
                            60_000
                        }
                    }
                    Err(error) => {
                        tracing::debug!(%error, "relay peer discovery failed");
                        10_000
                    }
                }
            }
            _ => 10_000,
        };
        round = round.wrapping_add(1);
        walks = walks.wrapping_add(1);
        tokio::time::sleep(Duration::from_millis(delay + jitter() % (delay / 4 + 1))).await;
    }
}

#[cfg(test)]
mod tests {
    use super::{seeds, Health};
    use std::time::{Duration, Instant};

    #[test]
    fn routing_health_counts_spaced_failures_and_fences_older_attempts_after_proof() {
        let start = Instant::now();
        let t = |seconds| start + Duration::from_secs(seconds);
        let mut health = Health::new(start);
        health.observe(t(1), t(2), false);
        health.observe(t(3), t(4), false);
        assert_eq!(
            health.failures, 1,
            "a burst is not repeated failure evidence"
        );
        health.observe(t(11), t(12), false);
        assert_eq!(health.failures, 2);
        health.observe(t(13), t(14), true);
        assert_eq!(health.failures, 0);
        health.observe(t(12), t(15), false);
        assert_eq!(health.failures, 0, "late failure cannot undo newer proof");
        health.observe(t(15), t(16), false);
        health.observe(t(13), t(17), true);
        assert_eq!(
            health.failures, 1,
            "old proof cannot reset the new generation"
        );
        health.observe(t(30), t(18), false);
        assert_eq!(
            health.failures, 1,
            "future timestamps are not local observations"
        );
        let mut replacement = Health::new(t(20));
        replacement.observe(t(19), t(21), false);
        assert_eq!(
            replacement.failures, 0,
            "old incarnation cannot penalize replacement"
        );
    }
    #[test]
    fn discovery_seeds_rotate_mix_sources_and_exclude_self_and_duplicates() {
        let configured = ["self", "a", "b", "c", "d"].map(str::to_owned);
        let cached = ["a", "e", "f", "self"].map(str::to_owned);
        let first = seeds("self", &configured, &cached, 0);
        assert_eq!(first, ["a", "e", "f", "b"]);
        assert_ne!(first, seeds("self", &configured, &cached, 2));
        let all: std::collections::HashSet<_> = (0..configured.len())
            .flat_map(|r| seeds("self", &configured, &cached, r))
            .collect();
        assert!(configured[1..].iter().all(|u| all.contains(u)));
        assert!(seeds("self", &[], &[], 0).is_empty());
        assert_eq!(seeds("self", &[], &cached, 0), ["a", "e", "f"]);
        assert_eq!(
            seeds("self", &["self".into()], &[], 1),
            Vec::<String>::new()
        );
    }
}

const MAX_BYTES: usize = MAX_CONTACTS * (2 * admission::MAX_CERTIFICATE_BYTES + 512) + 512;
const FAILURE_SPACING: Duration = Duration::from_secs(10);
const HINT_SUPPRESSION: Duration = Duration::from_secs(300);

struct Health {
    // Fences attempts that began before insertion or a more recent proof.
    since: Instant,
    last_failure: Option<Instant>,
    failures: u8,
}
impl Health {
    fn new(now: Instant) -> Self {
        Self {
            since: now,
            last_failure: None,
            failures: 0,
        }
    }
    fn observe(&mut self, started: Instant, now: Instant, proved: bool) {
        if started < self.since || started > now {
            return;
        }
        if proved {
            *self = Self::new(now);
        } else if self.last_failure.is_none_or(|last| {
            started
                .checked_duration_since(last)
                .is_some_and(|d| d >= FAILURE_SPACING)
        }) {
            self.last_failure = Some(started);
            self.failures = self.failures.saturating_add(1);
        }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    version: u32,
    swarm: String,
    node: String,
    contacts: Vec<Contact>,
}

pub struct Cache {
    path: PathBuf,
    swarm: String,
    node: String,
    table: RoutingTable,
    dirty: bool,
    maintained: Option<Instant>,
    // Session-local reachability, separate from durable admission and hints.
    health: BTreeMap<String, Health>,
    suppressed: BTreeMap<String, Instant>,
}
impl Cache {
    pub fn open(path: PathBuf, swarm: &Swarm, node: &str) -> Result<Self, String> {
        let mut table = RoutingTable::new(admission::decode_key(node)?);
        match aih_platform::read_private_bounded(&path, MAX_BYTES) {
            Ok(bytes) => {
                let snapshot: Snapshot =
                    serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
                if snapshot.version != 1
                    || snapshot.swarm != swarm.id
                    || snapshot.node != node
                    || snapshot.contacts.len() > MAX_CONTACTS
                {
                    return Err("invalid routing cache namespace, version or size".into());
                }
                for contact in snapshot.contacts {
                    table.insert(contact.validate(swarm)?);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(format!("cannot read routing cache: {e}")),
        }
        let mut cache = Self {
            path,
            swarm: swarm.id.clone(),
            node: node.to_owned(),
            table,
            dirty: false,
            maintained: None,
            health: BTreeMap::new(),
            suppressed: BTreeMap::new(),
        };
        cache.sync_health(&[], Instant::now());
        Ok(cache)
    }

    pub fn remember(&mut self, swarm: &Swarm, contact: Contact) -> Result<(), String> {
        self.remember_inner(swarm, contact, false)
    }

    pub fn remember_proved(&mut self, swarm: &Swarm, contact: Contact) -> Result<(), String> {
        self.remember_inner(swarm, contact, true)
    }

    fn remember_inner(
        &mut self,
        swarm: &Swarm,
        contact: Contact,
        proved: bool,
    ) -> Result<(), String> {
        let now = Instant::now();
        if contact.node_id == self.node {
            return Ok(());
        }
        if !proved
            && self
                .suppressed
                .get(&contact.node_id)
                .is_some_and(|until| *until > now)
        {
            return Ok(());
        }
        let old = self.table.entries();
        if old.iter().any(|p| p.contact() == &contact) {
            if proved {
                self.health.insert(contact.node_id, Health::new(now));
            }
            return Ok(());
        }
        let removed = self.table.insert_replacing(contact.validate(swarm)?, |p| {
            proved
                && self
                    .health
                    .get(&p.contact().node_id)
                    .is_some_and(|h| h.failures >= 2)
        });
        if let Some(removed) = removed {
            let id = removed.contact().node_id.clone();
            tracing::info!(node_id = %id, "replaced failed routing contact with a proved peer");
            self.suppressed.insert(id, now + HINT_SUPPRESSION);
            if self.suppressed.len() > MAX_CONTACTS {
                let oldest = self
                    .suppressed
                    .iter()
                    .min_by_key(|(_, until)| *until)
                    .unwrap()
                    .0
                    .clone();
                self.suppressed.remove(&oldest);
            }
        }
        if proved {
            self.suppressed.remove(&contact.node_id);
        }
        self.sync_health(&old, now);
        self.dirty |=
            old.iter()
                .map(|p| p.contact())
                .ne(self.table.entries().iter().map(|p| p.contact()));
        Ok(())
    }

    fn sync_health(&mut self, old: &[CertifiedContact], now: Instant) {
        let peers: Vec<_> = self.table.iter().collect();
        let ids: BTreeSet<_> = peers.iter().map(|p| p.contact().node_id.as_str()).collect();
        self.health.retain(|id, _| ids.contains(id.as_str()));
        let previous: BTreeMap<_, _> = old
            .iter()
            .map(|p| (&p.contact().node_id, p.contact()))
            .collect();
        for peer in &peers {
            if previous.get(&peer.contact().node_id).copied() != Some(peer.contact()) {
                self.health
                    .insert(peer.contact().node_id.clone(), Health::new(now));
            }
        }
    }

    pub fn observe(&mut self, observation: aih_swarm::discovery::network::Observation) {
        for peer in self
            .table
            .iter()
            .filter(|p| p.contact().origin == observation.origin)
        {
            let Some(health) = self.health.get_mut(&peer.contact().node_id) else {
                continue;
            };
            health.observe(
                observation.started,
                observation.finished,
                observation.proved.as_ref() == Some(peer.contact()),
            );
        }
    }

    pub fn entries(&self) -> Vec<CertifiedContact> {
        self.table.entries()
    }

    /// Five-second batching avoids a disk write per heartbeat. The caller's
    /// node-key lifetime lock serializes processes; its mutex serializes tasks.
    pub fn maintain(
        &mut self,
        current: impl FnMut(&CertifiedContact) -> bool,
    ) -> Result<(), String> {
        if self
            .maintained
            .is_some_and(|at| at.elapsed() < Duration::from_secs(5))
        {
            return Ok(());
        }
        self.maintained = Some(Instant::now());
        let count = self.table.len();
        self.table.retain(current);
        let ids: BTreeSet<_> = self
            .table
            .iter()
            .map(|p| p.contact().node_id.as_str())
            .collect();
        self.health.retain(|id, _| ids.contains(id.as_str()));
        self.suppressed.retain(|_, until| *until > Instant::now());
        self.dirty |= self.table.len() != count;
        if self.dirty {
            let snapshot = Snapshot {
                version: 1,
                swarm: self.swarm.clone(),
                node: self.node.clone(),
                contacts: self
                    .table
                    .entries()
                    .into_iter()
                    .map(|p| p.contact().clone())
                    .collect(),
            };
            let bytes = serde_json::to_vec(&snapshot).map_err(|e| e.to_string())?;
            if bytes.len() > MAX_BYTES {
                return Err("routing cache exceeds byte limit".into());
            }
            aih_platform::atomic_write(&self.path, &bytes).map_err(|e| e.to_string())?;
            self.dirty = false;
        }
        Ok(())
    }
}
