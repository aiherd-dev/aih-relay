//! Two bounded, signed release channels piggyback on admitted mesh gossip.
//! This service distributes announcements; it never installs an executable.
#[cfg(test)]
#[path = "releases_tests.rs"]
mod tests;
use aih_swarm::{
    admission::{decode_key, hex},
    bootstrap::Swarm,
    release::{self, store::Store, Channel},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{Arc, Mutex},
};

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sync {
    pub known: Option<BTreeMap<Channel, String>>,
    #[serde(default)]
    pub delta: Vec<String>,
}

pub struct Runtime {
    swarm: Arc<Swarm>,
    store: Store,
    // This relay owns this announcement cache. A local updater uses its own
    // durable release floors and re-verifies these public bytes independently.
    records: Mutex<BTreeMap<Channel, Vec<u8>>>,
}

impl Runtime {
    pub fn load(swarm: Arc<Swarm>, path: PathBuf) -> Result<Arc<Self>, String> {
        let path = std::path::absolute(path).map_err(|e| e.to_string())?;
        let store = Store::new(path);
        let records = store.snapshot(&swarm)?;
        Ok(Arc::new(Self {
            swarm,
            store,
            records: Mutex::new(records),
        }))
    }

    pub fn current(&self, channel: Channel) -> Option<Vec<u8>> {
        self.records.lock().unwrap().get(&channel).cloned()
    }

    pub fn open_artifact(
        &self,
        directory: &std::path::Path,
        hash: &str,
    ) -> Result<(std::fs::File, u64), String> {
        decode_key(hash)?;
        for channel in [Channel::Stable, Channel::Canary] {
            if let Some(blob) = self.current(channel) {
                let release = release::verify(&blob, &self.swarm)?;
                if release.current(crate::unix_now()).is_err() {
                    continue;
                }
                if let Some(artifact) = release
                    .manifest()
                    .artifacts
                    .iter()
                    .find(|a| a.sha256 == hash)
                {
                    return Ok((
                        release::artifacts::open(directory, &release, &artifact.target)?,
                        artifact.length,
                    ));
                }
            }
        }
        Err("artifact not in a current signed release".into())
    }

    pub fn accept(&self, blob: &[u8]) -> Result<(), String> {
        let incoming = release::verify(blob, &self.swarm)?;
        let mut records = self.records.lock().map_err(|_| "release cache poisoned")?;
        if let Some(old) = records.get(&incoming.manifest().channel) {
            if old == blob {
                return Ok(());
            }
            if release::verify(old, &self.swarm)?.manifest().sequence
                >= incoming.manifest().sequence
            {
                return Err("release rollback or equal-sequence conflict".into());
            }
        }
        // Expiry prevents installation but must still advance and propagate a
        // signed floor. Snapshot confirms durable persistence even in that case.
        let result = self.store.observe(blob, &self.swarm, crate::unix_now());
        *records = self.store.snapshot(&self.swarm)?;
        if records
            .get(&incoming.manifest().channel)
            .is_some_and(|b| b == blob)
        {
            Ok(())
        } else {
            Err(result
                .err()
                .unwrap_or_else(|| "release was not persisted".into()))
        }
    }

    pub fn message(&self, peer: Option<&BTreeMap<Channel, String>>, digest: bool) -> Sync {
        let records = self.records.lock().unwrap();
        let known: BTreeMap<_, _> = records
            .iter()
            .map(|(c, b)| (*c, hex(&Sha256::digest(b))))
            .collect();
        let delta = peer
            .map(|peer| {
                records
                    .iter()
                    .filter(|(c, _)| peer.get(c) != known.get(c))
                    .map(|(_, b)| hex(b))
                    .collect()
            })
            .unwrap_or_default();
        Sync {
            known: digest.then_some(known),
            delta,
        }
    }

    pub fn respond(&self, msg: &Sync, digest: bool) -> Result<Sync, String> {
        if msg.delta.len() > 2 {
            return Err("too many release announcements".into());
        }
        if let Some(known) = &msg.known {
            for hash in known.values() {
                decode_key(hash)?;
            }
        }
        let mut channels = BTreeSet::new();
        for raw in &msg.delta {
            if raw.len() > release::MAX_MANIFEST_BYTES * 2 {
                return Err("release too large".into());
            }
            let blob = aih_ohttp::unhex(raw).ok_or("invalid release hex")?;
            let manifest = release::verify(&blob, &self.swarm)?;
            if !channels.insert(manifest.manifest().channel) {
                return Err("duplicate release channel".into());
            }
            // A stale but valid sender gets our newer floor in the reply.
            if let Err(error) = self.accept(&blob) {
                let newer = self
                    .current(manifest.manifest().channel)
                    .is_some_and(|old| {
                        release::verify(&old, &self.swarm)
                            .is_ok_and(|v| v.manifest().sequence >= manifest.manifest().sequence)
                    });
                if !newer {
                    return Err(error);
                }
            }
        }
        Ok(self.message(msg.known.as_ref(), digest))
    }
}

/// Do not hold up the async reactor on signature work or a contended file lock.
/// Cancelled blocking jobs retain their permit until they finish persisting.
pub async fn work<T: Send + 'static>(action: impl FnOnce() -> T + Send + 'static) -> Result<T, ()> {
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let permit = SLOTS.try_acquire().map_err(|_| ())?;
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            action()
        }),
    )
    .await
    .map_err(|_| ())?
    .map_err(|_| ())
}
