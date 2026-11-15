//! Mutual admission for genesis v2 meshes. No legacy gossip fallback.
use crate::{gossip_wire, GossipMsg};
use aih_swarm::{
    admission::{self as policy, store::Store, Challenge, Purpose, Role},
    bootstrap::Swarm,
};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    io::Read,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub const NONCE: &str = "x-aih-node-nonce";
pub const PROOF: &str = "x-aih-node-proof";
pub const NEXT: &str = "x-aih-gossip-next";

/// Owned by one sync call and consumed by its immediate acknowledgement.
/// It is neither persisted nor retained across gossip rounds.
pub struct Continuation {
    certificate: Vec<u8>,
    origin: String,
    nonce: [u8; 32],
    started: Instant,
}
const HANDSHAKE_LIMIT: usize = 8192;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    certificate: String,
    origin: String,
    nonce: String,
    timestamp: u64,
    proof: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    certificate: String,
    nonce: String,
    proof: String,
}

struct Pending {
    certificate: Vec<u8>,
    origin: String,
    node: String,
    created: Instant,
}
#[derive(Default)]
struct Challenges {
    pending: HashMap<[u8; 32], Pending>,
    seen: HashMap<(String, [u8; 32]), Instant>,
}

pub struct Runtime {
    pub swarm: Arc<Swarm>,
    pub certificate: Vec<u8>,
    pub node_id: String,
    pub incarnation: u64,
    pub origin: String,
    key: SigningKey,
    store: Arc<Store>,
    peers: Mutex<crate::peers::Cache>,
    challenges: Mutex<Challenges>,
    propagated: Mutex<std::collections::HashSet<(String, String)>>,
    _identity_lock: aih_platform::Lock,
}

pub fn read(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|e| e.to_string())?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > limit {
        return Err("admission input exceeds limit".into());
    }
    Ok(bytes)
}

fn unhex(raw: &str, max: usize) -> Result<Vec<u8>, String> {
    if raw.len() > max * 2 {
        return Err("admission field exceeds limit".into());
    }
    aih_ohttp::unhex(raw).ok_or("invalid admission hex".into())
}

fn hello_payload(certificate: &[u8], origin: &str, timestamp: u64) -> Vec<u8> {
    let mut out = certificate.to_vec();
    out.extend((origin.len() as u32).to_be_bytes());
    out.extend(origin.as_bytes());
    out.extend(timestamp.to_be_bytes());
    out
}

fn payload(body: &[u8], gzip: bool) -> Vec<u8> {
    let mut out = vec![u8::from(gzip)];
    out.extend(body);
    out
}

impl Runtime {
    pub fn load(
        swarm: Arc<Swarm>,
        origin: &str,
        key: &Path,
        certificate: &Path,
        state: &Path,
        policies: &[std::path::PathBuf],
    ) -> Result<Arc<Self>, String> {
        policy::validate_roots(&swarm)?;
        // Persistence validates an absolute private parent directory. CLI
        // callers may name a state file relative to their working directory;
        // resolve it once before deriving its boot and peer-cache siblings.
        let state = std::path::absolute(state).map_err(|e| e.to_string())?;
        let state = state.as_path();
        // Lock next to the private key, so alternate state paths cannot run
        // the same local identity concurrently. Copying a key is outside this
        // local process guard; operators must preserve one state per key.
        let identity_lock = aih_platform::Lock::try_acquire(&key.with_extension("node.lock"))
            .map_err(|e| format!("node identity is unavailable: {e}"))?;
        let seed = aih_platform::read_private_bounded(key, 32).map_err(|e| e.to_string())?;
        let key = SigningKey::from_bytes(
            &seed
                .try_into()
                .map_err(|_| "node key must be 32 raw bytes")?,
        );
        let certificate = read(certificate, policy::MAX_CERTIFICATE_BYTES)?;
        let grant = policy::verify_certificate(&certificate, &swarm)?;
        if grant.node_key != policy::hex(key.verifying_key().as_bytes()) {
            return Err("node key does not match certificate".into());
        }
        let store = Arc::new(Store::new(state.to_owned()));
        for path in policies {
            let blob = read(path, policy::MAX_REVOCATION_BYTES)?;
            let (issuer, incoming) = policy::verify_revocations(&blob, &swarm)?;
            let newer = store.revocation_blobs(&swarm)?.iter().any(|old| {
                policy::verify_revocations(old, &swarm)
                    .is_ok_and(|(root, p)| root == issuer && p.sequence > incoming.sequence)
            });
            if !newer {
                store.observe_revocations(blob, &swarm, crate::unix_now())?;
            }
        }
        let issuer = aih_platform::SequenceIssuer::start(state.with_extension("boot.json"))
            .map_err(|e| e.to_string())?;
        let node_id = policy::node_id(&grant.node_key)?;
        let peers =
            crate::peers::Cache::open(state.with_extension("peers.json"), &swarm, &node_id)?;
        let runtime = Arc::new(Self {
            peers: Mutex::new(peers),
            node_id,
            incarnation: issuer.next(0).map_err(|e| e.to_string())?,
            origin: swarm.endpoint(origin)?,
            swarm,
            key,
            certificate,
            store,
            challenges: Mutex::new(Challenges::default()),
            propagated: Mutex::new(Default::default()),
            _identity_lock: identity_lock,
        });
        runtime.own_permission()?;
        Ok(runtime)
    }

    fn allow(&self, certificate: &[u8], origin: &str) -> Result<policy::Admitted, String> {
        let admitted = self.store.authorize(
            certificate.to_vec(),
            &self.swarm,
            Role::Mesh,
            origin,
            crate::unix_now(),
        )?;
        // This binary currently provides all three services. A partial grant
        // cannot accidentally expose endpoints outside its declared roles.
        if ![Role::Relay, Role::Directory]
            .iter()
            .all(|r| admitted.certificate().roles.contains(r))
        {
            return Err("relay binary requires mesh, relay and directory roles".into());
        }
        Ok(admitted)
    }

    pub fn own_permission(&self) -> Result<(), String> {
        self.allow(&self.certificate, &self.origin).map(|_| ())
    }

    pub fn artifact_permission(&self) -> Result<(), String> {
        self.store
            .authorize(
                self.certificate.clone(),
                &self.swarm,
                Role::Artifact,
                &self.origin,
                crate::unix_now(),
            )
            .map(|_| ())
    }

    pub fn public_probe(
        &self,
        request: policy::probe::Request,
        drain_until: Option<u64>,
    ) -> Result<policy::probe::Reply, String> {
        if request.target.is_some() {
            return Err("use the peer lookup endpoint".into());
        }
        request.validate(&self.swarm)?;
        if request.origin != self.origin {
            return Err("node challenge is for another origin".into());
        }
        self.store.authorize(
            self.certificate.clone(),
            &self.swarm,
            request.role,
            &self.origin,
            crate::unix_now(),
        )?;
        policy::probe::Reply::sign_with_drain(
            &self.key,
            &request,
            &self.certificate,
            &self.policy_blobs()?,
            &self.swarm,
            drain_until,
        )
    }

    pub fn directory_reply(
        &self,
        request: &aih_swarm::directory::Request,
        status: aih_swarm::directory::Status,
        value: Option<Vec<u8>>,
        drain: Option<u64>,
    ) -> Result<aih_swarm::directory::Reply, String> {
        let probe = self.public_probe(request.node.clone(), drain)?;
        aih_swarm::directory::Reply::sign(
            &self.key,
            request,
            probe,
            status,
            value,
            &self.swarm,
            crate::unix_now(),
        )
    }

    pub fn public_peers(
        &self,
        request: policy::probe::Request,
        peers: Vec<aih_swarm::discovery::Contact>,
        drain_until: Option<u64>,
    ) -> Result<policy::probe::Reply, String> {
        request.validate(&self.swarm)?;
        if request.target.is_none() || request.origin != self.origin {
            return Err("invalid peer lookup".into());
        }
        self.store.authorize(
            self.certificate.clone(),
            &self.swarm,
            Role::Directory,
            &self.origin,
            crate::unix_now(),
        )?;
        policy::probe::Reply::sign_with_peers(
            &self.key,
            &request,
            &self.certificate,
            &self.policy_blobs()?,
            &self.swarm,
            drain_until,
            Some(peers),
        )
    }

    pub fn remember_peer(&self, doc: &crate::gossip::NodeDoc) {
        let Some(certificate) = doc.certificate.clone() else {
            return;
        };
        let contact = aih_swarm::discovery::Contact {
            node_id: doc.node_id.clone(),
            origin: doc.url.clone(),
            certificate,
        };
        if let Err(error) = self.peers.lock().unwrap().remember(&self.swarm, contact) {
            tracing::debug!(%error, "ignoring invalid routing hint");
        }
    }

    fn current_contact(&self, contact: &aih_swarm::discovery::CertifiedContact) -> bool {
        self.store
            .authorize(
                contact.certificate().to_vec(),
                &self.swarm,
                Role::Directory,
                &contact.contact().origin,
                crate::unix_now(),
            )
            .is_ok()
    }

    pub fn maintain_peers(&self) {
        if let Err(error) = self
            .peers
            .lock()
            .unwrap()
            .maintain(|p| self.current_contact(p))
        {
            tracing::warn!(%error, "could not maintain routing cache");
        }
    }

    pub fn peer_hints(&self, target: &[u8; 32]) -> Vec<aih_swarm::discovery::Contact> {
        let mut peers = self.peers.lock().unwrap().entries();
        peers.sort_by_key(|p| aih_swarm::discovery::distance(target, &p.id()));
        // Bound synchronous policy work per lookup even before maintenance
        // removes a large batch of revoked or expired contacts.
        peers
            .into_iter()
            .take(32)
            .filter(|p| self.current_contact(p))
            .take(aih_swarm::discovery::REPLY_CONTACTS)
            .map(|p| p.contact().clone())
            .collect()
    }

    pub fn peer_seeds(&self, round: usize) -> Vec<String> {
        let mut peers = self.peers.lock().unwrap().entries();
        if !peers.is_empty() {
            let len = peers.len();
            peers.rotate_left(round % len);
        }
        peers
            .into_iter()
            .take(8)
            .filter(|p| self.current_contact(p))
            .take(4)
            .map(|p| p.contact().origin.clone())
            .collect()
    }

    pub async fn discover_peers(
        self: &Arc<Self>,
        seeds: &[String],
        target: [u8; 32],
    ) -> Result<aih_swarm::discovery::network::Discovery, String> {
        let mut observations = Vec::with_capacity(aih_swarm::discovery::network::REQUESTS);
        let result = aih_swarm::discovery::network::discover_observed(
            self.swarm.clone(),
            self.store.clone(),
            target,
            seeds,
            |observation| observations.push(observation),
        )
        .await;
        let node = self.clone();
        tokio::task::spawn_blocking(move || {
            node.own_permission()?;
            let mut cache = node.peers.lock().unwrap();
            // Keep mutex acquisition and health bookkeeping off the async
            // request path. Failed walks still contribute completed attempts.
            for observation in observations {
                cache.observe(observation);
            }
            let result = result?;
            for peer in &result.peers {
                let contact = peer.contact.validate(&node.swarm)?;
                // A concurrent authority update can invalidate a result after
                // the walk finished. Hints never override the shared floors.
                if node.current_contact(&contact) {
                    cache.remember_proved(&node.swarm, peer.contact.clone())?;
                }
            }
            cache.maintain(|p| node.current_contact(p))?;
            Ok(result)
        })
        .await
        .map_err(|e| e.to_string())?
    }

    pub async fn accept_join(
        self: &Arc<Self>,
        request: aih_swarm::discovery::join::Request,
        drain_until: Option<u64>,
    ) -> Result<aih_swarm::discovery::join::Reply, String> {
        let node = self.clone();
        let check = request.clone();
        tokio::task::spawn_blocking(move || {
            node.own_permission()?;
            check.challenge(&node.swarm)?;
            if check.node.origin != node.origin || check.contact.node_id == node.node_id {
                return Err("join belongs to another receiver or announces self".to_string());
            }
            Ok(())
        })
        .await
        .map_err(|e| e.to_string())??;
        let found = aih_swarm::discovery::network::prove_contact(
            self.swarm.clone(),
            self.store.clone(),
            request.contact.clone(),
        )
        .await?;
        let node = self.clone();
        tokio::task::spawn_blocking(move || {
            node.own_permission()?;
            let contact = found.contact.validate(&node.swarm)?;
            if !node.current_contact(&contact) {
                return Err("join admission changed during callback".into());
            }
            let stored = {
                let mut cache = node.peers.lock().unwrap();
                cache.remember_proved(&node.swarm, found.contact.clone())?;
                let stored = cache
                    .entries()
                    .iter()
                    .any(|p| p.contact() == &found.contact);
                cache.maintain(|p| node.current_contact(p))?;
                stored
            };
            let proof = node.public_probe(request.node.clone(), drain_until)?;
            aih_swarm::discovery::join::Reply::sign(&node.key, &request, proof, stored, &node.swarm)
        })
        .await
        .map_err(|e| e.to_string())?
    }

    /// At most two simultaneous introductions. A signed full-table receipt is
    /// useful discovery evidence but must not be counted as retained placement.
    pub async fn announce_peers(self: &Arc<Self>, origins: &[String]) {
        use futures_util::{stream, StreamExt};
        let contact = aih_swarm::discovery::Contact {
            node_id: self.node_id.clone(),
            origin: self.origin.clone(),
            certificate: policy::hex(&self.certificate),
        };
        let destinations: Vec<_> = origins
            .iter()
            .filter(|u| **u != self.origin)
            .take(2)
            .cloned()
            .collect();
        let work = destinations.into_iter().map(|origin| {
            let node = self.clone();
            let contact = contact.clone();
            async move {
                let result = aih_swarm::discovery::join::network::announce(node.swarm.clone(), node.store.clone(), origin.clone(), contact).await;
                match result {
                    Ok(reply) => {
                        tracing::debug!(%origin, stored = reply.stored, "relay contact introduction acknowledged");
                    }
                    Err(error) => tracing::debug!(%origin, %error, "relay contact introduction failed"),
                }
            }
        });
        stream::iter(work)
            .buffer_unordered(2)
            .collect::<Vec<_>>()
            .await;
    }

    pub fn valid_doc(&self, doc: &crate::gossip::NodeDoc) -> bool {
        let Some(raw) = &doc.certificate else {
            return false;
        };
        unhex(raw, policy::MAX_CERTIFICATE_BYTES)
            .and_then(|blob| self.allow(&blob, &doc.url))
            .and_then(|a| policy::node_id(&a.certificate().node_key))
            .is_ok_and(|id| id == doc.node_id && doc.ip.is_empty())
    }

    pub fn policies(&self) -> Result<Vec<String>, String> {
        Ok(self
            .policy_blobs()?
            .iter()
            .map(|b| policy::hex(b))
            .collect())
    }

    pub fn policy_blobs(&self) -> Result<Vec<Vec<u8>>, String> {
        self.store.revocation_blobs(&self.swarm)
    }

    pub fn accept_policy(&self, blob: Vec<u8>) -> Result<bool, String> {
        self.store
            .observe_revocations(blob, &self.swarm, crate::unix_now())
    }

    pub fn challenge(&self, request: Hello) -> Result<Reply, String> {
        self.own_permission()?;
        if request.origin.len() > 256 || request.timestamp.abs_diff(crate::unix_now()) > 5 {
            return Err("expired or invalid node challenge".into());
        }
        let certificate = unhex(&request.certificate, policy::MAX_CERTIFICATE_BYTES)?;
        let admitted = self.allow(&certificate, &request.origin)?;
        let caller = policy::node_id(&admitted.certificate().node_key)?;
        let nonce = policy::decode_key(&request.nonce)?;
        let proof = unhex(&request.proof, 64)?;
        let challenge = Challenge {
            swarm: self.swarm.id.clone(),
            audience: crate::sha256_hex(self.origin.as_bytes()),
            nonce,
            purpose: Purpose::GossipChallenge,
        };
        admitted.verify_proof(
            &challenge,
            &hello_payload(&certificate, &request.origin, request.timestamp),
            &proof,
        )?;
        let mut challenges = self.challenges.lock().unwrap();
        challenges
            .pending
            .retain(|_, p| p.created.elapsed() < Duration::from_secs(5));
        challenges
            .seen
            .retain(|_, t| t.elapsed() < Duration::from_secs(12));
        if challenges.seen.contains_key(&(caller.clone(), nonce))
            || challenges.pending.len() >= 256
            || challenges.seen.len() >= 4096
            || challenges
                .pending
                .values()
                .filter(|p| p.node == caller)
                .count()
                >= 4
        {
            return Err("replayed challenge or challenge capacity exhausted".into());
        }
        let server_nonce = aih_ohttp::rand_bytes::<32>();
        let response = Challenge {
            swarm: self.swarm.id.clone(),
            audience: caller.clone(),
            nonce,
            purpose: Purpose::NodeProbe,
        };
        let proof = policy::prove(&self.key, &response, &server_nonce)?;
        challenges
            .seen
            .insert((caller.clone(), nonce), Instant::now());
        challenges.pending.insert(
            server_nonce,
            Pending {
                certificate,
                origin: request.origin,
                node: caller,
                created: Instant::now(),
            },
        );
        Ok(Reply {
            certificate: policy::hex(&self.certificate),
            nonce: policy::hex(&server_nonce),
            proof: policy::hex(&proof),
        })
    }

    #[cfg(test)]
    pub fn authenticate(
        &self,
        nonce: &str,
        proof: &str,
        body: &[u8],
        gzip: bool,
    ) -> Result<(String, [u8; 32]), String> {
        self.authenticate_next(nonce, proof, body, gzip, false)
            .map(|(peer, nonce, _)| (peer, nonce))
    }

    /// Signature and permission checks precede decompression and nonce use.
    /// Holding the challenge lock through consumption makes concurrent replay
    /// fail even if two workers verify the same signature simultaneously.
    pub fn authenticate_next(
        &self,
        nonce: &str,
        proof: &str,
        body: &[u8],
        gzip: bool,
        offer_next: bool,
    ) -> Result<(String, [u8; 32], Option<String>), String> {
        self.own_permission()?;
        let nonce = policy::decode_key(nonce)?;
        let mut challenges = self.challenges.lock().unwrap();
        let pending = challenges
            .pending
            .get(&nonce)
            .ok_or("unknown or consumed gossip challenge")?;
        if pending.created.elapsed() >= Duration::from_secs(5) {
            return Err("expired gossip challenge".into());
        }
        let admitted = self.allow(&pending.certificate, &pending.origin)?;
        let challenge = Challenge {
            swarm: self.swarm.id.clone(),
            audience: self.node_id.clone(),
            nonce,
            purpose: Purpose::GossipRequest,
        };
        admitted.verify_proof(&challenge, &payload(body, gzip), &unhex(proof, 64)?)?;
        let node = pending.node.clone();
        let mut consumed = challenges.pending.remove(&nonce).unwrap();
        let next = offer_next.then(|| {
            let next = aih_ohttp::rand_bytes::<32>();
            consumed.created = Instant::now();
            // Replace one consumed slot with one new slot. The existing
            // global/per-node bounds still apply, including to abandoned acks.
            challenges.pending.insert(next, consumed);
            policy::hex(&next)
        });
        Ok((node, nonce, next))
    }

    pub fn response_proof(
        &self,
        peer: String,
        nonce: [u8; 32],
        body: &[u8],
        gzip: bool,
    ) -> Result<String, String> {
        let challenge = Challenge {
            swarm: self.swarm.id.clone(),
            audience: peer,
            nonce,
            purpose: Purpose::GossipResponse,
        };
        Ok(policy::hex(&policy::prove(
            &self.key,
            &challenge,
            &payload(body, gzip),
        )?))
    }

    #[cfg(test)]
    pub fn post(
        &self,
        mesh: &crate::Mesh,
        base: &str,
        msg: &GossipMsg,
    ) -> Result<GossipMsg, Box<dyn std::error::Error>> {
        self.post_next(mesh, base, msg, None, false).map(|r| r.0)
    }

    pub fn post_next(
        &self,
        mesh: &crate::Mesh,
        base: &str,
        msg: &GossipMsg,
        continuation: Option<Continuation>,
        offer_next: bool,
    ) -> Result<(GossipMsg, Option<Continuation>), Box<dyn std::error::Error>> {
        let normalized = self.swarm.endpoint(base)?;
        let base = normalized.as_str();
        // Signed policy updates have their own public endpoint. Delivering them
        // before node auth also informs a revoked peer why it must stop.
        for raw in self.policies()? {
            let hash = crate::sha256_hex(raw.as_bytes());
            let marker = (base.to_owned(), hash);
            if !self.propagated.lock().unwrap().contains(&marker) {
                let response = mesh
                    .agent
                    .post(&format!("{base}/v3/policy"))
                    .send_bytes(&unhex(&raw, policy::MAX_REVOCATION_BYTES)?);
                match response {
                    Ok(_) => (),
                    Err(ureq::Error::Status(409, response)) => {
                        let mut current = Vec::new();
                        response
                            .into_reader()
                            .take((policy::MAX_REVOCATION_BYTES + 1) as u64)
                            .read_to_end(&mut current)?;
                        self.accept_policy(current)?;
                    }
                    Err(e) => return Err(e.into()),
                }
                {
                    let mut sent = self.propagated.lock().unwrap();
                    if sent.len() >= 4096 {
                        sent.clear();
                    }
                    sent.insert(marker);
                }
            }
        }
        self.own_permission()?;
        let (certificate, server_nonce) = match continuation
            .filter(|c| c.origin == base && c.started.elapsed() < Duration::from_secs(4))
        {
            Some(c) => (c.certificate, c.nonce),
            None => {
                let nonce = aih_ohttp::rand_bytes::<32>();
                let timestamp = crate::unix_now();
                let hello_challenge = Challenge {
                    swarm: self.swarm.id.clone(),
                    audience: crate::sha256_hex(base.as_bytes()),
                    nonce,
                    purpose: Purpose::GossipChallenge,
                };
                let hello = Hello {
                    certificate: policy::hex(&self.certificate),
                    origin: self.origin.clone(),
                    nonce: policy::hex(&nonce),
                    timestamp,
                    proof: policy::hex(&policy::prove(
                        &self.key,
                        &hello_challenge,
                        &hello_payload(&self.certificate, &self.origin, timestamp),
                    )?),
                };
                let response = match mesh
                    .agent
                    .post(&format!("{base}/v3/challenge"))
                    .send_json(&hello)
                {
                    Ok(response) => response,
                    Err(error) => {
                        // Reconcile policies again after an auth failure. A
                        // non-seed node may have been revoked and therefore no
                        // longer receive proactive exchanges from its peers.
                        self.propagated
                            .lock()
                            .unwrap()
                            .retain(|(peer, _)| peer != base);
                        return Err(error.into());
                    }
                };
                let mut reply = Vec::new();
                response
                    .into_reader()
                    .take((HANDSHAKE_LIMIT + 1) as u64)
                    .read_to_end(&mut reply)?;
                if reply.len() > HANDSHAKE_LIMIT {
                    return Err("oversized challenge reply".into());
                }
                let reply: Reply = serde_json::from_slice(&reply)?;
                let certificate = unhex(&reply.certificate, policy::MAX_CERTIFICATE_BYTES)?;
                let admitted = self.allow(&certificate, base)?;
                let server_nonce = policy::decode_key(&reply.nonce)?;
                let challenge = Challenge {
                    swarm: self.swarm.id.clone(),
                    audience: self.node_id.clone(),
                    nonce,
                    purpose: Purpose::NodeProbe,
                };
                admitted.verify_proof(&challenge, &server_nonce, &unhex(&reply.proof, 64)?)?;
                (certificate, server_nonce)
            }
        };
        let admitted = self.allow(&certificate, base)?;
        let server_id = policy::node_id(&admitted.certificate().node_key)?;
        let (body, gzip) = gossip_wire::encode(msg, mesh.compression)?;
        let challenge = Challenge {
            swarm: self.swarm.id.clone(),
            audience: server_id,
            nonce: server_nonce,
            purpose: Purpose::GossipRequest,
        };
        let proof = policy::hex(&policy::prove(
            &self.key,
            &challenge,
            &payload(&body, gzip),
        )?);
        let mut request = mesh
            .agent
            .post(&format!("{base}/v3/gossip"))
            .set(NONCE, &policy::hex(&server_nonce))
            .set(PROOF, &proof)
            .set(crate::SWARM_HEADER, &self.swarm.id);
        if gzip {
            request = request.set("content-encoding", "gzip");
        }
        if offer_next {
            request = request.set(NEXT, "1");
        }
        // The server issues a continuation after this instant; a local
        // four-second budget conservatively fits its five-second expiry.
        let started = Instant::now();
        let response = request.send_bytes(&body)?;
        let gzip = match response.header("content-encoding") {
            None => false,
            Some("gzip") => true,
            _ => return Err("invalid gossip encoding".into()),
        };
        let proof = unhex(response.header(PROOF).ok_or("unsigned gossip reply")?, 64)?;
        let mut body = Vec::new();
        response
            .into_reader()
            .take((gossip_wire::LIMIT + 1) as u64)
            .read_to_end(&mut body)?;
        if body.len() > gossip_wire::LIMIT {
            return Err("oversized gossip reply".into());
        }
        let challenge = Challenge {
            swarm: self.swarm.id.clone(),
            audience: self.node_id.clone(),
            nonce: server_nonce,
            purpose: Purpose::GossipResponse,
        };
        self.own_permission()?;
        let admitted = self.allow(&certificate, base)?;
        admitted.verify_proof(&challenge, &payload(&body, gzip), &proof)?;
        let mut decoded = gossip_wire::decode(body.as_slice(), gzip.then_some("gzip"))?;
        // Consume only a nonce inside the authenticated response body, never
        // an unsigned response header. Old servers omit it.
        let next = if offer_next {
            decoded
                .next_nonce
                .take()
                .map(|raw| {
                    policy::decode_key(&raw).map(|nonce| Continuation {
                        certificate,
                        origin: base.to_owned(),
                        nonce,
                        started,
                    })
                })
                .transpose()?
        } else {
            None
        };
        Ok((decoded, next))
    }
}

#[cfg(test)]
#[path = "admission_tests.rs"]
mod tests;
