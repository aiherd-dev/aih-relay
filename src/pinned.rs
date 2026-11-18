use aih_swarm::{
    admission::{pinned, probe},
    bootstrap::Swarm,
};
use axum::{
    body::Body,
    http::{Response, StatusCode},
    response::IntoResponse,
};
use ed25519_dalek::SigningKey;
use std::{
    path::Path,
    sync::{Arc, OnceLock},
};

pub struct Node {
    swarm: Arc<Swarm>,
    origin: String,
    key: SigningKey,
    _lock: Option<aih_platform::Lock>,
}

static NODE: OnceLock<Node> = OnceLock::new();

pub struct Flags {
    pub anonymous_loopback: bool,
    pub tailnet: bool,
    pub quic_disabled: bool,
    pub peers: usize,
    pub admission_options: bool,
}

pub fn check_flags(flags: &Flags) -> Result<(), String> {
    if !flags.anonymous_loopback {
        return Err(
            "a tailnet-authenticated swarm requires --allow-anonymous-loopback behind tailscale serve"
                .into(),
        );
    }
    if flags.tailnet && !flags.quic_disabled {
        return Err("a relay on tailscale carries no QUIC: add --disable-quic-tunnel".into());
    }
    if flags.peers != 0 {
        return Err("pinned relays are independent: --peer is not supported".into());
    }
    if flags.admission_options {
        return Err(
            "a pinned swarm takes --node-key only, no certificate or admission state".into(),
        );
    }
    Ok(())
}

fn with_key(
    swarm: Arc<Swarm>,
    origin: &str,
    key: SigningKey,
    lock: Option<aih_platform::Lock>,
) -> Result<Node, String> {
    let public = aih_swarm::admission::hex(key.verifying_key().as_bytes());
    if !swarm.genesis.relay_keys.contains(&public) {
        return Err("--node-key is not one of this swarm's relay keys".into());
    }
    Ok(Node {
        origin: swarm.endpoint(origin)?,
        swarm,
        key,
        _lock: lock,
    })
}

pub fn load(swarm: Arc<Swarm>, origin: &str, key: &Path) -> Result<Node, String> {
    let lock = aih_platform::Lock::try_acquire(&key.with_extension("node.lock"))
        .map_err(|e| format!("node identity is unavailable: {e}"))?;
    let seed = aih_platform::read_private_bounded(key, 32).map_err(|e| e.to_string())?;
    let key = SigningKey::from_bytes(
        &seed
            .try_into()
            .map_err(|_| "node key must be 32 raw bytes")?,
    );
    with_key(swarm, origin, key, Some(lock))
}

impl Node {
    pub fn reply(&self, request: &probe::Request) -> Result<pinned::Reply, String> {
        if request.origin != self.origin {
            return Err("node challenge is for another origin".into());
        }
        pinned::sign(&self.key, request, &self.swarm)
    }
}

pub fn install(node: Node) {
    let _ = NODE.set(node);
}

pub async fn probe(body: axum::body::Bytes) -> Response<Body> {
    let Some(node) = NODE.get() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(request) = serde_json::from_slice::<probe::Request>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match node.reply(&request) {
        Ok(reply) => axum::Json(reply).into_response(),
        Err(_) => StatusCode::FORBIDDEN.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aih_swarm::admission::{hex, Role};

    const ORIGIN: &str = "http://127.0.0.1:17871";

    fn node(seed: u8, pinned_seed: u8) -> Result<Node, String> {
        let pinned = SigningKey::from_bytes(&[pinned_seed; 32]);
        let swarm = Arc::new(
            Swarm::from_bytes(
                &serde_json::to_vec(&serde_json::json!({
                    "version": 3, "name": "relay-test", "local_only": true,
                    "bootstrap": [ORIGIN], "auth": "tailnet",
                    "relay_keys": [hex(pinned.verifying_key().as_bytes())]
                }))
                .unwrap(),
            )
            .unwrap(),
        );
        with_key(swarm, ORIGIN, SigningKey::from_bytes(&[seed; 32]), None)
    }

    fn request(node: &Node, origin: &str) -> probe::Request {
        probe::Request {
            target: None,
            version: 1,
            swarm: node.swarm.id.clone(),
            origin: origin.into(),
            role: Role::Relay,
            audience: "aa".repeat(32),
            nonce: "bb".repeat(32),
        }
    }

    #[test]
    fn the_relay_proves_its_pinned_key() {
        let node = node(5, 5).unwrap();
        let request = request(&node, ORIGIN);
        let reply = node.reply(&request).unwrap();
        pinned::verify(&request, &reply, &node.swarm).unwrap();
    }

    #[test]
    fn a_key_the_genesis_does_not_pin_cannot_start() {
        assert!(node(6, 5).is_err());
    }

    #[test]
    fn a_challenge_for_another_origin_is_refused() {
        let node = node(5, 5).unwrap();
        assert!(node
            .reply(&request(&node, "http://127.0.0.1:17872"))
            .is_err());
    }

    #[test]
    fn a_pinned_relay_needs_exactly_these_flags() {
        let good = || Flags {
            anonymous_loopback: true,
            tailnet: true,
            quic_disabled: true,
            peers: 0,
            admission_options: false,
        };
        assert!(check_flags(&good()).is_ok());
        assert!(check_flags(&Flags {
            anonymous_loopback: false,
            ..good()
        })
        .is_err());
        assert!(check_flags(&Flags {
            quic_disabled: false,
            ..good()
        })
        .is_err());
        assert!(check_flags(&Flags {
            tailnet: false,
            quic_disabled: false,
            ..good()
        })
        .is_ok());
        assert!(check_flags(&Flags { peers: 1, ..good() }).is_err());
        assert!(check_flags(&Flags {
            admission_options: true,
            ..good()
        })
        .is_err());
    }
}
