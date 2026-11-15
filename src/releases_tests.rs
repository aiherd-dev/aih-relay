use super::*;
use ed25519_dalek::SigningKey;

struct Fixture {
    path: PathBuf,
    swarm: Arc<Swarm>,
    key: SigningKey,
}
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "aih-release-gossip-{}",
            hex(&aih_ohttp::rand_bytes::<16>())
        ));
        aih_platform::private_dir(&path).unwrap();
        let key = SigningKey::from_bytes(&[2; 32]);
        let swarm = Arc::new(Swarm::from_bytes(&serde_json::to_vec(&serde_json::json!({
            "version": 2, "name": "release-gossip", "local_only": true,
            "bootstrap": ["http://127.0.0.1:17871"],
            "admission_roots": [hex(SigningKey::from_bytes(&[1;32]).verifying_key().as_bytes())],
            "release_roots": [hex(key.verifying_key().as_bytes())]
        })).unwrap()).unwrap());
        Self { path, swarm, key }
    }
    fn runtime(&self, name: &str) -> Arc<Runtime> {
        Runtime::load(self.swarm.clone(), self.path.join(name)).unwrap()
    }
    fn blob(&self, sequence: u64, expired: bool) -> Vec<u8> {
        let now = crate::unix_now();
        release::sign(
            &self.key,
            &release::Manifest {
                version: 1,
                swarm: self.swarm.id.clone(),
                sequence,
                channel: Channel::Stable,
                release: format!("test-{sequence}"),
                issued: now - 120,
                not_before: now - 120,
                expires: if expired { now - 1 } else { now + 600 },
                protocol_min: 3,
                protocol_max: 3,
                rollout_bps: 10000,
                artifacts: vec![release::Artifact {
                    target: "x86_64-unknown-linux-gnu".into(),
                    sha256: hex(&Sha256::digest(b"binary")),
                    length: 6,
                }],
            },
            &self.swarm,
        )
        .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn anti_entropy_only_sends_missing_manifests_and_survives_restart() {
    let f = Fixture::new();
    let a = f.runtime("a");
    let b = f.runtime("b");
    let old = f.blob(1, false);
    let newer = f.blob(2, false);
    a.accept(&newer).unwrap();
    b.accept(&old).unwrap();
    let synack = b.respond(&a.message(None, true), true).unwrap();
    let ack = a.respond(&synack, false).unwrap();
    assert_eq!(ack.delta, vec![hex(&newer)]);
    b.respond(&ack, false).unwrap();
    assert_eq!(b.current(Channel::Stable), Some(newer.clone()));
    let idle = b.respond(&a.message(None, true), true).unwrap();
    assert!(idle.delta.is_empty());
    assert!(a.respond(&idle, false).unwrap().delta.is_empty());
    drop(b);
    let reopened = f.runtime("b");
    assert!(reopened.accept(&old).is_err());
    assert_eq!(reopened.current(Channel::Stable), Some(newer));
    let expired = f.blob(3, true);
    reopened.accept(&expired).unwrap();
    let reply = reopened.respond(&a.message(None, true), true).unwrap();
    a.respond(&reply, false).unwrap();
    assert_eq!(a.current(Channel::Stable), Some(expired.clone()));
    assert!(release::verify(&expired, &f.swarm)
        .unwrap()
        .current(crate::unix_now())
        .is_err());
}

#[test]
fn invalid_and_unbounded_announcements_cannot_replace_the_floor() {
    let f = Fixture::new();
    let r = f.runtime("r");
    let good = f.blob(1, false);
    r.accept(&good).unwrap();
    let mut bad = f.blob(2, false);
    bad[96] ^= 1;
    assert!(r
        .respond(
            &Sync {
                known: None,
                delta: vec![hex(&bad)]
            },
            false
        )
        .is_err());
    for delta in [
        vec![hex(&good); 3],
        vec!["0".repeat(release::MAX_MANIFEST_BYTES * 2 + 2)],
        vec![hex(&good); 2],
    ] {
        assert!(r.respond(&Sync { known: None, delta }, false).is_err());
    }
    assert_eq!(r.current(Channel::Stable), Some(good));
}
