use super::*;
use aih_swarm::admission::{sign_certificate, sign_revocations, Certificate, Revocations};
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use std::path::PathBuf;
use tower::ServiceExt;

static JOIN_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Fixture {
    path: PathBuf,
    swarm: Arc<Swarm>,
    root: SigningKey,
    revocations: Revocations,
}
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "aih-node-auth-{}",
            policy::hex(&aih_ohttp::rand_bytes::<16>())
        ));
        aih_platform::private_dir(&path).unwrap();
        let root = SigningKey::from_bytes(&[1; 32]);
        let swarm = Arc::new(Swarm::from_bytes(&serde_json::to_vec(&serde_json::json!({
            "version": 2, "name": "node-auth", "local_only": true,
            "bootstrap": ["http://127.0.0.1:17871"],
            "admission_roots": [policy::hex(root.verifying_key().as_bytes())],
            "release_roots": [policy::hex(SigningKey::from_bytes(&[2;32]).verifying_key().as_bytes())]
        })).unwrap()).unwrap());
        let now = crate::unix_now();
        let revocations = Revocations {
            version: 1,
            swarm: swarm.id.clone(),
            sequence: 1,
            issued: now,
            expires: now + 600,
            node_ids: vec![],
            operators: vec![],
        };
        std::fs::write(
            path.join("policy"),
            sign_revocations(&root, &revocations, &swarm).unwrap(),
        )
        .unwrap();
        Self {
            path,
            swarm,
            root,
            revocations,
        }
    }
    fn node(&self, number: u8, origin: &str) -> Arc<Runtime> {
        let dir = self.path.join(number.to_string());
        aih_platform::private_dir(&dir).unwrap();
        let key = SigningKey::from_bytes(&[number; 32]);
        aih_platform::atomic_write(&dir.join("key"), &key.to_bytes()).unwrap();
        let cert = Certificate {
            version: 1,
            swarm: self.swarm.id.clone(),
            sequence: 1,
            issued: crate::unix_now(),
            expires: crate::unix_now() + 600,
            node_key: policy::hex(key.verifying_key().as_bytes()),
            operator: "aa".repeat(32),
            failure_domain: format!("zone-{number}"),
            origins: vec![origin.into()],
            roles: vec![Role::Mesh, Role::Relay, Role::Directory],
        };
        std::fs::write(
            dir.join("cert"),
            sign_certificate(&self.root, &cert, &self.swarm).unwrap(),
        )
        .unwrap();
        self.reload(number, origin).unwrap()
    }
    fn reload(&self, number: u8, origin: &str) -> Result<Arc<Runtime>, String> {
        let dir = self.path.join(number.to_string());
        Runtime::load(
            self.swarm.clone(),
            origin,
            &dir.join("key"),
            &dir.join("cert"),
            &dir.join("state.json"),
            &[self.path.join("policy")],
        )
    }
    fn revoke(&self, receiver: &Runtime, node: &Runtime) -> Vec<u8> {
        let mut rev = self.revocations.clone();
        rev.sequence += 1;
        rev.node_ids = vec![node.node_id.clone()];
        let blob = sign_revocations(&self.root, &rev, &self.swarm).unwrap();
        receiver.accept_policy(blob.clone()).unwrap();
        blob
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}
fn hello(caller: &Runtime, receiver: &Runtime, nonce: [u8; 32]) -> Hello {
    let timestamp = crate::unix_now();
    let challenge = Challenge {
        swarm: caller.swarm.id.clone(),
        audience: crate::sha256_hex(receiver.origin.as_bytes()),
        nonce,
        purpose: Purpose::GossipChallenge,
    };
    Hello {
        certificate: policy::hex(&caller.certificate),
        origin: caller.origin.clone(),
        nonce: policy::hex(&nonce),
        timestamp,
        proof: policy::hex(
            &policy::prove(
                &caller.key,
                &challenge,
                &hello_payload(&caller.certificate, &caller.origin, timestamp),
            )
            .unwrap(),
        ),
    }
}
fn request_proof(
    caller: &Runtime,
    receiver: &Runtime,
    reply: &Reply,
    body: &[u8],
    gzip: bool,
) -> String {
    policy::hex(
        &policy::prove(
            &caller.key,
            &Challenge {
                swarm: caller.swarm.id.clone(),
                audience: receiver.node_id.clone(),
                nonce: policy::decode_key(&reply.nonce).unwrap(),
                purpose: Purpose::GossipRequest,
            },
            &payload(body, gzip),
        )
        .unwrap(),
    )
}
fn state(node: Arc<Runtime>) -> crate::AppState {
    let mut state = crate::tests::mesh_state(&node.origin);
    state.mesh = Some(Arc::new(crate::Mesh {
        artifact_dir: None,
        releases: None,
        cluster: Mutex::new(crate::gossip::Cluster::admitted(&node.origin, node.clone())),
        swarm: Some(node.swarm.clone()),
        admission: Some(node),
        compression: true,
        compressed_peers: Mutex::new(Default::default()),
        seeds: vec![],
        key: Some("legacy".into()),
        agent: ureq::AgentBuilder::new()
            .redirects(0)
            .timeout(Duration::from_secs(3))
            .build(),
    }));
    state
}

fn contact(node: &Runtime) -> aih_swarm::discovery::Contact {
    aih_swarm::discovery::Contact {
        node_id: node.node_id.clone(),
        origin: node.origin.clone(),
        certificate: policy::hex(&node.certificate),
    }
}

fn join_request(caller: &Runtime, receiver: &Runtime) -> aih_swarm::discovery::join::Request {
    aih_swarm::discovery::join::Request {
        node: policy::probe::Request {
            target: None,
            version: 1,
            swarm: caller.swarm.id.clone(),
            origin: receiver.origin.clone(),
            role: Role::Directory,
            audience: caller.node_id.clone(),
            nonce: "ab".repeat(32),
        },
        contact: contact(caller),
    }
}

#[tokio::test]
async fn peer_join_proves_callback_and_receipt_without_membership_exchange() {
    let _guard = JOIN_TESTS.lock().await;
    use aih_swarm::discovery::join;
    let f = Fixture::new();
    let mut nodes = Vec::new();
    let mut states = Vec::new();
    let mut servers = Vec::new();
    for number in [3, 4] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node = f.node(
            number,
            &format!("http://{}", listener.local_addr().unwrap()),
        );
        let state = state(node.clone());
        let app = crate::app(state.clone(), None);
        servers.push(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap()
        }));
        nodes.push(node);
        states.push(state);
    }
    let (a, b) = (&nodes[0], &nodes[1]);
    let receipt = join::network::announce(
        f.swarm.clone(),
        a.store.clone(),
        b.origin.clone(),
        contact(a),
    )
    .await
    .unwrap();
    assert!(receipt.stored);
    assert_eq!(receipt.receiver.contact, contact(b));
    assert_eq!(b.peer_hints(&[0; 32]), vec![contact(a)]);
    for state in states {
        assert_eq!(state.mesh.unwrap().cluster.lock().unwrap().alive().len(), 1);
    }
    let request = join_request(a, b);
    let reply = b.accept_join(request.clone(), None).await.unwrap();
    reply
        .verify(&request, &f.swarm, &a.store, crate::unix_now())
        .unwrap();
    let mut changed = reply.clone();
    changed.stored = !changed.stored;
    assert!(changed
        .verify(&request, &f.swarm, &a.store, crate::unix_now())
        .is_err());
    let mut changed = reply.clone();
    changed.proof = changed.node.proof.clone();
    assert!(changed
        .verify(&request, &f.swarm, &a.store, crate::unix_now())
        .is_err());
    let mut changed = request.clone();
    changed.node.nonce = "cd".repeat(32);
    assert!(reply
        .verify(&changed, &f.swarm, &a.store, crate::unix_now())
        .is_err());
    let mut changed = request.clone();
    changed.contact = contact(b);
    assert!(reply
        .verify(&changed, &f.swarm, &a.store, crate::unix_now())
        .is_err());
    let mut changed = request;
    changed.node.role = Role::Relay;
    assert!(changed.challenge(&f.swarm).is_err());
    for server in servers {
        server.abort();
    }
}

#[tokio::test]
async fn peer_join_rejects_unadmitted_origins_replay_and_revocation_during_callback() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let f = Fixture::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = f.node(3, &format!("http://{}", listener.local_addr().unwrap()));
    let b = f.node(4, "http://127.0.0.1:17872");
    let calls = Arc::new(AtomicUsize::new(0));
    let replay = a
        .public_probe(
            policy::probe::Request {
                target: None,
                version: 1,
                swarm: f.swarm.id.clone(),
                origin: a.origin.clone(),
                role: Role::Directory,
                audience: "12".repeat(32),
                nonce: "34".repeat(32),
            },
            None,
        )
        .unwrap();
    let mut rev = f.revocations.clone();
    rev.sequence += 1;
    rev.node_ids = vec![a.node_id.clone()];
    let rev = sign_revocations(&f.root, &rev, &f.swarm).unwrap();
    let handler_calls = calls.clone();
    let caller = a.clone();
    let substitute = f.node(5, &a.origin);
    let receiver = b.clone();
    let app = axum::Router::new().route(
        "/v3/node",
        axum::routing::post(move |body: axum::body::Bytes| {
            let calls = handler_calls.clone();
            let replay = replay.clone();
            let caller = caller.clone();
            let substitute = substitute.clone();
            let receiver = receiver.clone();
            let rev = rev.clone();
            async move {
                let request = serde_json::from_slice(&body).unwrap();
                match calls.fetch_add(1, Ordering::SeqCst) {
                    0 => return axum::Json(replay),
                    1 => return axum::Json(substitute.public_probe(request, None).unwrap()),
                    _ => (),
                }
                receiver.accept_policy(rev).unwrap();
                axum::Json(caller.public_probe(request, None).unwrap())
            }
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let request = join_request(&a, &b);
    let mut changed = request.clone();
    changed.contact.origin = "http://127.0.0.1:17873".into();
    assert!(b.accept_join(changed, None).await.is_err());
    let mut changed = request.clone();
    let replacement = if changed.contact.certificate.starts_with('0') {
        "1"
    } else {
        "0"
    };
    changed.contact.certificate.replace_range(..1, replacement);
    assert!(b.accept_join(changed, None).await.is_err());
    let mut changed = request.clone();
    let mut expired = policy::verify_certificate(&a.certificate, &f.swarm).unwrap();
    expired.issued = crate::unix_now() - 100;
    expired.expires = crate::unix_now() - 1;
    changed.contact.certificate =
        policy::hex(&sign_certificate(&f.root, &expired, &f.swarm).unwrap());
    assert!(b.accept_join(changed, None).await.is_err());
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "unadmitted input must not trigger callbacks"
    );
    assert!(
        b.accept_join(request.clone(), None).await.is_err(),
        "replayed callback proof"
    );
    assert!(b.peer_hints(&[0; 32]).is_empty());
    assert!(
        b.accept_join(request.clone(), None).await.is_err(),
        "a different admitted key at the origin is not the announced node"
    );
    assert!(b.peer_hints(&[0; 32]).is_empty());
    assert!(
        b.accept_join(request, None).await.is_err(),
        "revocation during fresh callback"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert!(b.peer_hints(&[0; 32]).is_empty());
    server.abort();
}

#[tokio::test]
async fn peer_join_full_bucket_requires_repeated_failure_and_proved_replacement() {
    use aih_swarm::discovery::{distance, BUCKET_SIZE};
    let f = Fixture::new();
    let b = f.node(4, "http://127.0.0.1:17872");
    let local = policy::decode_key(&b.node_id).unwrap();
    let mut candidates = (5..=100u8)
        .map(|n| {
            let key = SigningKey::from_bytes(&[n; 32]);
            let id = policy::decode_key(
                &policy::node_id(&policy::hex(key.verifying_key().as_bytes())).unwrap(),
            )
            .unwrap();
            (distance(&local, &id), n)
        })
        .filter(|(distance, _)| distance[0] & 0x80 != 0)
        .collect::<Vec<_>>();
    candidates.sort();
    let failed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let failed_origin = format!("http://{}", failed_listener.local_addr().unwrap());
    let failed_app = axum::Router::new().route(
        "/v3/peers",
        axum::routing::post(|| async { StatusCode::SERVICE_UNAVAILABLE }),
    );
    let failed_server =
        tokio::spawn(async move { axum::serve(failed_listener, failed_app).await.unwrap() });
    for (index, (_, n)) in candidates.iter().take(BUCKET_SIZE).enumerate() {
        let origin = if index == 0 {
            failed_origin.clone()
        } else {
            format!("http://127.0.0.1:{}", 18000 + u16::from(*n))
        };
        let peer = f.node(*n, &origin);
        b.peers
            .lock()
            .unwrap()
            .remember(&f.swarm, contact(&peer))
            .unwrap();
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = f.node(
        candidates[BUCKET_SIZE].1,
        &format!("http://{}", listener.local_addr().unwrap()),
    );
    let app = crate::app(state(a.clone()), None);
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let request = join_request(&a, &b);
    let reply = b.accept_join(request.clone(), None).await.unwrap();
    reply
        .verify(&request, &f.swarm, &a.store, crate::unix_now())
        .unwrap();
    assert!(!reply.stored);
    let peers = b.peer_hints(&[0; 32]);
    assert_eq!(peers.len(), BUCKET_SIZE);
    assert!(!peers.contains(&contact(&a)));
    let failed = peers
        .iter()
        .find(|p| p.origin == failed_origin)
        .unwrap()
        .clone();
    assert!(b
        .discover_peers(&[failed_origin.clone()], [0; 32])
        .await
        .is_err());
    assert!(!b.accept_join(request.clone(), None).await.unwrap().stored);
    tokio::time::sleep(Duration::from_millis(10010)).await;
    assert!(b.discover_peers(&[failed_origin], [0; 32]).await.is_err());
    // Hearsay, including a valid certificate, cannot displace failed contacts.
    b.remember_peer(&crate::gossip::Cluster::admitted(&a.origin, a.clone()).delta_for(&[])[0]);
    assert_eq!(b.peer_hints(&[0; 32]), peers);
    let replaced = b.accept_join(request.clone(), None).await.unwrap();
    replaced
        .verify(&request, &f.swarm, &a.store, crate::unix_now())
        .unwrap();
    assert!(replaced.stored);
    let live = b.peer_hints(&[0; 32]);
    assert_eq!(live.len(), BUCKET_SIZE);
    assert!(live.contains(&contact(&a)));
    assert!(!live.contains(&failed));
    // Forwarded gossip cannot immediately restore the evicted closer ID.
    b.peers.lock().unwrap().remember(&f.swarm, failed).unwrap();
    assert_eq!(b.peer_hints(&[0; 32]), live);
    failed_server.abort();
    server.abort();
}

#[tokio::test]
async fn old_peer_without_join_still_supports_discovery_after_announcement_failure() {
    let f = Fixture::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = f.node(3, "http://127.0.0.1:17871");
    let b = f.node(4, &format!("http://{}", listener.local_addr().unwrap()));
    let serving = b.clone();
    // Model an older server: the existing peer API, no join route.
    let app = axum::Router::new().route(
        "/v3/peers",
        axum::routing::post(move |body: axum::body::Bytes| {
            let node = serving.clone();
            async move {
                let request = serde_json::from_slice(&body).unwrap();
                axum::Json(node.public_peers(request, vec![], None).unwrap())
            }
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let seeds = [b.origin.clone()];
    a.announce_peers(&seeds).await;
    let found = a.discover_peers(&seeds, [0; 32]).await.unwrap();
    assert_eq!(found.peers.len(), 1);
    assert_eq!(found.peers[0].contact, contact(&b));
    assert_eq!(a.peer_hints(&[0; 32]), vec![contact(&b)]);
    server.abort();
}

#[tokio::test]
async fn peer_join_slots_survive_requester_disconnect_and_release_after_callback_timeout() {
    let _guard = JOIN_TESTS.lock().await;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let f = Fixture::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = f.node(3, &format!("http://{}", listener.local_addr().unwrap()));
    let b = f.node(4, "http://127.0.0.1:17872");
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let app = axum::Router::new().route(
        "/v3/node",
        axum::routing::post(move || {
            let calls = observed.clone();
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                std::future::pending::<StatusCode>().await
            }
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let router = crate::app(state(b.clone()), None);
    let bytes = serde_json::to_vec(&join_request(&a, &b)).unwrap();
    let ask = || {
        Request::builder()
            .method("POST")
            .uri("/v3/join")
            .body(Body::from(bytes.clone()))
            .unwrap()
    };
    let mut requests = Vec::new();
    for _ in 0..4 {
        requests.push(tokio::spawn(router.clone().oneshot(ask())));
    }
    tokio::time::timeout(Duration::from_secs(1), async {
        while calls.load(Ordering::SeqCst) < 4 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    for request in requests {
        request.abort();
    }
    assert_eq!(
        router.clone().oneshot(ask()).await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert_eq!(
        router.clone().oneshot(ask()).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert!(b.peer_hints(&[0; 32]).is_empty());
    assert_eq!(
        router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v3/join")
                    .body(Body::from(vec![
                        0;
                        aih_swarm::discovery::join::MAX_REQUEST_BYTES
                            + 1
                    ]))
                    .unwrap()
            )
            .await
            .unwrap()
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    server.abort();
}

#[test]
fn mutual_proofs_bind_body_encoding_audience_and_purpose_and_consume_once() {
    let f = Fixture::new();
    let a = f.node(3, "http://127.0.0.1:17871");
    let b = f.node(4, "http://127.0.0.1:17872");
    let reply = b.challenge(hello(&a, &b, [7; 32])).unwrap();
    let peer = a.allow(&b.certificate, &b.origin).unwrap();
    let nonce = policy::decode_key(&reply.nonce).unwrap();
    let probe = Challenge {
        swarm: f.swarm.id.clone(),
        audience: a.node_id.clone(),
        nonce: [7; 32],
        purpose: Purpose::NodeProbe,
    };
    peer.verify_proof(&probe, &nonce, &unhex(&reply.proof, 64).unwrap())
        .unwrap();
    assert!(b.challenge(hello(&a, &b, [7; 32])).is_err());
    let proof = request_proof(&a, &b, &reply, b"data", true);
    assert!(b
        .authenticate(&reply.nonce, &proof, b"changed", true)
        .is_err());
    assert!(b
        .authenticate(&reply.nonce, &proof, b"data", false)
        .is_err());
    assert!(a.authenticate(&reply.nonce, &proof, b"data", true).is_err());
    let wrong_purpose = a
        .response_proof(b.node_id.clone(), nonce, b"data", true)
        .unwrap();
    assert!(b
        .authenticate(&reply.nonce, &wrong_purpose, b"data", true)
        .is_err());
    // Invalid attempts do not consume the legitimate sender's challenge.
    let (caller, used) = b.authenticate(&reply.nonce, &proof, b"data", true).unwrap();
    assert_eq!(caller, a.node_id);
    assert_eq!(used, nonce);
    assert!(b.authenticate(&reply.nonce, &proof, b"data", true).is_err());
    let response = b.response_proof(caller, nonce, b"response", false).unwrap();
    let challenge = Challenge {
        swarm: f.swarm.id.clone(),
        audience: a.node_id.clone(),
        nonce,
        purpose: Purpose::GossipResponse,
    };
    peer.verify_proof(
        &challenge,
        &payload(b"response", false),
        &unhex(&response, 64).unwrap(),
    )
    .unwrap();
    assert!(peer
        .verify_proof(
            &challenge,
            &payload(b"response", true),
            &unhex(&response, 64).unwrap()
        )
        .is_err());
}

#[test]
fn copied_certificate_expired_hello_and_expired_pending_challenge_are_rejected() {
    let f = Fixture::new();
    let a = f.node(3, "http://127.0.0.1:17871");
    let b = f.node(4, "http://127.0.0.1:17872");
    let mut forged = hello(&a, &b, [7; 32]);
    forged.proof = hello(&b, &b, [7; 32]).proof;
    assert!(b.challenge(forged).is_err());
    let mut old = hello(&a, &b, [7; 32]);
    old.timestamp -= 6;
    assert!(b.challenge(old).is_err());
    assert!(b.challenges.lock().unwrap().pending.is_empty());
    let reply = b.challenge(hello(&a, &b, [8; 32])).unwrap();
    b.challenges
        .lock()
        .unwrap()
        .pending
        .get_mut(&policy::decode_key(&reply.nonce).unwrap())
        .unwrap()
        .created -= Duration::from_secs(6);
    let proof = request_proof(&a, &b, &reply, b"data", false);
    assert!(b
        .authenticate(&reply.nonce, &proof, b"data", false)
        .is_err());
}

#[test]
fn concurrent_replay_allows_exactly_one_request() {
    let f = Fixture::new();
    let a = f.node(3, "http://127.0.0.1:17871");
    let b = f.node(4, "http://127.0.0.1:17872");
    let reply = b.challenge(hello(&a, &b, [7; 32])).unwrap();
    let proof = request_proof(&a, &b, &reply, b"data", false);
    std::thread::scope(|s| {
        let tasks: Vec<_> = (0..8)
            .map(|_| s.spawn(|| b.authenticate(&reply.nonce, &proof, b"data", false).is_ok()))
            .collect();
        assert_eq!(
            tasks
                .into_iter()
                .map(|t| usize::from(t.join().unwrap()))
                .sum::<usize>(),
            1
        );
    });
}

#[test]
fn revocation_invalidates_pending_proof_and_survives_restart_with_old_configured_policy() {
    let f = Fixture::new();
    let a = f.node(3, "http://127.0.0.1:17871");
    let b = f.node(4, "http://127.0.0.1:17872");
    let reply = b.challenge(hello(&a, &b, [7; 32])).unwrap();
    f.revoke(&b, &a);
    let proof = request_proof(&a, &b, &reply, b"data", false);
    assert!(b
        .authenticate(&reply.nonce, &proof, b"data", false)
        .is_err());
    let incarnation = b.incarnation;
    assert!(f.reload(4, &b.origin).is_err());
    drop(b);
    let b = f.reload(4, "http://127.0.0.1:17872").unwrap();
    assert!(b.incarnation > incarnation);
    assert!(b.challenge(hello(&a, &b, [8; 32])).is_err());
    f.revoke(&a, &a);
    assert!(a.own_permission().is_err());
    drop(a);
    assert!(f.reload(3, "http://127.0.0.1:17871").is_err());
}

#[tokio::test]
async fn legacy_and_unauthenticated_gossip_are_refused_before_decoding_and_policy_requires_authority(
) {
    let f = Fixture::new();
    let a = f.node(3, "http://127.0.0.1:17871");
    let app = crate::app(state(a.clone()), None);
    for (path, code) in [
        ("/v1/gossip", StatusCode::FORBIDDEN),
        ("/v2/gossip", StatusCode::FORBIDDEN),
        ("/v3/gossip", StatusCode::UNAUTHORIZED),
        ("/v3/policy", StatusCode::FORBIDDEN),
    ] {
        let req = Request::post(path)
            .header(crate::SWARM_HEADER, &f.swarm.id)
            .header("x-aih-cluster-key", "legacy")
            .header("content-encoding", "gzip")
            .body(Body::from("not gzip or JSON"))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(req).await.unwrap().status(),
            code,
            "{path}"
        );
    }
    let blob = f.revoke(&a, &a);
    assert_eq!(
        crate::qtunnel::admit(
            &state(a.clone()),
            "127.0.0.1:12345".parse().unwrap(),
            &crate::qtunnel::Hello {
                herd_type: None,
                ticket: None,
                api: 1,
                secret: "a".repeat(32),
                ohttp_id: None,
                proof: None
            }
        ),
        Err(StatusCode::SERVICE_UNAVAILABLE)
    );
    assert_eq!(
        app.clone()
            .oneshot(Request::get("/v1/proxies").body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    // Root-signed policy delivery remains available after node withdrawal.
    assert_eq!(
        app.oneshot(Request::post("/v3/policy").body(Body::from(blob)).unwrap())
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_http_exchange_authenticates_both_nodes_and_normalizes_bootstrap_origin() {
    let f = Fixture::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let a = f.node(3, "http://127.0.0.1:17871");
    let b = f.node(4, &origin);
    let app = crate::app(state(b.clone()), None);
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = state(a.clone()).mesh.unwrap();
    let response = tokio::task::spawn_blocking(move || {
        a.post(
            &client,
            &format!("{origin}/"),
            &GossipMsg {
                next_nonce: None,
                pulse_version: None,
                pulses: vec![],
                releases: None,
                digest: Some(Default::default()),
                delta: vec![],
            },
        )
        .map_err(|e| e.to_string())
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(response.delta.len(), 1);
    assert_eq!(response.delta[0].node_id, b.node_id);
    assert!(b.valid_doc(&response.delta[0]));
    let mut wrong = response.delta[0].clone();
    wrong.url = "http://127.0.0.1:12345".into();
    assert!(!b.valid_doc(&wrong));
    wrong = response.delta[0].clone();
    wrong.node_id = "ff".repeat(32);
    assert!(!b.valid_doc(&wrong));
    server.abort();
    let _ = server.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_sender_learns_newer_revocation_without_receiver_dialing_it() {
    let f = Fixture::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let a = f.node(3, "http://127.0.0.1:17871");
    let b = f.node(4, &origin);
    let app = crate::app(state(b.clone()), None);
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = state(a.clone()).mesh.unwrap();
    let msg = GossipMsg {
        next_nonce: None,
        pulse_version: None,
        pulses: vec![],
        releases: None,
        digest: Some(Default::default()),
        delta: vec![],
    };
    let caller = a.clone();
    let authority = f.root.clone();
    let mut rev = f.revocations.clone();
    rev.sequence += 1;
    rev.node_ids.push(a.node_id.clone());
    let blob = sign_revocations(&authority, &rev, &f.swarm).unwrap();
    tokio::task::spawn_blocking(move || {
        caller.post(&client, &origin, &msg).unwrap();
        b.accept_policy(blob).unwrap();
        assert!(caller.own_permission().is_ok());
        // The first failed challenge clears the delivery hint; the next
        // exchange receives the root-signed newer policy in its 409 reply.
        assert!(caller.post(&client, &origin, &msg).is_err());
        assert!(caller.post(&client, &origin, &msg).is_err());
        assert!(caller.own_permission().is_err());
    })
    .await
    .unwrap();
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn public_node_probe_needs_no_client_credentials_but_binds_origin_and_role() {
    use aih_swarm::admission::probe;
    use http_body_util::BodyExt;
    let f = Fixture::new();
    let node = f.node(3, "http://127.0.0.1:17871");
    let app = crate::app(state(node.clone()), None);
    let mut request = probe::Request {
        target: None,
        version: 1,
        swarm: f.swarm.id.clone(),
        origin: node.origin.clone(),
        role: Role::Relay,
        audience: "11".repeat(32),
        nonce: "22".repeat(32),
    };
    let call = |body: Vec<u8>| {
        app.clone()
            .oneshot(Request::post("/v3/node").body(Body::from(body)).unwrap())
    };
    let response = call(serde_json::to_vec(&request).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let reply: probe::Reply =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let receiver = Store::new(f.path.join("client.json"));
    receiver
        .admit_probe(&request, &reply, &f.swarm, crate::unix_now())
        .unwrap();
    request.nonce = "33".repeat(32);
    assert!(receiver
        .admit_probe(&request, &reply, &f.swarm, crate::unix_now())
        .is_err());
    request.role = Role::Artifact;
    assert_eq!(
        call(serde_json::to_vec(&request).unwrap())
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    request.role = Role::Relay;
    request.origin = "http://127.0.0.1:17872".into();
    assert_eq!(
        call(serde_json::to_vec(&request).unwrap())
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(vec![b' '; probe::MAX_REQUEST_BYTES + 1])
            .await
            .unwrap()
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

#[test]
fn compact_heartbeat_cannot_advance_a_revoked_cached_node() {
    let f = Fixture::new();
    let a = f.node(3, "http://127.0.0.1:17871");
    let b = f.node(4, "http://127.0.0.1:17872");
    let mut receiver = crate::gossip::Cluster::admitted(&a.origin, a.clone());
    let mut sender = crate::gossip::Cluster::admitted(&b.origin, b.clone());
    sender.set("att/test", Some("1".into()));
    receiver.apply(sender.delta_for(&[]));
    let before = receiver.digest();
    sender.bump_heartbeat();
    let (_, pulses) = sender.delta_with_pulses(&before, true);
    assert_eq!(pulses.len(), 1);
    f.revoke(&a, &b);
    receiver.apply_pulses(pulses);
    assert!(receiver.owner_of("att/test").is_none());
    let mut reinstated = f.revocations.clone();
    reinstated.sequence += 2;
    a.accept_policy(sign_revocations(&f.root, &reinstated, &f.swarm).unwrap())
        .unwrap();
    let after = receiver.digest();
    assert_eq!(
        after
            .iter()
            .find(|r| r.node_id == b.node_id)
            .unwrap()
            .max_version,
        before
            .iter()
            .find(|r| r.node_id == b.node_id)
            .unwrap()
            .max_version
    );
}

#[test]
fn durable_peer_hints_survive_empty_membership_but_not_revocation() {
    let f = Fixture::new();
    let local = f.node(3, "http://127.0.0.1:17871");
    let remote = f.node(4, "http://127.0.0.1:17872");
    let doc = crate::gossip::Cluster::admitted(&remote.origin, remote.clone())
        .delta_for(&[])
        .remove(0);
    local.remember_peer(&doc);
    local.maintain_peers();
    let path = f.path.join("3/state.peers.json");
    let saved = std::fs::read(&path).unwrap();
    drop(local);
    let local = f.reload(3, "http://127.0.0.1:17871").unwrap();
    let empty = crate::gossip::Cluster::admitted(&local.origin, local.clone());
    assert_eq!(empty.alive().len(), 1);
    assert_eq!(local.peer_hints(&[0; 32])[0].node_id, remote.node_id);
    assert_eq!(local.peer_seeds(0), vec![remote.origin.clone()]);
    // A heartbeat for the same certified origin must not dirty the snapshot.
    #[cfg(unix)]
    let inode = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&path).unwrap().ino()
    };
    local.remember_peer(&doc);
    local.maintain_peers();
    assert_eq!(std::fs::read(&path).unwrap(), saved);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);
    }
    f.revoke(&local, &remote);
    // Permission is checked immediately, before the five-second cache prune.
    assert!(local.peer_hints(&[0; 32]).is_empty());
    assert!(local.peer_seeds(0).is_empty());
    assert_eq!(std::fs::read(&path).unwrap(), saved);
    drop(empty);
    drop(local);
    let local = f.reload(3, "http://127.0.0.1:17871").unwrap();
    assert!(local.peer_hints(&[0; 32]).is_empty());
    local.maintain_peers();
    let saved: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(saved["contacts"], serde_json::json!([]));
}

#[tokio::test]
async fn relay_peer_walk_learns_proved_contacts_and_revocations_without_membership() {
    let f = Fixture::new();
    let a = f.node(3, "http://127.0.0.1:17871");
    let mut nodes = Vec::new();
    let mut servers = Vec::new();
    for number in [4, 5] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node = f.node(
            number,
            &format!("http://{}", listener.local_addr().unwrap()),
        );
        let app = crate::app(state(node.clone()), None);
        servers.push(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap()
        }));
        nodes.push(node);
    }
    let b = &nodes[0];
    let c = &nodes[1];
    b.remember_peer(&crate::gossip::Cluster::admitted(&c.origin, c.clone()).delta_for(&[])[0]);
    let cluster = crate::gossip::Cluster::admitted(&a.origin, a.clone());
    let found = a
        .discover_peers(&[b.origin.clone()], [0; 32])
        .await
        .unwrap();
    assert_eq!(found.peers.len(), 2);
    assert_eq!(cluster.alive().len(), 1);
    assert_eq!(a.peer_hints(&[0; 32]).len(), 2);
    // Only the lookup seed learns the new policy; no gossip delivers it to a.
    f.revoke(b, c);
    let found = a
        .discover_peers(&[b.origin.clone()], [0; 32])
        .await
        .unwrap();
    assert_eq!(found.peers.len(), 1);
    assert_eq!(a.peer_hints(&[0; 32])[0].node_id, b.node_id);
    assert_eq!(a.peer_hints(&[0; 32]).len(), 1);
    assert_eq!(cluster.alive().len(), 1);
    for server in servers {
        server.abort();
    }
}

#[test]
fn expired_peer_certificate_is_pruned_after_reload() {
    let f = Fixture::new();
    let local = f.node(3, "http://127.0.0.1:17871");
    let remote = f.node(4, "http://127.0.0.1:17872");
    let path = f.path.join("3/state.peers.json");
    let mut cert = policy::verify_certificate(&remote.certificate, &f.swarm).unwrap();
    cert.issued = crate::unix_now() - 60;
    cert.expires = crate::unix_now() - 1;
    let contact = aih_swarm::discovery::Contact {
        node_id: remote.node_id.clone(),
        origin: remote.origin.clone(),
        certificate: policy::hex(&sign_certificate(&f.root, &cert, &f.swarm).unwrap()),
    };
    let saved = serde_json::json!({"version": 1, "swarm": f.swarm.id,
        "node": local.node_id, "contacts": [contact]});
    drop(local);
    aih_platform::atomic_write(&path, &serde_json::to_vec(&saved).unwrap()).unwrap();
    let local = f.reload(3, "http://127.0.0.1:17871").unwrap();
    assert!(local.peer_hints(&[0; 32]).is_empty());
    assert!(local.peer_seeds(0).is_empty());
    local.maintain_peers();
    let saved: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(saved["contacts"], serde_json::json!([]));
}

#[cfg(unix)]
#[test]
fn peer_cache_rejects_links_and_public_permissions() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let f = Fixture::new();
    let local = f.node(3, "http://127.0.0.1:17871");
    let path = f.path.join("3/state.peers.json");
    let saved = serde_json::to_vec(&serde_json::json!({"version": 1, "swarm": f.swarm.id,
        "node": local.node_id, "contacts": []}))
    .unwrap();
    drop(local);
    let other = f.path.join("other.json");
    aih_platform::atomic_write(&other, &saved).unwrap();
    symlink(&other, &path).unwrap();
    assert!(f.reload(3, "http://127.0.0.1:17871").is_err());
    std::fs::remove_file(&path).unwrap();
    std::fs::hard_link(&other, &path).unwrap();
    assert!(f.reload(3, "http://127.0.0.1:17871").is_err());
    std::fs::remove_file(&path).unwrap();
    aih_platform::atomic_write(&path, &saved).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(f.reload(3, "http://127.0.0.1:17871").is_err());
}

#[test]
fn durable_peer_cache_rejects_corruption_namespace_and_certificate_substitution() {
    let f = Fixture::new();
    let local = f.node(3, "http://127.0.0.1:17871");
    let remote = f.node(4, "http://127.0.0.1:17872");
    local.remember_peer(
        &crate::gossip::Cluster::admitted(&remote.origin, remote.clone()).delta_for(&[])[0],
    );
    local.maintain_peers();
    let path = f.path.join("3/state.peers.json");
    let saved: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    drop(local);
    let mut variants = vec![serde_json::json!({})];
    for (field, value) in [
        ("version", serde_json::json!(2)),
        ("swarm", serde_json::json!("ff".repeat(32))),
        ("node", serde_json::json!(remote.node_id)),
    ] {
        let mut changed = saved.clone();
        changed[field] = value;
        variants.push(changed);
    }
    let mut changed = saved.clone();
    changed["contacts"][0]["origin"] = serde_json::json!("http://127.0.0.1:17873");
    variants.push(changed);
    let mut changed = saved.clone();
    changed["contacts"] = serde_json::json!(vec![
        saved["contacts"][0].clone();
        aih_swarm::discovery::MAX_CONTACTS + 1
    ]);
    variants.push(changed);
    for changed in variants {
        aih_platform::atomic_write(&path, &serde_json::to_vec(&changed).unwrap()).unwrap();
        assert!(f.reload(3, "http://127.0.0.1:17871").is_err());
    }
    aih_platform::atomic_write(&path, b"{broken").unwrap();
    assert!(f.reload(3, "http://127.0.0.1:17871").is_err());
    aih_platform::atomic_write(&path, &serde_json::to_vec(&saved).unwrap()).unwrap();
    assert!(f.reload(3, "http://127.0.0.1:17871").is_ok());
}

#[tokio::test]
async fn peer_lookup_route_is_bounded_signed_and_directory_only() {
    let f = Fixture::new();
    let local = f.node(3, "http://127.0.0.1:17871");
    let state = state(local.clone());
    for number in 4..24 {
        let remote = f.node(
            number,
            &format!("http://127.0.0.1:{}", 18000 + u16::from(number)),
        );
        let cluster = crate::gossip::Cluster::admitted(&remote.origin, remote.clone());
        crate::validate_delta(state.mesh.as_ref().unwrap(), &cluster.delta_for(&[])).unwrap();
        state
            .mesh
            .as_ref()
            .unwrap()
            .cluster
            .lock()
            .unwrap()
            .apply(cluster.delta_for(&[]));
    }
    let router = crate::app(state, None);
    let mut request = policy::probe::Request {
        target: Some("ab".repeat(32)),
        version: 1,
        swarm: f.swarm.id.clone(),
        origin: local.origin.clone(),
        role: Role::Directory,
        nonce: "12".repeat(32),
        audience: "34".repeat(32),
    };
    let ask = |path: &str, data: Vec<u8>| {
        Request::builder()
            .method("POST")
            .uri(path)
            .body(Body::from(data))
            .unwrap()
    };
    let response = router
        .clone()
        .oneshot(ask("/v3/peers", serde_json::to_vec(&request).unwrap()))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    use http_body_util::BodyExt;
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let reply: policy::probe::Reply = serde_json::from_slice(&body).unwrap();
    let peers = reply.peers.as_ref().unwrap();
    assert_eq!(peers.len(), 8);
    let store = Store::new(f.path.join("lookup-policy.json"));
    store
        .admit_probe(&request, &reply, &f.swarm, crate::unix_now())
        .unwrap();
    let target = policy::decode_key(request.target.as_ref().unwrap()).unwrap();
    let distances: Vec<_> = peers
        .iter()
        .map(|p| aih_swarm::discovery::distance(&target, &p.validate(&f.swarm).unwrap().id()))
        .collect();
    assert!(distances.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(
        router
            .clone()
            .oneshot(ask("/v3/node", serde_json::to_vec(&request).unwrap()))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    request.target = None;
    assert_eq!(
        router
            .clone()
            .oneshot(ask("/v3/peers", serde_json::to_vec(&request).unwrap()))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        router
            .oneshot(ask("/v3/peers", vec![0; 1025]))
            .await
            .unwrap()
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

#[tokio::test]
async fn direct_location_rpc_binds_key_operation_body_nonce_and_result_without_gossip() {
    direct_replica_rpc_test(aih_swarm::directory::Kind::Location).await;
}

#[tokio::test]
async fn direct_encryption_record_rpc_binds_type_key_body_nonce_and_result_without_gossip() {
    direct_replica_rpc_test(aih_swarm::directory::Kind::EncryptionRecord).await;
}

#[tokio::test]
async fn direct_route_rpc_binds_identity_body_and_operation_without_gossip() {
    direct_replica_rpc_test(aih_swarm::directory::Kind::Route).await;
}

async fn direct_replica_rpc_test(kind: aih_swarm::directory::Kind) {
    use aih_swarm::directory::{Kind, Reply, Request as DirectoryRequest, Status};
    use http_body_util::BodyExt;
    let f = Fixture::new();
    let node = f.node(3, "http://127.0.0.1:17871");
    let state = state(node.clone());
    let app = crate::app(state.clone(), None);
    let now = crate::unix_now();
    let (key, blob) = if kind == Kind::EncryptionRecord {
        let keys = aih_ohttp::Keys::derive(&[44; 32]);
        let (_, public) = aih_ohttp::gen_kem_keypair();
        let blob = aih_ohttp::sign_record(
            &keys,
            &aih_ohttp::Record {
                seq: 1,
                expiry: now + 90,
                key_config: aih_ohttp::key_config(1, &public),
            },
        );
        (keys.id(), blob)
    } else {
        let signing = SigningKey::from_bytes(&[44; 32]);
        let value = aih_swarm::location::Location {
            sequence: 1,
            expiry: now + 90,
            body: aih_swarm::location::Body {
                version: 1,
                swarm: f.swarm.id.clone(),
                herd: if kind == Kind::Route {
                    aih_swarm::route::id(&signing)
                } else {
                    "ab".repeat(16)
                },
                issued: now,
                min_protocol: 1,
                max_protocol: 1,
                relays: vec![node.origin.clone()],
            },
        };
        if kind == Kind::Route {
            (
                value.body.herd.clone(),
                aih_swarm::route::sign(&signing, &value).unwrap(),
            )
        } else {
            let blob = aih_swarm::location::sign(&signing, &value).unwrap();
            (aih_swarm::location::key_id(&blob).unwrap(), blob)
        }
    };
    let request = DirectoryRequest {
        kind,
        key: key.clone(),
        value: Some(policy::hex(&blob)),
        node: policy::probe::Request {
            target: None,
            version: 1,
            swarm: f.swarm.id.clone(),
            origin: node.origin.clone(),
            role: Role::Directory,
            nonce: "11".repeat(32),
            audience: "22".repeat(32),
        },
    };
    let send = |request: DirectoryRequest| {
        let app = app.clone();
        async move {
            app.oneshot(
                Request::post(kind.endpoint())
                    .body(Body::from(serde_json::to_vec(&request).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap()
        }
    };
    let response = send(request.clone()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let reply: Reply =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(reply.status, Status::Stored);
    let store = Store::new(f.path.join("client").join("policy.json"));
    assert_eq!(reply.verify(&request, &f.swarm, &store, now).unwrap(), None);
    assert_eq!(
        state.directory.lock().unwrap().len(),
        usize::from(kind == Kind::Location)
    );
    assert_eq!(
        state.record_directory.lock().unwrap().len(),
        usize::from(kind == Kind::EncryptionRecord)
    );
    assert_eq!(
        state.route_directory.lock().unwrap().len(),
        usize::from(kind == Kind::Route)
    );
    assert!(state.locations.lock().unwrap().is_empty());
    assert!(state.records.lock().unwrap().is_empty());
    assert!(state
        .mesh
        .as_ref()
        .unwrap()
        .cluster
        .lock()
        .unwrap()
        .alive()
        .iter()
        .all(|d| !d
            .kv
            .keys()
            .any(|k| k.starts_with("loc/") || k.starts_with("rec/") || k.starts_with("att/"))));
    for other in [Kind::Location, Kind::EncryptionRecord, Kind::Route]
        .into_iter()
        .filter(|other| *other != kind)
    {
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::post(other.endpoint())
                        .body(Body::from(serde_json::to_vec(&request).unwrap()))
                        .unwrap()
                )
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        let mut cross_type = request.clone();
        cross_type.kind = other;
        assert!(reply.verify(&cross_type, &f.swarm, &store, now).is_err());
        assert_eq!(send(cross_type).await.status(), StatusCode::BAD_REQUEST);
    }
    for variant in 0..5 {
        let mut altered = request.clone();
        match variant {
            0 => altered.key = "33".repeat(32),
            1 => altered.value = None,
            2 => altered.value = Some("00".repeat(blob.len())),
            3 => altered.node.nonce = "44".repeat(32),
            _ => altered.node.origin = "http://127.0.0.1:17872".into(),
        }
        assert!(reply.verify(&altered, &f.swarm, &store, now).is_err());
    }
    let mut altered = reply.clone();
    altered.status = Status::Full;
    assert!(altered.verify(&request, &f.swarm, &store, now).is_err());
    let mut altered = reply.clone();
    altered.proof = altered.node.proof.clone();
    assert!(
        altered.verify(&request, &f.swarm, &store, now).is_err(),
        "node possession proof is not a replica acknowledgement"
    );
    let mut read = request.clone();
    read.value = None;
    read.node.nonce = "55".repeat(32);
    let response = send(read.clone()).await;
    let reply: Reply =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        reply.verify(&read, &f.swarm, &store, now).unwrap(),
        Some(blob)
    );
    let mut altered = reply.clone();
    altered.value = None;
    altered.status = Status::Missing;
    assert!(altered.verify(&read, &f.swarm, &store, now).is_err());
    let mut foreign = request.clone();
    foreign.node.role = Role::Relay;
    assert_eq!(send(foreign).await.status(), StatusCode::FORBIDDEN);
    assert!(reply.verify(&read, &f.swarm, &store, now + 91).is_err());
    let oversized = app
        .clone()
        .oneshot(
            Request::post(kind.endpoint())
                .body(Body::from(vec![
                    b'x';
                    aih_swarm::admission::probe::MAX_REQUEST_BYTES + 2 * kind.max_bytes()
                        + 257
                ]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let mut revoked = f.revocations.clone();
    revoked.sequence += 1;
    revoked.node_ids = vec![node.node_id.clone()];
    let policy_blob = sign_revocations(&f.root, &revoked, &f.swarm).unwrap();
    node.accept_policy(policy_blob.clone()).unwrap();
    store
        .observe_revocations(policy_blob, &f.swarm, now)
        .unwrap();
    // The common admission middleware withdraws all service before dispatch.
    assert_eq!(
        send(read.clone()).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(reply.verify(&read, &f.swarm, &store, now).is_err());
}

#[test]
fn continuation_is_single_use_binds_caller_and_payload_and_keeps_capacity() {
    let f = Fixture::new();
    let a = f.node(3, "http://127.0.0.1:17871");
    let b = f.node(4, "http://127.0.0.1:17872");
    let c = f.node(5, "http://127.0.0.1:17873");
    let first = b.challenge(hello(&a, &b, [7; 32])).unwrap();
    let proof = request_proof(&a, &b, &first, b"syn", false);
    let (_, _, next) = b
        .authenticate_next(&first.nonce, &proof, b"syn", false, true)
        .unwrap();
    assert_eq!(b.challenges.lock().unwrap().pending.len(), 1);
    assert!(b.authenticate(&first.nonce, &proof, b"syn", false).is_err());
    let next = Reply {
        certificate: first.certificate,
        nonce: next.unwrap(),
        proof: String::new(),
    };
    assert_ne!(first.nonce, next.nonce);
    let proof = request_proof(&a, &b, &next, b"ack", true);
    assert!(b
        .authenticate(&next.nonce, &proof, b"changed", true)
        .is_err());
    assert!(b.authenticate(&next.nonce, &proof, b"ack", false).is_err());
    let impostor = request_proof(&c, &b, &next, b"ack", true);
    assert!(b
        .authenticate(&next.nonce, &impostor, b"ack", true)
        .is_err());
    assert_eq!(b.challenges.lock().unwrap().pending.len(), 1);
    std::thread::scope(|scope| {
        let tasks: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| b.authenticate(&next.nonce, &proof, b"ack", true).is_ok()))
            .collect();
        assert_eq!(
            tasks
                .into_iter()
                .map(|t| usize::from(t.join().unwrap()))
                .sum::<usize>(),
            1
        );
    });
    assert!(b.challenges.lock().unwrap().pending.is_empty());
}

#[test]
fn continuation_expires_and_rechecks_revocation() {
    let f = Fixture::new();
    let a = f.node(3, "http://127.0.0.1:17871");
    let b = f.node(4, "http://127.0.0.1:17872");
    let offer = |seed| {
        let first = b.challenge(hello(&a, &b, [seed; 32])).unwrap();
        let proof = request_proof(&a, &b, &first, b"syn", false);
        let (_, _, next) = b
            .authenticate_next(&first.nonce, &proof, b"syn", false, true)
            .unwrap();
        Reply {
            certificate: first.certificate,
            nonce: next.unwrap(),
            proof: String::new(),
        }
    };
    let expired = offer(7);
    b.challenges
        .lock()
        .unwrap()
        .pending
        .get_mut(&policy::decode_key(&expired.nonce).unwrap())
        .unwrap()
        .created -= Duration::from_secs(5);
    let proof = request_proof(&a, &b, &expired, b"ack", false);
    assert!(b
        .authenticate(&expired.nonce, &proof, b"ack", false)
        .is_err());
    let revoked = offer(8);
    f.revoke(&b, &a);
    let proof = request_proof(&a, &b, &revoked, b"ack", false);
    assert!(b
        .authenticate(&revoked.nonce, &proof, b"ack", false)
        .is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn continuation_skips_only_the_immediate_handshake_and_expired_ticket_falls_back() {
    let f = Fixture::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let a = f.node(3, "http://127.0.0.1:17871");
    let b = f.node(4, &origin);
    let app = crate::app(state(b.clone()), None);
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = state(a.clone()).mesh.unwrap();
    tokio::task::spawn_blocking(move || {
        let syn = GossipMsg {
            digest: Some(vec![]),
            ..Default::default()
        };
        let ack = GossipMsg::default();
        let (_, next) = a.post_next(&client, &origin, &syn, None, true).unwrap();
        assert!(next.is_some());
        assert_eq!(b.challenges.lock().unwrap().seen.len(), 1);
        let (reply, next) = a.post_next(&client, &origin, &ack, next, false).unwrap();
        assert!(reply.next_nonce.is_none() && next.is_none());
        assert_eq!(b.challenges.lock().unwrap().seen.len(), 1);
        assert!(b.challenges.lock().unwrap().pending.is_empty());
        // Every later sync starts fresh; tickets are not retained across rounds.
        let (_, next) = a.post_next(&client, &origin, &syn, None, true).unwrap();
        let mut next = next.unwrap();
        next.started -= Duration::from_secs(4);
        a.post_next(&client, &origin, &ack, Some(next), false)
            .unwrap();
        assert_eq!(b.challenges.lock().unwrap().seen.len(), 3);
        // An unextended client requests no token and keeps the old wire shape.
        assert!(a.post(&client, &origin, &syn).unwrap().next_nonce.is_none());
        assert_eq!(b.challenges.lock().unwrap().seen.len(), 4);
    })
    .await
    .unwrap();
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoked_receiver_invalidates_outbound_continuation_before_gossip_send() {
    let f = Fixture::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let a = f.node(3, "http://127.0.0.1:17871");
    let b = f.node(4, &origin);
    let app = crate::app(state(b.clone()), None);
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = state(a.clone()).mesh.unwrap();
    tokio::task::spawn_blocking(move || {
        let (_, next) = a
            .post_next(&client, &origin, &GossipMsg::default(), None, true)
            .unwrap();
        assert!(next.is_some());
        f.revoke(&a, &b);
        assert!(a
            .post_next(&client, &origin, &GossipMsg::default(), next, false)
            .is_err());
    })
    .await
    .unwrap();
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changing_a_continuation_inside_a_signed_reply_is_rejected() {
    use http_body_util::BodyExt;
    let f = Fixture::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let a = f.node(3, "http://127.0.0.1:17871");
    let b = f.node(4, &origin);
    let app = crate::app(state(b), None).layer(axum::middleware::map_response(
        |response: axum::response::Response| async move {
            if !response.headers().contains_key(PROOF) {
                return response;
            }
            let (mut parts, body) = response.into_parts();
            let bytes = body.collect().await.unwrap().to_bytes();
            let encoding = parts
                .headers
                .get("content-encoding")
                .map(|h| h.to_str().unwrap());
            let mut msg = gossip_wire::decode(bytes.as_ref(), encoding).unwrap();
            assert!(msg.next_nonce.is_some());
            msg.next_nonce = Some("00".repeat(32));
            let (bytes, gzip) = gossip_wire::encode(&msg, encoding == Some("gzip")).unwrap();
            if gzip {
                parts
                    .headers
                    .insert("content-encoding", "gzip".parse().unwrap());
            } else {
                parts.headers.remove("content-encoding");
            }
            parts.headers.remove("content-length");
            // Keep the original proof: an on-path party cannot re-sign.
            axum::response::Response::from_parts(parts, Body::from(bytes))
        },
    ));
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = state(a.clone()).mesh.unwrap();
    tokio::task::spawn_blocking(move || {
        assert!(a
            .post_next(&client, &origin, &GossipMsg::default(), None, true)
            .is_err());
    })
    .await
    .unwrap();
    server.abort();
}

#[test]
fn relative_state_path_preserves_admission_and_incarnation_on_restart() {
    use std::os::unix::fs::PermissionsExt;
    let cwd = std::env::current_dir().unwrap();
    let directory = tempfile::Builder::new()
        .prefix("admission-relative-")
        .tempdir_in(&cwd)
        .unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    aih_platform::private_dir(directory.path()).unwrap();
    let root = SigningKey::from_bytes(&[11; 32]);
    let node = SigningKey::from_bytes(&[12; 32]);
    let origin = "http://127.0.0.1:17871";
    let swarm = Arc::new(Swarm::from_bytes(&serde_json::to_vec(&serde_json::json!({
        "version": 2, "name": "relative-state", "local_only": true,
        "bootstrap": [origin],
        "admission_roots": [policy::hex(root.verifying_key().as_bytes())],
        "release_roots": [policy::hex(SigningKey::from_bytes(&[13; 32]).verifying_key().as_bytes())]
    })).unwrap()).unwrap());
    let now = crate::unix_now();
    let certificate = policy::Certificate {
        version: 1,
        swarm: swarm.id.clone(),
        sequence: 1,
        issued: now,
        expires: now + 300,
        node_key: policy::hex(node.verifying_key().as_bytes()),
        operator: "aa".repeat(32),
        failure_domain: "test".into(),
        origins: vec![origin.into()],
        roles: vec![Role::Mesh, Role::Relay, Role::Directory],
    };
    let key_path = directory.path().join("node.key");
    let certificate_path = directory.path().join("node.bin");
    let policy_path = directory.path().join("policy.bin");
    aih_platform::atomic_write(&key_path, &node.to_bytes()).unwrap();
    aih_platform::atomic_write(
        &certificate_path,
        &policy::sign_certificate(&root, &certificate, &swarm).unwrap(),
    )
    .unwrap();
    aih_platform::atomic_write(
        &policy_path,
        &policy::sign_revocations(
            &root,
            &policy::Revocations {
                version: 1,
                swarm: swarm.id.clone(),
                sequence: 1,
                issued: now,
                expires: now + 300,
                node_ids: vec![],
                operators: vec![],
            },
            &swarm,
        )
        .unwrap(),
    )
    .unwrap();
    let state = directory
        .path()
        .strip_prefix(&cwd)
        .unwrap()
        .join("admission.json");
    assert!(state.is_relative());
    let load = || {
        Runtime::load(
            swarm.clone(),
            origin,
            &key_path,
            &certificate_path,
            &state,
            std::slice::from_ref(&policy_path),
        )
        .unwrap()
    };
    let first = load();
    let incarnation = first.incarnation;
    let identity = first.node_id.clone();
    drop(first);
    let restarted = load();
    assert_eq!(restarted.node_id, identity);
    assert!(restarted.incarnation > incarnation);
    assert!(directory.path().join("admission.json").is_file());
    let releases = directory
        .path()
        .strip_prefix(&cwd)
        .unwrap()
        .join("releases.json");
    crate::releases::Runtime::load(swarm.clone(), releases.clone()).unwrap();
    crate::releases::Runtime::load(swarm, releases).unwrap();
}
