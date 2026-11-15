//! Presence is the last successful health ping after a full minute of
//! uninterrupted heartbeats through the actual tunnel.
//! Records and request/traffic statistics never write this timestamp.
use crate::*;

const EVERY: Duration = Duration::from_secs(15);
const TIMEOUT: Duration = Duration::from_secs(5);
const QUALIFY_AFTER: Duration = Duration::from_secs(60);
const RETENTION: u64 = 7 * 24 * 3600;
const MAX_HISTORY: usize = 100_000;

/// Both directions are mutated under one lock. Callers hold `tunnels` while
/// changing ownership, so a reverse lookup belongs to the checked generation.
#[derive(Default)]
pub(crate) struct Aliases {
    forward: HashMap<String, String>,
    reverse: HashMap<String, std::collections::HashSet<String>>,
}

impl Aliases {
    pub(crate) fn get(&self, id: &str) -> Option<&String> {
        self.forward.get(id)
    }

    pub(crate) fn insert(&mut self, id: String, secret: String) {
        self.remove(&id);
        self.reverse
            .entry(secret.clone())
            .or_default()
            .insert(id.clone());
        self.forward.insert(id, secret);
    }

    pub(crate) fn remove(&mut self, id: &str) {
        if let Some(secret) = self.forward.remove(id) {
            let owned = self.reverse.get_mut(&secret).expect("alias reverse index");
            owned.remove(id);
            if owned.is_empty() {
                self.reverse.remove(&secret);
            }
        }
    }

    pub(crate) fn owned(&self, secret: &str) -> impl Iterator<Item = &String> {
        self.reverse.get(secret).into_iter().flatten()
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.forward.is_empty() && self.reverse.is_empty()
    }
}

#[derive(Default)]
pub(crate) struct History {
    seen: HashMap<String, u64>,
    pruned: Option<tokio::time::Instant>,
}

impl History {
    fn maintain(&mut self, at: u64) {
        let now = tokio::time::Instant::now();
        if self
            .pruned
            .is_none_or(|last| now.duration_since(last) >= Duration::from_secs(60))
        {
            self.seen
                .retain(|_, seen| at.saturating_sub(*seen) <= RETENTION);
            self.pruned = Some(now);
        }
    }
}

/// A brief wake must not refresh presence. Each tunnel generation earns its
/// own uninterrupted minute, measured with a monotonic clock.
#[derive(Default)]
struct Heartbeats {
    streak: Option<(tokio::time::Instant, tokio::time::Instant)>,
}

impl Heartbeats {
    fn observe(&mut self, success: bool, now: tokio::time::Instant) -> bool {
        if !success {
            self.streak = None;
            return false;
        }
        let since = match self.streak {
            // Also reset after a scheduling gap: elapsed time without probes
            // is not evidence of sustained presence.
            Some((since, last)) if now.duration_since(last) <= EVERY + TIMEOUT => since,
            _ => now,
        };
        self.streak = Some((since, now));
        now.duration_since(since) >= QUALIFY_AFTER
    }
}

pub async fn monitor(state: &AppState, secret: &str, generation: u64) {
    let mut heartbeats = Heartbeats::default();
    let mut ticks = tokio::time::interval(EVERY);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticks.tick().await;
        let tunnel = state.tunnels.lock().unwrap().get(secret).cloned();
        let Some(tunnel) = tunnel.filter(|t| t.generation == generation) else {
            return;
        };
        let success = ping(tunnel.send, secret).await;
        if heartbeats.observe(success, tokio::time::Instant::now()) {
            record(state, secret, generation, now_secs());
        }
    }
}

async fn ping(mut sender: Sender, secret: &str) -> bool {
    tokio::time::timeout(TIMEOUT, async {
        sender.ready().await?;
        let req = Request::builder()
            .uri("http://herd/api/health")
            .header(SECRET_HEADER, secret)
            .body(Body::empty())
            .map_err(|e| e.to_string())?;
        let response = sender.send_request(req).await?;
        Ok::<_, String>(response.status().is_success())
    })
    .await
    .is_ok_and(|r| r == Ok(true))
}

fn record(state: &AppState, secret: &str, generation: u64, at: u64) {
    // A delayed reply from a replaced tunnel must not refresh its successor.
    let tunnels = state.tunnels.lock().unwrap();
    if !tunnels
        .get(secret)
        .is_some_and(|t| t.generation == generation)
    {
        return;
    }
    let ids = state.ohttp_ids.lock().unwrap();
    let mut history = state.presence.lock().unwrap();
    history.maintain(at);
    for id in ids.owned(secret) {
        if history.seen.len() >= MAX_HISTORY && !history.seen.contains_key(id) {
            continue;
        }
        history.seen.insert(id.clone(), at);
        if let Some(mesh) = &state.mesh {
            mesh.cluster
                .lock()
                .unwrap()
                .set(&format!("seen/{id}"), Some(at.to_string()));
        }
    }
}

fn last_seen(state: &AppState, id: &str, now: u64) -> Option<u64> {
    let local = state.presence.lock().unwrap().seen.get(id).copied();
    let peer = state.mesh.as_ref().and_then(|mesh| {
        let c = mesh.cluster.lock().unwrap();
        let key = format!("seen/{id}");
        c.alive()
            .iter()
            .filter_map(|doc| doc.kv.get(&key)?.value.as_ref()?.parse::<u64>().ok())
            .filter(|at| *at <= now && now - at <= RETENTION)
            .max()
    });
    local
        .into_iter()
        .chain(peer)
        .filter(|at| *at <= now && now - at <= RETENTION)
        .max()
}

pub async fn get(State(state): State<AppState>, Path(id): Path<String>) -> Response<Body> {
    if id.len() != 32 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
        return status(StatusCode::BAD_REQUEST);
    }
    // Explicit null means unknown, including after a restart. Never fall back
    // to registration time. This relay observation is advisory, not signed.
    let mut response = axum::Json(serde_json::json!({
        "last_seen": last_seen(&state, &id, now_secs())
    }))
    .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[test]
    fn reverse_aliases_follow_replacement_release_and_repeated_claims() {
        let mut ids = Aliases::default();
        ids.insert("a".into(), "old".into());
        ids.insert("b".into(), "old".into());
        ids.insert("a".into(), "new".into());
        ids.insert("a".into(), "new".into());
        assert_eq!(ids.owned("old").cloned().collect::<Vec<_>>(), vec!["b"]);
        assert_eq!(ids.owned("new").cloned().collect::<Vec<_>>(), vec!["a"]);
        ids.remove("b");
        assert!(!ids.reverse.contains_key("old"));
        ids.remove("a");
        ids.remove("a");
        assert!(ids.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn maintenance_is_periodic_and_retention_boundary_is_inclusive() {
        let mut history = History::default();
        history.seen.insert("expired".into(), 99);
        history.seen.insert("boundary".into(), 100);
        history.maintain(RETENTION + 100);
        assert!(!history.seen.contains_key("expired"));
        assert!(history.seen.contains_key("boundary"));
        tokio::time::advance(Duration::from_secs(59)).await;
        history.maintain(RETENTION + 159);
        assert!(history.seen.contains_key("boundary"));
        tokio::time::advance(Duration::from_secs(1)).await;
        history.maintain(RETENTION + 160);
        assert!(history.seen.is_empty());
    }

    /// Isolates the measured scan cost, without sockets, mesh or probe timing.
    /// Run with `cargo test -p aih-relay --release presence_scan_benchmark -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn presence_scan_benchmark() {
        use std::hint::black_box;
        let mut ids = Aliases::default();
        let mut history = History::default();
        let secrets: Vec<_> = (0..4096).map(|i| format!("{i:064x}")).collect();
        for (i, secret) in secrets.iter().enumerate() {
            let id = format!("{i:032x}");
            ids.insert(id.clone(), secret.clone());
            history.seen.insert(id, 100);
        }
        for candidate in [false, true] {
            let start = std::time::Instant::now();
            for _ in 0..8 {
                for secret in &secrets {
                    if candidate {
                        history.maintain(100);
                        for id in ids.owned(black_box(secret)) {
                            history.seen.insert(id.clone(), black_box(100));
                        }
                    } else {
                        history
                            .seen
                            .retain(|_, seen| 100u64.saturating_sub(*seen) <= RETENTION);
                        for (id, _) in ids
                            .forward
                            .iter()
                            .filter(|(_, owner)| *owner == black_box(secret))
                        {
                            history.seen.insert(id.clone(), black_box(100));
                        }
                    }
                }
            }
            eprintln!(
                "presence scan candidate={candidate}: {:?} for 32768 records",
                start.elapsed()
            );
        }
        assert_eq!(history.seen.len(), 4096);
    }

    #[test]
    fn a_full_minute_of_heartbeats_is_required() {
        let start = tokio::time::Instant::now();
        let mut beats = Heartbeats::default();
        for second in [0, 15, 30, 45, 59] {
            assert!(!beats.observe(true, start + Duration::from_secs(second)));
        }
        for second in [60, 75, 90] {
            assert!(beats.observe(true, start + Duration::from_secs(second)));
        }
        // A reconnect cannot inherit the old tunnel's qualification.
        assert!(!Heartbeats::default().observe(true, start + Duration::from_secs(90)));
    }

    #[test]
    fn failure_or_a_missing_heartbeat_requires_a_new_full_minute() {
        let start = tokio::time::Instant::now();
        for reset in [false, true] {
            let mut beats = Heartbeats::default();
            for second in [0, 15, 30, 45, 60] {
                beats.observe(true, start + Duration::from_secs(second));
            }
            if reset {
                assert!(!beats.observe(false, start + Duration::from_secs(75)));
            }
            // An explicit failure resets even when the next reply arrives
            // within the allowed gap; a missing heartbeat resets on its own.
            let resume = if reset { 80 } else { 90 };
            for offset in [0, 15, 30, 45, 59] {
                assert!(!beats.observe(true, start + Duration::from_secs(resume + offset)));
            }
            assert!(beats.observe(true, start + Duration::from_secs(resume + 60)));
        }
    }

    async fn sender(code: StatusCode) -> (Sender, tokio::task::JoinHandle<()>) {
        let (a, b) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let service =
                hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| async move {
                    assert_eq!(req.uri().path(), "/api/health");
                    assert_eq!(req.headers()[SECRET_HEADER], "secret");
                    Ok::<_, std::convert::Infallible>(status(code))
                });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(b), service)
                .await;
        });
        let (send, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .handshake(TokioIo::new(a))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        (Sender::H2(send), server)
    }

    #[tokio::test]
    async fn only_successful_tunnel_round_trips_count() {
        let (send, server) = sender(StatusCode::OK).await;
        assert!(ping(send.clone(), "secret").await);
        server.abort();
        assert!(!ping(send, "secret").await);
        let (send, server) = sender(StatusCode::UNAUTHORIZED).await;
        assert!(!ping(send, "secret").await);
        server.abort();
    }

    #[tokio::test]
    async fn presence_survives_disconnect_but_old_generations_cannot_advance_it() {
        let state = crate::tests::mesh_state("http://a.test");
        let (send, server) = sender(StatusCode::OK).await;
        let id = "ab".repeat(16);
        state.tunnels.lock().unwrap().insert(
            "secret".into(),
            Tunnel {
                send,
                generation: 2,
                inflight: Arc::new(Semaphore::new(1)),
                bytes: Arc::new(wsio::Bytes::default()),
                transport: "ws",
                account: None,
                bandwidth_account: None,
                connected_at: crate::stats::now_secs(),
            },
        );
        state
            .ohttp_ids
            .lock()
            .unwrap()
            .insert(id.clone(), "secret".into());
        assert_eq!(last_seen(&state, &id, 100), None);
        record(&state, "secret", 2, 100);
        record(&state, "secret", 1, 110);
        assert_eq!(last_seen(&state, &id, 110), Some(100));
        // A newly claimed owner must not get the old owner's heartbeat.
        let moved = "cd".repeat(16);
        {
            let _tunnels = state.tunnels.lock().unwrap();
            let mut ids = state.ohttp_ids.lock().unwrap();
            ids.insert(moved.clone(), "secret".into());
            ids.insert(moved.clone(), "replacement".into());
        }
        record(&state, "secret", 2, 100);
        assert_eq!(last_seen(&state, &moved, 110), None);
        // Mesh lookup works without a local sample and selects the freshest.
        let peer = crate::tests::mesh_state("http://b.test");
        let delta = state
            .mesh
            .as_ref()
            .unwrap()
            .cluster
            .lock()
            .unwrap()
            .delta_for(&[]);
        peer.mesh
            .as_ref()
            .unwrap()
            .cluster
            .lock()
            .unwrap()
            .apply(delta);
        peer.presence.lock().unwrap().seen.insert(id.clone(), 90);
        assert_eq!(last_seen(&peer, &id, 110), Some(100));
        evict(&state, "secret", 2);
        record(&state, "secret", 2, 120);
        assert_eq!(last_seen(&state, &id, 120), Some(100));
        assert_eq!(last_seen(&state, &id, 100 + RETENTION + 1), None);
        assert_eq!(last_seen(&state, &id, 99), None);
        server.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn full_history_refreshes_existing_ids_and_reclaims_expired_capacity() {
        let mut state = crate::tests::mesh_state("http://a.test");
        state.mesh = None;
        let (send, server) = sender(StatusCode::OK).await;
        state.tunnels.lock().unwrap().insert(
            "secret".into(),
            Tunnel {
                send,
                generation: 1,
                inflight: Arc::new(Semaphore::new(1)),
                bytes: Arc::new(wsio::Bytes::default()),
                transport: "ws",
                account: None,
                bandwidth_account: None,
                connected_at: 0,
            },
        );
        {
            let mut history = state.presence.lock().unwrap();
            for i in 0..MAX_HISTORY {
                history.seen.insert(format!("{i:032x}"), 100);
            }
        }
        let existing = format!("{:032x}", 0);
        let new = format!("{MAX_HISTORY:032x}");
        {
            let mut ids = state.ohttp_ids.lock().unwrap();
            ids.insert(existing.clone(), "secret".into());
            ids.insert(new.clone(), "secret".into());
        }
        record(&state, "secret", 1, 101);
        assert_eq!(last_seen(&state, &existing, 101), Some(101));
        assert_eq!(last_seen(&state, &new, 101), None);
        tokio::time::advance(Duration::from_secs(60)).await;
        record(&state, "secret", 1, RETENTION + 101);
        assert_eq!(
            last_seen(&state, &new, RETENTION + 101),
            Some(RETENTION + 101)
        );
        assert_eq!(state.presence.lock().unwrap().seen.len(), 2);
        server.abort();
    }

    #[tokio::test]
    async fn publishing_a_record_does_not_create_presence() {
        let state = crate::tests::mesh_state("http://a.test");
        let keys = aih_ohttp::Keys::derive(&[7; 32]);
        let (_, pk) = aih_ohttp::gen_kem_keypair();
        let blob = aih_ohttp::sign_record(
            &keys,
            &aih_ohttp::Record {
                seq: now_secs(),
                expiry: now_secs() + 3600,
                key_config: aih_ohttp::key_config(0, &pk),
            },
        );
        let router = app(state.clone(), None);
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/v1/reg/{}", keys.id()))
                    .body(Body::from(blob))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(response.status().is_success());
        let response = router
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/seen/{}", keys.id()))
                    .header(header::ORIGIN, SPA_ORIGIN)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
            SPA_ORIGIN
        );
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"last_seen": null})
        );
        assert_eq!(last_seen(&state, &keys.id(), now_secs()), None);
    }
}
