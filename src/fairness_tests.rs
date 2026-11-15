//! Admission regressions through the real guard, including before body reads.
use super::*;
use tower::ServiceExt;
fn request(path: &str, ip: Option<&str>) -> Request<Body> {
    let mut req = Request::builder()
        .method("POST")
        .uri(path)
        .header("x-forwarded-for", "203.0.113.99")
        .body(Body::empty())
        .unwrap();
    if let Some(ip) = ip {
        req.extensions_mut().insert(ConnectInfo(
            format!("{ip}:1000")
                .parse::<std::net::SocketAddr>()
                .unwrap(),
        ));
    }
    req
}
#[tokio::test]
async fn aliases_and_forged_forwarded_headers_cannot_multiply_allowances() {
    let state = tests::mesh_state("http://fair.test");
    {
        let mut ids = state.ohttp_ids.lock().unwrap();
        ids.insert("a".into(), "same-herd".into());
        ids.insert("b".into(), "same-herd".into());
        ids.insert("c".into(), "other-herd".into());
    }
    // This fixture has --max-inflight8, so source capacity is2, reserving6.
    let first = forwarding_admission(&state, &request("/v1/q/a", Some("192.0.2.1")))
        .unwrap()
        .unwrap();
    let second = forwarding_admission(&state, &request("/v1/q/b", Some("192.0.2.1")))
        .unwrap()
        .unwrap();
    assert_eq!(
        forwarding_admission(&state, &request("/v1/q/a", Some("192.0.2.1")))
            .err()
            .unwrap()
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    assert!(forwarding_admission(&state, &request("/v1/q/b", Some("192.0.2.2"))).is_ok());
    assert!(forwarding_admission(&state, &request("/v1/q/c", Some("192.0.2.1"))).is_ok());
    drop((first, second));
    assert!(forwarding_admission(&state, &request("/v1/q/a", Some("192.0.2.1"))).is_ok());
}
#[tokio::test]
async fn missing_addresses_and_arbitrary_unknown_ids_are_gated_before_upload() {
    let mut state = tests::mesh_state("http://fair.test");
    state.max_inflight = 64;
    let app = app(state, None);
    let mut held = Vec::new();
    for n in 0..16 {
        let mut req = request(&format!("/v1/q/unknown-{n}"), None);
        *req.body_mut() = Body::from_stream(futures_util::stream::pending::<
            Result<bytes::Bytes, io::Error>,
        >());
        held.push(tokio::spawn(app.clone().oneshot(req)));
    }
    for _ in 0..30 {
        tokio::task::yield_now().await;
    }
    let response = tokio::time::timeout(
        Duration::from_secs(1),
        app.clone().oneshot(request("/v1/q/new-unknown-id", None)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(response.headers()[header::RETRY_AFTER], "1");
    let control = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/version")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(control.status(), StatusCode::OK);
    for job in held {
        job.abort();
        let _ = job.await;
    }
    let response = app
        .oneshot(request("/v1/q/new-unknown-id", None))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[test]
fn tunnel_window_credit_covers_all_admitted_streams_and_presence() {
    for n in [0, 1, 8, 64, 4096, usize::MAX] {
        let (stream, connection) = tunnel_h2_windows(n, 256 * 1024);
        assert!(stream >= 65535);
        assert_eq!(connection as u64, (n.min(4096) as u64 + 2) * stream as u64);
        assert!(connection <= 0x7fff_ffff);
    }
}

async fn h2_slow_readers(use_reserved_windows: bool, capacity: usize) -> bool {
    use http_body_util::BodyExt;
    let (client_io, server_io) = tokio::io::duplex(32 * 1024);
    let large = bytes::Bytes::from(vec![42; 16 * 1024 * 1024]);
    let service = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
        let body = match req.uri().path() {
            "/small" => bytes::Bytes::from_static(b"ok"),
            "/api/health" => bytes::Bytes::from_static(b"{}"),
            _ => large.clone(),
        };
        async move { Ok::<_, std::convert::Infallible>(Response::new(Body::from(body))) }
    });
    let server = tokio::spawn(async move {
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(server_io), service)
            .await;
    });
    let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
    if use_reserved_windows {
        let (stream, connection) = tunnel_h2_windows(capacity, 1024 * 1024);
        builder
            .initial_stream_window_size(stream)
            .initial_connection_window_size(connection);
    }
    let (mut sender, driver) = builder
        .handshake::<_, Body>(TokioIo::new(client_io))
        .await
        .unwrap();
    let driver = tokio::spawn(driver);
    let mut slow = Vec::new();
    for _ in 0..(capacity / 4).max(1) {
        slow.push(
            sender
                .send_request(
                    Request::builder()
                        .uri("http://aih/large")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        );
    }
    tokio::time::sleep(Duration::from_millis(40)).await;
    let independent = tokio::time::timeout(Duration::from_millis(250), async {
        for (path, want) in [("/small", &b"ok"[..]), ("/api/health", &b"{}"[..])] {
            let response = sender
                .send_request(
                    Request::builder()
                        .uri(format!("http://aih{path}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                want
            );
        }
    })
    .await
    .is_ok();
    drop(slow);
    if use_reserved_windows {
        let recovery = tokio::time::timeout(Duration::from_secs(3), async {
            let response = sender
                .send_request(
                    Request::builder()
                        .uri("http://aih/large")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(bytes.len(), 16 * 1024 * 1024);
            assert!(bytes.iter().all(|b| *b == 42));
        })
        .await;
        assert!(recovery.is_ok());
    }
    driver.abort();
    server.abort();
    let _ = driver.await;
    let _ = server.await;
    independent
}
#[tokio::test]
async fn unread_responses_cannot_exhaust_other_clients_h2_connection_credit() {
    assert!(
        !h2_slow_readers(false, 64).await,
        "legacy 2-MiB stream windows should reproduce connection-wide blocking"
    );
    assert!(h2_slow_readers(true, 64).await);
    assert!(h2_slow_readers(true, 8).await);
}

#[tokio::test]
async fn refused_requests_keep_counts_transport_and_original_herd_attribution() {
    let state = tests::mesh_state("http://fair.test");
    state
        .ohttp_ids
        .lock()
        .unwrap()
        .insert("a".into(), "original-herd".into());
    let held = (0..2)
        .map(|_| {
            forwarding_admission(&state, &request("/v1/q/a", Some("192.0.2.1")))
                .unwrap()
                .unwrap()
        })
        .collect::<Vec<_>>();
    let response = app(state.clone(), None)
        .oneshot(request("/v1/q/a", Some("192.0.2.1")))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let mut h3 = request("/v1/q/a", Some("192.0.2.1"));
    *h3.version_mut() = axum::http::Version::HTTP_3;
    let observation = RequestObservation::capture(&state, &h3);
    state
        .ohttp_ids
        .lock()
        .unwrap()
        .insert("a".into(), "replacement-herd".into());
    observation.record(&state.stats, StatusCode::REQUEST_TIMEOUT);
    let snapshot = state.stats.snapshot();
    let row = snapshot.ips.iter().find(|r| r.ip == "192.0.2.1").unwrap();
    let q = row.kinds.iter().find(|k| k.kind == "q").unwrap();
    assert_eq!((q.count, q.failed, q.h3), (2, 2, 1));
    assert_eq!(row.herds, vec![sha256_hex(b"original-herd")]);
    drop(held);
}
