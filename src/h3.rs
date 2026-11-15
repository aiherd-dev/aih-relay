//! HTTP/3 for client traffic, on the same port and the same certificate
//! (docs/relay-protocol.md, *HTTP/3, and what WebTransport would actually
//! mean*).
//!
//! Additive and invisible to the protocol: the same [`Router`] answers, so
//! every route, every credential check and every counter behaves identically —
//! only the bytes arrive over QUIC. Nothing is required to use it, and the TCP
//! listener is untouched, because UDP 443 is blocked on enough enterprise and
//! carrier networks that the TCP path is permanent rather than transitional.
//!
//! On by default; `--disable-h3` turns it off. Because it is the default,
//! `Alt-Svc` is advertised only once the socket has actually bound — `up` below
//! is what says so. A bind that fails would otherwise point every client at a
//! dead port, which costs them a wasted dial before falling back.
//!
//! Who benefits, honestly: the browser SPA and iOS, both of which upgrade
//! themselves once `Alt-Svc` is advertised. Android dials with OkHttp, which has
//! never spoken h3, and the mac app with AsyncHTTPClient, which does not either.
//! The leg this pays on is a phone's lossy access network reaching
//! `POST /v1/q/{id}`.
//!
//! ⚠️ **The peer address is injected here by hand.** axum's
//! `into_make_service_with_connect_info` is what normally puts
//! `ConnectInfo<SocketAddr>` in a request's extensions, and this path does not
//! go through it. Without the insert below, `guard_and_count` finds no address,
//! and *silently* passes the request to the route: a blocked address would walk
//! in over UDP and no h3 request would ever reach the address log. That is the
//! one thing in this file that must not be edited away — `blocked_over_h3`
//! fails the build if it is.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, Response, StatusCode, Version};
use axum::Router;
use bytes::{Buf, Bytes};
use http_body_util::BodyExt;
use rustls_acme::acme::ACME_TLS_ALPN_NAME;
use rustls_acme::rustls::server::ResolvesServerCert;
use tower::Service;
use tracing::{info, warn};

/// What a client is told to try, on every relay-owned answer. `ma` is a cache
/// lifetime in seconds, not a promise: a day means a client that found UDP
/// blocked re-checks tomorrow rather than never.
pub const ALT_SVC: &str = "h3=\":443\"; ma=86400";

/// Explicit rather than inherited, because for a tunnel it is load-bearing: it
/// is the relay's only defence against a `Sender::Quic` left in the map by a
/// herd that vanished — `close_reason()` stays `None`, `ready()` passes, and
/// every forwarded request eats its twenty-second timeout instead. RFC 9000
/// §10.1 makes the effective timeout the *minimum* of the two peers', so this
/// caps it whatever a herd asks for. It is quinn 0.11's own default; said out
/// loud so a future default cannot quietly remove it.
///
/// **No `keep_alive_interval` here, deliberately.** One `TransportConfig`
/// serves the whole endpoint, so pinging on the relay's side would also hold
/// every idle browser and phone h3 connection open at a packet each per
/// interval, when timing those out is exactly what should happen. A tunnel is
/// idle almost all the time and does need pinging — from the herd, which is the
/// party that wants it kept alive and the one that configures it
/// (`docs/quic-tunnel.md` phase 4). A herd that does not ping is torn down
/// every 30 quiet seconds and its flapping says so.
fn transport_config() -> quinn::TransportConfig {
    let mut t = quinn::TransportConfig::default();
    t.max_idle_timeout(Some(
        std::time::Duration::from_secs(30)
            .try_into()
            .expect("30s is a valid idle timeout"),
    ));
    t
}

/// The herd's transport, alongside `h3` on the same socket. A string of its
/// own rather than riding `h3`: it is not HTTP/3 — the relay opens the streams,
/// which HTTP/3 forbids — and negotiating it is how a herd discovers whether
/// this relay speaks it at all.
pub const TUNNEL_ALPN: &[u8] = b"aih-tunnel";

/// The ALPN this connection settled on. `None` only if rustls somehow completed
/// a handshake without one, which a non-empty offer list rules out.
fn negotiated(conn: &quinn::Connection) -> Option<Vec<u8>> {
    conn.handshake_data()?
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .ok()?
        .protocol
}

/// Request bodies are collected rather than streamed. Every route that takes a
/// body already buffers it (`/v1/q` is `Bytes`, capped at 4 MB), and the
/// forwarded path carries keystrokes — so the streaming direction that matters
/// is the *response*, which is polled frame by frame below.
const MAX_BODY: usize = 4 * 1024 * 1024;

/// Serve h3 on `listen`, sharing the ACME resolver with the TCP listener so
/// there is one certificate and one challenge path.
///
/// TLS 1.3 only, and ALPN `h3` plus — when `tunnel` is `Some` — `aih-tunnel`,
/// the herd's own transport (`docs/quic-tunnel.md`). One endpoint and one
/// certificate for both; the negotiated protocol is what the accept loop
/// branches on, so ALPN negotiation is also the feature detection a herd needs.
/// The ACME challenge itself stays on TCP: TLS-ALPN-01 is a TLS-over-TCP
/// exchange, so `acme-tls/1` never appears here and a QUIC listener neither
/// receives nor needs a challenge.
pub async fn serve(
    listen: SocketAddr,
    resolver: Arc<dyn ResolvesServerCert>,
    router: Router,
    tunnel: Option<crate::AppState>,
    forward_state: Option<crate::AppState>,
    up: Arc<AtomicBool>,
    quic_up: Arc<AtomicBool>,
) -> std::io::Result<()> {
    debug_assert!(
        !resolver_speaks_acme_alpn(),
        "the ACME challenge belongs on the TCP listener"
    );
    let mut tls = rustls_acme::rustls::ServerConfig::builder_with_protocol_versions(&[
        &rustls_acme::rustls::version::TLS13,
    ])
    .with_no_client_auth()
    .with_cert_resolver(resolver);
    tls.alpn_protocols = vec![b"h3".to_vec()];
    if tunnel.is_some() {
        tls.alpn_protocols.push(TUNNEL_ALPN.to_vec());
    }
    tls.max_early_data_size = 0; // 0-RTT off: the forwarded path is not replay-safe.

    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|e| std::io::Error::other(format!("h3 tls config: {e}")))?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    cfg.transport_config(Arc::new(transport_config()));
    let endpoint = quinn::Endpoint::server(cfg, listen)?;
    // Only now is there something for a client to reach, so only now may the
    // relay say so. Cleared on the way out for the same reason.
    up.store(true, Ordering::Relaxed);
    let _withdraw = AdvertiseGuard(up);
    // The tunnel offer rides the same gate: told yes by a relay whose bind
    // failed, a herd spends a dial finding out, exactly as with `Alt-Svc`.
    quic_up.store(tunnel.is_some(), Ordering::Relaxed);
    let _withdraw_quic = AdvertiseGuard(quic_up);
    info!(%listen, "aih-relay serving HTTP/3, advertised in Alt-Svc");

    while let Some(incoming) = endpoint.accept().await {
        let router = router.clone();
        let tunnel = tunnel.clone();
        let forward_state = forward_state.clone();
        tokio::spawn(async move {
            let conn = match incoming.await {
                Ok(c) => c,
                // A refused or malformed handshake is ordinary background noise
                // on a public port; nothing to answer and nobody to tell.
                Err(e) => return warn!(%e, "h3 handshake failed"),
            };
            // The handshake address, deliberately: QUIC connection migration
            // moves the peer mid-connection, and a request log whose address
            // changes under it is worse than one that names where the
            // connection began.
            let peer = conn.remote_address();
            // Which protocol was negotiated decides what this connection is,
            // and **h3 is the default for everything else on purpose**. The
            // read goes through a downcast, and a downcast that ever stopped
            // matching — a rustls major in one crate and not the other — would
            // otherwise turn "serve h3" into "close every connection" with no
            // test to notice. A herd misrouted to the h3 server fails its dial
            // and falls back to its WebSocket; the reverse would take down the
            // path every client has.
            match (negotiated(&conn).as_deref(), tunnel) {
                (Some(TUNNEL_ALPN), Some(state)) => {
                    crate::qtunnel::accept(state, conn, peer).await;
                }
                (alpn, _) => {
                    if alpn != Some(b"h3") {
                        warn!(%peer, ?alpn, "quic alpn unreadable; serving h3");
                    }
                    if let Err(e) = serve_conn(conn, peer, router, forward_state).await {
                        warn!(%peer, %e, "h3 connection ended");
                    }
                }
            }
        });
    }
    Ok(())
}

/// Hand the request to the same [`Router`] the TCP listener uses, with the peer
/// address put where axum would have put it.
///
/// ⚠️ **The `ConnectInfo` insert is the whole reason this is a named function.**
/// `guard_and_count` reads the address from there, and finding none it passes
/// the request straight through — unblocked and unrecorded. Deleting the insert
/// compiles, serves traffic, and quietly opens a hole; `a_blocked_address_is_refused_over_h3`
/// is what notices.
async fn dispatch(
    router: &mut Router,
    parts: axum::http::request::Parts,
    body: Vec<u8>,
    peer: SocketAddr,
) -> Result<Response<Body>, std::convert::Infallible> {
    let mut req = Request::from_parts(parts, Body::from(body));
    req.extensions_mut().insert(ConnectInfo(peer));
    // Stamped here because nothing else can: the h3 crate hands over a request
    // with whatever version it please, and `guard_and_count` reads this to
    // record which transport carried it. Without it every h3 request would be
    // logged as h2 and the events table would quietly claim h3 was never used.
    *req.version_mut() = Version::HTTP_3;
    router.call(req).await
}

/// Withdraws the `Alt-Svc` advertisement however `serve` returns — a clean stop,
/// an error, or a panic unwinding through it. Advertising a listener that is no
/// longer there is the one state worse than never having had one.
struct AdvertiseGuard(Arc<AtomicBool>);

impl Drop for AdvertiseGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

/// Never true — `serve` builds its own config with only `h3` in ALPN. Exists so
/// the reason is asserted rather than remembered.
fn resolver_speaks_acme_alpn() -> bool {
    ACME_TLS_ALPN_NAME == b"h3"
}

async fn serve_conn(
    conn: quinn::Connection,
    peer: SocketAddr,
    router: Router,
    state: Option<crate::AppState>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut h3conn = h3::server::Connection::new(h3_quinn::Connection::new(conn)).await?;
    loop {
        match h3conn.accept().await {
            Ok(Some(resolver)) => {
                let router = router.clone();
                let state = state.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve_request(resolver, peer, router, state).await {
                        warn!(%peer, %e, "h3 request failed");
                    }
                });
            }
            // The client is done with this connection.
            Ok(None) => return Ok(()),
            Err(e) => return Err(e.into()),
        }
    }
}

/// Rejected uploads must release admission independently of a peer's
/// willingness to read the error response.
async fn error_response<S>(
    send: &mut h3::server::RequestStream<S, Bytes>,
    response: Response<()>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    S: h3::quic::SendStream<Bytes>,
{
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        send.send_response(response).await?;
        send.finish().await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await?
}

async fn serve_request<C>(
    resolver: h3::server::RequestResolver<C, Bytes>,
    peer: SocketAddr,
    mut router: Router,
    state: Option<crate::AppState>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    C: h3::quic::Connection<Bytes>,
    <C as h3::quic::OpenStreams<Bytes>>::BidiStream: h3::quic::BidiStream<Bytes>,
{
    let (parts, stream) = resolver.resolve_request().await?;
    let (mut send, mut recv) = stream.split();
    let (parts, _) = parts.into_parts();
    let mut request = Request::from_parts(parts, Body::empty());
    request.extensions_mut().insert(ConnectInfo(peer));
    *request.version_mut() = Version::HTTP_3;
    let observation = state
        .as_ref()
        .map(|state| crate::RequestObservation::capture(state, &request));
    let admission = match &state {
        Some(state) => crate::forwarding_admission(state, &request),
        None => Ok(None),
    };
    let lease = match admission {
        Ok(lease) => lease,
        Err(response) => {
            if response.status() != StatusCode::FORBIDDEN {
                if let (Some(state), Some(observation)) = (&state, &observation) {
                    observation.record(&state.stats, response.status());
                }
            }
            let (parts, _) = response.into_parts();
            drop(recv);
            drop(request);
            return error_response(&mut send, Response::from_parts(parts, ())).await;
        }
    };
    if let Some(lease) = &lease {
        request.extensions_mut().insert(lease.clone());
    }
    let (parts, _) = request.into_parts();

    // This happens before Router's handler timeout, so bound the upload here
    // as well. Slow/abandoned bodies must not pin fairness leases indefinitely.
    // Exclude deliberate credit waits from the deadline; at a small account
    // share a valid upload can require more than 120 seconds of pacing alone.
    // The upload future OWNS the receive half: h3-quinn temporarily moves its
    // RecvStream into a pending read future. Calling stop_sending after timeout
    // would unwrap a missing stream and panic. Dropping the owned half cancels
    // that read and lets Quinn stop reception; the send half can still send408.
    let pacing_clock = lease
        .as_ref()
        .map(|lease| lease.pacing_clock())
        .unwrap_or_default();
    let upload = pacing_clock
        .timeout(std::time::Duration::from_secs(120), async move {
            let mut body = Vec::new();
            while let Some(mut chunk) = recv.recv_data().await? {
                if body.len() + chunk.remaining() > MAX_BODY {
                    return Ok(None);
                }
                while chunk.has_remaining() {
                    let n = chunk.chunk().len();
                    if let Some(lease) = &lease {
                        lease.pace(n).await?;
                    }
                    body.extend_from_slice(chunk.chunk());
                    chunk.advance(n);
                }
            }
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(Some(body))
        })
        .await;
    let body = match upload {
        Ok(Ok(Some(body))) => body,
        Ok(Err(error)) => {
            drop(parts);
            return Err(error);
        }
        failure => {
            let code = if failure.is_err() {
                StatusCode::REQUEST_TIMEOUT
            } else {
                StatusCode::PAYLOAD_TOO_LARGE
            };
            if let (Some(state), Some(observation)) = (&state, &observation) {
                observation.record(&state.stats, code);
            }
            drop(parts);
            return error_response(&mut send, Response::builder().status(code).body(())?).await;
        }
    };

    let resp = dispatch(&mut router, parts, body, peer).await?;
    let (parts, body) = resp.into_parts();
    send.send_response(Response::from_parts(parts, ())).await?;

    // Frame by frame rather than collected: a chunked OHTTP response and an SSE
    // stream both never end, and collecting either is the same as not sending
    // it. This is the streaming direction that matters.
    let mut body = body;
    loop {
        match std::pin::Pin::new(&mut body).frame().await {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    if data.has_remaining() {
                        send.send_data(data).await?;
                    }
                }
            }
            Some(Err(e)) => {
                warn!(%peer, %e, "h3 response body failed mid-stream");
                break;
            }
            None => break,
        }
    }
    Ok(send.finish().await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The h3 path must be as closed as the TCP path. This is the test the
    /// module docs point at: it drives `dispatch` — the same function
    /// `serve_request` uses — and would fail if the `ConnectInfo` insert were
    /// dropped, because `guard_and_count` would then see no address and let the
    /// request through.
    #[tokio::test]
    async fn a_blocked_address_is_refused_over_h3() {
        let state = crate::tests::mesh_state("http://a.test");
        *state.blocked.lock().unwrap() = vec![crate::parse_cidr("203.0.113.0/24").unwrap()];
        let mut router = crate::app(state.clone(), None);

        let go = |router: &mut Router, ip: &str, path: &str| {
            let peer: SocketAddr = format!("{ip}:9").parse().unwrap();
            let (parts, _) = Request::builder().uri(path).body(()).unwrap().into_parts();
            let mut r = router.clone();
            async move { dispatch(&mut r, parts, Vec::new(), peer).await.unwrap() }
        };

        // Blocked, on a relay-owned route and on the fallback alike.
        assert_eq!(
            go(&mut router, "203.0.113.9", "/v1/version").await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            go(&mut router, "203.0.113.9", "/api/whatever")
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        // Anyone else is served, and is recorded as having been here — which is
        // the other half of what the insert buys.
        let resp = go(&mut router, "198.51.100.4", "/v1/version").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&body).contains("\"api\""));
        assert!(state
            .stats
            .snapshot()
            .ips
            .iter()
            .any(|r| r.ip == "198.51.100.4"));
    }

    /// The other half of what `dispatch` must do: the version stamp. Without it
    /// every h3 request is logged as h2 and the events table quietly claims
    /// HTTP/3 was never used — which is worse than not having the column,
    /// because it reads as an answer.
    #[tokio::test]
    async fn a_request_over_h3_is_recorded_as_h3() {
        let state = crate::tests::mesh_state("http://a.test");
        let mut router = crate::app(state.clone(), None);
        let peer: SocketAddr = "198.51.100.7:9".parse().unwrap();
        let (parts, _) = Request::builder()
            .uri("/v1/version")
            .body(())
            .unwrap()
            .into_parts();
        let resp = dispatch(&mut router, parts, Vec::new(), peer)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let snap = state.stats.snapshot();
        let row = snap.ips.iter().find(|r| r.ip == "198.51.100.7").unwrap();
        let meta = row.kinds.iter().find(|k| k.kind == "meta").unwrap();
        assert_eq!((meta.count, meta.h3), (1, 1), "not counted as h3");
        assert_eq!(row.events[0].h3, 1);
    }

    /// And the TCP path must not claim it — the stamp has to come from here and
    /// nowhere else, or the column means nothing.
    #[tokio::test]
    async fn a_request_over_tcp_is_not_recorded_as_h3() {
        use tower::util::ServiceExt;
        let state = crate::tests::mesh_state("http://a.test");
        let mut req = Request::builder()
            .uri("/v1/version")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo("198.51.100.8:9".parse::<SocketAddr>().unwrap()));
        let resp = crate::app(state.clone(), None).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let snap = state.stats.snapshot();
        let row = snap.ips.iter().find(|r| r.ip == "198.51.100.8").unwrap();
        let meta = row.kinds.iter().find(|k| k.kind == "meta").unwrap();
        assert_eq!((meta.count, meta.h3), (1, 0), "TCP was counted as h3");
    }

    /// The reason the challenge stays on TCP, asserted rather than remembered.
    #[test]
    fn the_acme_challenge_is_not_an_h3_alpn() {
        assert!(!resolver_speaks_acme_alpn());
        assert_eq!(ACME_TLS_ALPN_NAME, b"acme-tls/1");
    }

    /// `ma` is what stops a client that found UDP blocked from re-testing on
    /// every request, and `:443` is the port the TCP listener already uses —
    /// h3 shares it rather than asking for a second firewall hole.
    #[test]
    fn alt_svc_names_the_same_port_and_expires() {
        assert!(ALT_SVC.contains("h3=\":443\""));
        assert!(ALT_SVC.contains("ma="));
    }
    #[tokio::test(start_paused = true)]
    async fn h3_upload_pacing_preserves_deadline_for_receiving_client_bytes() {
        let limiter = crate::fairness::Limiter::new(Default::default());
        limiter
            .set_account(
                "account",
                &aih_auth::crypto::BandwidthPolicy {
                    version: 1,
                    mode: aih_auth::crypto::BandwidthMode::Limited,
                    bytes_per_second: 1024,
                    burst_bytes: 64 * 1024,
                },
                1,
            )
            .unwrap();
        let lease = limiter
            .acquire_account(None, "herd".into(), Some("account".into()), 64)
            .unwrap();
        let clock = lease.pacing_clock();
        let before = tokio::time::Instant::now();
        let upload = async {
            lease.pace(256 * 1024).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(119)).await;
        };
        assert!(clock
            .timeout(std::time::Duration::from_secs(120), upload)
            .await
            .is_ok());
        assert_eq!(
            tokio::time::Instant::now() - before,
            std::time::Duration::from_secs(375)
        );
        let before = tokio::time::Instant::now();
        assert!(clock
            .timeout(
                std::time::Duration::from_secs(120),
                std::future::pending::<()>()
            )
            .await
            .is_err());
        assert_eq!(
            tokio::time::Instant::now() - before,
            std::time::Duration::from_secs(120)
        );
    }
}
