//! A generic long-lived HTTP/2 connection to a relay, to see whether the path
//! kills long h2 connections independent of the aih tunnel. It uses the exact
//! hyper h2 client and 30s/20s keepalive the tunnel uses (main.rs), holds one
//! connection open, hits `/v1/version` on a cadence, then sits idle so the
//! keepalive is what keeps it alive. When the connection ends it prints the
//! decoded reason (GOAWAY/RST/io) and how long it lasted — the same `err_chain`
//! the tunnel now logs.
//!
//!   cargo run -p aih-relay --example h2probe -- oci01.aiherd.dev 300
//!
//! Args: host (default oci01.aiherd.dev), total seconds (default 300).
use std::sync::Arc;
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Empty};
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};

fn err_chain<E: std::error::Error>(e: &E) -> String {
    let mut s = e.to_string();
    let mut cur: &dyn std::error::Error = e;
    while let Some(src) = cur.source() {
        s.push_str(" <- ");
        s.push_str(&src.to_string());
        cur = src;
    }
    s.push_str(&format!(" [{cur:?}]"));
    s
}

#[tokio::main]
async fn main() {
    let host = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "oci01.aiherd.dev".into());
    let total: u64 = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(300);
    let start = Instant::now();
    let el = move || start.elapsed().as_secs_f64();

    let tcp = tokio::net::TcpStream::connect((host.as_str(), 443))
        .await
        .expect("connect");
    tcp.set_nodelay(true).ok();
    let mut tls = tokio_rustls::rustls::ClientConfig::builder_with_provider(
        tokio_rustls::rustls::crypto::ring::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_root_certificates(aih_swarm::tls::root_store())
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let name = tokio_rustls::rustls::pki_types::ServerName::try_from(host.clone()).expect("sni");
    let stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
        .connect(name, tcp)
        .await
        .expect("tls");
    let alpn = stream
        .get_ref()
        .1
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).into_owned());
    eprintln!("[{:.0}s] connected to {host}, ALPN={alpn:?}", el());

    let (mut send, conn) = http2::Builder::new(TokioExecutor::new())
        .timer(TokioTimer::new())
        .keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(20))
        .keep_alive_while_idle(true)
        .handshake(TokioIo::new(stream))
        .await
        .expect("h2 handshake");

    let conn_task = tokio::spawn(async move {
        let up = start.elapsed().as_secs();
        match conn.await {
            Ok(()) => eprintln!("[{up}s] *** h2 connection ended CLEANLY"),
            Err(e) => eprintln!("[{up}s] *** h2 connection DROPPED: {}", err_chain(&e)),
        }
    });

    let mut n = 0u32;
    while el() < total as f64 {
        if send.ready().await.is_err() {
            eprintln!("[{:.0}s] send half not ready — connection gone", el());
            break;
        }
        let req = hyper::Request::builder()
            .method("GET")
            .uri(format!("https://{host}/v1/version"))
            .header("host", &host)
            .body(Empty::<bytes::Bytes>::new())
            .unwrap();
        let t = Instant::now();
        match send.send_request(req).await {
            Ok(resp) => {
                let st = resp.status();
                let _ = resp.into_body().collect().await;
                n += 1;
                eprintln!(
                    "[{:.0}s] req#{n} -> {st} ({}ms)",
                    el(),
                    t.elapsed().as_millis()
                );
            }
            Err(e) => {
                eprintln!("[{:.0}s] req#{n} FAILED: {}", el(), err_chain(&e));
                break;
            }
        }
        // 25s: inside the 30s keepalive window, so between requests the
        // keepalive ping is the only traffic — exactly the idle-tunnel case.
        tokio::time::sleep(Duration::from_secs(25)).await;
    }
    eprintln!(
        "[{:.0}s] request loop done; waiting on the connection...",
        el()
    );
    let _ = tokio::time::timeout(Duration::from_secs(120), conn_task).await;
    eprintln!("[{:.0}s] probe exit", el());
}
