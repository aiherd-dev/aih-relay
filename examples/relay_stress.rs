//! Isolated capacity experiment. Refuses to start unless explicitly scratch.
//! No OHTTP payload crypto; real signed admission, WS/h2 and health checks.
use aih_auth::crypto::{self, BandwidthMode, BandwidthPolicy, ProofKey, SigningKey};
use anyhow::{ensure, Context, Result};
use bytes::Bytes;
use clap::{Parser, ValueEnum};
use futures_util::{sink, stream};
use http_body_util::BodyExt;
use hyper::{body::Incoming, Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    convert::Infallible,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    task::JoinHandle,
};

#[derive(Clone, Copy, Debug, ValueEnum, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum ClientHttpVersion {
    H1,
    H2,
}
impl ClientHttpVersion {
    fn version(self) -> reqwest::Version {
        match self {
            Self::H1 => reqwest::Version::HTTP_11,
            Self::H2 => reqwest::Version::HTTP_2,
        }
    }
}

fn forwarding_client(args: &Args, source: Option<std::net::IpAddr>) -> Result<reqwest::Client> {
    // Preconfigured rustls bypasses reqwest's ALPN setup: pin both layers.
    let mut tls = (*aih_swarm::tls::config()).clone();
    tls.alpn_protocols = vec![match args.client_http_version {
        ClientHttpVersion::H1 => b"http/1.1".to_vec(),
        ClientHttpVersion::H2 => b"h2".to_vec(),
    }];
    let builder = reqwest::Client::builder()
        .local_address(source)
        .use_preconfigured_tls(tls)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(60));
    Ok(match args.client_http_version {
        ClientHttpVersion::H1 => builder.http1_only(),
        ClientHttpVersion::H2 => builder.http2_prior_knowledge(),
    }
    .build()?)
}

fn record_version(
    response: &reqwest::Response,
    expected: ClientHttpVersion,
    versions: &mut std::collections::BTreeMap<String, u64>,
) -> Result<()> {
    *versions
        .entry(format!("{:?}", response.version()))
        .or_default() += 1;
    ensure!(
        response.version() == expected.version(),
        "unexpected response protocol: {:?}",
        response.version()
    );
    Ok(())
}

#[derive(Parser, Clone)]
struct Args {
    /// Outer forwarding protocol, independent of the herd tunnel transport.
    #[arg(long, value_enum, default_value = "h1")]
    client_http_version: ClientHttpVersion,
    /// Sign a limited account policy; omitted preserves legacy unlimited credentials.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=1_099_511_627_776))]
    account_bandwidth_bytes_per_second: Option<u64>,
    /// Signed policy version; use a fresh account or raise this when changing its policy.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u64).range(1..=i64::MAX as u64))]
    account_bandwidth_version: u64,
    /// Consecutive absolute herd indices sharing one authenticated account.
    #[arg(long, default_value_t = 16, value_parser = clap::value_parser!(u32).range(1..=32))]
    herds_per_account: u32,
    /// Local private source addresses used round-robin by forwarding workers.
    #[arg(long, value_delimiter = ',')]
    client_source_ips: Vec<std::net::IpAddr>,
    /// Hold admitted herds until this isolated controller file exists (at most one hour).
    #[arg(long)]
    hold_until_file: Option<std::path::PathBuf>,
    #[arg(long)]
    trace_streams: bool,
    /// Hold independent HTTP/1.1 TLS client connections, separately from herds.
    #[arg(long, value_delimiter = ',')]
    client_idle_counts: Vec<usize>,
    #[arg(long, default_value_t = 100)]
    client_idle_seconds: u64,
    /// Bounded per-worker pacing; zero runs a closed-loop saturation sweep.
    #[arg(long, default_value_t = 0)]
    target_rps: u64,
    #[arg(long, default_value_t = 0)]
    stream_chunks: usize,
    #[arg(long, default_value_t = 20)]
    stream_delay_ms: u64,
    #[arg(long, default_value_t = 0)]
    read_delay_ms: u64,
    #[arg(long, default_value_t = 0)]
    cancel_after_bytes: usize,
    #[arg(long, default_value_t = 0)]
    churn_rounds: usize,
    #[arg(long, default_value_t = 128)]
    churn_batch: usize,
    #[arg(long, default_value_t = 0)]
    churn_hold_seconds: u64,
    #[arg(long, default_value = "ws")]
    transport: String,
    #[arg(long)]
    init: bool,
    #[arg(long)]
    root: PathBuf,
    #[arg(long)]
    manifest: PathBuf,
    #[arg(long)]
    output: PathBuf,
    #[arg(long)]
    relay: String,
    #[arg(long, default_value = "https://localhost:9443")]
    issuer: String,
    #[arg(long, default_value = "https://relay.stress.invalid")]
    audience: String,
    #[arg(long, value_delimiter = ',', default_value = "1,32,128,256,512,1024")]
    sizes: Vec<usize>,
    #[arg(long, default_value_t = 90)]
    idle_seconds: u64,
    #[arg(long, default_value_t = 30)]
    active_seconds: u64,
    #[arg(long, value_delimiter = ',', default_value = "1024,16384,65536")]
    payloads: Vec<usize>,
    #[arg(long, value_delimiter = ',', default_value = "1,16,64,256")]
    concurrencies: Vec<usize>,
    #[arg(long, default_value_t = 1024)]
    index_base: usize,
}
impl Args {
    fn account_bandwidth(&self) -> Option<BandwidthPolicy> {
        self.account_bandwidth_bytes_per_second
            .map(|rate| BandwidthPolicy {
                version: self.account_bandwidth_version,
                mode: BandwidthMode::Limited,
                bytes_per_second: rate,
                burst_bytes: 64 * 1024,
            })
    }
}
fn epoch() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64()
}
fn save(path: &std::path::Path, v: &Value) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, serde_json::to_vec_pretty(v)?)?;
    Ok(())
}
fn emit(v: &Value) {
    println!("{v}");
}
fn hash(value: &[u8]) -> String {
    aih_ohttp::hex(&Sha256::digest(value))
}

struct Herd {
    id: String,
    driver: JoinHandle<()>,
    renew: JoinHandle<()>,
    attach_ms: f64,
    quic_endpoint: Option<quinn::Endpoint>,
}
trait AsyncIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> AsyncIo for T {}

async fn echo(
    request: Request<Incoming>,
    chunks: usize,
    delay_ms: u64,
    trace: bool,
) -> Result<Response<axum::body::Body>, Infallible> {
    let health = request.uri().path() == "/api/health";
    let bytes = match request.into_body().collect().await {
        Ok(body) => body.to_bytes(),
        Err(_) => {
            return Ok(Response::builder()
                .status(400)
                .body(axum::body::Body::empty())
                .unwrap())
        }
    };
    let (body, content_type) = if health || bytes.as_ref() == b"AIH-STRESS-PROBE" {
        (
            axum::body::Body::from(Bytes::from_static(b"{}")),
            "application/octet-stream",
        )
    } else if bytes.starts_with(b"AIH-STRESS-FAIR") {
        (axum::body::Body::from(bytes), "application/octet-stream")
    } else if chunks > 0 {
        let frames = stream::unfold(
            (bytes, 0usize, Instant::now()),
            move |(payload, index, started)| async move {
                if index == chunks {
                    if trace {
                        emit(
                            &json!({"stream_producer_finished":true,"response_bytes":payload.len()*chunks,"elapsed_ms":started.elapsed().as_secs_f64()*1000.}),
                        );
                    }
                    return None;
                }
                if index > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
                Some((
                    Ok::<_, std::io::Error>(payload.clone()),
                    (payload, index + 1, started),
                ))
            },
        );
        (
            axum::body::Body::from_stream(frames),
            "message/ohttp-chunked-res",
        )
    } else {
        (axum::body::Body::from(bytes), "application/octet-stream")
    };
    Ok(Response::builder()
        .status(200)
        .header("content-type", content_type)
        .body(body)
        .unwrap())
}

async fn quic_driver(
    args: &Args,
    secret: &str,
    id: &str,
    proof: &str,
    ticket: &Value,
) -> Result<(JoinHandle<()>, quinn::Endpoint)> {
    let mut tls = tokio_rustls::rustls::ClientConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])?
    .with_root_certificates(aih_swarm::tls::root_store())
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"aih-tunnel".to_vec()];
    let mut config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls)?,
    ));
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    transport.max_idle_timeout(Some(Duration::from_secs(30).try_into()?));
    transport.max_concurrent_bidi_streams(128u32.into());
    config.transport_config(Arc::new(transport));
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    endpoint.set_default_client_config(config);
    let target = args
        .relay
        .strip_prefix("https://")
        .context("QUIC requires https endpoint")?
        .parse()?;
    let conn = endpoint.connect(target, "relay.stress.invalid")?.await?;
    let (mut send, mut recv) = conn.open_bi().await?;
    let hello = serde_json::to_vec(
        &json!({"api":1,"herd_type":"scratch","secret":secret,"ticket":ticket["ticket"],"ohttp_id":id,"proof":proof}),
    )?;
    send.write_all(&(hello.len() as u32).to_be_bytes()).await?;
    send.write_all(&hello).await?;
    let mut len = [0; 4];
    recv.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    ensure!(len <= 65536, "oversized QUIC welcome");
    let mut welcome = vec![0; len];
    recv.read_exact(&mut welcome).await?;
    let welcome: Value = serde_json::from_slice(&welcome)?;
    ensure!(welcome["api"] == 1, "incompatible QUIC API");
    let chunks = args.stream_chunks;
    let delay_ms = args.stream_delay_ms;
    let trace = args.trace_streams;
    let retained_endpoint = endpoint.clone();
    let driver = tokio::spawn(async move {
        let _endpoint = endpoint;
        // Keep the control pair alive just as the native transport does.
        let _control = (send, recv);
        while let Ok((write, read)) = conn.accept_bi().await {
            tokio::spawn(async move {
                let service = hyper::service::service_fn(move |request| {
                    echo(request, chunks, delay_ms, trace)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tokio::io::join(read, write)), service)
                    .await;
            });
        }
    });
    Ok((driver, retained_endpoint))
}
impl Drop for Herd {
    fn drop(&mut self) {
        if let Some(endpoint) = &self.quic_endpoint {
            endpoint.close(0u32.into(), b"scratch herd stopping");
        }
        self.driver.abort();
        self.renew.abort();
    }
}

/// Keep the runtime and UDP endpoints alive until close frames have drained.
/// All endpoints close before awaiting any one of them, including large fixtures.
async fn shutdown_herds(mut herds: Vec<Herd>) -> Result<()> {
    for herd in &herds {
        if let Some(endpoint) = &herd.quic_endpoint {
            endpoint.close(0u32.into(), b"scratch run completed");
        }
        herd.driver.abort();
        herd.renew.abort();
    }
    tokio::time::timeout(Duration::from_secs(15), async {
        futures_util::future::join_all(herds.iter_mut().map(|herd| async move {
            let _ = (&mut herd.driver).await;
            let _ = (&mut herd.renew).await;
            if let Some(endpoint) = &herd.quic_endpoint {
                endpoint.wait_idle().await;
            }
        }))
        .await;
    })
    .await
    .context("herd shutdown did not drain within 15 seconds")?;
    Ok(())
}

async fn attach(
    args: &Args,
    signer: Arc<SigningKey>,
    client: &reqwest::Client,
    index: usize,
) -> Result<(Herd, Value)> {
    let started = Instant::now();
    let key = Arc::new(ProofKey::load(
        &args.root.join(format!("proof-{index}.der")),
    )?);
    let p = key.proof("POST", &format!("{}/oauth/token", args.issuer), None)?;
    let (jkt, _) = crypto::verify_dpop(&p, "POST", &format!("{}/oauth/token", args.issuer), None)?;
    let subject = format!("scratch-native-{}", index / args.herds_per_account as usize);
    let token = signer.access_with_bandwidth(
        &args.issuer,
        &subject,
        &jkt,
        args.account_bandwidth().as_ref(),
    )?;
    let secret = crypto::random();
    let keys = aih_ohttp::Keys::derive(&aih_ohttp::rand_bytes::<32>());
    let id = keys.id();
    let proof = aih_ohttp::hex(&aih_ohttp::attach_proof(&keys, secret.as_bytes()));
    let path = args.root.join(format!("proxy-{index}.json"));
    crypto::private_write(
        &path,
        serde_json::to_string(&json!({"secret":secret}))?.as_bytes(),
    )?;
    let evidence = json!({"herd_hash":hash(secret.as_bytes()),"ohttp_id":id,"proxy_config":path,"pid":std::process::id(),"marker":"scratch","created_epoch":epoch()});
    // Persist identity before admission, with no secret in the retained file.
    let pre = args.manifest.with_extension(format!("{index}.json"));
    save(
        &pre,
        &json!({"schema_version":1,"herd_type":"scratch","agent":"codex","purpose":"synthetic relay profiling","start_epoch":epoch(),"intended_relay":args.relay,"rig":args.root,"socket":args.root.join("aih.sock"),"identity":evidence}),
    )?;
    let url = format!("{}/v1/tunnel-sessions", args.audience);
    let response=client.post(format!("{}/v1/tunnel-sessions",args.relay))
        .header("connection","close")
        .header("authorization",format!("DPoP {token}"))
        .header("dpop",key.proof("POST",&url,Some(&token))?)
        .json(&json!({"tunnel_secret_sha256":hash(secret.as_bytes()),"ohttp_id":id,"ohttp_proof":proof})).send().await?;
    ensure!(
        response.status().is_success(),
        "admission status {}",
        response.status()
    );
    let ticket: Value = response.json().await?;
    let mut quic_endpoint = None;
    let driver = if args.transport == "quic" {
        let (driver, endpoint) = quic_driver(args, &secret, &id, &proof, &ticket).await?;
        quic_endpoint = Some(endpoint);
        driver
    } else {
        let target = args
            .relay
            .strip_prefix("https://")
            .or_else(|| args.relay.strip_prefix("http://"))
            .context("explicit private endpoint required")?;
        let socket = TcpStream::connect(target).await?;
        socket.set_nodelay(true)?;
        let mut socket: Box<dyn AsyncIo> = if args.relay.starts_with("https://") {
            let tls = aih_swarm::tls::config();
            let name =
                tokio_rustls::rustls::pki_types::ServerName::try_from("relay.stress.invalid")?;
            Box::new(
                tokio_rustls::TlsConnector::from(tls)
                    .connect(name, socket)
                    .await?,
            )
        } else {
            Box::new(socket)
        };
        let request=format!("GET /tunnel HTTP/1.1\r\nHost: {target}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nAuthorization: Bearer {secret}\r\nX-Aih-Tunnel-Ticket: {}\r\nX-Aih-Ohttp-Id: {id}\r\nX-Aih-Ohttp-Proof: {proof}\r\nX-Aih-Herd-Type: scratch\r\n\r\n",ticket["ticket"].as_str().context("ticket")?);
        socket.write_all(request.as_bytes()).await?;
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            ensure!(head.len() < 8192, "upgrade too large");
            head.push(socket.read_u8().await?);
        }
        ensure!(
            head.starts_with(b"HTTP/1.1 101"),
            "upgrade failed {}",
            String::from_utf8_lossy(&head[..head.len().min(100)])
        );
        let (read, write) = tokio::io::split(socket);
        let sink = sink::unfold(write, |mut write, payload: Vec<u8>| async move {
            let mut frame = Vec::with_capacity(payload.len() + 14);
            frame.push(0x82);
            match payload.len() {
                n if n < 126 => frame.push(0x80 | n as u8),
                n if n <= 65535 => {
                    frame.push(0x80 | 126);
                    frame.extend_from_slice(&(n as u16).to_be_bytes());
                }
                n => {
                    frame.push(0x80 | 127);
                    frame.extend_from_slice(&(n as u64).to_be_bytes());
                }
            }
            let mask = aih_ohttp::rand_bytes::<4>();
            frame.extend_from_slice(&mask);
            frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
            write.write_all(&frame).await?;
            write.flush().await?;
            Ok::<_, std::io::Error>(write)
        });
        let stream = stream::try_unfold(read, |mut read| async move {
            loop {
                let first = read.read_u8().await?;
                let second = read.read_u8().await?;
                let len = match second & 127 {
                    126 => read.read_u16().await? as usize,
                    127 => read.read_u64().await? as usize,
                    n => n as usize,
                };
                if len > 64 * 1024 * 1024 {
                    return Err(std::io::Error::other("oversized WS frame"));
                }
                let mut mask = [0u8; 4];
                if second & 128 != 0 {
                    read.read_exact(&mut mask).await?;
                }
                let mut payload = vec![0u8; len];
                read.read_exact(&mut payload).await?;
                if second & 128 != 0 {
                    for (i, b) in payload.iter_mut().enumerate() {
                        *b ^= mask[i % 4];
                    }
                }
                match first & 15 {
                    8 => return Ok(None),
                    0 | 2 => return Ok(Some((payload, read))),
                    _ => continue,
                }
            }
        });
        let io = TokioIo::new(wsio::WsIo::new(Box::pin(sink), Box::pin(stream)));
        let chunks = args.stream_chunks;
        let delay_ms = args.stream_delay_ms;
        let trace = args.trace_streams;
        tokio::spawn(async move {
            let service =
                hyper::service::service_fn(move |request| echo(request, chunks, delay_ms, trace));
            if let Err(e) = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(io, service)
                .await
            {
                eprintln!("synthetic h2 end: {e}");
            }
        })
    };
    let args = args.clone();
    let client = client.clone();
    let renew = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(180 + (index % 60) as u64)).await;
            let result: Result<()> = async {
                let token = signer.access_with_bandwidth(
                    &args.issuer,
                    &subject,
                    &jkt,
                    args.account_bandwidth().as_ref(),
                )?;
                let path = format!(
                    "/v1/tunnel-sessions/{}/authorization",
                    ticket["session_id"].as_str().context("session id")?
                );
                client
                    .put(format!("{}{path}", args.relay))
                    .header("connection", "close")
                    .header("authorization", format!("DPoP {token}"))
                    .header(
                        "dpop",
                        key.proof("PUT", &format!("{}{path}", args.audience), Some(&token))?,
                    )
                    .send()
                    .await?
                    .error_for_status()?
                    .bytes()
                    .await?;
                Ok(())
            }
            .await;
            if let Err(e) = result {
                eprintln!("renew failure: {e}");
                break;
            }
        }
    });
    Ok((
        Herd {
            id,
            driver,
            renew,
            quic_endpoint,
            attach_ms: started.elapsed().as_secs_f64() * 1000.,
        },
        evidence,
    ))
}

async fn snapshot(args: &Args, token: &str, client: &reqwest::Client) -> Result<Value> {
    Ok(client
        .get(format!("{}/v1/stats", args.relay))
        .bearer_auth(token)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?)
}
fn percentile(v: &[f64], q: f64) -> Option<f64> {
    if v.is_empty() {
        None
    } else {
        Some(v[((v.len() - 1) as f64 * q) as usize])
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    ensure!(
        std::env::var("AIHERD_HERD_TYPE").as_deref() == Ok("scratch"),
        "AIHERD_HERD_TYPE=scratch required"
    );
    let args = Args::parse();
    let manifest_path = args.manifest.clone();
    let output_path = args.output.clone();
    let result = run(args).await;
    if manifest_path.exists() {
        let mut manifest: Value = serde_json::from_slice(&std::fs::read(&manifest_path)?)?;
        manifest["end_epoch"] = json!(epoch());
        manifest["outcome"] = json!(if result.is_ok() {
            "completed"
        } else {
            "failed"
        });
        if let Err(error) = &result {
            manifest["error"] = json!(error.to_string());
        }
        save(&manifest_path, &manifest)?;
    }
    if let Err(error) = &result {
        let mut output = std::fs::read(&output_path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .unwrap_or(json!({"phases":[]}));
        output["fatal_error"] = json!(error.to_string());
        output["ended_epoch"] = json!(epoch());
        save(&output_path, &output)?;
    }
    result
}
async fn run(args: Args) -> Result<()> {
    let client = aih_auth::client::http()?;
    ensure!(
        args.sizes.iter().all(|n| *n <= 4096),
        "4096 session policy ceiling"
    );
    let signer = Arc::new(SigningKey::load(&args.root.join("native-sign.der"))?);
    if args.init {
        save(
            &args.root.join("native-jwks.json"),
            &json!({"keys":[signer.jwk]}),
        )?;
        return Ok(());
    }
    ensure!(
        matches!(args.transport.as_str(), "ws" | "quic"),
        "unknown transport"
    );
    let endpoint: std::net::SocketAddr = args
        .relay
        .strip_prefix("https://")
        .or_else(|| args.relay.strip_prefix("http://"))
        .context("explicit private URL required")?
        .parse()?;
    ensure!(
        match endpoint.ip() {
            std::net::IpAddr::V4(ip) => ip.is_private() || ip.is_loopback(),
            std::net::IpAddr::V6(ip) => ip.is_loopback(),
        },
        "load generator accepts private/loopback targets only"
    );
    ensure!(
        !args.sizes.is_empty() && args.sizes[0] > 0 && args.sizes.windows(2).all(|w| w[0] < w[1]),
        "sizes must be positive and strictly increasing"
    );
    ensure!(
        !args.concurrencies.contains(&0),
        "concurrency must be positive"
    );
    ensure!(
        args.payloads.iter().all(|size| size
            .checked_mul(args.stream_chunks.max(1))
            .is_some_and(|n| n <= 16 * 1024 * 1024)),
        "synthetic responses are limited to 16 MiB"
    );
    ensure!(
        args.cancel_after_bytes == 0
            || args
                .payloads
                .iter()
                .all(|size| args.cancel_after_bytes < size * args.stream_chunks.max(1)),
        "cancel threshold must precede response completion"
    );
    let stats_key = std::fs::read_to_string(args.root.join("stats.key"))?;
    let token = hash(format!("aih-stats-v1{stats_key}").as_bytes());
    let mut manifest = json!({"schema_version":1,"herd_type":"scratch","agent":"codex","session_id":std::env::var("CODEX_THREAD_ID").ok(),"purpose":"native synthetic relay profiling","start_epoch":epoch(),"intended_relay":args.relay,"rig":args.root,"socket":args.root.join("aih.sock"),"configuration_paths":{"AIHERD_PROXY_CONFIG":std::env::var("AIHERD_PROXY_CONFIG").ok(),"AIHERD_HTTP_CONFIG":std::env::var("AIHERD_HTTP_CONFIG").ok(),"AIHERD_SERVE_RESTORE":std::env::var("AIHERD_SERVE_RESTORE").ok(),"AIH_AUTH_CLIENT_DIR":std::env::var("AIH_AUTH_CLIENT_DIR").ok()},"herds":[]});
    save(&args.manifest, &manifest)?;
    manifest["start_utc"] = json!(std::env::var("AIH_STRESS_STARTED_UTC").ok());
    manifest["binary_version"] = json!({"package_version":env!("CARGO_PKG_VERSION"),"source_commit":std::env::var("AIH_STRESS_SOURCE_COMMIT").ok()});
    save(&args.manifest, &manifest)?;
    let mut results = json!({"started_epoch":epoch(),"phases":[],"args":{"sizes":args.sizes,"idle_seconds":args.idle_seconds,"active_seconds":args.active_seconds,"payloads":args.payloads,"concurrencies":args.concurrencies,"transport":args.transport,"client_http_version":args.client_http_version,"stream_chunks":args.stream_chunks,"read_delay_ms":args.read_delay_ms,"cancel_after_bytes":args.cancel_after_bytes,"churn_rounds":args.churn_rounds,"churn_batch":args.churn_batch,"target_rps":args.target_rps,"account_bandwidth":args.account_bandwidth(),"herds_per_account":args.herds_per_account,"client_idle_counts":args.client_idle_counts,"client_idle_seconds":args.client_idle_seconds},"errors":[]});
    let baseline = epoch();
    tokio::time::sleep(Duration::from_secs(15)).await;
    let row = json!({"phase":"baseline","start_epoch":baseline,"end_epoch":epoch(),"herds_live":snapshot(&args,&token,&client).await?["herds_live"]});
    emit(&row);
    results["phases"].as_array_mut().unwrap().push(row);
    let mut herds = Vec::new();
    for &size in &args.sizes {
        let started = epoch();
        let mut latencies = Vec::new();
        for batch in (herds.len()..size).collect::<Vec<_>>().chunks(8) {
            let jobs = batch.iter().map(|i| async {
                tokio::time::timeout(
                    Duration::from_secs(20),
                    attach(&args, signer.clone(), &client, *i + args.index_base),
                )
                .await
                .context("attach timeout")?
            });
            for outcome in futures_util::future::join_all(jobs).await {
                match outcome {
                    Ok((h, e)) => {
                        latencies.push(h.attach_ms);
                        herds.push(h);
                        manifest["herds"].as_array_mut().unwrap().push(e);
                    }
                    Err(e) => {
                        results["errors"]
                            .as_array_mut()
                            .unwrap()
                            .push(json!(e.to_string()));
                        eprintln!("attach failed: {e}");
                    }
                }
            }
        }
        ensure!(
            herds.len() == size,
            "failed to reach requested tunnel plateau"
        );
        save(&args.manifest, &manifest)?;
        tokio::time::sleep(Duration::from_secs(2)).await;
        latencies.sort_by(f64::total_cmp);
        let row = json!({"phase":"attach","target":size,"attached":herds.len(),"start_epoch":started,"end_epoch":epoch(),"live":snapshot(&args,&token,&client).await?["herds_live"],"attach_p50_ms":percentile(&latencies,0.5),"attach_p95_ms":percentile(&latencies,0.95)});
        emit(&row);
        results["phases"].as_array_mut().unwrap().push(row);
        let started = epoch();
        emit(&json!({"idle_start":started,"target":size}));
        tokio::time::sleep(Duration::from_secs(args.idle_seconds)).await;
        let snap = snapshot(&args, &token, &client).await?;
        let rows = snap["herds"].as_array().context("stats herds")?;
        let scratch = rows
            .iter()
            .filter(|r| r["herd_type"] == "scratch" && r["type_source"] == "reported")
            .count();
        let row = json!({"phase":format!("idle-{size}"),"start_epoch":started,"end_epoch":epoch(),"herds_live":snap["herds_live"],"retained_rows":rows.len(),"scratch_reported_rows":scratch,"unexpected_task_ends":herds.iter().filter(|h|h.driver.is_finished()).count()});
        emit(&row);
        results["phases"].as_array_mut().unwrap().push(row.clone());
        manifest["last_observation"] = row;
        save(&args.output.with_extension("stats-observation.json"), &snap)?;
        save(&args.manifest, &manifest)?;
        save(&args.output, &results)?;
        ensure!(
            snap["herds_live"].as_u64() == Some(herds.len() as u64),
            "live tunnel mismatch"
        );
    }
    if let Some(stop_file) = &args.hold_until_file {
        ensure!(
            stop_file.starts_with(&args.root),
            "hold controller must stay inside isolated rig"
        );
        save(
            &args.output.with_extension("ready.json"),
            &json!({"herd_ids":herds.iter().map(|h|h.id.clone()).collect::<Vec<_>>(),"pid":std::process::id()}),
        )?;
        let deadline = Instant::now() + Duration::from_secs(3600);
        while !stop_file.exists() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        ensure!(stop_file.exists(), "hold controller timed out");
    }
    let ids = Arc::new(herds.iter().map(|h| h.id.clone()).collect::<Vec<_>>());
    let mut held_clients = Vec::<reqwest::Client>::new();
    let client_url = format!("{}/v1/seen/{}", args.relay, ids[0]);
    for &count in &args.client_idle_counts {
        ensure!(
            count >= held_clients.len() && count <= 4096,
            "client plateaus must increase and stay at most 4096"
        );
        for held in &held_clients {
            held.get(&client_url)
                .send()
                .await?
                .error_for_status()?
                .bytes()
                .await?;
        }
        for batch in (held_clients.len()..count).collect::<Vec<_>>().chunks(8) {
            let jobs = batch.iter().map(|_| async {
                let client = reqwest::Client::builder()
                    .use_preconfigured_tls((*aih_swarm::tls::config()).clone())
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(Duration::from_secs(20))
                    .pool_idle_timeout(Duration::from_secs(600))
                    .http1_only()
                    .build()?;
                client
                    .get(&client_url)
                    .send()
                    .await?
                    .error_for_status()?
                    .bytes()
                    .await?;
                Ok::<_, anyhow::Error>(client)
            });
            for result in futures_util::future::join_all(jobs).await {
                held_clients.push(result?);
            }
        }
        let started = epoch();
        emit(&json!({"client_idle_start":started,"clients":count}));
        tokio::time::sleep(Duration::from_secs(args.client_idle_seconds)).await;
        let row = json!({"phase":format!("idle-clients-{count}"),"start_epoch":started,"end_epoch":epoch(),"client_connections":count,"herd_tunnels":herds.len()});
        emit(&row);
        results["phases"].as_array_mut().unwrap().push(row);
        save(&args.output, &results)?;
    }
    drop(held_clients);
    for &size in &args.payloads {
        for &concurrency in &args.concurrencies {
            let payload = Bytes::from(vec![42; size]);
            let started = epoch();
            let phase_clock = Instant::now();
            let deadline = phase_clock + Duration::from_secs(args.active_seconds);
            emit(&json!({"active_start":started,"payload":size,"concurrency":concurrency}));
            // H2 workers clone one pool per source address and multiplex concurrent
            // streams. H1 retains the historical independent client per worker.
            let pool_count = if args.client_http_version == ClientHttpVersion::H2 {
                args.client_source_ips.len().max(1).min(concurrency)
            } else {
                concurrency
            };
            let clients = (0..pool_count)
                .map(|index| {
                    forwarding_client(
                        &args,
                        args.client_source_ips
                            .get(index % args.client_source_ips.len().max(1))
                            .copied(),
                    )
                })
                .collect::<Result<Vec<_>>>()?;
            let mut tasks = Vec::new();
            for worker in 0..concurrency {
                let ids = ids.clone();
                let args = args.clone();
                let payload = payload.clone();
                let client = clients[worker % clients.len()].clone();
                tasks.push(tokio::spawn(async move {
                    let mut response_versions = std::collections::BTreeMap::<String, u64>::new();
                    let mut recovery_versions = std::collections::BTreeMap::<String, u64>::new();
                    let mut timings = Vec::new();
                    let mut failures = std::collections::BTreeMap::<String, u64>::new();
                    let mut cancel_timings = Vec::new();
                    let mut cancel_bytes = 0u64;
                    let mut transport_examples = Vec::new();
                    let expected_len = payload.len() * args.stream_chunks.max(1);
                    let mut i = worker;
                    let mut scheduled = worker as u64;
                    while Instant::now() < deadline {
                        if args.target_rps > 0 {
                            let planned = phase_clock
                                + Duration::from_secs_f64(
                                    scheduled as f64 / args.target_rps as f64,
                                );
                            scheduled += concurrency as u64;
                            if planned >= deadline {
                                break;
                            }
                            tokio::time::sleep_until(planned.into()).await;
                        }
                        let url = format!("{}/v1/q/{}", args.relay, ids[i % ids.len()]);
                        i += concurrency;
                        let start = Instant::now();
                        let result = client
                            .post(&url)
                            .header("content-type", "message/ohttp-req")
                            .body(payload.clone())
                            .send()
                            .await
                            .map_err(anyhow::Error::from)
                            .and_then(|response| {
                                record_version(
                                    &response,
                                    args.client_http_version,
                                    &mut response_versions,
                                )?;
                                Ok(response)
                            });
                        match result {
                            Ok(mut r) if r.status().is_success() => {
                                if args.stream_chunks > 0
                                    || args.read_delay_ms > 0
                                    || args.cancel_after_bytes > 0
                                {
                                    let mut received = 0usize;
                                    let mut valid = true;
                                    let mut cancelled = false;
                                    let mut failed = false;
                                    loop {
                                        match r.chunk().await {
                                            Ok(Some(bytes)) => {
                                                received += bytes.len();
                                                valid &= bytes.iter().all(|b| *b == 42);
                                                if received > expected_len {
                                                    failed = true;
                                                    break;
                                                }
                                                if args.cancel_after_bytes > 0
                                                    && received >= args.cancel_after_bytes
                                                    && received < expected_len
                                                {
                                                    cancelled = true;
                                                    break;
                                                }
                                                if args.read_delay_ms > 0 {
                                                    tokio::time::sleep(Duration::from_millis(
                                                        args.read_delay_ms,
                                                    ))
                                                    .await;
                                                }
                                            }
                                            Ok(None) => break,
                                            Err(e) => {
                                                if transport_examples.len() < 4 {
                                                    transport_examples.push(format!("body: {e}"));
                                                }
                                                failed = true;
                                                break;
                                            }
                                        }
                                    }
                                    if cancelled {
                                        cancel_bytes += received as u64;
                                        cancel_timings.push(start.elapsed().as_secs_f64() * 1000.);
                                        drop(r);
                                        if !valid {
                                            *failures
                                                .entry("cancelled_body".into())
                                                .or_default() += 1;
                                        }
                                        let probe = client
                                            .post(&url)
                                            .body("AIH-STRESS-PROBE")
                                            .send()
                                            .await
                                            .map_err(anyhow::Error::from)
                                            .and_then(|response| {
                                                record_version(
                                                    &response,
                                                    args.client_http_version,
                                                    &mut recovery_versions,
                                                )?;
                                                Ok(response)
                                            });
                                        match probe {
                                            Ok(reply) if reply.status().is_success() => {
                                                match reply.bytes().await {
                                                    Ok(bytes) if bytes.as_ref() == b"{}" => (),
                                                    _ => {
                                                        *failures
                                                            .entry("post_cancel_probe".into())
                                                            .or_default() += 1
                                                    }
                                                }
                                            }
                                            _ => {
                                                *failures
                                                    .entry("post_cancel_probe".into())
                                                    .or_default() += 1
                                            }
                                        }
                                    } else if !failed && valid && received == expected_len {
                                        timings.push(start.elapsed().as_secs_f64() * 1000.);
                                    } else {
                                        *failures.entry("body".into()).or_default() += 1;
                                    }
                                } else {
                                    match r.bytes().await {
                                        Ok(bytes) if bytes == payload => {
                                            timings.push(start.elapsed().as_secs_f64() * 1000.)
                                        }
                                        _ => *failures.entry("body".into()).or_default() += 1,
                                    }
                                }
                            }
                            Ok(r) => *failures.entry(r.status().as_str().into()).or_default() += 1,
                            Err(error) => {
                                *failures.entry("transport".into()).or_default() += 1;
                                if transport_examples.len() < 2 {
                                    transport_examples.push(format!("{error:?}"));
                                }
                            }
                        }
                    }
                    (
                        timings,
                        failures,
                        cancel_timings,
                        cancel_bytes,
                        transport_examples,
                        response_versions,
                        recovery_versions,
                    )
                }));
            }
            let mut timings = Vec::new();
            let mut failures = std::collections::BTreeMap::<String, u64>::new();
            let mut cancel_timings = Vec::new();
            let mut cancel_bytes = 0u64;
            let mut transport_examples = Vec::new();
            let mut response_versions = std::collections::BTreeMap::<String, u64>::new();
            let mut recovery_versions = std::collections::BTreeMap::<String, u64>::new();
            for t in tasks {
                let (mut ts, fs, mut cs, cb, examples, versions, probes) = t.await?;
                for (key, value) in versions {
                    *response_versions.entry(key).or_default() += value;
                }
                for (key, value) in probes {
                    *recovery_versions.entry(key).or_default() += value;
                }
                let keep = 4usize.saturating_sub(transport_examples.len());
                transport_examples.extend(examples.into_iter().take(keep));
                cancel_timings.append(&mut cs);
                cancel_bytes += cb;
                timings.append(&mut ts);
                for (k, v) in fs {
                    *failures.entry(k).or_default() += v;
                }
            }
            timings.sort_by(f64::total_cmp);
            cancel_timings.sort_by(f64::total_cmp);
            let elapsed = epoch() - started;
            let row = json!({"phase":"forward","client_http_version":args.client_http_version,"client_pools":pool_count,"response_http_versions":response_versions,"recovery_http_versions":recovery_versions,"start_epoch":started,"end_epoch":epoch(),"payload_bytes":size,"concurrency":concurrency,"seconds":elapsed,"successes":timings.len(),"success_rps":timings.len() as f64/elapsed,"logical_bidirectional_mbps":(timings.len() as f64*size as f64*(1+args.stream_chunks.max(1)) as f64+cancel_timings.len() as f64*size as f64+cancel_bytes as f64)*8./elapsed/1e6,"stream_chunks":args.stream_chunks,"read_delay_ms":args.read_delay_ms,"target_rps":args.target_rps,"expected_cancellations":cancel_timings.len(),"cancelled_response_bytes":cancel_bytes,"cancellation_p50_ms":percentile(&cancel_timings,0.5),"cancellation_p95_ms":percentile(&cancel_timings,0.95),"failures":failures,"transport_error_examples":transport_examples,"latency_p50_ms":percentile(&timings,0.5),"latency_p95_ms":percentile(&timings,0.95),"latency_p99_ms":percentile(&timings,0.99)});
            emit(&row);
            results["phases"].as_array_mut().unwrap().push(row);
            save(&args.output, &results)?;
        }
    }
    let mut next_index = args.index_base + args.sizes.last().copied().unwrap();
    for round in 0..args.churn_rounds {
        let started = epoch();
        let count = args.churn_batch.min(herds.len());
        ensure!(count > 0, "churn batch must be positive");
        emit(&json!({"churn_start":started,"round":round,"replace":count}));
        shutdown_herds(herds.drain(..count).collect()).await?;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let indices: Vec<_> = (next_index..next_index + count).collect();
        next_index += count;
        for batch in indices.chunks(8) {
            let jobs = batch.iter().map(|index| async {
                tokio::time::timeout(
                    Duration::from_secs(20),
                    attach(&args, signer.clone(), &client, *index),
                )
                .await
                .context("churn attach timeout")?
            });
            for outcome in futures_util::future::join_all(jobs).await {
                let (herd, evidence) = outcome?;
                herds.push(herd);
                manifest["herds"].as_array_mut().unwrap().push(evidence);
            }
        }
        save(&args.manifest, &manifest)?;
        let attached = epoch();
        tokio::time::sleep(Duration::from_secs(args.churn_hold_seconds.max(2))).await;
        let live = snapshot(&args, &token, &client).await?["herds_live"].clone();
        ensure!(
            live.as_u64() == Some(herds.len() as u64),
            "churn lost healthy tunnels"
        );
        let row = json!({"phase":"churn","round":round,"start_epoch":started,"attach_end_epoch":attached,"end_epoch":epoch(),"replaced":count,"herds_live":live});
        emit(&row);
        results["phases"].as_array_mut().unwrap().push(row);
        save(&args.output, &results)?;
    }
    let started = epoch();
    tokio::time::sleep(Duration::from_secs(15)).await;
    let final_stats = snapshot(&args, &token, &client).await?;
    let live = final_stats["herds_live"].clone();
    save(
        &args.output.with_extension("final-live-stats.json"),
        &final_stats,
    )?;
    ensure!(
        live.as_u64() == Some(herds.len() as u64) && herds.iter().all(|h| !h.driver.is_finished()),
        "load ended with lost tunnels"
    );
    let row = json!({"phase":"post-load-idle","start_epoch":started,"end_epoch":epoch(),"herds_live":live});
    emit(&row);
    results["phases"].as_array_mut().unwrap().push(row);
    save(&args.output, &results)?;
    let started = epoch();
    let shutdown = shutdown_herds(herds).await;
    let row = json!({"phase":"shutdown","start_epoch":started,"end_epoch":epoch(),"outcome":if shutdown.is_ok() {"completed"} else {"failed"},"error":shutdown.as_ref().err().map(ToString::to_string)});
    emit(&row);
    results["phases"].as_array_mut().unwrap().push(row);
    save(&args.output, &results)?;
    shutdown?;
    manifest["end_epoch"] = json!(epoch());
    manifest["outcome"] = json!("completed");
    save(&args.manifest, &manifest)?;
    save(&args.output, &results)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(extra: &[&str]) -> Result<Args, clap::Error> {
        Args::try_parse_from(
            [
                "relay_stress",
                "--root",
                "/unused",
                "--manifest",
                "/unused/manifest",
                "--output",
                "/unused/output",
                "--relay",
                "https://127.0.0.1:8443",
            ]
            .into_iter()
            .chain(extra.iter().copied()),
        )
    }

    #[tokio::test]
    async fn h2_workers_multiplex_one_connection() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let accepted = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = {
            let accepted = accepted.clone();
            let active = active.clone();
            let peak = peak.clone();
            tokio::spawn(async move {
                loop {
                    let (socket, _) = listener.accept().await.unwrap();
                    accepted.fetch_add(1, Ordering::SeqCst);
                    let active = active.clone();
                    let peak = peak.clone();
                    tokio::spawn(async move {
                        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(
                                TokioIo::new(socket),
                                hyper::service::service_fn(move |_request| {
                                    let active = active.clone();
                                    let peak = peak.clone();
                                    async move {
                                        let count = active.fetch_add(1, Ordering::SeqCst) + 1;
                                        peak.fetch_max(count, Ordering::SeqCst);
                                        tokio::time::sleep(Duration::from_millis(100)).await;
                                        active.fetch_sub(1, Ordering::SeqCst);
                                        Ok::<_, Infallible>(Response::new(
                                            http_body_util::Full::new(Bytes::from_static(b"ok")),
                                        ))
                                    }
                                }),
                            )
                            .await
                            .ok();
                    });
                }
            })
        };
        assert_eq!(
            args(&[]).unwrap().client_http_version,
            ClientHttpVersion::H1
        );
        assert!(args(&["--client-http-version", "h3"]).is_err());
        let args = args(&["--client-http-version", "h2"]).unwrap();
        let client = forwarding_client(&args, None).unwrap();
        let responses = futures_util::future::join_all((0..8).map(|_| async {
            let response = client.get(&url).send().await.unwrap();
            assert_eq!(response.version(), reqwest::Version::HTTP_2);
            assert_eq!(response.bytes().await.unwrap().as_ref(), b"ok");
        }));
        tokio::time::timeout(Duration::from_secs(5), responses)
            .await
            .unwrap();
        server.abort();
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        assert!(peak.load(Ordering::SeqCst) > 1);
    }

    #[tokio::test]
    async fn shutdown_waits_for_driver_and_renewal_destruction() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Finished(Arc<AtomicUsize>);
        impl Drop for Finished {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let finished = Arc::new(AtomicUsize::new(0));
        let mut herds = Vec::new();
        for _ in 0..8 {
            let spawn = || {
                let guard = Finished(finished.clone());
                tokio::spawn(async move {
                    let _guard = guard;
                    std::future::pending::<()>().await;
                })
            };
            herds.push(Herd {
                id: "test".into(),
                driver: spawn(),
                renew: spawn(),
                attach_ms: 0.,
                quic_endpoint: None,
            });
        }
        shutdown_herds(herds).await.unwrap();
        assert_eq!(finished.load(Ordering::SeqCst), 16);
    }

    #[test]
    fn account_policy_round_trips_signed_credentials() {
        let root = tempfile::tempdir().unwrap();
        let signer = SigningKey::load(&root.path().join("sign.der")).unwrap();
        let jwks = json!({"keys": [signer.jwk]});
        for options in [
            vec![],
            vec![
                "--account-bandwidth-bytes-per-second",
                "1048576",
                "--account-bandwidth-version",
                "7",
            ],
        ] {
            let args = args(&options).unwrap();
            let policy = args.account_bandwidth();
            // Both initial admission and renewal use this same signing API/policy.
            for _ in 0..2 {
                let token = signer
                    .access_with_bandwidth(
                        &args.issuer,
                        "scratch-native-512",
                        "test-jkt",
                        policy.as_ref(),
                    )
                    .unwrap();
                let claims = crypto::verify_access(&token, &args.issuer, &jwks).unwrap();
                assert_eq!(claims.bandwidth, policy);
            }
            if let Some(policy) = policy {
                assert_eq!(policy.version, 7);
                assert_eq!(policy.bytes_per_second, 1048576);
                assert_eq!(policy.burst_bytes, 65536);
                assert_eq!(policy.mode, BandwidthMode::Limited);
            }
        }
    }

    #[test]
    fn account_options_reject_invalid_limits() {
        assert_eq!(args(&[]).unwrap().herds_per_account, 16);
        for n in ["1", "32"] {
            assert!(args(&["--herds-per-account", n]).is_ok());
        }
        for (flag, value) in [
            ("--herds-per-account", "0"),
            ("--herds-per-account", "33"),
            ("--account-bandwidth-bytes-per-second", "0"),
            ("--account-bandwidth-bytes-per-second", "1099511627777"),
            ("--account-bandwidth-version", "0"),
            ("--account-bandwidth-version", "9223372036854775808"),
        ] {
            assert!(args(&[flag, value]).is_err(), "accepted {flag}={value}");
        }
    }
}
