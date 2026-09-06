//! The public half of the aih tunnel.
//!
//! An aih server dials `GET /tunnel` and holds the WebSocket open; inside it we
//! run HTTP/2 with the roles inverted, so this process ends up holding an h2
//! *client* pointed back down at a machine that has no address of its own.
//! Clients present the tunnel secret in `X-Aih-Secret` and the request is
//! forwarded down the matching tunnel unchanged; browsers don't come this way
//! at all any more — they seal to `/v1/q/{id}`, which needs no credential
//! because decrypting is one.
//!
//! This process is deliberately dumb and forgetful: no disk, no database, and
//! nothing survives a restart except by clients reconnecting. It is also not
//! trusted — it stamps `X-Aih-Secret` on what it forwards, and the aih server
//! checks that itself, so owning this box is not enough to drive someone's
//! terminal.

mod gossip;
mod h3;
mod push;
mod qtunnel;
mod stats;

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gossip::{sha256_hex, Cluster, DigestRow, NodeDoc};
use serde::{Deserialize, Serialize};
use stats::{Class, Kind, Leg, Stats, NODE_KEY};

use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{header, HeaderMap, HeaderValue, Request, Response, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::sync::Semaphore;
use tracing::{info, warn};

/// Proof to the aih server that the request came through a proxy holding its
/// secret. Stripped from anything inbound so a client can't forge it.
const SECRET_HEADER: &str = "x-aih-secret";

/// The relay's contract version, stamped on every response the relay itself
/// answers and reported by `/v1/version`. Bumped only when the contract
/// breaks. Nothing here enforces it: a client that needs a newer relay says
/// so on its own end, so an old client is never locked out by us.
const RELAY_API: u32 = 1;

/// Carries [`RELAY_API`] to whoever already had to make a request. A herd
/// reads it off the `/tunnel` handshake, so noticing a relay it cannot speak
/// to costs it no extra round trip.
const API_HEADER: &str = "x-aih-relay-api";

/// Domain separation on the stats credential. The token is what a browser and
/// a password manager end up holding, and it must not be the mesh secret: a
/// leaked token reads byte counts, it can never join the mesh or read gossip.
const STATS_DOMAIN: &str = "aih-stats-v1";

/// The realm the browser shows on the prompt. Empty user, password is the
/// token — which is why the page needs no login form and no JavaScript to
/// authenticate: reloads, bookmarks and `curl -u :$TOKEN` all just work.
const STATS_REALM: &str = "aih-relay stats";

#[derive(Parser, Debug)]
#[command(name = "aih-relay", about = "Public relay for NAT'd aih servers")]
struct Args {
    /// Address to listen on. Terminate TLS in front of this (see dist).
    #[arg(long, default_value = DEFAULT_LISTEN)]
    listen: String,

    /// Refuse new tunnels past this many. Guards a shared/hosted instance.
    #[arg(long, default_value_t = 1024)]
    max_tunnels: usize,

    /// Requests in flight per tunnel before returning 429. One SSE stream
    /// holds a slot for as long as the dashboard is open, so keep it roomy.
    #[arg(long, default_value_t = 64)]
    max_inflight: usize,

    /// Public base URL of this node (e.g. https://p1.aiherd.dev). Setting it
    /// turns on the mesh; without it this is the old single-node relay.
    #[arg(long)]
    advertise: Option<String>,

    /// Public IP behind --advertise, gossiped alongside it: several hosts can
    /// share one IP, so clients get both and may dial the IP with SNI = host.
    /// A Cloud Run node has no stable IP — leave it empty there.
    #[arg(long, default_value = "")]
    advertise_ip: String,

    /// Base URL of an existing mesh member to join through. Repeatable.
    #[arg(long)]
    peer: Vec<String>,

    /// Shared mesh secret; peers lacking it can't join or read the gossip.
    #[arg(long)]
    cluster_key: Option<String>,

    /// Gates `/stats` and `/v1/stats`. Falls back to `--cluster-key`, so a
    /// mesh node needs nothing new; a standalone relay has no cluster key and
    /// needs this or the routes stay invisible. Prefer the environment: an
    /// argument is visible in `ps` to every user on the box.
    #[arg(long, env = "AIH_STATS_KEY")]
    stats_key: Option<String>,

    /// Where the counters and the address log live across a restart. Personal
    /// data, mode 0600, pruned to `--ip-retention-days` on every write.
    #[arg(long, default_value = "/var/lib/aih-relay/stats.json")]
    stats_file: String,

    /// How long an address row outlives its last request. The number that
    /// makes the retention answerable rather than "indefinitely".
    #[arg(long, default_value_t = 90)]
    ip_retention_days: u64,

    /// One CIDR or bare address per line, `#` for comments; re-read every 30 s
    /// so a block applied under a notice needs no restart. The file is the
    /// audit record, which is why there is no API to change it.
    #[arg(long, default_value = "/var/lib/aih-relay/blocked.txt")]
    blocklist: String,

    /// Serve TLS for these hostnames, taking certificates from Let's Encrypt
    /// over TLS-ALPN-01 on the listen port — so port 80 is never needed.
    /// Without it this speaks plain HTTP and TLS is someone else's job
    /// (see dist/Caddyfile).
    #[arg(long)]
    acme_domain: Vec<String>,

    /// Contact address for the Let's Encrypt account, e.g. mailto:me@example.
    #[arg(long)]
    acme_contact: Option<String>,

    /// Where the ACME account and certificates live. Let's Encrypt rate-limits
    /// duplicate certificates at 5/week, so this has to survive restarts.
    #[arg(long, default_value = "/var/lib/aih-relay/acme")]
    acme_cache: String,

    /// Use Let's Encrypt's staging directory: untrusted certificates, but no
    /// rate limits to burn while testing.
    #[arg(long)]
    acme_staging: bool,

    /// Be the push server (`docs/push-server.md`) instead of a relay: one
    /// route, `POST /v1/push`, and the provider credentials below. Its own
    /// host — on the relay's, the key custody this buys is gone.
    #[arg(long)]
    push_only: bool,

    /// Also answer `POST /v1/push` on this relay, rather than leaving it to a
    /// separate `--push-only` box. Opt-in because it puts the provider
    /// credentials on a mesh node, which is the thing splitting them off buys
    /// (`docs/push-server.md`); worth it for a single-box deployment, and it
    /// needs the same credentials `--push-only` does.
    #[arg(long)]
    push_also: bool,

    /// Shared by every relay node and the push box: the relay mints vouchers
    /// with it, the push box verifies them. Without it `/v1/push/voucher` 404s
    /// and nothing on this relay can push. Environment, never argv.
    #[arg(long, env = "AIH_PUSH_VOUCHER_KEY")]
    push_voucher_key: Option<String>,

    /// `--push-only`: the APNs auth key (`.p8`), and the three strings that go
    /// in every provider token beside it.
    #[arg(long)]
    apns_key: Option<String>,
    #[arg(long)]
    apns_key_id: Option<String>,
    #[arg(long)]
    apns_team_id: Option<String>,
    /// The app's bundle id, verbatim: `apns-topic`.
    #[arg(long)]
    apns_topic: Option<String>,

    /// `--push-only`: the Firebase service account JSON, which carries the
    /// project id as well as the key.
    #[arg(long)]
    fcm_service_account: Option<String>,

    /// Do not serve HTTP/3. On by default wherever TLS is terminated here,
    /// which means **UDP 443 has to be open in both firewalls** — see
    /// README.md, the insert-above-REJECT trap applies to UDP
    /// exactly as it does to TCP. Nothing breaks if it is closed: the listener
    /// simply never hears anything, and `Alt-Svc` is withheld until it does
    /// bind, so no client is sent somewhere it cannot reach.
    ///
    /// There is no QUIC without TLS, so this is moot without `--acme-domain`.
    #[arg(long)]
    disable_h3: bool,

    /// Stop accepting the tunnel over QUIC (`docs/quic-tunnel.md`), leaving
    /// client h3 alone. Separate from `--disable-h3` on purpose: a new wire
    /// path on a deployed relay wants a rollback lever that does not also turn
    /// off the transport two of the four clients have already upgraded to.
    /// With this set the ALPN is not offered at all, so a herd falls back to
    /// its WebSocket at handshake rather than after a timeout.
    #[arg(long)]
    disable_quic_tunnel: bool,
}

/// Loopback is right behind a reverse proxy and useless in front of ACME, so
/// turning on TLS also moves the default to the public HTTPS port.
const DEFAULT_LISTEN: &str = "127.0.0.1:8787";

/// Listening on loopback means something is in front of us, which is the only
/// circumstance in which `x-forwarded-for` is worth anything. An unparseable
/// address is not loopback: the header stays untrusted rather than the process
/// guessing.
fn is_loopback_listen(listen: &str) -> bool {
    listen
        .rsplit_once(':')
        .and_then(|(host, _)| {
            host.trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .ok()
        })
        .is_some_and(|ip| ip.is_loopback())
}

fn listen_addr(listen: &str, acme: bool) -> String {
    if acme && listen == DEFAULT_LISTEN {
        "0.0.0.0:443".to_string()
    } else {
        listen.to_string()
    }
}

/// Everything mesh: the gossiped state plus how to reach the other nodes.
struct Mesh {
    cluster: Mutex<Cluster>,
    seeds: Vec<String>,
    key: Option<String>,
    agent: ureq::Agent,
}

/// One symmetric message both directions: apply my `delta`, and if I sent a
/// `digest`, answer with what I'm missing. The ack leg sends digest: None so
/// the reply isn't a full state dump.
#[derive(Serialize, Deserialize, Default)]
struct GossipMsg {
    digest: Option<Vec<DigestRow>>,
    #[serde(default)]
    delta: Vec<NodeDoc>,
}

const CLUSTER_HEADER: &str = "x-aih-cluster";

/// Says this relay will accept the tunnel over QUIC. A header rather than a
/// probe, so a herd's first dial is never a wasted second on a relay too old to
/// answer it — and never a wasted second on a new one either.
const QUIC_HEADER: &str = "x-aih-relay-quic";

/// Encapsulated requests are small (a request line, headers, a body, ~100B of
/// sealing overhead); anything bigger is someone filling buffers for sport.
const MAX_ENCAPSULATED: usize = 4 * 1024 * 1024;

/// A mailbox is one short sentence sealed per paired device: ~54 bytes each on
/// top of a 96-byte signature, so eight devices is under a kilobyte. The cap is
/// what stops a herd from using its own box as storage — and gossip carries it,
/// hex-encoded, to every node.
const MAX_BOX: usize = 2048;

/// Claim or release one id. `None` when a release named an id this tunnel
/// does not hold — the caller must not learn the difference. Otherwise `true`
/// for a claim and `false` for a release, which is what gets gossiped.
fn apply_claim(
    ids: &mut HashMap<String, String>,
    id: &str,
    secret: &str,
    release: bool,
) -> Option<bool> {
    if release {
        // Both halves have to agree: the proof says the caller holds the id's
        // key, the map says whose tunnel it points at right now.
        if ids.get(id).is_some_and(|s| s == secret) {
            ids.remove(id);
            return Some(false);
        }
        return None;
    }
    ids.insert(id.to_string(), secret.to_string());
    Some(true)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).into()
}

fn reg_key(secret: &str) -> String {
    // The mesh routes by hash so raw secrets never leave the node that has
    // the tunnel.
    format!("reg/{}", sha256_hex(secret.as_bytes()))
}

/// How the relay reaches one herd. Two transports, one shape: h2 multiplexed
/// down a WebSocket, or a QUIC stream per request (`docs/quic-tunnel.md`).
/// Everything above this — routing, the in-flight cap, the byte counters,
/// `HoldingBody` — cannot tell them apart, which is the whole point of the
/// enum being here rather than a second forwarding path.
#[derive(Clone)]
enum Sender {
    H2(SendRequest<Body>),
    /// The connection *is* the handle: nothing to keep ready, because every
    /// request opens a stream of its own. Its counters come along because
    /// `Tunnel.bytes` is fed per stream rather than by one long-lived shim.
    Quic(quinn::Connection, Arc<wsio::Bytes>),
}

impl Sender {
    /// Fail a tunnel that is already gone, so a request is a 502 now rather
    /// than a twenty-second wait for a stream nobody will answer.
    async fn ready(&mut self) -> Result<(), String> {
        match self {
            Sender::H2(s) => s.ready().await.map_err(|e| e.to_string()),
            Sender::Quic(c, _) => match c.close_reason() {
                None => Ok(()),
                Some(e) => Err(e.to_string()),
            },
        }
    }

    /// One request. Over h2 a stream on the shared connection; over QUIC a
    /// stream of its own carrying **HTTP/1.1** — QUIC already multiplexed, so
    /// there is nothing for h2 to add and no h3 crate to pull in.
    async fn send_request(
        &mut self,
        req: Request<Body>,
    ) -> Result<Response<hyper::body::Incoming>, String> {
        match self {
            Sender::H2(s) => s.send_request(req).await.map_err(|e| e.to_string()),
            Sender::Quic(conn, bytes) => {
                let (w, r) = conn.open_bi().await.map_err(|e| e.to_string())?;
                let io = TokioIo::new(wsio::Counted::new(tokio::io::join(r, w), bytes.clone()));
                let (mut send, driver) = hyper::client::conn::http1::handshake(io)
                    .await
                    .map_err(|e| e.to_string())?;
                // Outlives this call on purpose: the driver owns the stream for
                // as long as the body flows, and an SSE body that nobody polls
                // the connection for stops at its first frame.
                tokio::spawn(async move {
                    if let Err(e) = driver.await {
                        warn!(%e, "quic tunnel stream ended");
                    }
                });
                let mut req = req;
                ensure_host(&mut req);
                send.send_request(req).await.map_err(|e| e.to_string())
            }
        }
    }
}

/// ⚠️ **HTTP/1.1 requires `Host`, and hyper's low-level http1 client adds
/// none** — only `hyper-util`'s `Client` does that, and the QUIC tunnel uses
/// the former. Without this the herd's own hyper answers 400 to every
/// forwarded request and the transport looks broken rather than misframed.
///
/// A forwarded request usually arrives carrying the client's own `Host`, which
/// is left alone; both call sites rewrite the authority to `aih`, so that is
/// what a request without one gets.
fn ensure_host(req: &mut Request<Body>) {
    if req.headers().contains_key(header::HOST) {
        return;
    }
    if let Some(h) = req
        .uri()
        .authority()
        .and_then(|a| HeaderValue::from_str(a.as_str()).ok())
    {
        req.headers_mut().insert(header::HOST, h);
    }
}

#[derive(Clone)]
struct Tunnel {
    send: Sender,
    inflight: Arc<Semaphore>,
    /// Distinguishes reconnects, so a dying connection only evicts itself.
    generation: u64,
    /// Wire bytes on this tunnel; sampled into `stats` once a minute.
    bytes: Arc<wsio::Bytes>,
    /// `"ws"` or `"quic"`, for the log line and the herd row on `/stats`.
    transport: &'static str,
}

#[derive(Clone)]
struct AppState {
    tunnels: Arc<Mutex<HashMap<String, Tunnel>>>,
    generations: Arc<AtomicU64>,
    max_tunnels: usize,
    max_inflight: usize,
    mesh: Option<Arc<Mesh>>,
    /// OHTTP id → tunnel secret, for routing `/v1/q/{id}` (§11.4). Filled
    /// from the `x-aih-ohttp-id` header the aih server sends on dial.
    ohttp_ids: Arc<Mutex<HashMap<String, String>>>,
    /// Signed rendezvous records (§11.2), verified at PUT. Memory-only, like
    /// everything else here; the server republishes every 10 minutes.
    records: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    /// Sealed mailboxes (docs/mailbox.md): why a herd that is not here went
    /// away. Same storage and same verification as a record, but nobody
    /// republishes one — the herd that left it is asleep.
    boxes: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    /// Bytes moved, per herd and per class. Metadata the relay already sees.
    stats: Arc<Stats>,
    /// What this node calls itself when a claim is addressed to it (§11.10).
    /// Empty on a relay with no `--advertise`, where there is nowhere else a
    /// proof could be replayed to anyway.
    audience: Arc<String>,
    /// Attach proofs already spent, and when they expire. The expiry inside a
    /// proof bounds replay but does not stop it: without this, a release
    /// captured off the wire can be replayed against a claim the herd has
    /// since remade, and the id goes dark until someone notices.
    spent_proofs: Arc<Mutex<HashMap<[u8; 32], u64>>>,
    /// `sha256(STATS_DOMAIN || key)`, or `None` when no stats key is
    /// configured — in which case both stats routes 404 rather than 401, so a
    /// relay that was never meant to publish them does not admit they exist.
    stats_token: Arc<Option<String>>,
    /// Addresses refused outright, from the blocklist file. Node-wide: a
    /// regulatory block is not a per-herd abuse tool.
    blocked: Arc<Mutex<Vec<(std::net::IpAddr, u8)>>>,
    /// Whether `x-forwarded-for` may be believed. True only when we listen on
    /// loopback, which is exactly when something is in front of us — trusting
    /// it unconditionally would let any client pick its own address and walk
    /// through the blocklist.
    trust_forwarded: bool,
    /// Whether to advertise h3. Set by the h3 task *after* its socket binds and
    /// cleared when it stops, rather than from the flag — now that h3 is the
    /// default, a bind that fails (port taken, no permission) would otherwise
    /// advertise a dead port on every deployment, and `Alt-Svc` pointing at one
    /// costs every client a wasted dial before it falls back.
    h3: Arc<AtomicBool>,
    /// Whether the QUIC tunnel is on offer, so the handshake can tell a herd
    /// (`docs/quic-tunnel.md`). Gated on the socket for the same reason
    /// `Alt-Svc` is: a herd told yes by a relay whose bind failed spends a dial
    /// finding out. Cleared when the listener stops, so `--disable-quic-tunnel`
    /// takes effect on every herd's next reconnect rather than only on new ones.
    quic: Arc<AtomicBool>,
    /// Mints push vouchers (`docs/push-server.md`). `None` on a relay with no
    /// key, where the route 404s rather than admitting it exists.
    push_key: Arc<Option<ring::hmac::Key>>,
    /// The voucher each tunnel currently holds, by `sha256(secret)`, so asking
    /// twice inside the window returns the one already issued rather than
    /// minting a fresh ten minutes on every question.
    vouchers: Vouchers,
}

/// The push voucher a tunnel currently holds and when it expires, by
/// `sha256(secret)`.
type Vouchers = Arc<Mutex<HashMap<[u8; 32], (String, u64)>>>;

/// The peer address, as well as it can be known. Behind a reverse proxy the
/// socket is always loopback and the client is in `x-forwarded-for`; in front
/// of ACME the socket is the client and the header is whatever it felt like
/// sending.
fn peer_ip(req: &Request<Body>, trust_forwarded: bool) -> Option<std::net::IpAddr> {
    if trust_forwarded {
        if let Some(fwd) = req
            .headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
        {
            if let Some(first) = fwd.split(',').next() {
                if let Ok(ip) = first.trim().parse() {
                    return Some(ip);
                }
            }
        }
    }
    req.extensions()
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip())
}

/// One CIDR, or a bare address meaning a single host. Deliberately tiny: the
/// alternative is a dependency for twelve lines of masking.
fn parse_cidr(line: &str) -> Option<(std::net::IpAddr, u8)> {
    let line = line.split('#').next()?.trim();
    if line.is_empty() {
        return None;
    }
    match line.split_once('/') {
        Some((addr, bits)) => {
            let ip: std::net::IpAddr = addr.trim().parse().ok()?;
            let bits: u8 = bits.trim().parse().ok()?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            (bits <= max).then_some((ip, bits))
        }
        None => {
            let ip: std::net::IpAddr = line.parse().ok()?;
            Some((ip, if ip.is_ipv4() { 32 } else { 128 }))
        }
    }
}

/// Whether a dialling herd has to be turned away. The reconnect exemption is
/// the load-bearing half: a full relay that refuses `contains_key` herds
/// refuses exactly the population dialling it during a restart, which is when
/// every one of them dials at once.
fn at_capacity(live: usize, max: usize, is_reconnect: bool) -> bool {
    live >= max && !is_reconnect
}

fn in_net(ip: std::net::IpAddr, (net, bits): (std::net::IpAddr, u8)) -> bool {
    let (a, b) = match (ip, net) {
        (std::net::IpAddr::V4(a), std::net::IpAddr::V4(b)) => {
            (a.octets().to_vec(), b.octets().to_vec())
        }
        (std::net::IpAddr::V6(a), std::net::IpAddr::V6(b)) => {
            (a.octets().to_vec(), b.octets().to_vec())
        }
        _ => return false,
    };
    let bits = bits as usize;
    let whole = bits / 8;
    if a[..whole] != b[..whole] {
        return false;
    }
    let rest = bits % 8;
    rest == 0 || (a[whole] ^ b[whole]) >> (8 - rest) == 0
}

/// One row per herd, always keyed by the tunnel's hashed secret so every path
/// agrees. Records can arrive before their tunnel registers its id (the first
/// publish races the dial), and keying those by the id instead would invent a
/// second identity for one herd — so unattributable bytes are node overhead.
fn herd_key(state: &AppState, id: &str) -> String {
    state
        .ohttp_ids
        .lock()
        .unwrap()
        .get(id)
        .map(|s| sha256_hex(s.as_bytes()))
        .unwrap_or_else(|| NODE_KEY.to_string())
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "aih_relay=info".into()),
        )
        .init();

    let args = Args::parse();
    if args.push_only {
        push::serve_push_only(args).await;
    }
    let mesh = args.advertise.as_ref().map(|url| {
        Arc::new(Mesh {
            cluster: Mutex::new(Cluster::new(url, &args.advertise_ip)),
            seeds: args.peer.clone(),
            key: args.cluster_key.clone(),
            agent: ureq::AgentBuilder::new()
                .timeout(Duration::from_secs(3))
                .build(),
        })
    });
    let state = AppState {
        tunnels: Arc::new(Mutex::new(HashMap::new())),
        generations: Arc::new(AtomicU64::new(0)),
        max_tunnels: args.max_tunnels,
        max_inflight: args.max_inflight,
        mesh: mesh.clone(),
        ohttp_ids: Arc::new(Mutex::new(HashMap::new())),
        records: Arc::new(Mutex::new(HashMap::new())),
        boxes: Arc::new(Mutex::new(HashMap::new())),
        stats: Arc::new(Stats::load(
            std::path::Path::new(&args.stats_file),
            args.ip_retention_days,
        )),
        audience: Arc::new(args.advertise.clone().unwrap_or_default()),
        spent_proofs: Arc::new(Mutex::new(HashMap::new())),
        stats_token: Arc::new(
            args.stats_key
                .as_deref()
                .or(args.cluster_key.as_deref())
                .map(stats_token),
        ),
        blocked: Arc::new(Mutex::new(load_blocklist(&args.blocklist))),
        trust_forwarded: is_loopback_listen(&args.listen),
        h3: Arc::new(AtomicBool::new(false)),
        quic: Arc::new(AtomicBool::new(false)),
        push_key: Arc::new(args.push_voucher_key.as_deref().map(push::hmac_key)),
        vouchers: Arc::new(Mutex::new(HashMap::new())),
    };
    if state.stats_token.is_some() {
        info!("stats on /stats and /v1/stats");
    }
    tokio::spawn(sample_tunnels(state.clone(), args.stats_file.clone()));
    tokio::spawn(watch_blocklist(
        args.blocklist.clone(),
        state.blocked.clone(),
    ));
    // A deploy restart would otherwise lose up to five minutes of the address
    // log, which is the half of this that has to be complete.
    {
        let stats = state.stats.clone();
        let path = args.stats_file.clone();
        tokio::spawn(async move {
            let mut term =
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                    Ok(s) => s,
                    Err(e) => return warn!(%e, "no SIGTERM handler; snapshot only every 5 min"),
                };
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            stats.save(std::path::Path::new(&path));
            std::process::exit(0);
        });
    }

    if let Some(mesh) = mesh {
        // ureq is blocking, so gossip lives on its own thread; one round per
        // second against 2 peers is far below anything worth async plumbing.
        std::thread::spawn(move || gossip_loop(mesh));
    }

    let listen = listen_addr(&args.listen, !args.acme_domain.is_empty());
    let state_h3 = state.h3.clone();
    let state_quic = state.quic.clone();
    // Cloned before `app` consumes it: the QUIC tunnel is served off the state
    // rather than off the `Router`, since a herd's connection reaches no route.
    let tunnel = (!args.disable_quic_tunnel).then(|| state.clone());
    // Before the layers, not merged onto the finished router: `guard_and_count`
    // wraps what `app` builds, and a push route added outside it would skip the
    // blocklist and the address log.
    let router = app(
        state,
        args.push_also.then(|| push::route(push::state(&args))),
    );
    if args.acme_domain.is_empty() {
        let listener = tokio::net::TcpListener::bind(&listen)
            .await
            .unwrap_or_else(|e| panic!("cannot listen on {listen}: {e}"));
        info!(%listen, "aih-relay up");
        // ConnectInfo is how the blocklist and the address log learn who is
        // calling; without it every request is anonymous and nothing is
        // refused.
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    } else {
        serve_tls(&args, &listen, router, tunnel, state_h3, state_quic).await;
    }
}

/// Terminate TLS ourselves, with certificates Let's Encrypt issues over
/// TLS-ALPN-01 on this same port. One binary, one open port, no reverse proxy.
async fn serve_tls(
    args: &Args,
    listen: &str,
    router: Router,
    tunnel: Option<AppState>,
    up: Arc<AtomicBool>,
    quic_up: Arc<AtomicBool>,
) {
    use futures_util::StreamExt;
    use rustls_acme::caches::DirCache;
    use rustls_acme::AcmeConfig;

    let mut state = AcmeConfig::new(args.acme_domain.clone())
        .contact(args.acme_contact.iter().cloned())
        .cache(DirCache::new(args.acme_cache.clone()))
        .directory_lets_encrypt(!args.acme_staging)
        .state();

    // default_rustls_config() hands back a finished Arc, so build our own to
    // get ALPN: the tunnel is a WebSocket, which needs the http/1.1 upgrade.
    let resolver = state.resolver();
    let mut tls = rustls_acme::rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver.clone());
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = state.axum_acceptor(Arc::new(tls));

    tokio::spawn(async move {
        loop {
            match state.next().await {
                Some(Ok(ok)) => info!("acme: {ok:?}"),
                Some(Err(e)) => warn!("acme: {e}"),
                None => return,
            }
        }
    });

    let addr: std::net::SocketAddr = listen
        .parse()
        .unwrap_or_else(|e| panic!("--listen {listen} is not an address: {e}"));
    // Same address, same certificate, UDP instead of TCP. Spawned rather than
    // awaited: h3 dying must not take the TCP listener with it, since that is
    // the path every client can actually reach.
    if !args.disable_h3 {
        let router = router.clone();
        let up = up.clone();
        // `None` and the ALPN is not offered, so a herd is refused at handshake
        // rather than left to time out.
        let tunnel = tunnel.clone();
        tokio::spawn(async move {
            match h3::serve(addr, resolver, router, tunnel, up, quic_up).await {
                Ok(()) => warn!("h3 listener stopped"),
                Err(e) => warn!(%e, "h3 listener failed; TCP is unaffected"),
            }
        });
    }
    info!(%listen, domains = ?args.acme_domain, staging = args.acme_staging, "aih-relay up, serving TLS");
    axum_server::bind(addr)
        .acceptor(acceptor)
        .serve(router.into_make_service_with_connect_info::<std::net::SocketAddr>())
        .await
        .unwrap();
}

/// The one origin a browser may reach a relay from: the SPA's own static host
/// (docs/remote-protocol.md §11.8). Not `*` — a random page should not be able
/// to probe the mesh from a visitor's browser, and the SPA is the only browser
/// code that exists, because a relay serves none.
const SPA_ORIGIN: &str = "https://web.aiherd.dev";

/// CORS for the three routes the SPA uses, and nothing else. Sealed requests
/// carry no cookie — decryptability is the authentication — so credentials are
/// deliberately not allowed either.
async fn cors(req: Request<Body>, next: axum::middleware::Next) -> Response<Body> {
    let allowed = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        == Some(SPA_ORIGIN);
    let preflight = req.method() == axum::http::Method::OPTIONS;
    let mut resp = if preflight {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };
    // Vary regardless: a cached same-origin answer must not be replayed to a
    // cross-origin caller, or the other way round.
    let h = resp.headers_mut();
    h.insert(header::VARY, HeaderValue::from_static("origin"));
    if allowed {
        h.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static(SPA_ORIGIN),
        );
        if preflight {
            h.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("GET, POST, PUT"),
            );
            h.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static("content-type"),
            );
            h.insert(
                header::ACCESS_CONTROL_MAX_AGE,
                HeaderValue::from_static("86400"),
            );
        }
    }
    resp
}

/// The relay's routes. `push` is the push box's one route on a node that is
/// also serving it (`--push-also`), and `None` everywhere else.
fn app(state: AppState, push: Option<Router>) -> Router {
    // The browser half of the API: fetch the record, post a sealed request,
    // learn the membership. Every other route is for a herd or an operator and
    // stays same-origin only.
    let spa = Router::new()
        .route("/v1/version", get(version))
        .route("/v1/proxies", get(proxies))
        .route("/v1/reg/{id}", axum::routing::put(reg_put).get(reg_get))
        .route("/v1/box/{id}", axum::routing::put(box_put).get(box_get))
        .route(
            "/v1/q/{id}",
            axum::routing::post(ohttp_relay)
                .layer(axum::extract::DefaultBodyLimit::max(MAX_ENCAPSULATED)),
        )
        .layer(axum::middleware::from_fn(cors));
    let relay = Router::new()
        .route("/tunnel", get(tunnel_connect))
        .route(
            "/v1/attach/{id}",
            axum::routing::put(attach_claim).delete(attach_claim),
        )
        .route("/v1/push/voucher", get(push::voucher))
        .route("/v1/gossip", axum::routing::post(gossip_exchange))
        .route("/v1/stats", get(stats_endpoint))
        .route("/stats", get(stats_page))
        .merge(spa)
        // After every relay route and before the fallback on purpose: axum
        // wraps only what is already there, so the version rides the relay's
        // own answers and stays off the herd's, which `forward` returns
        // unchanged.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            stamp_api,
        ))
        .fallback(forward)
        .with_state(state.clone());
    // The push box's route, when this node is also serving it: merged here so
    // `guard_and_count` below still wraps it — a push must not be a way around
    // the blocklist or the address log — and outside `stamp_api`, which is for
    // the answers a client version-checks.
    match push {
        Some(push) => relay.merge(push),
        None => relay,
    }
    // Outside the fallback on purpose, unlike `stamp_api`: a blocked
    // address must not reach a herd either, and an address that did reach
    // one is exactly what the log is for.
    .layer(axum::middleware::from_fn_with_state(state, guard_and_count))
}

/// Refuse a blocked address, and record what every other one asked for. One
/// place, so no route can be added that forgets either half — and the kind is
/// read here, before routing, so a refused request still counts under the kind
/// it attempted.
async fn guard_and_count(
    State(state): State<AppState>,
    req: Request<Body>,
    next: axum::middleware::Next,
) -> Response<Body> {
    let Some(ip) = peer_ip(&req, state.trust_forwarded) else {
        return next.run(req).await;
    };
    if state
        .blocked
        .lock()
        .unwrap()
        .iter()
        .any(|net| in_net(ip, *net))
    {
        return status(StatusCode::FORBIDDEN);
    }
    // Which herd, when the relay can tell without decrypting anything: the
    // forwarded path carries the tunnel secret, and a sealed one carries an id
    // the relay already maps.
    let herd = req
        .headers()
        .get(SECRET_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(|s| sha256_hex(s.as_bytes()))
        .or_else(|| {
            let id = req.uri().path().strip_prefix("/v1/q/")?;
            let secret = state.ohttp_ids.lock().unwrap().get(id).cloned()?;
            Some(sha256_hex(secret.as_bytes()))
        });
    let inb = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let kind = Kind::of(req.method().as_str(), req.uri().path());
    // Only `h3::dispatch` ever sets this; hyper reports HTTP_2 or HTTP_11 on the
    // TCP listener. So it is exactly "did QUIC carry this".
    let over_h3 = req.version() == axum::http::Version::HTTP_3;
    let mut req = req;
    req.extensions_mut().insert(ClientIp(ip));
    // Recorded after the route runs, because the outcome and the duration are
    // half the record. This is time to the response *head* — a forwarded body
    // streams on afterwards, and that whole-request measurement is the client
    // leg on `HoldingBody`, kept apart on purpose.
    let started = std::time::Instant::now();
    let resp = next.run(req).await;
    state.stats.see_ip(
        ip,
        kind,
        herd.as_deref(),
        inb,
        resp.status().as_u16(),
        started.elapsed().as_micros() as u64,
        over_h3,
    );
    resp
}

/// The address, once resolved, for the handlers that need to attribute
/// response bytes to it.
#[derive(Clone, Copy)]
struct ClientIp(std::net::IpAddr);

/// Adds [`API_HEADER`] to a relay-owned response, the 101 upgrade included,
/// [`h3::ALT_SVC`] when h3 is listening, and [`QUIC_HEADER`] when the herd's own
/// QUIC transport is on offer.
///
/// Same layer and the same reasoning as the version header: it rides answers the
/// relay owns and stays off a herd's, which `forward` returns unchanged. A herd's
/// own response is its to describe.
async fn stamp_api(
    State(state): State<AppState>,
    req: Request<Body>,
    next: axum::middleware::Next,
) -> Response<Body> {
    let mut resp = next.run(req).await;
    resp.headers_mut()
        .insert(API_HEADER, HeaderValue::from(RELAY_API));
    if state.h3.load(Ordering::Relaxed) {
        resp.headers_mut()
            .insert(header::ALT_SVC, HeaderValue::from_static(h3::ALT_SVC));
    }
    // On every relay-owned answer rather than only the 101: a herd that has
    // never dialled the tunnel still learns it from `/v1/version`.
    if state.quic.load(Ordering::Relaxed) {
        resp.headers_mut()
            .insert(QUIC_HEADER, HeaderValue::from_static("1"));
    }
    resp
}

/// `GET /v1/version` — what this relay is, for anyone who asks. The `api`
/// number is the one clients compare; `version` is for a human reading a
/// deploy. Clients on a hot path read the header instead and save the request.
async fn version() -> Response<Body> {
    axum::Json(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "api": RELAY_API,
    }))
    .into_response()
    .map(Body::new)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Record seq, without trusting the layout further than its length.
fn record_seq(blob: &[u8]) -> u64 {
    blob.get(96..104)
        .and_then(|b| b.try_into().ok())
        .map(u64::from_be_bytes)
        .unwrap_or(0)
}

/// `PUT /v1/reg/{id}` — anyone may publish; the signature is the authority
/// (§11.2), so all this checks is validity and freshness.
async fn reg_put(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response<Body> {
    if body.len() > 1024 {
        return status(StatusCode::PAYLOAD_TOO_LARGE);
    }
    if aih_ohttp::verify_record(&id, &body, unix_now()).is_err() {
        return status(StatusCode::FORBIDDEN);
    }
    let mut records = state.records.lock().unwrap();
    if let Some(old) = records.get(&id) {
        if record_seq(old) >= record_seq(&body) {
            return status(StatusCode::CONFLICT);
        }
    }
    state
        .stats
        .add(&herd_key(&state, &id), Class::Control, body.len() as u64, 0);
    records.insert(id.clone(), body.to_vec());
    drop(records);
    if let Some(mesh) = &state.mesh {
        let mut c = mesh.cluster.lock().unwrap();
        c.set(&format!("rec/{id}"), Some(hexs(&body)));
    }
    status(StatusCode::NO_CONTENT)
}

fn hexs(b: &[u8]) -> String {
    aih_ohttp::hex(b)
}

/// `GET /v1/reg/{id}` — local copy first, then anything gossip brought in.
/// The client re-verifies the signature, so staleness is the only risk and
/// seq bounds that.
async fn reg_get(State(state): State<AppState>, Path(id): Path<String>) -> Response<Body> {
    let fresh = |b: &Vec<u8>| aih_ohttp::verify_record(&id, b, unix_now()).is_ok();
    match freshest(&state, &state.records, "rec", &id, fresh) {
        Some(blob) => served(&state, &id, blob),
        None => status(StatusCode::NOT_FOUND),
    }
}

/// The freshest copy of a signed blob this node can find: its own, then
/// anything a peer gossiped, re-verified either way — the local copy may have
/// expired since its PUT, and a gossiped one is only as honest as the peer that
/// relayed it. Shared by the record and the mailbox, which have the same shape
/// (pk ‖ sig ‖ seq, at the same offsets) and the same trust story.
fn freshest(
    state: &AppState,
    local: &Mutex<HashMap<String, Vec<u8>>>,
    prefix: &str,
    id: &str,
    fresh: impl Fn(&Vec<u8>) -> bool,
) -> Option<Vec<u8>> {
    if let Some(blob) = local.lock().unwrap().get(id).cloned() {
        if fresh(&blob) {
            return Some(blob);
        }
    }
    let mesh = state.mesh.as_ref()?;
    let c = mesh.cluster.lock().unwrap();
    let key = format!("{prefix}/{id}");
    c.alive()
        .iter()
        .filter_map(|d| d.kv.get(&key).and_then(|e| e.value.as_deref()))
        .filter_map(aih_ohttp::unhex)
        .filter(&fresh)
        .max_by_key(|b| record_seq(b))
}

fn served(state: &AppState, id: &str, blob: Vec<u8>) -> Response<Body> {
    state
        .stats
        .add(&herd_key(state, id), Class::Control, 0, blob.len() as u64);
    record_response(blob)
}

/// `PUT /v1/box/{id}` — the mailbox (docs/mailbox.md). Verified exactly as a
/// record is: the id pins the signing key, so only the herd can write its own
/// box, and seq orders publishes. The relay cannot open an entry and does not
/// know how many devices one covers beyond counting them.
async fn box_put(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response<Body> {
    if body.len() > MAX_BOX {
        return status(StatusCode::PAYLOAD_TOO_LARGE);
    }
    if aih_ohttp::verify_box(&id, &body, unix_now()).is_err() {
        return status(StatusCode::FORBIDDEN);
    }
    let mut boxes = state.boxes.lock().unwrap();
    if let Some(old) = boxes.get(&id) {
        if record_seq(old) >= record_seq(&body) {
            return status(StatusCode::CONFLICT);
        }
    }
    state
        .stats
        .add(&herd_key(&state, &id), Class::Control, body.len() as u64, 0);
    boxes.insert(id.clone(), body.to_vec());
    drop(boxes);
    if let Some(mesh) = &state.mesh {
        let mut c = mesh.cluster.lock().unwrap();
        c.set(&format!("box/{id}"), Some(hexs(&body)));
    }
    status(StatusCode::NO_CONTENT)
}

/// `GET /v1/box/{id}` — read on the dial-failure path and nowhere else, so a
/// 404 here is the ordinary answer for a herd that is simply up.
async fn box_get(State(state): State<AppState>, Path(id): Path<String>) -> Response<Body> {
    let fresh = |b: &Vec<u8>| aih_ohttp::verify_box(&id, b, unix_now()).is_ok();
    match freshest(&state, &state.boxes, "box", &id, fresh) {
        Some(blob) => served(&state, &id, blob),
        None => status(StatusCode::NOT_FOUND),
    }
}

fn record_response(blob: Vec<u8>) -> Response<Body> {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(Body::from(blob))
        .unwrap()
}

/// `POST /v1/q/{id}` — the blind relay leg (§11.4): no cookie, no secret
/// stamp; the blob authenticates itself to the aih server or it doesn't.
async fn ohttp_relay(
    State(state): State<AppState>,
    Path(id): Path<String>,
    ip: Option<axum::Extension<ClientIp>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response<Body> {
    let started = std::time::Instant::now();
    let ip = ip.map(|e| e.0 .0);
    let secret = state.ohttp_ids.lock().unwrap().get(&id).cloned();
    let Some(secret) = secret else {
        if let Some(mesh) = &state.mesh {
            let owner = {
                let c = mesh.cluster.lock().unwrap();
                c.owner_of(&format!("att/{id}"))
                    .filter(|d| d.node_id != c.self_id)
                    .map(|d| d.url.clone())
            };
            if let Some(owner) = owner {
                return redirect(&owner, &format!("/v1/q/{id}"));
            }
        }
        return status(StatusCode::NOT_FOUND);
    };
    let Some(tunnel) = state.tunnels.lock().unwrap().get(&secret).cloned() else {
        return status(StatusCode::BAD_GATEWAY);
    };
    let Ok(_slot) = tunnel.inflight.clone().try_acquire_owned() else {
        return status(StatusCode::TOO_MANY_REQUESTS);
    };
    let mut down = Request::builder().method("POST").uri("http://aih/ohttp");
    if let Some(ct) = headers.get(header::CONTENT_TYPE) {
        down = down.header(header::CONTENT_TYPE, ct);
    }
    let req_len = body.len() as u64;
    let down = down.body(Body::from(body)).unwrap();
    let mut send = tunnel.send;
    if send.ready().await.is_err() {
        return status(StatusCode::BAD_GATEWAY);
    }
    let key = sha256_hex(secret.as_bytes());
    // Until keepalive notices, a dead tunnel still accepts a request and never
    // answers it; unbounded, that is a phone stuck on "connecting…" forever.
    let herd_start = std::time::Instant::now();
    let sent = tokio::time::timeout(Duration::from_secs(20), send.send_request(down)).await;
    let Ok(sent) = sent else {
        warn!("ohttp relay timed out on the tunnel");
        state.stats.add_latency(
            &key,
            Leg::Server,
            herd_start.elapsed().as_micros() as u64,
            wsio::sketch::Outcome::Timeout,
        );
        return status(StatusCode::GATEWAY_TIMEOUT);
    };
    match sent {
        Ok(resp) => {
            // Streams and unary answers are distinguishable from the response
            // content-type alone — the relay never opens the envelope.
            let class = if resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.starts_with("message/ohttp-chunked-res"))
            {
                Class::OhttpStream
            } else {
                Class::OhttpUnary
            };
            state.stats.add(&key, class, req_len, 0);
            let head_status = resp.status().as_u16();
            let herd_us = herd_start.elapsed().as_micros() as u64;
            state.stats.add_latency(
                &key,
                Leg::Server,
                herd_us,
                wsio::sketch::classify(head_status, herd_us),
            );
            let stats = state.stats.clone();
            resp.map(|b| {
                Body::new(HoldingBody {
                    body: b,
                    _slot,
                    stats,
                    key,
                    class,
                    started,
                    head_status,
                    ip,
                    out: 0,
                })
            })
        }
        Err(e) => {
            warn!(%e, "ohttp relay failed");
            let us = herd_start.elapsed().as_micros() as u64;
            state
                .stats
                .add_latency(&key, Leg::Server, us, wsio::sketch::Outcome::Failed);
            status(StatusCode::BAD_GATEWAY)
        }
    }
}

/// Fold each live tunnel's wire counters into the per-herd stats. Sampling
/// rather than counting at close, because a tunnel can stay up for days and
/// the hourly buckets are the point.
async fn sample_tunnels(state: AppState, snap_path: String) {
    let mut last: HashMap<String, (u64, u64)> = HashMap::new();
    let mut tick = 0u64;
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        tick += 1;
        let live: Vec<(String, u64, u64)> = {
            let tunnels = state.tunnels.lock().unwrap();
            tunnels
                .iter()
                .map(|(secret, t)| {
                    let (rx, tx) = t.bytes.snapshot();
                    (sha256_hex(secret.as_bytes()), rx, tx)
                })
                .collect()
        };
        for (key, rx, tx) in live {
            let (prx, ptx) = last.get(&key).copied().unwrap_or((0, 0));
            // A reconnect hands us fresh counters; going backwards means the
            // whole reading is new, not a negative delta.
            let (drx, dtx) = if rx < prx || tx < ptx {
                (rx, tx)
            } else {
                (rx - prx, tx - ptx)
            };
            // Uptime from the same walk: a tunnel present in this sample was
            // up for the minute, which is finer than any question asked of the
            // number and needs no connect/disconnect hook.
            state.stats.add_connected(&key, 60);
            state.stats.add(&key, Class::Tunnel, drx, dtx);
            last.insert(key, (rx, tx));
        }
        // Five minutes, not every tick: the snapshot is around a megabyte and
        // a minutely rewrite is gigabytes a day of disk churn for a record
        // nobody reads that often. A clean shutdown writes it too.
        if tick % 5 == 0 {
            state.stats.save(std::path::Path::new(&snap_path));
        }
    }
}

/// The stats credential: `sha256(STATS_DOMAIN || key)`, hex. Derived rather
/// than the key itself because this is what ends up typed into a browser and
/// kept in a password manager, and it must buy nothing but reading counters.
fn stats_token(key: &str) -> String {
    sha256_hex(format!("{STATS_DOMAIN}{key}").as_bytes())
}

/// Whoever is asking may read the stats. Three ways in, all equivalent:
/// HTTP Basic with an empty user (the browser's own prompt, and
/// `curl -u :$TOKEN`), a bare bearer token, or the raw cluster key on
/// [`CLUSTER_HEADER`] — which mesh operators already script.
///
/// `Err` carries the answer to send. **404, not 401, when no key is
/// configured**: a relay that was never meant to publish stats should not
/// admit the routes are there.
fn stats_auth(state: &AppState, headers: &HeaderMap) -> Result<(), Response<Body>> {
    let Some(want) = state.stats_token.as_deref() else {
        return Err(status(StatusCode::NOT_FOUND));
    };
    let presented = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            if let Some(b64) = v.strip_prefix("Basic ") {
                use base64::Engine;
                let raw = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
                let pair = String::from_utf8(raw).ok()?;
                // Empty user by convention, but a token pasted into either
                // field is the same secret and there is nothing to gain by
                // refusing the other one.
                let (user, pass) = pair.split_once(':')?;
                Some(if pass.is_empty() {
                    user.to_string()
                } else {
                    pass.to_string()
                })
            } else {
                v.strip_prefix("Bearer ").map(str::to_string)
            }
        });
    let cluster = state.mesh.as_ref().and_then(|m| m.key.clone());
    let ok = match (&presented, &cluster) {
        // Digest both sides so the comparison leaks only digest bytes, which
        // are useless without a preimage. Cheaper than a dependency for it.
        (Some(p), _) if sha256_bytes(p.as_bytes()) == sha256_bytes(want.as_bytes()) => true,
        (_, Some(k)) => {
            let h = headers.get(CLUSTER_HEADER).and_then(|v| v.to_str().ok());
            h.is_some_and(|h| sha256_bytes(h.as_bytes()) == sha256_bytes(k.as_bytes()))
        }
        _ => false,
    };
    if ok {
        return Ok(());
    }
    Err(Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(
            header::WWW_AUTHENTICATE,
            format!("Basic realm=\"{STATS_REALM}\""),
        )
        .body(Body::empty())
        .unwrap())
}

/// Everything the page draws, and what a script gets from `/v1/stats`. The
/// blocklist rides along so the page can show that an edit took effect.
fn stats_json(state: &AppState) -> stats::StatsJson {
    let mut snap = state.stats.snapshot();
    let blocked = state.blocked.lock().unwrap().clone();
    snap.blocked = blocked
        .iter()
        .map(|(ip, bits)| format!("{ip}/{bits}"))
        .collect();
    for row in &mut snap.ips {
        if let Ok(ip) = row.ip.parse() {
            row.blocked = blocked.iter().any(|net| in_net(ip, *net));
        }
    }
    // Which transport each attached herd is actually on. Keyed by the same hash
    // `sample_tunnels` files them under, and absent for a herd that is merely
    // remembered — during a rollout "did anyone take QUIC" is the question, and
    // the alternative is grepping the journal.
    let live: HashMap<String, &'static str> = {
        let tunnels = state.tunnels.lock().unwrap();
        tunnels
            .iter()
            .map(|(secret, t)| (sha256_hex(secret.as_bytes()), t.transport))
            .collect()
    };
    for row in &mut snap.herds {
        row.transport = live.get(&row.id).map(|t| t.to_string());
    }
    snap
}

/// `GET /v1/stats` — the same numbers as the page, for curl and monitors.
async fn stats_endpoint(State(state): State<AppState>, headers: HeaderMap) -> Response<Body> {
    if let Err(resp) = stats_auth(&state, &headers) {
        return resp;
    }
    axum::Json(stats_json(&state))
        .into_response()
        .map(Body::new)
}

/// `GET /stats` — the operator's page.
///
/// Server-rendered, which is the whole trick: the snapshot is substituted into
/// the HTML, so there is no second request to authorise, no CORS entry, no
/// token in JavaScript, and no question about whether the browser reattaches
/// Basic credentials to a `fetch`. One route, one auth check.
async fn stats_page(State(state): State<AppState>, headers: HeaderMap) -> Response<Body> {
    if let Err(resp) = stats_auth(&state, &headers) {
        return resp;
    }
    let data = serde_json::to_string(&stats_json(&state)).unwrap_or_else(|_| "null".into());
    let page = include_str!("stats.html").replace("__DATA__", &data);
    Response::builder()
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        // The page is a live view of a private counter set; a cache anywhere
        // between here and the operator is a stale answer at best.
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(page))
        .unwrap()
}

/// Re-read the blocklist, so an address blocked under a notice takes effect
/// without a restart. Silent when the file is absent: not having one is the
/// normal case.
fn load_blocklist(path: &str) -> Vec<(std::net::IpAddr, u8)> {
    match std::fs::read_to_string(path) {
        Ok(text) => text.lines().filter_map(parse_cidr).collect(),
        Err(_) => Vec::new(),
    }
}

async fn watch_blocklist(path: String, blocked: Arc<Mutex<Vec<(std::net::IpAddr, u8)>>>) {
    loop {
        tokio::time::sleep(Duration::from_secs(30)).await;
        let nets = load_blocklist(&path);
        *blocked.lock().unwrap() = nets;
    }
}

/// One gossip round: heartbeat, then syn → synack → ack with up to two peers.
fn gossip_loop(mesh: Arc<Mesh>) {
    let mut round = 0usize;
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let (digest, targets) = {
            let mut c = mesh.cluster.lock().unwrap();
            c.bump_heartbeat();
            (c.digest(), c.targets(&mesh.seeds, round))
        };
        round += 1;
        if targets.is_empty() {
            continue;
        }
        for url in targets.iter().take(2) {
            if let Err(e) = exchange(&mesh, url, &digest) {
                warn!(%url, %e, "gossip exchange failed");
            }
        }
    }
}

fn exchange(
    mesh: &Mesh,
    base: &str,
    digest: &[DigestRow],
) -> Result<(), Box<dyn std::error::Error>> {
    let post = |msg: &GossipMsg| {
        let mut req = mesh.agent.post(&format!("{base}/v1/gossip"));
        if let Some(k) = &mesh.key {
            req = req.set(CLUSTER_HEADER, k);
        }
        Ok::<_, Box<dyn std::error::Error>>(req.send_json(msg)?)
    };
    let synack: GossipMsg = post(&GossipMsg {
        digest: Some(digest.to_vec()),
        delta: vec![],
    })?
    .into_json()?;
    let ack = {
        let mut c = mesh.cluster.lock().unwrap();
        c.apply(synack.delta);
        synack.digest.map(|d| c.delta_for(&d)).unwrap_or_default()
    };
    if !ack.is_empty() {
        post(&GossipMsg {
            digest: None,
            delta: ack,
        })?;
    }
    Ok(())
}

/// `POST /v1/gossip` — the receiving half of the exchange above.
async fn gossip_exchange(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::Json<GossipMsg>,
) -> Response<Body> {
    let Some(mesh) = &state.mesh else {
        return status(StatusCode::NOT_FOUND);
    };
    let presented = headers.get(CLUSTER_HEADER).and_then(|v| v.to_str().ok());
    if mesh.key.as_deref() != presented && mesh.key.is_some() {
        return status(StatusCode::UNAUTHORIZED);
    }
    let msg = body.0;
    state.stats.add(
        NODE_KEY,
        Class::Control,
        serde_json::to_vec(&msg)
            .map(|v| v.len() as u64)
            .unwrap_or(0),
        0,
    );
    let reply = {
        let mut c = mesh.cluster.lock().unwrap();
        c.apply(msg.delta);
        GossipMsg {
            digest: Some(c.digest()),
            delta: msg.digest.map(|d| c.delta_for(&d)).unwrap_or_default(),
        }
    };
    let out = serde_json::to_vec(&reply)
        .map(|v| v.len() as u64)
        .unwrap_or(0);
    state.stats.add(NODE_KEY, Class::Control, 0, out);
    axum::Json(reply).into_response().map(Body::new)
}

/// `GET /v1/proxies` — the live membership, for clients caching endpoints.
async fn proxies(State(state): State<AppState>) -> Response<Body> {
    let Some(mesh) = &state.mesh else {
        return status(StatusCode::NOT_FOUND);
    };
    #[derive(Serialize)]
    struct Row<'a> {
        node_id: &'a str,
        url: &'a str,
        ip: &'a str,
    }
    let c = mesh.cluster.lock().unwrap();
    let rows: Vec<_> = c
        .alive()
        .into_iter()
        .map(|d| Row {
            node_id: &d.node_id,
            url: &d.url,
            ip: &d.ip,
        })
        .collect();
    let out = serde_json::to_vec(&rows)
        .map(|v| v.len() as u64)
        .unwrap_or(0);
    state.stats.add(NODE_KEY, Class::Control, 0, out);
    axum::Json(&rows).into_response().map(Body::new)
}

/// Another live node holds this secret's tunnel → its base URL.
fn mesh_owner(state: &AppState, secret: &str) -> Option<String> {
    let mesh = state.mesh.as_ref()?;
    let c = mesh.cluster.lock().unwrap();
    let owner = c.owner_of(&reg_key(secret))?;
    (owner.node_id != c.self_id).then(|| owner.url.clone())
}

fn redirect(base: &str, path: &str) -> Response<Body> {
    match HeaderValue::from_str(&format!("{base}{path}")) {
        Ok(loc) => Response::builder()
            .status(StatusCode::TEMPORARY_REDIRECT)
            .header(header::LOCATION, loc)
            .body(Body::empty())
            .unwrap(),
        Err(_) => status(StatusCode::BAD_GATEWAY),
    }
}

/// `GET /tunnel` — an aih server checking in. Authenticates with the same
/// secret its browsers will present, then becomes an h2 connection we own.
async fn tunnel_connect(
    State(state): State<AppState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response<Body> {
    let Some(secret) = bearer(&headers) else {
        return status(StatusCode::UNAUTHORIZED);
    };
    if secret.len() < 32 {
        return status(StatusCode::UNAUTHORIZED);
    }
    {
        let tunnels = state.tunnels.lock().unwrap();
        if at_capacity(
            tunnels.len(),
            state.max_tunnels,
            tunnels.contains_key(&secret),
        ) {
            warn!("tunnel refused: at --max-tunnels");
            return status(StatusCode::SERVICE_UNAVAILABLE);
        }
    }
    let ohttp_id = accept_ohttp_id(&headers, &secret);
    ws.on_upgrade(move |socket| serve_tunnel(state, secret, ohttp_id, socket))
        .into_response()
}

/// The OHTTP routing id (§11.4), accepted only with a proof signed by the
/// id's own key over this bearer — otherwise any tunnel could claim any id
/// and blackhole its owner's traffic.
fn accept_ohttp_id(headers: &HeaderMap, secret: &str) -> Option<String> {
    let id = headers
        .get("x-aih-ohttp-id")
        .and_then(|v| v.to_str().ok())?;
    let proof = headers
        .get("x-aih-ohttp-proof")
        .and_then(|v| v.to_str().ok())?;
    accept_ohttp_id_raw(id, proof, secret)
}

/// The same, off values rather than headers — the QUIC tunnel carries them in
/// its control frame (`docs/quic-tunnel.md`), and the check may not differ by
/// transport.
fn accept_ohttp_id_raw(id: &str, proof: &str, secret: &str) -> Option<String> {
    if id.len() != 32 || !id.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let proof = aih_ohttp::unhex(proof)?;
    if !aih_ohttp::verify_attach(id, secret.as_bytes(), &proof) {
        warn!("ohttp id claimed without a valid proof");
        return None;
    }
    Some(id.to_string())
}

async fn serve_tunnel(
    state: AppState,
    secret: String,
    ohttp_id: Option<String>,
    socket: WebSocket,
) {
    let (sink, stream) = socket.split();
    let sink = sink
        .sink_map_err(io::Error::other)
        .with(|b: Vec<u8>| async move { Ok::<_, io::Error>(Message::Binary(b.into())) });
    let stream = stream.filter_map(|m| async move {
        match m {
            Ok(Message::Binary(b)) => Some(Ok(b.to_vec())),
            // Pings/pongs are answered by axum; text has no meaning here.
            Ok(_) => Some(Ok(Vec::new())),
            Err(e) => Some(Err(io::Error::other(e))),
        }
    });

    let bytes = Arc::new(wsio::Bytes::default());
    let io = TokioIo::new(wsio::WsIo::with_counters(
        Box::pin(sink),
        Box::pin(stream),
        bytes.clone(),
    ));
    // Keepalives, while idle too: a tunnel is idle almost all the time, and
    // without them a half-open one stays in `tunnels` and every sealed request
    // routed into it hangs on `send_request` instead of failing.
    let (send, conn) = match hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .timer(hyper_util::rt::TokioTimer::new())
        .keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(20))
        .keep_alive_while_idle(true)
        .handshake(io)
        .await
    {
        Ok(pair) => pair,
        Err(e) => {
            warn!(%e, "h2 handshake over tunnel failed");
            return;
        }
    };

    hold_tunnel(
        state,
        secret,
        ohttp_id,
        Sender::H2(send),
        "ws",
        bytes,
        // hyper reports a clean end as `Ok`; anything else is worth the reason.
        async move { conn.await.err().map(|e| e.to_string()) },
    )
    .await;
}

/// Register a tunnel, hold it until the connection ends, then evict it if it is
/// still ours.
///
/// Both transports share every line of this: what differs between a WebSocket
/// and a QUIC connection is the [`Sender`] and how one says it is over, and
/// nothing else — not the mesh registration, not the id reaping, not the
/// generation check that keeps a dying connection from evicting its own
/// replacement.
#[allow(clippy::too_many_arguments)]
async fn hold_tunnel(
    state: AppState,
    secret: String,
    ohttp_id: Option<String>,
    send: Sender,
    transport: &'static str,
    bytes: Arc<wsio::Bytes>,
    // Resolves when the connection is over: `Some` with a reason worth
    // logging, `None` for a clean close.
    ended: impl std::future::Future<Output = Option<String>>,
) {
    let generation = state.generations.fetch_add(1, Ordering::Relaxed);
    state.tunnels.lock().unwrap().insert(
        secret.clone(),
        Tunnel {
            send,
            inflight: Arc::new(Semaphore::new(state.max_inflight)),
            generation,
            bytes,
            transport,
        },
    );
    if let Some(id) = &ohttp_id {
        state
            .ohttp_ids
            .lock()
            .unwrap()
            .insert(id.clone(), secret.clone());
    }
    if let Some(mesh) = &state.mesh {
        let mut c = mesh.cluster.lock().unwrap();
        c.set(&reg_key(&secret), Some("1".into()));
        if let Some(id) = &ohttp_id {
            c.set(&format!("att/{id}"), Some("1".into()));
        }
    }
    info!(generation, transport, "tunnel up");

    match ended.await {
        Some(e) => warn!(%e, generation, transport, "tunnel closed"),
        None => info!(generation, transport, "tunnel closed"),
    }

    // Only evict ourselves: a reconnect may already have taken our place.
    let evicted = {
        let mut tunnels = state.tunnels.lock().unwrap();
        if tunnels
            .get(&secret)
            .is_some_and(|t| t.generation == generation)
        {
            tunnels.remove(&secret);
            true
        } else {
            false
        }
    };
    if evicted {
        // Every id, not just the one claimed at dial: a tunnel may have picked
        // up more while it was up, and an id left pointing at a dead tunnel
        // answers 502 instead of routing to the herd's reconnection.
        let orphans: Vec<String> = {
            let mut ids = state.ohttp_ids.lock().unwrap();
            let mine: Vec<String> = ids
                .iter()
                .filter(|(_, s)| **s == secret)
                .map(|(id, _)| id.clone())
                .collect();
            for id in &mine {
                ids.remove(id);
            }
            mine
        };
        if let Some(mesh) = &state.mesh {
            let mut c = mesh.cluster.lock().unwrap();
            c.set(&reg_key(&secret), None);
            for id in &orphans {
                c.set(&format!("att/{id}"), None);
            }
        }
    }
}

/// `PUT|DELETE /v1/attach/{id}` — claim or release a routing id on a tunnel
/// that is already up (§11.10), so a herd can put a short-lived id on the mesh
/// for as long as a QR is on screen and take it off again afterwards.
///
/// Two things are proved separately and both are needed. `X-Aih-Secret` says
/// which tunnel — it is the herd's own credential and never a client's. The
/// proof says the caller holds the key behind the id, which is what stops one
/// herd claiming another's id and blackholing it. Neither alone will do.
async fn attach_claim(
    State(state): State<AppState>,
    Path(id): Path<String>,
    method: axum::http::Method,
    headers: HeaderMap,
) -> Response<Body> {
    if id.len() != 32 || !id.chars().all(|c| c.is_ascii_hexdigit()) {
        return status(StatusCode::BAD_REQUEST);
    }
    let Some(secret) = headers
        .get(SECRET_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
    else {
        return status(StatusCode::UNAUTHORIZED);
    };
    if !state.tunnels.lock().unwrap().contains_key(&secret) {
        // Same answer as a forwarded request with nobody home, and for the
        // same reason: an id is worth nothing without a tunnel to point at.
        return status(StatusCode::BAD_GATEWAY);
    }
    let Some(proof) = headers
        .get("x-aih-ohttp-proof")
        .and_then(|v| v.to_str().ok())
        .and_then(aih_ohttp::unhex)
    else {
        return status(StatusCode::UNAUTHORIZED);
    };

    let now = now_secs();
    let path = format!("/v1/attach/{id}");
    let Some(exp) =
        aih_ohttp::verify_attach_request(&id, method.as_str(), &path, &state.audience, now, &proof)
    else {
        warn!(%id, "attach claim without a valid proof");
        return status(StatusCode::FORBIDDEN);
    };

    {
        let mut spent = state.spent_proofs.lock().unwrap();
        spent.retain(|_, e| *e > now);
        if spent.insert(sha256_bytes(&proof), exp).is_some() {
            return status(StatusCode::CONFLICT);
        }
    }

    let claimed = apply_claim(
        &mut state.ohttp_ids.lock().unwrap(),
        &id,
        &secret,
        method == axum::http::Method::DELETE,
    );
    let Some(claimed) = claimed else {
        // A release naming somebody else's id changes nothing, and says so the
        // same way a successful one does: it is not the caller's business
        // whether that id exists.
        return status(StatusCode::NO_CONTENT);
    };
    if let Some(mesh) = &state.mesh {
        let mut c = mesh.cluster.lock().unwrap();
        c.set(&format!("att/{id}"), claimed.then(|| "1".into()));
    }
    status(StatusCode::NO_CONTENT)
}

/// Everything else: look up the caller's tunnel and hand the request down it.
async fn forward(State(state): State<AppState>, req: Request<Body>) -> Response<Body> {
    let started = std::time::Instant::now();
    let ip = req.extensions().get::<ClientIp>().map(|c| c.0);
    // The header, and nothing else. `/j/<secret>` used to trade the secret for
    // a cookie and a browser then rode that cookie to a dashboard served *by
    // the relay* — which is the one thing §11.8 cannot allow, since a relay
    // that picks the JavaScript reads everything the encryption protects.
    // Browsers get their code from web.aiherd.dev now and seal to /v1/q.
    let secret = req
        .headers()
        .get(SECRET_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let Some(secret) = secret else {
        return status(StatusCode::UNAUTHORIZED);
    };
    let Some(tunnel) = state.tunnels.lock().unwrap().get(&secret).cloned() else {
        // 307 keeps method and body, so POSTs survive the hop.
        if let Some(owner) = mesh_owner(&state, &secret) {
            let path = req
                .uri()
                .path_and_query()
                .map(|p| p.as_str())
                .unwrap_or("/");
            return redirect(&owner, path);
        }
        // Cookie is well-formed but nothing is home — a closed laptop, not a
        // bad request. The SPA retries on its own.
        return status(StatusCode::BAD_GATEWAY);
    };
    let Ok(_slot) = tunnel.inflight.clone().try_acquire_owned() else {
        return status(StatusCode::TOO_MANY_REQUESTS);
    };

    let (mut parts, body) = req.into_parts();
    // Streaming request bodies have no length to read; keystrokes are tiny and
    // the responses are what cost, so content-length is close enough here.
    let req_len = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);

    // Hop-by-hop headers are illegal in h2; `host` is carried as :authority.
    for h in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "host",
        SECRET_HEADER,
    ] {
        parts.headers.remove(h);
    }
    if let Ok(v) = HeaderValue::from_str(&secret) {
        parts.headers.insert(SECRET_HEADER, v);
    }

    // h2 needs scheme and authority; the aih server ignores both.
    let path = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    parts.uri = match format!("http://aih{path}").parse::<Uri>() {
        Ok(u) => u,
        Err(_) => return status(StatusCode::BAD_REQUEST),
    };

    let mut send = tunnel.send;
    if send.ready().await.is_err() {
        return status(StatusCode::BAD_GATEWAY);
    }
    let key = sha256_hex(secret.as_bytes());
    state.stats.add(&key, Class::Legacy, req_len, 0);
    let stats = state.stats.clone();
    let herd_start = std::time::Instant::now();
    match send.send_request(Request::from_parts(parts, body)).await {
        // Hold the in-flight slot for as long as the body streams — that's the
        // point of the cap, since SSE bodies never end.
        Ok(resp) => {
            let head_status = resp.status().as_u16();
            let herd_us = herd_start.elapsed().as_micros() as u64;
            stats.add_latency(
                &key,
                Leg::Server,
                herd_us,
                wsio::sketch::classify(head_status, herd_us),
            );
            resp.map(|b| {
                Body::new(HoldingBody {
                    body: b,
                    _slot,
                    stats,
                    key,
                    class: Class::Legacy,
                    started,
                    head_status,
                    ip,
                    out: 0,
                })
            })
        }
        Err(e) => {
            warn!(%e, "forward failed");
            let us = herd_start.elapsed().as_micros() as u64;
            stats.add_latency(&key, Leg::Server, us, wsio::sketch::Outcome::Failed);
            status(StatusCode::BAD_GATEWAY)
        }
    }
}

/// A response body that keeps the tunnel's in-flight permit alive until the
/// last byte. Without it the cap would only measure headers.
struct HoldingBody<B> {
    body: B,
    _slot: tokio::sync::OwnedSemaphorePermit,
    stats: Arc<Stats>,
    key: String,
    class: Class,
    /// When the request arrived, so the client leg is the whole round trip as
    /// the client experienced it — head *and* body.
    started: std::time::Instant,
    /// The head the herd answered with, kept so `Drop` can classify without
    /// re-reading the response.
    head_status: u16,
    ip: Option<std::net::IpAddr>,
    out: u64,
}

impl<B> hyper::body::Body for HoldingBody<B>
where
    B: hyper::body::Body + Unpin,
{
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        use hyper::body::Buf;
        let me = self.get_mut();
        let polled = std::pin::Pin::new(&mut me.body).poll_frame(cx);
        // Counting here rather than at the socket is what makes the numbers
        // per-herd: this body belongs to exactly one tunnel.
        if let std::task::Poll::Ready(Some(Ok(frame))) = &polled {
            if let Some(data) = frame.data_ref() {
                let n = data.remaining() as u64;
                me.stats.add(&me.key, me.class, 0, n);
                me.out += n;
            }
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

/// The client leg closes when the body does — including when the client walks
/// away mid-stream, which is why this is `Drop` and not the end-of-stream
/// frame. One lock per request rather than per frame, too.
impl<B> Drop for HoldingBody<B> {
    fn drop(&mut self) {
        if let Some(ip) = self.ip {
            self.stats.add_ip_bytes(ip, self.out);
        }
        // A sealed stream never ends on its own: its "latency" is how long the
        // dashboard was open, which on a graph of request latency is noise that
        // swamps everything real.
        if self.class == Class::OhttpStream {
            return;
        }
        let us = self.started.elapsed().as_micros() as u64;
        let outcome = wsio::sketch::classify(self.head_status, us);
        self.stats.add_latency(&self.key, Leg::Client, us, outcome);
    }
}

fn status(code: StatusCode) -> Response<Body> {
    Response::builder()
        .status(code)
        .body(Body::empty())
        .unwrap()
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    v.strip_prefix("Bearer ").map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use tower::util::ServiceExt;

    pub(crate) fn mesh_state(url: &str) -> AppState {
        AppState {
            tunnels: Arc::new(Mutex::new(HashMap::new())),
            generations: Arc::new(AtomicU64::new(0)),
            max_tunnels: 8,
            max_inflight: 8,
            mesh: Some(Arc::new(Mesh {
                cluster: Mutex::new(Cluster::new(url, "203.0.113.7")),
                seeds: vec![],
                key: None,
                agent: ureq::AgentBuilder::new().build(),
            })),
            ohttp_ids: Arc::new(Mutex::new(HashMap::new())),
            records: Arc::new(Mutex::new(HashMap::new())),
            boxes: Arc::new(Mutex::new(HashMap::new())),
            stats: Arc::new(Stats::default()),
            audience: Arc::new(url.to_string()),
            spent_proofs: Arc::new(Mutex::new(HashMap::new())),
            stats_token: Arc::new(None),
            blocked: Arc::new(Mutex::new(Vec::new())),
            trust_forwarded: false,
            h3: Arc::new(AtomicBool::new(false)),
            quic: Arc::new(AtomicBool::new(false)),
            push_key: Arc::new(Some(push::hmac_key("test-voucher-key"))),
            vouchers: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    async fn attach(
        state: AppState,
        method: &str,
        id: &str,
        headers: Vec<(&str, String)>,
    ) -> StatusCode {
        let mut req = Request::builder()
            .method(method)
            .uri(format!("/v1/attach/{id}"));
        for (k, v) in headers {
            req = req.header(k, v);
        }
        app(state, None)
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status()
    }

    fn proof_for(k: &aih_ohttp::Keys, method: &str, id: &str, aud: &str, exp: u64) -> String {
        aih_ohttp::hex(
            &aih_ohttp::attach_request_proof(k, method, &format!("/v1/attach/{id}"), aud, exp)
                .unwrap(),
        )
    }

    /// Claiming an id needs both credentials, and says which one is missing
    /// only as far as it has to.
    #[tokio::test]
    async fn a_claim_needs_a_tunnel_and_a_proof() {
        let k = aih_ohttp::Keys::derive(&[3u8; 32]);
        let id = k.id();
        let exp = now_secs() + 60;
        let p = proof_for(&k, "PUT", &id, "http://a.test", exp);

        // No id anyone could hold.
        assert_eq!(
            attach(mesh_state("http://a.test"), "PUT", "nothex", vec![]).await,
            StatusCode::BAD_REQUEST
        );
        // No tunnel named at all.
        assert_eq!(
            attach(mesh_state("http://a.test"), "PUT", &id, vec![]).await,
            StatusCode::UNAUTHORIZED
        );
        // A tunnel named that is not here — the same answer a forwarded
        // request gets when nobody is home.
        assert_eq!(
            attach(
                mesh_state("http://a.test"),
                "PUT",
                &id,
                vec![(SECRET_HEADER, "s3cret".into()), ("x-aih-ohttp-proof", p)]
            )
            .await,
            StatusCode::BAD_GATEWAY
        );
    }

    /// The rule a release has to follow, without needing a tunnel to hold.
    #[test]
    fn a_release_only_takes_your_own_id() {
        let mut ids = HashMap::new();
        assert_eq!(apply_claim(&mut ids, "abc", "mine", false), Some(true));
        assert_eq!(ids.get("abc").map(String::as_str), Some("mine"));

        // Somebody else's tunnel cannot take it away.
        assert_eq!(apply_claim(&mut ids, "abc", "theirs", true), None);
        assert_eq!(ids.get("abc").map(String::as_str), Some("mine"));

        // Nor can a release of an id nobody claimed invent one.
        assert_eq!(apply_claim(&mut ids, "zzz", "mine", true), None);

        assert_eq!(apply_claim(&mut ids, "abc", "mine", true), Some(false));
        assert!(ids.is_empty());

        // A re-claim by a different tunnel is a move, not a conflict: the
        // proof already said the caller holds that id's key.
        assert_eq!(apply_claim(&mut ids, "abc", "mine", false), Some(true));
        assert_eq!(apply_claim(&mut ids, "abc", "theirs", false), Some(true));
        assert_eq!(ids.get("abc").map(String::as_str), Some("theirs"));
    }

    async fn post_gossip(router: &Router, msg: &GossipMsg) -> GossipMsg {
        let req = Request::builder()
            .method("POST")
            .uri("/v1/gossip")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(msg).unwrap()))
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// A registers a tunnel; after one gossip exchange over the real routes,
    /// B redirects a request carrying that secret to A.
    #[tokio::test]
    async fn sibling_redirects_to_the_owner() {
        let a = mesh_state("http://a.test");
        let b = mesh_state("http://b.test");
        let mesh_a = a.mesh.clone().unwrap();
        mesh_a.cluster.lock().unwrap().set(
            &reg_key("s3cret-s3cret-s3cret-s3cret-s3cr"),
            Some("1".into()),
        );
        let (ra, rb) = (app(a, None), app(b.clone(), None));

        // A's gossip loop against B: syn, apply synack, push the ack.
        let syn = GossipMsg {
            digest: Some(mesh_a.cluster.lock().unwrap().digest()),
            delta: vec![],
        };
        let synack = post_gossip(&rb, &syn).await;
        let ack = {
            let mut c = mesh_a.cluster.lock().unwrap();
            c.apply(synack.delta);
            c.delta_for(&synack.digest.unwrap())
        };
        post_gossip(
            &rb,
            &GossipMsg {
                digest: None,
                delta: ack,
            },
        )
        .await;

        let held = |uri: &'static str| {
            Request::builder()
                .uri(uri)
                .header(SECRET_HEADER, "s3cret-s3cret-s3cret-s3cret-s3cr")
                .body(Body::empty())
                .unwrap()
        };

        let resp = ra.oneshot(held("/api/questions")).await.unwrap();
        // A claims it in gossip but holds no tunnel (it just died): the owner
        // never redirects to itself, so a stale claim dead-ends in one hop.
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);

        let resp = app(b.clone(), None)
            .oneshot(held("/api/questions"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(
            resp.headers().get(header::LOCATION).unwrap(),
            "http://a.test/api/questions"
        );

        // The same secret in the cookie `/j/` used to set proves nothing now:
        // a browser that still holds one is not a client, it is a leftover.
        let resp = app(b, None)
            .oneshot(
                Request::builder()
                    .uri("/api/questions")
                    .header(header::COOKIE, "aih=s3cret-s3cret-s3cret-s3cret-s3cr")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    /// The mailbox route (docs/mailbox.md): what the relay checks, which is
    /// what it checks for a record, and it never sees inside an entry.
    #[tokio::test]
    async fn a_box_is_written_once_read_by_anyone_and_never_downgraded() {
        let keys = aih_ohttp::Keys::derive(&[3u8; 32]);
        let id = keys.id();
        let now = unix_now();
        let put = |st: AppState, id: String, blob: Vec<u8>| async move {
            app(st, None)
                .oneshot(
                    Request::builder()
                        .method("PUT")
                        .uri(format!("/v1/box/{id}"))
                        .body(Body::from(blob))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        };
        let get = |st: AppState, id: String| async move {
            let r = app(st, None)
                .oneshot(
                    Request::builder()
                        .uri(format!("/v1/box/{id}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let s = r.status();
            (
                s,
                r.into_body().collect().await.unwrap().to_bytes().to_vec(),
            )
        };

        let st = mesh_state("http://a.test");
        assert_eq!(get(st.clone(), id.clone()).await.0, StatusCode::NOT_FOUND);

        let device = aih_ohttp::Keys::derive(&[7u8; 32]);
        let blob = aih_ohttp::seal_box(&keys, now, now + 600, now, "asleep", &[&device]).unwrap();
        assert_eq!(
            put(st.clone(), id.clone(), blob.clone()).await,
            StatusCode::NO_CONTENT
        );
        let (code, got) = get(st.clone(), id.clone()).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(got, blob);
        assert_eq!(
            aih_ohttp::open_box(&device, &id, &got, now).unwrap(),
            Some((now, "asleep".to_string()))
        );

        // Same seq, or lower: the herd's own later publish wins, nobody else's.
        assert_eq!(
            put(st.clone(), id.clone(), blob.clone()).await,
            StatusCode::CONFLICT
        );

        // Signed for another id — the id pins the key, so this is not writable.
        assert_eq!(
            put(st.clone(), "0".repeat(32), blob.clone()).await,
            StatusCode::FORBIDDEN
        );
        // Expired on arrival is refused rather than stored and served.
        let stale =
            aih_ohttp::seal_box(&keys, now + 1, now - 1, now, "asleep", &[&device]).unwrap();
        assert_eq!(
            put(st.clone(), id.clone(), stale).await,
            StatusCode::FORBIDDEN
        );
        // And a herd cannot use its own box as storage.
        let fat = aih_ohttp::seal_box(
            &keys,
            now + 2,
            now + 600,
            now,
            &"x".repeat(MAX_BOX),
            &[&device],
        )
        .unwrap();
        assert_eq!(put(st, id, fat).await, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn ohttp_id_needs_a_proof_signed_over_this_bearer() {
        let keys = aih_ohttp::Keys::derive(&[7u8; 32]);
        let bearer = "s".repeat(64);
        let proof = aih_ohttp::hex(&aih_ohttp::attach_proof(&keys, bearer.as_bytes()));
        let mut h = HeaderMap::new();
        h.insert("x-aih-ohttp-id", keys.id().parse().unwrap());
        assert_eq!(accept_ohttp_id(&h, &bearer), None, "id alone is refused");
        h.insert("x-aih-ohttp-proof", proof.parse().unwrap());
        assert_eq!(accept_ohttp_id(&h, &bearer), Some(keys.id()));
        // The same headers presented by a different tunnel are refused: the
        // proof binds the id to this bearer.
        assert_eq!(accept_ohttp_id(&h, &"x".repeat(64)), None);
    }

    #[tokio::test]
    async fn record_put_get_and_freshness() {
        let keys = aih_ohttp::Keys::derive(&[7u8; 32]);
        let (_, pk) = aih_ohttp::gen_kem_keypair();
        let blob = |seq| {
            aih_ohttp::sign_record(
                &keys,
                &aih_ohttp::Record {
                    seq,
                    expiry: unix_now() + 3600,
                    key_config: aih_ohttp::key_config(0, &pk),
                },
            )
        };
        let state = mesh_state("http://a.test");
        let router = app(state.clone(), None);
        let put = |b: Vec<u8>| {
            let r = router.clone();
            let id = keys.id();
            async move {
                r.oneshot(
                    Request::builder()
                        .method("PUT")
                        .uri(format!("/v1/reg/{id}"))
                        .body(Body::from(b))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
            }
        };
        assert_eq!(put(blob(5)).await, StatusCode::NO_CONTENT);
        // Stale and equal seq are refused; fresher supersedes.
        assert_eq!(put(blob(5)).await, StatusCode::CONFLICT);
        assert_eq!(put(blob(6)).await, StatusCode::NO_CONTENT);
        // A record signed by someone else for this id is forged.
        let stranger = aih_ohttp::Keys::derive(&[8u8; 32]);
        let forged = aih_ohttp::sign_record(
            &stranger,
            &aih_ohttp::Record {
                seq: 9,
                expiry: unix_now() + 3600,
                key_config: aih_ohttp::key_config(0, &pk),
            },
        );
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/v1/reg/{}", keys.id()))
                    .body(Body::from(forged))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/reg/{}", keys.id()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        // The gossiped copy exists too, so siblings can serve it.
        let c = state.mesh.as_ref().unwrap().cluster.lock().unwrap();
        assert!(c.owner_of(&format!("rec/{}", keys.id())).is_some());
    }

    #[tokio::test]
    async fn ohttp_relay_redirects_to_the_attach_owner() {
        let a = mesh_state("http://a.test");
        let b = mesh_state("http://b.test");
        let mesh_a = a.mesh.clone().unwrap();
        let id = "ab".repeat(16);
        mesh_a
            .cluster
            .lock()
            .unwrap()
            .set(&format!("att/{id}"), Some("1".into()));
        let syn = GossipMsg {
            digest: Some(mesh_a.cluster.lock().unwrap().digest()),
            delta: vec![],
        };
        let rb = app(b.clone(), None);
        let synack = post_gossip(&rb, &syn).await;
        let ack = {
            let mut c = mesh_a.cluster.lock().unwrap();
            c.apply(synack.delta);
            c.delta_for(&synack.digest.unwrap())
        };
        post_gossip(
            &rb,
            &GossipMsg {
                digest: None,
                delta: ack,
            },
        )
        .await;

        let resp = app(b, None)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/v1/q/{id}"))
                    .body(Body::from("blob"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(
            resp.headers().get(header::LOCATION).unwrap(),
            &format!("http://a.test/v1/q/{id}")
        );
    }

    /// "wrong secret" and "that Mac is asleep" have to look the same, or the
    /// relay answers guesses.
    #[tokio::test]
    async fn unknown_secret_is_the_same_answer_everywhere() {
        let resp = app(mesh_state("http://a.test"), None)
            .oneshot(
                Request::builder()
                    .uri("/api/questions")
                    .header(SECRET_HEADER, "nope")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }

    /// A browser may reach the three sealed-path routes from the SPA's origin
    /// and nowhere else — and never the routes meant for a herd or an operator.
    #[tokio::test]
    async fn only_the_spa_origin_gets_cors() {
        let allow = |uri: &'static str, origin: &'static str| {
            let r = app(mesh_state("http://a.test"), None);
            let req = Request::builder()
                .method("OPTIONS")
                .uri(uri)
                .header(header::ORIGIN, origin)
                .body(Body::empty())
                .unwrap();
            async move {
                let resp = r.oneshot(req).await.unwrap();
                resp.headers()
                    .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                    .map(|v| v.to_str().unwrap().to_string())
            }
        };

        assert_eq!(
            allow("/v1/q/abc", SPA_ORIGIN).await.as_deref(),
            Some(SPA_ORIGIN)
        );
        assert_eq!(
            allow("/v1/reg/abc", SPA_ORIGIN).await.as_deref(),
            Some(SPA_ORIGIN)
        );
        assert_eq!(
            allow("/v1/box/abc", SPA_ORIGIN).await.as_deref(),
            Some(SPA_ORIGIN)
        );
        assert_eq!(
            allow("/v1/proxies", SPA_ORIGIN).await.as_deref(),
            Some(SPA_ORIGIN)
        );
        // A page that is not the SPA gets no answer it can read.
        assert_eq!(allow("/v1/q/abc", "https://evil.example").await, None);
        // And the operator's route is not part of the browser API at all.
        assert_eq!(allow("/v1/stats", SPA_ORIGIN).await, None);
    }

    /// Per-herd byte counts and client addresses are not public: without a key
    /// configured the routes do not exist, and with one they take the derived
    /// token three equivalent ways.
    #[tokio::test]
    async fn stats_are_operator_only() {
        let get = |state: AppState, path: &'static str, hdr: Option<(&'static str, String)>| {
            let mut req = Request::builder().uri(path);
            if let Some((k, v)) = hdr {
                req = req.header(k, v);
            }
            let r = app(state, None);
            let req = req.body(Body::empty()).unwrap();
            async move { r.oneshot(req).await.unwrap().status() }
        };

        // No key configured at all: neither route admits it is there, and that
        // is deliberately a 404 rather than a 401.
        let bare = mesh_state("http://a.test");
        for path in ["/v1/stats", "/stats"] {
            assert_eq!(
                get(bare.clone(), path, Some((CLUSTER_HEADER, "k".into()))).await,
                StatusCode::NOT_FOUND
            );
        }

        let mut keyed = mesh_state("http://a.test");
        keyed.mesh = Some(Arc::new(Mesh {
            cluster: Mutex::new(Cluster::new("http://a.test", "")),
            seeds: vec![],
            key: Some("clusterkey".into()),
            agent: ureq::AgentBuilder::new().build(),
        }));
        keyed.stats_token = Arc::new(Some(stats_token("clusterkey")));
        keyed.stats.add("herd1", Class::OhttpStream, 3, 4000);

        assert_eq!(
            get(keyed.clone(), "/v1/stats", None).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            get(
                keyed.clone(),
                "/v1/stats",
                Some((CLUSTER_HEADER, "wrong".into()))
            )
            .await,
            StatusCode::UNAUTHORIZED
        );
        // The raw key is not the token: pasting the mesh secret at the browser
        // prompt must not work, which is the entire point of deriving one.
        assert_eq!(
            get(
                keyed.clone(),
                "/v1/stats",
                Some((AUTH_HEADER, basic("clusterkey")))
            )
            .await,
            StatusCode::UNAUTHORIZED
        );

        let token = stats_token("clusterkey");
        for hdr in [
            (CLUSTER_HEADER, "clusterkey".to_string()),
            (AUTH_HEADER, format!("Bearer {token}")),
            (AUTH_HEADER, basic(&token)),
        ] {
            assert_eq!(
                get(keyed.clone(), "/v1/stats", Some(hdr)).await,
                StatusCode::OK
            );
        }

        let resp = app(keyed.clone(), None)
            .oneshot(
                Request::builder()
                    .uri("/v1/stats")
                    .header(CLUSTER_HEADER, "clusterkey")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["herds"][0]["id"], "herd1");
        assert_eq!(v["herds"][0]["total_out"], 4000);

        // And the page renders that same snapshot into itself, so there is no
        // second request for a browser to authenticate.
        let resp = app(keyed, None)
            .oneshot(
                Request::builder()
                    .uri("/stats")
                    .header(AUTH_HEADER, basic(&token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let page = resp.into_body().collect().await.unwrap().to_bytes();
        let page = String::from_utf8(page.to_vec()).unwrap();
        assert!(
            !page.contains("__DATA__"),
            "the snapshot was not substituted"
        );
        assert!(
            page.contains("\"total_out\":4000"),
            "the page carries no data"
        );
    }

    /// The tunnel offer is gated on the same socket as `Alt-Svc`, and for the
    /// same reason: a herd told yes by a relay whose bind failed spends a dial
    /// finding out. Absent means "dial the WebSocket", which is always right.
    #[tokio::test]
    async fn the_quic_offer_waits_for_the_listener_to_bind() {
        let state = tests::mesh_state("http://a.test");
        let get = |state: AppState| async move {
            let req = Request::builder()
                .uri("/v1/version")
                .body(Body::empty())
                .unwrap();
            app(state, None)
                .oneshot(req)
                .await
                .unwrap()
                .headers()
                .get(QUIC_HEADER)
                .map(|v| v.to_str().unwrap().to_string())
        };
        assert_eq!(get(state.clone()).await, None, "not bound, not offered");
        state.quic.store(true, Ordering::Relaxed);
        assert_eq!(get(state.clone()).await, Some("1".into()));
    }

    /// h3 is the default now, so the advertisement has to be gated on the
    /// socket having actually bound — not on the flag. A relay whose UDP port
    /// is blocked or taken must stay silent, or it sends every client on a
    /// wasted dial before they fall back to the TCP it was serving all along.
    #[tokio::test]
    async fn alt_svc_waits_for_the_listener_to_bind() {
        let state = mesh_state("http://a.test");
        let get = |state: AppState| async move {
            app(state, None)
                .oneshot(
                    Request::builder()
                        .uri("/v1/version")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .headers()
                .get(header::ALT_SVC)
                .map(|v| v.to_str().unwrap().to_string())
        };

        // Flag on, socket not up yet: silence.
        assert_eq!(get(state.clone()).await, None);
        // The h3 task binds and says so.
        state.h3.store(true, Ordering::Relaxed);
        assert_eq!(get(state.clone()).await, Some(h3::ALT_SVC.to_string()));
        // And it stops: withdrawn again rather than left pointing at nothing.
        state.h3.store(false, Ordering::Relaxed);
        assert_eq!(get(state.clone()).await, None);
    }

    const AUTH_HEADER: &str = "authorization";

    /// What a browser sends for an empty user and this password.
    fn basic(pass: &str) -> String {
        use base64::Engine;
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!(":{pass}"))
        )
    }

    /// A bare address is one host; a prefix masks whole and partial octets, and
    /// families never match across.
    #[test]
    fn blocklist_cidrs_match_what_they_say() {
        let v4 = |s: &str| -> std::net::IpAddr { s.parse().unwrap() };
        let host = parse_cidr("203.0.113.7").unwrap();
        assert!(in_net(v4("203.0.113.7"), host));
        assert!(!in_net(v4("203.0.113.8"), host));

        let net = parse_cidr("203.0.113.0/24  # a notice").unwrap();
        assert!(in_net(v4("203.0.113.250"), net));
        assert!(!in_net(v4("203.0.114.1"), net));

        // A partial octet is where a hand-rolled mask goes wrong.
        let half = parse_cidr("10.0.0.0/12").unwrap();
        assert!(in_net(v4("10.15.255.1"), half));
        assert!(!in_net(v4("10.16.0.1"), half));

        let v6 = parse_cidr("2001:db8::/32").unwrap();
        assert!(in_net(v4("2001:db8:1::9"), v6));
        assert!(!in_net(v4("2001:db9::1"), v6));
        // Never across families, however the bits line up.
        assert!(!in_net(v4("203.0.113.7"), v6));

        assert_eq!(parse_cidr("# just a comment"), None);
        assert_eq!(parse_cidr(""), None);
        assert_eq!(parse_cidr("203.0.113.7/33"), None);
        assert_eq!(parse_cidr("not-an-address"), None);
    }

    /// `x-forwarded-for` is only worth anything behind a reverse proxy, and
    /// that is exactly when we listen on loopback.
    #[test]
    fn forwarded_for_is_trusted_only_behind_a_proxy() {
        assert!(is_loopback_listen("127.0.0.1:8787"));
        assert!(is_loopback_listen("[::1]:8787"));
        assert!(!is_loopback_listen("0.0.0.0:443"));
        assert!(!is_loopback_listen("192.0.2.5:443"));
        // Unparseable is not loopback: the header stays untrusted rather than
        // the process guessing.
        assert!(!is_loopback_listen("localhost:8787"));
    }

    /// A blocked address is refused before any route, the fallback included —
    /// a block that only covered relay-owned routes would still let a herd be
    /// reached.
    /// The reconnect exemption, which both transports read through this one
    /// predicate. Without it a full relay refuses every herd that was already
    /// attached — the whole population dialling during a restart.
    #[test]
    fn a_full_relay_still_takes_its_own_herds_back() {
        assert!(at_capacity(1, 1, false), "a newcomer is refused when full");
        assert!(!at_capacity(1, 1, true), "a reconnect is not a new tenant");
        assert!(!at_capacity(0, 1, false), "room for one more");
        assert!(at_capacity(0, 0, false), "--max-tunnels=0 admits nobody");
    }

    /// The one rule in the QUIC `Sender` that a unit test can reach, and the
    /// one whose absence is invisible: no `Host`, and the herd's hyper answers
    /// 400 to everything forwarded over that transport.
    #[test]
    fn a_request_over_quic_carries_a_host() {
        let mut req = Request::builder()
            .uri("http://aih/api/tty")
            .body(Body::empty())
            .unwrap();
        ensure_host(&mut req);
        assert_eq!(req.headers()[header::HOST], "aih");

        // A forwarded request brings the client's own, which is not ours to
        // rewrite.
        let mut req = Request::builder()
            .uri("http://aih/api/tty")
            .header(header::HOST, "relay.example")
            .body(Body::empty())
            .unwrap();
        ensure_host(&mut req);
        assert_eq!(req.headers()[header::HOST], "relay.example");
    }

    #[tokio::test]
    async fn a_blocked_address_reaches_nothing() {
        let state = mesh_state("http://a.test");
        *state.blocked.lock().unwrap() = vec![parse_cidr("203.0.113.0/24").unwrap()];
        let go = |state: AppState, ip: &str, path: &'static str| {
            let ip: std::net::IpAddr = ip.parse().unwrap();
            let mut req = Request::builder().uri(path).body(Body::empty()).unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(std::net::SocketAddr::new(ip, 9)));
            async move { app(state, None).oneshot(req).await.unwrap().status() }
        };
        // The fallback, which is a herd's own traffic.
        assert_eq!(
            go(state.clone(), "203.0.113.9", "/api/whatever").await,
            StatusCode::FORBIDDEN
        );
        // And a relay-owned route.
        assert_eq!(
            go(state.clone(), "203.0.113.9", "/v1/version").await,
            StatusCode::FORBIDDEN
        );
        // Anyone else is untouched: no secret, so the fallback's own 401.
        assert_eq!(
            go(state.clone(), "198.51.100.1", "/api/whatever").await,
            StatusCode::UNAUTHORIZED
        );
        // ...and their address was recorded as having tried the forwarded
        // path, which is the whole record kept of it.
        let snap = state.stats.snapshot();
        let row = snap.ips.iter().find(|r| r.ip == "198.51.100.1").unwrap();
        assert_eq!(row.kinds.len(), 1);
        assert_eq!(row.kinds[0].kind, "forward");
        // It got a 401, so it is recorded as having tried and failed.
        assert_eq!((row.kinds[0].ok, row.kinds[0].failed), (0, 1));
        // The blocked one never reached the recording at all.
        assert!(!snap.ips.iter().any(|r| r.ip == "203.0.113.9"));
    }

    #[tokio::test]
    async fn proxies_lists_host_and_ip() {
        let resp = app(mesh_state("http://a.test"), None)
            .oneshot(
                Request::builder()
                    .uri("/v1/proxies")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let rows: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(rows[0]["url"], "http://a.test");
        assert_eq!(rows[0]["ip"], "203.0.113.7");
    }

    fn with(name: header::HeaderName, value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(name, HeaderValue::from_str(value).unwrap());
        h
    }

    /// Turning on ACME has to move the bind off loopback, or the certificate
    /// arrives for a port nobody outside the box can reach.
    #[test]
    fn acme_moves_the_default_listen_to_443() {
        assert_eq!(listen_addr(DEFAULT_LISTEN, true), "0.0.0.0:443");
        assert_eq!(listen_addr(DEFAULT_LISTEN, false), DEFAULT_LISTEN);
        // An explicit --listen always wins, ACME or not.
        assert_eq!(listen_addr("0.0.0.0:8443", true), "0.0.0.0:8443");
        assert_eq!(listen_addr("127.0.0.1:9999", false), "127.0.0.1:9999");
    }

    #[test]
    fn parses_bearer_only_with_the_scheme() {
        assert_eq!(
            bearer(&with(header::AUTHORIZATION, "Bearer abc")).as_deref(),
            Some("abc")
        );
        assert_eq!(bearer(&with(header::AUTHORIZATION, "Basic abc")), None);
    }

    /// The version rides answers the caller was making anyway — including the
    /// handshake, which is the whole point: a herd learns it without a second
    /// request. Not on a forwarded answer, which belongs to the herd.
    #[tokio::test]
    async fn the_api_version_is_stamped_on_relay_answers_only() {
        let api = |uri: &'static str, headers: Vec<(&'static str, &'static str)>| {
            let r = app(mesh_state("http://a.test"), None);
            let mut req = Request::builder().uri(uri);
            for (k, v) in headers {
                req = req.header(k, v);
            }
            async move {
                let resp = r.oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
                let v = resp
                    .headers()
                    .get(API_HEADER)
                    .map(|v| v.to_str().unwrap().to_string());
                (resp.status(), v)
            }
        };

        assert_eq!(
            api("/v1/proxies", vec![]).await,
            (StatusCode::OK, Some(RELAY_API.to_string()))
        );

        // The fallback forwards a herd's own response; the relay does not sign
        // its name on it.
        assert_eq!(
            api("/api/questions", vec![(SECRET_HEADER, "nope")]).await,
            (StatusCode::BAD_GATEWAY, None)
        );
    }

    /// The handshake is where a herd actually learns the number, and it is the
    /// one response no in-process request can produce: an upgrade needs a
    /// socket under it, and `oneshot` has none — axum answers 426 instead. So
    /// this one runs a real listener and speaks the handshake at it.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_handshake_carries_the_version() {
        use std::io::{Read, Write};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app(mesh_state("http://a.test"), None))
                .await
                .unwrap()
        });

        let head = tokio::task::spawn_blocking(move || {
            let mut sock = std::net::TcpStream::connect(addr).unwrap();
            sock.write_all(
                format!(
                    "GET /tunnel HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\n\
                     Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
                     Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                     Authorization: Bearer 0123456789abcdef0123456789abcdef\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
            let mut buf = Vec::new();
            let mut byte = [0u8; 1];
            while !buf.ends_with(b"\r\n\r\n") && sock.read(&mut byte).unwrap() == 1 {
                buf.push(byte[0]);
            }
            String::from_utf8(buf).unwrap().to_lowercase()
        })
        .await
        .unwrap();

        assert!(head.starts_with("http/1.1 101"), "{head}");
        assert!(
            head.contains(&format!("{API_HEADER}: {RELAY_API}\r\n")),
            "{head}"
        );
    }

    /// `/v1/version` is the endpoint for whoever is not mid-request — curl, a
    /// monitor, the SPA — so it answers the browser too.
    #[tokio::test]
    async fn version_reports_both_numbers_to_the_spa() {
        let resp = app(mesh_state("http://a.test"), None)
            .oneshot(
                Request::builder()
                    .uri("/v1/version")
                    .header(header::ORIGIN, SPA_ORIGIN)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            SPA_ORIGIN
        );
        let body = http_body_util::BodyExt::collect(resp.into_body())
            .await
            .unwrap()
            .to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["api"], RELAY_API);
        assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
    }
}
