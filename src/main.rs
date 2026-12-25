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
//! Tunnel connections live in memory; clients reconnect after a restart.
//! Admitted swarms persist policy floors, release state, and bounded routing
//! hints. The relay is not trusted — it stamps `X-Aih-Secret` on what it forwards,
//! and the aih server checks that itself, so owning this box is not enough to
//! drive someone's terminal.

mod admission;
mod auth;
mod bandwidth;
mod drain;
mod fairness;
#[cfg(test)]
mod fairness_tests;
mod gossip;
mod gossip_wire;
mod h3;
mod peers;
mod pinned;
mod presence;
mod push;
mod qtunnel;
mod releases;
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
use axum::http::{header, HeaderMap, HeaderValue, Request, Response, StatusCode};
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
// Admission endpoints are additive; legacy tunnel framing remains API 1.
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
    /// Grace after local SIGUSR1: reject placements, advertise drain, then exit.
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(10..=300))]
    drain_seconds: u64,
    /// Trusted OAuth issuer. Public relays require authenticated tunnel admission.
    #[arg(long, default_value = "https://auth.aiherd.dev")]
    auth_issuer: String,

    /// Development only: anonymous admission on a loopback HTTP listener.
    #[arg(long)]
    allow_anonymous_loopback: bool,

    /// Address to listen on. Terminate TLS in front of this (see dist/proxy).
    #[arg(long, default_value = DEFAULT_LISTEN)]
    listen: String,

    /// Refuse new tunnels past this many. Guards a shared/hosted instance.
    #[arg(long, default_value_t = 1024)]
    max_tunnels: usize,

    /// Requests in flight per tunnel before returning 429. One SSE stream
    /// holds a slot for as long as the dashboard is open, so keep it roomy.
    #[arg(long, default_value_t = 64)]
    max_inflight: usize,

    /// Per-stream response credit inside a WebSocket/h2 herd tunnel.
    /// Larger values improve high-RTT bulk throughput and permit more buffered data.
    #[arg(long, default_value_t = 1024*1024, value_parser=clap::value_parser!(u32).range(16384..=2097152))]
    tunnel_stream_window_bytes: u32,

    #[command(flatten)]
    fairness: fairness::Config,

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

    /// Swarm genesis file or hash-pinned magnet; isolated from the default mesh.
    #[arg(long, env = "AIHERD_SWARM")]
    swarm: Option<std::path::PathBuf>,

    /// Genesis v2: private node signing seed (32 raw bytes, mode 0600).
    #[arg(long)]
    node_key: Option<std::path::PathBuf>,
    /// Genesis v2: root-signed admission certificate for this node.
    #[arg(long)]
    node_certificate: Option<std::path::PathBuf>,
    /// Genesis v2: durable authority floors, separate for each relay.
    #[arg(long)]
    admission_state: Option<std::path::PathBuf>,
    /// Initial signed revocation snapshot; repeat for each admission root.
    #[arg(long)]
    admission_policy: Vec<std::path::PathBuf>,

    /// Serve verified signed-release artifacts from this private cache (v2 and artifact role required).
    #[arg(long)]
    artifact_dir: Option<std::path::PathBuf>,

    /// Send legacy JSON gossip, for mixed-version diagnostics and benchmarks.
    #[arg(long)]
    disable_gossip_compression: bool,

    /// Shared mesh secret; peers lacking it can't join or read the gossip.
    #[arg(long, env = "AIH_CLUSTER_KEY")]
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

    /// Durable account policy floors and sampled usage; defaults beside stats.
    #[arg(long)]
    bandwidth_file: Option<std::path::PathBuf>,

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
    /// (see dist/proxy/Caddyfile).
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
    /// dist/proxy/README.md, the insert-above-REJECT trap applies to UDP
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
    artifact_dir: Option<std::path::PathBuf>,
    admission: Option<Arc<admission::Runtime>>,
    releases: Option<Arc<releases::Runtime>>,
    compression: bool,
    compressed_peers: Mutex<std::collections::HashSet<String>>,
    swarm: Option<Arc<aih_swarm::bootstrap::Swarm>>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pulse_version: Option<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pulses: Vec<gossip::Pulse>,
    digest: Option<Vec<DigestRow>>,
    #[serde(default)]
    delta: Vec<NodeDoc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    releases: Option<releases::Sync>,
}

const CLUSTER_HEADER: &str = "x-aih-cluster";
const SWARM_HEADER: &str = "x-aih-swarm";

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
fn apply_claim(ids: &mut presence::Aliases, id: &str, secret: &str, release: bool) -> Option<bool> {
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

/// An error and its whole `source()` chain, ending with the deepest cause's
/// `Debug` — where an h2 error names its GOAWAY or RST reason, which `Display`
/// flattens to "http2 error".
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
    account: Option<String>,
    bandwidth_account: Option<String>,
    connected_at: u64,
}

#[derive(Clone)]
struct AppState {
    drain: Arc<drain::State>,
    fairness: Arc<fairness::Limiter>,
    bandwidth: Arc<bandwidth::Runtime>,
    tunnel_stream_window_bytes: u32,
    auth: Option<Arc<auth::Auth>>,
    tunnels: Arc<Mutex<HashMap<String, Tunnel>>>,
    generations: Arc<AtomicU64>,
    max_tunnels: usize,
    max_inflight: usize,
    mesh: Option<Arc<Mesh>>,
    /// OHTTP id → tunnel secret, for routing `/v1/q/{id}` (§11.4). Filled
    /// from the `x-aih-ohttp-id` header the aih server sends on dial.
    ohttp_ids: Arc<Mutex<presence::Aliases>>,
    /// Signed rendezvous records (§11.2), verified at PUT. Memory-only, like
    /// everything else here; the server republishes every 10 minutes.
    records: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    locations: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    directory: Arc<Mutex<aih_swarm::directory::Replicas>>,
    record_directory: Arc<Mutex<aih_swarm::directory::Replicas>>,
    route_directory: Arc<Mutex<aih_swarm::directory::Replicas>>,
    presence: Arc<Mutex<presence::History>>,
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
    if let Err(error) = args.fairness.validate() {
        use clap::CommandFactory;
        Args::command()
            .error(clap::error::ErrorKind::ValueValidation, error)
            .exit();
    }
    if args.push_only {
        push::serve_push_only(args).await;
    }
    let swarm = args.swarm.as_ref().map(|path| {
        Arc::new(
            aih_swarm::bootstrap::Swarm::load_selection(path.as_os_str()).unwrap_or_else(|e| {
                eprintln!("invalid --swarm: {e}");
                std::process::exit(2);
            }),
        )
    });
    let mut peers = args.peer.clone();
    if let Some(swarm) = &swarm {
        if args.advertise.is_none()
            || (swarm.genesis.version == 1
                && !swarm.genesis.local_only
                && args.cluster_key.is_none())
        {
            eprintln!(
                "--swarm requires --advertise and public swarms currently require --cluster-key"
            );
            std::process::exit(2);
        }
        if !swarm.pinned() {
            peers.extend(swarm.genesis.bootstrap.clone());
        }
        for url in peers.iter().chain(args.advertise.iter()) {
            if let Err(e) = swarm.endpoint(url) {
                eprintln!("invalid swarm endpoint {url}: {e}");
                std::process::exit(2);
            }
        }
        info!(swarm = %swarm.id, "explicit swarm selected");
    }
    let pinned_swarm = swarm.as_ref().filter(|s| s.pinned());
    if let Some(swarm) = pinned_swarm {
        let started = pinned::check_flags(&pinned::Flags {
            anonymous_loopback: args.allow_anonymous_loopback,
            tailnet: swarm.tailnet().is_some(),
            quic_disabled: args.disable_quic_tunnel,
            peers: args.peer.len(),
            admission_options: args.node_certificate.is_some()
                || args.admission_state.is_some()
                || !args.admission_policy.is_empty(),
        })
        .and_then(|()| {
            args.node_key
                .as_deref()
                .ok_or_else(|| "genesis v3 requires --node-key".to_string())
        })
        .and_then(|key| pinned::load(swarm.clone(), args.advertise.as_deref().unwrap(), key));
        match started {
            Ok(node) => pinned::install(node),
            Err(e) => {
                eprintln!("pinned swarm: {e}");
                std::process::exit(2);
            }
        }
    }
    let admitted = if let Some(swarm) = swarm.as_ref().filter(|s| s.genesis.version == 2) {
        let configured = args
            .node_key
            .as_deref()
            .zip(args.node_certificate.as_deref())
            .zip(args.admission_state.as_deref());
        let Some(((key, certificate), state)) = configured else {
            eprintln!("genesis v2 requires --node-key, --node-certificate and --admission-state");
            std::process::exit(2);
        };
        Some(
            admission::Runtime::load(
                swarm.clone(),
                args.advertise.as_deref().unwrap(),
                key,
                certificate,
                state,
                &args.admission_policy,
            )
            .unwrap_or_else(|e| {
                eprintln!("node admission failed: {e}");
                std::process::exit(2)
            }),
        )
    } else {
        if (args.node_key.is_some() && pinned_swarm.is_none())
            || args.node_certificate.is_some()
            || args.admission_state.is_some()
            || !args.admission_policy.is_empty()
        {
            eprintln!("node admission options require a genesis v2 swarm");
            std::process::exit(2);
        }
        None
    };
    if let Some(dir) = &args.artifact_dir {
        let allowed = admitted
            .as_ref()
            .ok_or("artifact service requires an admitted swarm")
            .and_then(|a| {
                a.artifact_permission()
                    .map_err(|_| "node lacks artifact role")
            });
        if let Err(e) = allowed {
            eprintln!("{e}");
            std::process::exit(2);
        }
        if let Err(e) = aih_platform::private_dir(dir) {
            eprintln!("artifact cache: {e}");
            std::process::exit(2);
        }
    }
    let fairness = fairness::Limiter::new(args.fairness.clone());
    let bandwidth_path = args.bandwidth_file.clone().unwrap_or_else(|| {
        std::path::Path::new(&args.stats_file)
            .with_extension("bandwidth")
            .join("state.json")
    });
    let node_id = admitted
        .as_ref()
        .map(|a| a.node_id.clone())
        .unwrap_or_else(|| {
            sha256_hex(args.advertise.as_deref().unwrap_or(&args.listen).as_bytes())[..16]
                .to_string()
        });
    let bandwidth = bandwidth::Runtime::load(
        Some(bandwidth_path.clone()),
        node_id,
        Some(args.auth_issuer.trim_end_matches('/').into()),
        fairness.clone(),
    )
    .expect("load account bandwidth state");
    let auth = if args.allow_anonymous_loopback {
        assert!(
            is_loopback_listen(&args.listen) && args.acme_domain.is_empty(),
            "--allow-anonymous-loopback requires loopback HTTP"
        );
        None
    } else {
        Some(
            auth::Auth::new(
                &args.auth_issuer,
                args.advertise
                    .as_deref()
                    .expect("authenticated relays require --advertise https://relay-host"),
                bandwidth.clone(),
                Some(bandwidth_path.with_extension("auth-cache.json")),
            )
            .await
            .expect("load authentication signing keys"),
        )
    };
    let mesh = args.advertise.as_ref().map(|url| {
        Arc::new(Mesh {
            artifact_dir: args.artifact_dir.clone(),
            admission: admitted.clone(),
            releases: admitted.as_ref().map(|a| {
                releases::Runtime::load(
                    a.swarm.clone(),
                    args.admission_state
                        .as_ref()
                        .unwrap()
                        .with_extension("releases.json"),
                )
                .unwrap_or_else(|e| {
                    eprintln!("release state failed: {e}");
                    std::process::exit(2)
                })
            }),
            compression: !args.disable_gossip_compression,
            compressed_peers: Mutex::new(Default::default()),
            swarm: swarm.clone(),
            cluster: Mutex::new(match &admitted {
                Some(a) => Cluster::admitted(&a.origin, a.clone()),
                None => Cluster::new(url, &args.advertise_ip),
            }),
            seeds: peers.clone(),
            key: args.cluster_key.clone(),
            agent: ureq::AgentBuilder::new()
                .tls_config(aih_swarm::tls::config())
                .redirects(0)
                .timeout(Duration::from_secs(3))
                .build(),
        })
    });
    let state = AppState {
        drain: Arc::new(drain::State::default()),
        fairness,
        bandwidth,
        tunnel_stream_window_bytes: args.tunnel_stream_window_bytes,
        auth,
        tunnels: Arc::new(Mutex::new(HashMap::new())),
        generations: Arc::new(AtomicU64::new(0)),
        max_tunnels: args.max_tunnels,
        max_inflight: args.max_inflight,
        mesh: mesh.clone(),
        ohttp_ids: Arc::new(Mutex::new(presence::Aliases::default())),
        records: Arc::new(Mutex::new(HashMap::new())),
        locations: Arc::new(Mutex::new(HashMap::new())),
        directory: Arc::new(Mutex::new(aih_swarm::directory::Replicas::default())),
        record_directory: Arc::new(Mutex::new(aih_swarm::directory::Replicas::for_kind(
            aih_swarm::directory::Kind::EncryptionRecord,
            aih_swarm::directory::MAX_RECORDS,
        ))),
        route_directory: Arc::new(Mutex::new(aih_swarm::directory::Replicas::for_kind(
            aih_swarm::directory::Kind::Route,
            aih_swarm::directory::MAX_RECORDS,
        ))),
        presence: Arc::new(Mutex::new(presence::History::default())),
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
    tokio::spawn(bandwidth::run(state.clone()));
    {
        // Register before listeners start, so SIGUSR1 never gets its default
        // terminating disposition after the relay becomes reachable.
        let mut signal =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1())
                .expect("cannot register relay drain signal");
        let state = state.clone();
        let seconds = args.drain_seconds;
        let stats_path = args.stats_file.clone();
        tokio::spawn(async move {
            if signal.recv().await.is_none() {
                return;
            }
            let (deadline, end) = {
                let _placements = state.tunnels.lock().unwrap();
                state.drain.begin(seconds)
            };
            info!(deadline, seconds, "relay draining; refusing new placements");
            tokio::time::sleep_until((end - Duration::from_secs(1)).into()).await;
            let stats = state.stats.clone();
            let _ = tokio::time::timeout(
                Duration::from_millis(900),
                tokio::task::spawn_blocking(move || {
                    stats.save(std::path::Path::new(&stats_path));
                }),
            )
            .await;
            tokio::time::sleep_until(end.into()).await;
            info!("relay drain grace ended; closing remaining connections");
            std::process::exit(0);
        });
    }
    tokio::spawn(watch_blocklist(
        args.blocklist.clone(),
        state.blocked.clone(),
    ));
    // A deploy restart would otherwise lose up to five minutes of the address
    // log, which is the half of this that has to be complete.
    {
        let stats = state.stats.clone();
        let bandwidth = state.bandwidth.clone();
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
            if let Err(error) = bandwidth.flush() {
                warn!(%error, "cannot flush account bandwidth state");
            }
            std::process::exit(0);
        });
    }

    if let Some(mesh) = mesh {
        if let Some(admission) = mesh.admission.clone() {
            tokio::spawn(peers::refresh(admission.clone(), mesh.seeds.clone()));
            // Policy withdrawal must close existing tunnels even while the
            // gossip worker is waiting on an unreachable peer.
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_secs(1));
                if let Err(e) = admission.own_permission() {
                    warn!(%e, "node admission withdrawn; closing listeners and tunnels");
                    std::process::exit(2);
                }
            });
        }
        // Synchronous gossip keeps its own worker; peer refresh remains
        // responsive when a gossip exchange is waiting on an unreachable peer.
        std::thread::spawn(move || gossip_loop(mesh));
    }

    let listen = listen_addr(&args.listen, !args.acme_domain.is_empty());
    let state_h3 = state.h3.clone();
    let state_quic = state.quic.clone();
    // Cloned before `app` consumes it: the QUIC tunnel is served off the state
    // rather than off the `Router`, since a herd's connection reaches no route.
    let tunnel = (!args.disable_quic_tunnel).then(|| state.clone());
    let forward_state = state.clone();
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
        serve_tls(
            &args,
            &listen,
            router,
            tunnel,
            Some(forward_state),
            state_h3,
            state_quic,
        )
        .await;
    }
}

/// Terminate TLS ourselves, with certificates Let's Encrypt issues over
/// TLS-ALPN-01 on this same port. One binary, one open port, no reverse proxy.
async fn serve_tls(
    args: &Args,
    listen: &str,
    router: Router,
    tunnel: Option<AppState>,
    forward_state: Option<AppState>,
    up: Arc<AtomicBool>,
    quic_up: Arc<AtomicBool>,
) {
    use futures_util::StreamExt;
    use rustls_acme::caches::DirCache;
    use rustls_acme::AcmeConfig;

    let router = bounded(router);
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
            match h3::serve(addr, resolver, router, tunnel, forward_state, up, quic_up).await {
                Ok(()) => warn!("h3 listener stopped"),
                Err(e) => warn!(%e, "h3 listener failed; TCP is unaffected"),
            }
        });
    }
    info!(%listen, domains = ?args.acme_domain, staging = args.acme_staging, "aih-relay up, serving TLS");
    guarded_server(addr, acceptor)
        .serve(router.into_make_service_with_connect_info::<std::net::SocketAddr>())
        .await
        .unwrap();
}

fn bounded(router: Router) -> Router {
    router.layer(axum::middleware::from_fn(
        |mut request: Request<Body>, next: axum::middleware::Next| async move {
            let clock = fairness::PacingClock::default();
            request.extensions_mut().insert(clock.clone());
            match clock
                .timeout(Duration::from_secs(120), next.run(request))
                .await
            {
                Ok(response) => response,
                Err(()) => status(StatusCode::REQUEST_TIMEOUT),
            }
        },
    ))
}

fn guarded_server<A>(
    addr: std::net::SocketAddr,
    inner: A,
) -> axum_server::Server<std::net::SocketAddr, Guarded<A>> {
    let mut server = axum_server::bind(addr).acceptor(Guarded {
        inner,
        deadline: Duration::from_secs(10),
        idle: Duration::from_secs(300),
    });
    server
        .http_builder()
        .http1()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(Duration::from_secs(30));
    server
}

#[derive(Clone)]
struct Guarded<A> {
    inner: A,
    deadline: Duration,
    idle: Duration,
}

impl<A, S> axum_server::accept::Accept<tokio::net::TcpStream, S> for Guarded<A>
where
    A: axum_server::accept::Accept<Idle<tokio::net::TcpStream>, S>,
    A::Future: Send + 'static,
{
    type Stream = A::Stream;
    type Service = A::Service;
    type Future = futures_util::future::BoxFuture<'static, io::Result<(A::Stream, A::Service)>>;

    fn accept(&self, stream: tokio::net::TcpStream, service: S) -> Self::Future {
        // Replacing axum-server's default acceptor also replaces its
        // TCP_NODELAY setup. Tiny TLS records otherwise wait for delayed ACKs
        // on both the client and WebSocket tunnel legs.
        let nodelay = stream.set_nodelay(true);
        let keepalive = socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(60))
            .with_interval(Duration::from_secs(10))
            .with_retries(6);
        if let Err(e) = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive) {
            warn!(%e, "tcp keepalive");
        }
        let accept = self.inner.accept(Idle::new(stream, self.idle), service);
        let deadline = self.deadline;
        Box::pin(async move {
            nodelay?;
            tokio::time::timeout(deadline, accept)
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
        })
    }
}

#[cfg(test)]
mod guarded_nodelay_tests {
    use super::*;
    use axum_server::accept::Accept;

    struct InspectSocket;

    impl Accept<Idle<tokio::net::TcpStream>, ()> for InspectSocket {
        type Stream = Idle<tokio::net::TcpStream>;
        type Service = ();
        type Future = std::future::Ready<io::Result<(Self::Stream, ())>>;

        fn accept(&self, stream: Self::Stream, service: ()) -> Self::Future {
            let enabled = stream.io.nodelay();
            std::future::ready(enabled.and_then(|enabled| {
                if enabled {
                    Ok((stream, service))
                } else {
                    Err(io::Error::other("custom acceptor lost TCP_NODELAY"))
                }
            }))
        }
    }

    #[tokio::test]
    async fn custom_acceptor_preserves_tcp_nodelay_before_tls() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, accepted) = tokio::join!(
            tokio::net::TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let _client = client.unwrap();
        let (server, _) = accepted.unwrap();
        server.set_nodelay(false).unwrap();
        let guarded = Guarded {
            inner: InspectSocket,
            deadline: Duration::from_secs(1),
            idle: Duration::from_secs(1),
        };
        guarded.accept(server, ()).await.unwrap();
    }
}

/// Fails reads once neither direction has moved a byte for `limit`.
struct Idle<T> {
    io: T,
    limit: Duration,
    timer: std::pin::Pin<Box<tokio::time::Sleep>>,
}

impl<T> Idle<T> {
    fn new(io: T, limit: Duration) -> Self {
        Self {
            io,
            limit,
            timer: Box::pin(tokio::time::sleep(limit)),
        }
    }

    fn touch(&mut self) {
        let at = tokio::time::Instant::now() + self.limit;
        self.timer.as_mut().reset(at);
    }
}

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Idle<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        use std::future::Future;
        use std::task::Poll;
        let before = buf.filled().len();
        match std::pin::Pin::new(&mut self.io).poll_read(cx, buf) {
            Poll::Ready(r) => {
                if buf.filled().len() > before {
                    self.touch();
                }
                Poll::Ready(r)
            }
            Poll::Pending => match self.timer.as_mut().poll(cx) {
                Poll::Ready(()) => Poll::Ready(Err(io::ErrorKind::TimedOut.into())),
                Poll::Pending => Poll::Pending,
            },
        }
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Idle<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let r = std::pin::Pin::new(&mut self.io).poll_write(cx, buf);
        if matches!(r, std::task::Poll::Ready(Ok(n)) if n > 0) {
            self.touch();
        }
        r
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Browser code is served by the allowlisted static origins,
/// never by the relay (docs/remote-protocol.md §11.8). Only those exact
/// origins may call the public discovery and encrypted request endpoints.
const SPA_ORIGIN: &str = "https://web.aiherd.dev";

/// CORS for the public browser API, and nothing else. Sealed requests
/// carry no cookie — decryptability is the authentication — so credentials are
/// deliberately not allowed either.
async fn cors(req: Request<Body>, next: axum::middleware::Next) -> Response<Body> {
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .filter(|v| {
            [
                SPA_ORIGIN,
                "https://share.aiherd.dev",
                "https://talk.aiherd.dev",
                "https://expose.aiherd.dev",
            ]
            .contains(v)
        })
        .map(str::to_owned);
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
    if let Some(origin) = origin {
        h.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_str(&origin).unwrap(),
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
        .route("/v1/swarm/{id}", get(swarm_genesis))
        .route("/v3/artifacts/{hash}", get(artifact_get))
        .route(
            "/v3/releases/{channel}",
            get(release_get)
                .post(release_put)
                .layer(axum::extract::DefaultBodyLimit::max(
                    aih_swarm::release::MAX_MANIFEST_BYTES,
                )),
        )
        .route("/v1/seen/{id}", get(presence::get))
        .route("/v1/proxies", get(proxies))
        .route("/v1/reg/{id}", axum::routing::put(reg_put).get(reg_get))
        .route(
            "/v1/loc/{id}",
            axum::routing::put(location_put).get(location_get),
        )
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
        .route("/v2/gossip", axum::routing::post(gossip_exchange_v2))
        .route(
            "/v3/pinned",
            axum::routing::post(pinned::probe).layer(axum::extract::DefaultBodyLimit::max(
                aih_swarm::admission::probe::MAX_REQUEST_BYTES,
            )),
        )
        .route(
            "/v3/node",
            axum::routing::post(public_node_probe).layer(axum::extract::DefaultBodyLimit::max(
                aih_swarm::admission::probe::MAX_REQUEST_BYTES,
            )),
        )
        .route(
            "/v3/location",
            axum::routing::post(directory_replica).layer(axum::extract::DefaultBodyLimit::max(
                aih_swarm::directory::MAX_REQUEST_BYTES,
            )),
        )
        .route(
            "/v3/record",
            axum::routing::post(encryption_record_replica).layer(
                axum::extract::DefaultBodyLimit::max(
                    aih_swarm::admission::probe::MAX_REQUEST_BYTES
                        + 2 * aih_swarm::directory::MAX_RECORD_BYTES
                        + 256,
                ),
            ),
        )
        .route(
            "/v3/route",
            axum::routing::post(route_replica).layer(axum::extract::DefaultBodyLimit::max(
                aih_swarm::directory::MAX_REQUEST_BYTES,
            )),
        )
        .route(
            "/v3/peers",
            axum::routing::post(public_peer_lookup).layer(axum::extract::DefaultBodyLimit::max(
                aih_swarm::admission::probe::MAX_REQUEST_BYTES,
            )),
        )
        .route(
            "/v3/join",
            axum::routing::post(peer_join).layer(axum::extract::DefaultBodyLimit::max(
                aih_swarm::discovery::join::MAX_REQUEST_BYTES,
            )),
        )
        .route(
            "/v3/challenge",
            axum::routing::post(admission_challenge)
                .layer(axum::extract::DefaultBodyLimit::max(8192)),
        )
        .route(
            "/v3/gossip",
            axum::routing::post(gossip_exchange_v3)
                .layer(axum::extract::DefaultBodyLimit::max(gossip_wire::LIMIT)),
        )
        .route(
            "/v3/policy",
            axum::routing::post(admission_policy).layer(axum::extract::DefaultBodyLimit::max(
                aih_swarm::admission::MAX_REVOCATION_BYTES,
            )),
        )
        .route("/v1/stats", get(stats_endpoint))
        .route("/v1/bandwidth", get(bandwidth::get))
        .route(
            "/v1/bandwidth/policy",
            axum::routing::put(bandwidth::put).layer(axum::extract::DefaultBodyLimit::max(8192)),
        )
        .route("/stats", get(stats_page))
        .merge(spa)
        // Stamp relay-owned protocol responses. Application forwarding is
        // available only through the encrypted /v1/q endpoint.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            stamp_api,
        ))
        .fallback(|| async { status(StatusCode::UNAUTHORIZED) })
        .with_state(state.clone());
    let relay = match &state.auth {
        Some(auth) => relay.merge(auth::routes(auth.clone())),
        None => relay,
    };
    // The push box's route, when this node is also serving it: merged here so
    // `guard_and_count` below still wraps it — a push must not be a way around
    // the blocklist or the address log — and outside `stamp_api`, which is for
    // the answers a client version-checks.
    match push {
        Some(push) => relay.merge(push),
        None => relay,
    }
    // Apply blocking and accounting to every route, including refused legacy requests.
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
    if let Some(admission) = state.mesh.as_ref().and_then(|m| m.admission.as_ref()) {
        if matches!(req.uri().path(), "/v1/gossip" | "/v2/gossip") {
            return status(StatusCode::FORBIDDEN);
        }
        if req.uri().path() != "/v3/policy" && admission.own_permission().is_err() {
            return status(StatusCode::SERVICE_UNAVAILABLE);
        }
    }
    let ip = peer_ip(&req, state.trust_forwarded);
    if ip.is_some_and(|ip| {
        state
            .blocked
            .lock()
            .unwrap()
            .iter()
            .any(|net| in_net(ip, *net))
    }) {
        return status(StatusCode::FORBIDDEN);
    }
    let observation = RequestObservation::capture(&state, &req);
    let mut req = req;
    if let Some(ip) = ip {
        req.extensions_mut().insert(ClientIp(ip));
    }
    // Recorded after the route runs, because the outcome and the duration are
    // half the record. This is time to the response *head* — a forwarded body
    // streams on afterwards, and that whole-request measurement is the client
    // leg on `HoldingBody`, kept apart on purpose.
    // H3 has already gated and paced its bounded upload before dispatch.
    let previous_lease = req.extensions().get::<fairness::Lease>().cloned();
    let lease = match previous_lease.clone() {
        Some(lease) => Some(lease),
        None => match forwarding_admission(&state, &req) {
            Ok(lease) => lease,
            Err(response) => {
                observation.record(&state.stats, response.status());
                return response;
            }
        },
    };
    if let (Some(lease), Some(clock)) = (&lease, req.extensions().get::<fairness::PacingClock>()) {
        lease.set_pacing_clock(clock.clone());
    }
    if previous_lease.is_none() {
        if let Some(lease) = &lease {
            req.extensions_mut().insert(lease.clone());
            let (parts, body) = req.into_parts();
            req = Request::from_parts(parts, lease.body(body));
        }
    }
    let resp = next.run(req).await;
    let resp = match lease {
        Some(lease) => resp.map(|body| lease.response_body(body)),
        None => resp,
    };
    observation.record(&state.stats, resp.status());
    resp
}

/// Capture attribution before a handler can replace/remove a routing alias.
/// Early forwarding refusals need the same accounting as routed responses.
struct RequestObservation {
    ip: Option<std::net::IpAddr>,
    herd: Option<String>,
    inb: u64,
    kind: Kind,
    over_h3: bool,
    started: std::time::Instant,
}
impl RequestObservation {
    fn capture(state: &AppState, req: &Request<Body>) -> Self {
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
        Self {
            ip: peer_ip(req, state.trust_forwarded),
            herd,
            inb,
            kind,
            over_h3,
            started: std::time::Instant::now(),
        }
    }
    fn record(&self, stats: &Stats, status: StatusCode) {
        if let Some(ip) = self.ip {
            stats.see_ip(
                ip,
                self.kind,
                self.herd.as_deref(),
                self.inb,
                status.as_u16(),
                self.started.elapsed().as_micros() as u64,
                self.over_h3,
            );
        }
    }
}

/// Shared by TCP middleware and H3 before upload collection. Budgets use the
/// resolved socket/proxy source and canonical herd identity, never a supplied
/// device label or routing alias. Control/authentication traffic stays separate.
fn forwarding_admission(
    state: &AppState,
    req: &Request<Body>,
) -> Result<Option<fairness::Lease>, Response<Body>> {
    let ip = peer_ip(req, state.trust_forwarded);
    if ip.is_some_and(|ip| {
        state
            .blocked
            .lock()
            .unwrap()
            .iter()
            .any(|net| in_net(ip, *net))
    }) {
        return Err(status(StatusCode::FORBIDDEN));
    }
    if req.method() != axum::http::Method::POST {
        return Ok(None);
    }
    let Some(id) = req.uri().path().strip_prefix("/v1/q/") else {
        return Ok(None);
    };
    let secret = state.ohttp_ids.lock().unwrap().get(id).cloned();
    let key = secret
        .as_ref()
        .map(|s| sha256_hex(s.as_bytes()))
        .unwrap_or_else(|| "unknown-route".into());
    let account = secret.as_ref().and_then(|s| {
        state
            .tunnels
            .lock()
            .unwrap()
            .get(s)
            .and_then(|t| t.bandwidth_account.clone())
    });
    if account
        .as_ref()
        .is_some_and(|a| !state.fairness.account_allowed(a))
    {
        return Err((
            StatusCode::FORBIDDEN,
            axum::Json(serde_json::json!({"error":"bandwidth_blocked"})),
        )
            .into_response());
    }
    state
        .fairness
        .acquire_account(ip, key, account, state.max_inflight)
        .map(Some)
        .map_err(|()| {
            let mut response = status(StatusCode::TOO_MANY_REQUESTS);
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
            response
        })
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
async fn version(State(state): State<AppState>) -> Response<Body> {
    axum::Json(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "api": RELAY_API,
        "auth_required": state.auth.is_some(),
        "features": ["file-share-v1", "http-expose-v1", "account-bandwidth-v1"],
    }))
    .into_response()
    .map(Body::new)
}

/// Immutable public metadata. Only this relay's explicitly selected genesis
/// is available; exact bytes preserve the identity carried by a seed magnet.
async fn swarm_genesis(State(state): State<AppState>, Path(id): Path<String>) -> Response<Body> {
    let Some(swarm) = state
        .mesh
        .as_ref()
        .and_then(|m| m.swarm.as_ref())
        .filter(|s| s.id == id)
    else {
        return status(StatusCode::NOT_FOUND);
    };
    state
        .stats
        .add(NODE_KEY, Class::Control, 0, swarm.bytes().len() as u64);
    Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "public, max-age=31536000, immutable")
        .body(Body::from(swarm.bytes().to_vec()))
        .unwrap()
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

/// Try newest claimed versions first, but trust only a verified candidate.
/// Identical replicas and older records must not multiply signature checks on
/// every directory read. Untrusted sequence fields affect work order only.
fn newest_verified(
    mut copies: Vec<Vec<u8>>,
    mut valid: impl FnMut(&[u8]) -> bool,
) -> Option<Vec<u8>> {
    copies.sort_unstable();
    copies.dedup();
    copies.sort_unstable_by_key(|b| std::cmp::Reverse(record_seq(b)));
    copies.into_iter().find(|b| valid(b))
}

/// `PUT /v1/reg/{id}` — anyone may publish; the signature is the authority
/// (§11.2), so all this checks is validity and freshness.
async fn reg_put(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response<Body> {
    if replica_records(&state) {
        return status(StatusCode::GONE);
    }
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
    if !admit(&mut records, &id, |k, b| {
        aih_ohttp::verify_record(k, b, unix_now()).is_ok()
    }) {
        return status(StatusCode::INSUFFICIENT_STORAGE);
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

/// Room for `key` in a self-certifying store, sweeping expired entries when full.
fn admit(
    map: &mut HashMap<String, Vec<u8>>,
    key: &str,
    valid: impl Fn(&str, &[u8]) -> bool,
) -> bool {
    const CAPACITY: usize = 10_000;
    if map.len() < CAPACITY || map.contains_key(key) {
        return true;
    }
    map.retain(|k, b| valid(k, b));
    map.len() < CAPACITY
}

fn hexs(b: &[u8]) -> String {
    aih_ohttp::hex(b)
}

fn location_namespace(state: &AppState) -> String {
    aih_swarm::namespace(state.mesh.as_ref().and_then(|m| m.swarm.as_deref()))
}

fn verified_location(
    state: &AppState,
    key: &str,
    blob: &[u8],
) -> Option<aih_swarm::location::Location> {
    let location = aih_swarm::location::verify(blob, key, &location_namespace(state)).ok()?;
    if !location.fresh(unix_now()) {
        return None;
    }
    if let Some(swarm) = state.mesh.as_ref().and_then(|m| m.swarm.as_ref()) {
        if location
            .body
            .relays
            .iter()
            .any(|r| swarm.endpoint(r).is_err())
        {
            return None;
        }
    }
    Some(location)
}

async fn location_put(
    State(state): State<AppState>,
    Path(key): Path<String>,
    body: axum::body::Bytes,
) -> Response<Body> {
    if state
        .mesh
        .as_ref()
        .and_then(|m| m.swarm.as_ref())
        .is_some_and(|s| s.replica_directory())
    {
        return status(StatusCode::GONE);
    }
    if body.len() > aih_swarm::location::MAX_BYTES {
        return status(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let Some(location) = verified_location(&state, &key, &body) else {
        return status(StatusCode::FORBIDDEN);
    };
    let mut locations = state.locations.lock().unwrap();
    if let Some(old) = locations.get(&key) {
        if old.as_slice() == body.as_ref() {
            return status(StatusCode::NO_CONTENT);
        }
        if record_seq(old) >= location.sequence {
            return status(StatusCode::CONFLICT);
        }
    }
    const CAPACITY: usize = 10_000;
    if locations.len() >= CAPACITY && !locations.contains_key(&key) {
        locations.retain(|key, blob| verified_location(&state, key, blob).is_some());
        if locations.len() >= CAPACITY {
            return status(StatusCode::INSUFFICIENT_STORAGE);
        }
    }
    locations.insert(key.clone(), body.to_vec());
    drop(locations);
    if let Some(mesh) = &state.mesh {
        mesh.cluster
            .lock()
            .unwrap()
            .set(&format!("loc/{key}"), Some(hexs(&body)));
    }
    state
        .stats
        .add(NODE_KEY, Class::Control, body.len() as u64, 0);
    status(StatusCode::NO_CONTENT)
}

async fn location_get(State(state): State<AppState>, Path(key): Path<String>) -> Response<Body> {
    if state
        .mesh
        .as_ref()
        .and_then(|m| m.swarm.as_ref())
        .is_some_and(|s| s.replica_directory())
    {
        return status(StatusCode::GONE);
    }
    let local = state.locations.lock().unwrap().get(&key).cloned();
    let mut copies = local.into_iter().collect::<Vec<_>>();
    if let Some(mesh) = &state.mesh {
        let c = mesh.cluster.lock().unwrap();
        copies.extend(
            c.alive()
                .iter()
                .filter_map(|d| {
                    d.kv.get(&format!("loc/{key}"))
                        .and_then(|e| e.value.as_deref())
                })
                .filter(|value| value.len() <= aih_swarm::location::MAX_BYTES * 2)
                .filter_map(aih_ohttp::unhex),
        );
    }
    // Directory data is untrusted. Clients enforce their pinned key and
    // durable sequence floor; serving a lease never promotes a client route.
    match newest_verified(copies, |b| verified_location(&state, &key, b).is_some()) {
        Some(blob) => {
            state
                .stats
                .add(NODE_KEY, Class::Control, 0, blob.len() as u64);
            record_response(blob)
        }
        None => status(StatusCode::NOT_FOUND),
    }
}

/// `GET /v1/reg/{id}` — newest verified copy, whether local or gossiped.
/// The client re-verifies the signature, so staleness is the only risk and
/// seq bounds that.
fn replica_records(state: &AppState) -> bool {
    state
        .mesh
        .as_ref()
        .and_then(|m| m.swarm.as_ref())
        .is_some_and(|s| s.replica_records())
}

async fn reg_get(State(state): State<AppState>, Path(id): Path<String>) -> Response<Body> {
    if replica_records(&state) {
        return status(StatusCode::GONE);
    }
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
    let cached = local.lock().unwrap().get(id).cloned();
    let Some(mesh) = state.mesh.as_ref() else {
        return cached.filter(&fresh);
    };
    let best = {
        let c = mesh.cluster.lock().unwrap();
        let key = format!("{prefix}/{id}");
        c.alive()
            .iter()
            .filter_map(|d| d.kv.get(&key).and_then(|e| e.value.as_deref()))
            .filter_map(aih_ohttp::unhex)
            .filter(&fresh)
            .chain(cached.filter(&fresh))
            .max_by_key(|b| record_seq(b))
    };
    // Retain verified progress even if the advertising peer later disappears.
    // Recheck after dropping the cluster lock: a concurrent PUT may have won.
    let mut stored = local.lock().unwrap();
    if let Some(current) = stored.get(id) {
        if best
            .as_ref()
            .is_none_or(|b| record_seq(current) >= record_seq(b))
        {
            return fresh(current).then(|| current.clone());
        }
    }
    if let Some(blob) = &best {
        stored.insert(id.to_string(), blob.clone());
    }
    best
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
    if !admit(&mut boxes, &id, |k, b| {
        aih_ohttp::verify_box(k, b, unix_now()).is_ok()
    }) {
        return status(StatusCode::INSUFFICIENT_STORAGE);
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
    budget: Option<axum::Extension<fairness::Lease>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response<Body> {
    let started = std::time::Instant::now();
    let ip = ip.map(|e| e.0 .0);
    let secret = state.ohttp_ids.lock().unwrap().get(&id).cloned();
    let Some(secret) = secret else {
        if let Some(mesh) = state
            .mesh
            .as_ref()
            .filter(|m| !m.swarm.as_ref().is_some_and(|s| s.replica_routes()))
        {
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
    if budget.as_ref().is_some_and(|b| {
        !b.matches_target(
            &sha256_hex(secret.as_bytes()),
            tunnel.bandwidth_account.as_deref(),
        )
    }) {
        return status(StatusCode::CONFLICT);
    }
    let Ok(_slot) = tunnel.inflight.clone().try_acquire_owned() else {
        return status(StatusCode::TOO_MANY_REQUESTS);
    };
    let mut down = Request::builder()
        .method("POST")
        .uri("http://aih/ohttp")
        .header("x-aih-ohttp-route", &id);
    if let Some(ct) = headers.get(header::CONTENT_TYPE) {
        down = down.header(header::CONTENT_TYPE, ct);
    }
    let req_len = body.len() as u64;
    let down = down.body(Body::from(body)).unwrap();
    let mut send = tunnel.send;
    // Bounded: a tunnel that just reconnected can be registered but not yet
    // ready to send, and an unbounded ready() there hangs the request forever
    // (a reconnecting `aih vnc` POST would never retry). A timeout makes it a
    // 502 the client retries through.
    match tokio::time::timeout(Duration::from_secs(3), send.ready()).await {
        Ok(Ok(())) => {}
        _ => return status(StatusCode::BAD_GATEWAY),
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
struct TunnelSample {
    key: String,
    generation: u64,
    rx: u64,
    tx: u64,
}

/// Keep exactly the current connections' watermarks. A reconnect is a new
/// counter lifetime even when it has already exceeded its predecessor's bytes.
fn tunnel_sample_deltas(
    last: &mut HashMap<String, (u64, u64, u64)>,
    live: Vec<TunnelSample>,
) -> Vec<(String, u64, u64)> {
    let mut current = HashMap::with_capacity(live.len());
    let mut deltas = Vec::with_capacity(live.len());
    for TunnelSample {
        key,
        generation,
        rx,
        tx,
    } in live
    {
        let delta = match last.get(&key).copied() {
            Some((old_generation, prx, ptx))
                if generation == old_generation && rx >= prx && tx >= ptx =>
            {
                (rx - prx, tx - ptx)
            }
            _ => (rx, tx),
        };
        current.insert(key.clone(), (generation, rx, tx));
        deltas.push((key, delta.0, delta.1));
    }
    *last = current;
    deltas
}

async fn sample_tunnels(state: AppState, snap_path: String) {
    let mut last = HashMap::new();
    let mut tick = 0u64;
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        tick += 1;
        let live = {
            let tunnels = state.tunnels.lock().unwrap();
            tunnels
                .iter()
                .map(|(secret, t)| {
                    let (rx, tx) = t.bytes.snapshot();
                    TunnelSample {
                        key: sha256_hex(secret.as_bytes()),
                        generation: t.generation,
                        rx,
                        tx,
                    }
                })
                .collect()
        };
        for (key, drx, dtx) in tunnel_sample_deltas(&mut last, live) {
            // Uptime from the same walk: a tunnel present in this sample was
            // up for the minute, which is finer than any question asked of the
            // number and needs no connect/disconnect hook.
            state.stats.add_connected(&key, 60);
            state.stats.add(&key, Class::Tunnel, drx, dtx);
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
    let live: HashMap<_, _> = {
        let tunnels = state.tunnels.lock().unwrap();
        tunnels
            .iter()
            .map(|(secret, t)| {
                (
                    sha256_hex(secret.as_bytes()),
                    (t.transport, t.account.clone(), t.connected_at, t.generation),
                )
            })
            .collect()
    };
    snap.herds_live = live.len();
    for row in &mut snap.herds {
        if let Some((transport, account, connected_at, generation)) = live.get(&row.id) {
            row.transport = Some(transport.to_string());
            row.account = account.clone();
            row.connected_at = Some(*connected_at);
            row.generation = Some(*generation);
        }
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
        let mut seeds = mesh.seeds.clone();
        if let Some(node) = &mesh.admission {
            node.maintain_peers();
            seeds.extend(node.peer_seeds(round));
        }
        let (digest, targets) = {
            let mut c = mesh.cluster.lock().unwrap();
            c.bump_heartbeat();
            (c.digest(), c.targets(&seeds, round))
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
    let (synack, continuation) = gossip_post(
        mesh,
        base,
        &GossipMsg {
            next_nonce: None,
            pulse_version: Some(1),
            pulses: vec![],
            digest: Some(digest.to_vec()),
            delta: vec![],
            releases: mesh.releases.as_ref().map(|r| r.message(None, true)),
        },
        None,
    )?;
    validate_delta(mesh, &synack.delta)?;
    let release_ack = match (&mesh.releases, &synack.releases) {
        (Some(local), Some(remote)) => Some(local.respond(remote, false)?),
        _ => None,
    };
    let (ack, pulses) = {
        let mut c = mesh.cluster.lock().unwrap();
        c.apply(synack.delta);
        c.apply_pulses(synack.pulses);
        synack
            .digest
            .map(|d| c.delta_with_pulses(&d, synack.pulse_version == Some(1)))
            .unwrap_or_default()
    };
    if !ack.is_empty()
        || !pulses.is_empty()
        || release_ack.as_ref().is_some_and(|r| !r.delta.is_empty())
    {
        gossip_post(
            mesh,
            base,
            &GossipMsg {
                next_nonce: None,
                pulse_version: Some(1),
                pulses,
                digest: None,
                delta: ack,
                releases: release_ack,
            },
            continuation,
        )?;
    }
    Ok(())
}

const GOSSIP_WIRE_HEADER: &str = "x-aih-gossip-wire";

fn gossip_post(
    mesh: &Mesh,
    base: &str,
    msg: &GossipMsg,
    continuation: Option<admission::Continuation>,
) -> Result<(GossipMsg, Option<admission::Continuation>), Box<dyn std::error::Error>> {
    if let Some(admission) = &mesh.admission {
        admission.swarm.endpoint(base)?;
        return admission.post_next(mesh, base, msg, continuation, msg.digest.is_some());
    }
    let compact = mesh.compression && mesh.compressed_peers.lock().unwrap().contains(base);
    // Start at v1 until a successful response explicitly advertises v2. If a
    // peer rolls back, retry v1 and forget its capability without changing auth.
    for version in if compact { &[2, 1][..] } else { &[1][..] } {
        let (payload, gzip) = gossip_wire::encode(msg, *version == 2)?;
        let mut req = mesh
            .agent
            .post(&format!("{base}/v{version}/gossip"))
            .set("content-type", "application/json");
        if gzip {
            req = req.set("content-encoding", "gzip");
        }
        if let Some(k) = &mesh.key {
            req = req.set(CLUSTER_HEADER, k);
        }
        if let Some(swarm) = &mesh.swarm {
            swarm.endpoint(base)?;
            req = req.set(SWARM_HEADER, &swarm.id);
        }
        let response = match req.send_bytes(&payload) {
            Err(ureq::Error::Status(401 | 404 | 405, _)) if *version == 2 => {
                mesh.compressed_peers.lock().unwrap().remove(base);
                continue;
            }
            response => response?,
        };
        if response.header(SWARM_HEADER) != mesh.swarm.as_ref().map(|s| s.id.as_str()) {
            return Err("gossip response belongs to another swarm".into());
        }
        let supports_v2 = response.header(GOSSIP_WIRE_HEADER) == Some("2");
        let encoding = response.header("content-encoding").map(str::to_string);
        let decoded = gossip_wire::decode(response.into_reader(), encoding.as_deref())?;
        let mut peers = mesh.compressed_peers.lock().unwrap();
        if supports_v2 && peers.len() < 4096 {
            peers.insert(base.to_string());
        } else if !supports_v2 {
            peers.remove(base);
        }
        return Ok((decoded, None));
    }
    Err("gossip negotiation failed".into())
}

fn validate_delta(mesh: &Mesh, docs: &[NodeDoc]) -> Result<(), String> {
    if mesh.swarm.as_ref().is_some_and(|s| s.replica_routes())
        && docs.iter().any(|d| {
            d.kv.keys()
                .any(|k| k.starts_with("att/") || k.starts_with("reg/"))
        })
    {
        return Err("replica swarm refuses attachment gossip".into());
    }
    if mesh.swarm.as_ref().is_some_and(|s| s.replica_records())
        && docs.iter().any(|d| {
            d.kv.keys()
                .any(|k| k.starts_with("rec/") || k.starts_with("loc/"))
        })
    {
        return Err("replica swarm refuses legacy record gossip".into());
    }
    if let Some(admission) = &mesh.admission {
        if docs.iter().any(|d| !admission.valid_doc(d)) {
            return Err("gossip advertises an unadmitted node".into());
        }
        for doc in docs {
            admission.remember_peer(doc);
        }
        return Ok(());
    }
    if let Some(swarm) = &mesh.swarm {
        for doc in docs {
            swarm.endpoint(&doc.url)?;
            if doc.node_id != sha256_hex(doc.url.as_bytes())[..16] {
                return Err("node identity does not match endpoint".into());
            }
        }
    }
    Ok(())
}

fn swarm_response(mesh: &Mesh, mut response: Response<Body>) -> Response<Body> {
    if let Some(swarm) = &mesh.swarm {
        response
            .headers_mut()
            .insert(SWARM_HEADER, HeaderValue::from_str(&swarm.id).unwrap());
    }
    response
}

/// Authenticate before expanding compressed peer input.
fn gossip_auth(mesh: &Mesh, headers: &HeaderMap) -> Result<(), StatusCode> {
    if mesh.admission.is_some() || mesh.swarm.as_ref().is_some_and(|s| s.pinned()) {
        return Err(StatusCode::FORBIDDEN);
    }
    let presented = headers.get(CLUSTER_HEADER).and_then(|v| v.to_str().ok());
    if mesh.key.as_deref() != presented && mesh.key.is_some() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if headers.get(SWARM_HEADER).and_then(|v| v.to_str().ok())
        != mesh.swarm.as_ref().map(|s| s.id.as_str())
    {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

async fn gossip_exchange(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::Json<GossipMsg>,
) -> Response<Body> {
    let size = serde_json::to_vec(&body.0).map_or(0, |b| b.len());
    gossip_reply(&state, &headers, body.0, size, false)
}

async fn gossip_exchange_v2(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response<Body> {
    let Some(mesh) = &state.mesh else {
        return status(StatusCode::NOT_FOUND);
    };
    if let Err(code) = gossip_auth(mesh, &headers) {
        return status(code);
    }
    let encoding = headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok());
    let msg = match gossip_wire::decode(body.as_ref(), encoding) {
        Ok(msg) => msg,
        Err(_) => return status(StatusCode::BAD_REQUEST),
    };
    gossip_reply(&state, &headers, msg, body.len(), true)
}

async fn admission_challenge(
    State(state): State<AppState>,
    axum::Json(hello): axum::Json<admission::Hello>,
) -> Response<Body> {
    let Some(a) = state.mesh.as_ref().and_then(|m| m.admission.as_ref()) else {
        return status(StatusCode::NOT_FOUND);
    };
    match a.challenge(hello) {
        Ok(reply) => axum::Json(reply).into_response(),
        Err(_) => status(StatusCode::UNAUTHORIZED),
    }
}

async fn public_node_probe(
    State(state): State<AppState>,
    body: axum::body::Bytes,
) -> Response<Body> {
    let Some(node) = state.mesh.as_ref().and_then(|m| m.admission.as_ref()) else {
        return status(StatusCode::NOT_FOUND);
    };
    let Ok(request) = serde_json::from_slice(&body) else {
        return status(StatusCode::BAD_REQUEST);
    };
    match node.public_probe(request, state.drain.deadline()) {
        Ok(reply) => axum::Json(reply).into_response(),
        Err(_) => status(StatusCode::FORBIDDEN),
    }
}

/// Direct replica RPC: no gossip insertion, recursive lookup or forwarding.
async fn directory_replica(
    State(state): State<AppState>,
    body: axum::body::Bytes,
) -> Response<Body> {
    replica_rpc(state, body, aih_swarm::directory::Kind::Location).await
}

async fn encryption_record_replica(
    State(state): State<AppState>,
    body: axum::body::Bytes,
) -> Response<Body> {
    replica_rpc(state, body, aih_swarm::directory::Kind::EncryptionRecord).await
}

async fn route_replica(State(state): State<AppState>, body: axum::body::Bytes) -> Response<Body> {
    replica_rpc(state, body, aih_swarm::directory::Kind::Route).await
}

async fn replica_rpc(
    state: AppState,
    body: axum::body::Bytes,
    kind: aih_swarm::directory::Kind,
) -> Response<Body> {
    use aih_swarm::directory::{Request, Status};
    let Some(node) = state.mesh.as_ref().and_then(|m| m.admission.clone()) else {
        return status(StatusCode::NOT_FOUND);
    };
    let Ok(request) = serde_json::from_slice::<Request>(&body) else {
        return status(StatusCode::BAD_REQUEST);
    };
    if request.kind != kind {
        return status(StatusCode::BAD_REQUEST);
    }
    static SLOTS: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
        std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(4)));
    let Ok(permit) = SLOTS.clone().try_acquire_owned() else {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    };
    match tokio::task::spawn_blocking(move || -> Result<_, String> {
        let _permit = permit;
        request.challenge(&node.swarm)?;
        if request.node.origin != node.origin {
            return Err("directory request belongs to another origin".into());
        }
        node.own_permission()?;
        let now = unix_now();
        let (result, value) = {
            let cache = match kind {
                aih_swarm::directory::Kind::Location => &state.directory,
                aih_swarm::directory::Kind::EncryptionRecord => &state.record_directory,
                aih_swarm::directory::Kind::Route => &state.route_directory,
            };
            let mut cache = cache.lock().unwrap();
            if let Some(raw) = &request.value {
                if state.drain.deadline().is_some() {
                    return Err("directory is draining new publications".into());
                }
                let blob = aih_swarm::discovery::unhex(raw, kind.max_bytes())?;
                (cache.put(&node.swarm, &request.key, blob, now)?, None)
            } else {
                let value = cache.get(&request.key, now);
                (
                    if value.is_some() {
                        Status::Found
                    } else {
                        Status::Missing
                    },
                    value,
                )
            }
        };
        node.directory_reply(&request, result, value, state.drain.deadline())
    })
    .await
    {
        Ok(Ok(reply)) => axum::Json(reply).into_response(),
        Ok(Err(_)) => status(StatusCode::FORBIDDEN),
        Err(_) => status(StatusCode::SERVICE_UNAVAILABLE),
    }
}

async fn public_peer_lookup(
    State(state): State<AppState>,
    body: axum::body::Bytes,
) -> Response<Body> {
    let Some(mesh) = state.mesh.filter(|m| m.admission.is_some()) else {
        return status(StatusCode::NOT_FOUND);
    };
    let Ok(request) = serde_json::from_slice::<aih_swarm::admission::probe::Request>(&body) else {
        return status(StatusCode::BAD_REQUEST);
    };
    let Some(target) = request
        .target
        .as_ref()
        .and_then(|t| aih_swarm::admission::decode_key(t).ok())
    else {
        return status(StatusCode::BAD_REQUEST);
    };
    // Bound blocking signature/policy work even if requesters disconnect.
    static SLOTS: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
        std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(4)));
    let Ok(permit) = SLOTS.clone().try_acquire_owned() else {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    };
    let deadline = state.drain.deadline();
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let node = mesh.admission.as_ref().unwrap();
        request.validate(&node.swarm)?;
        let peers = node.peer_hints(&target);
        node.public_peers(request, peers, deadline)
    })
    .await
    {
        Ok(Ok(reply)) => axum::Json(reply).into_response(),
        Ok(Err(_)) => status(StatusCode::FORBIDDEN),
        Err(_) => status(StatusCode::SERVICE_UNAVAILABLE),
    }
}

async fn peer_join(State(state): State<AppState>, body: axum::body::Bytes) -> Response<Body> {
    let Some(node) = state.mesh.as_ref().and_then(|m| m.admission.clone()) else {
        return status(StatusCode::NOT_FOUND);
    };
    let Ok(request) = serde_json::from_slice(&body) else {
        return status(StatusCode::BAD_REQUEST);
    };
    // A join can make exactly one callback to a root-admitted origin. Bound
    // concurrent callbacks separately from ordinary public lookup requests.
    static SLOTS: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
        std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(4)));
    let Ok(permit) = SLOTS.clone().try_acquire_owned() else {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    };
    let deadline = state.drain.deadline();
    // Detaching this task on caller disconnect retains its slot until local
    // verification and the bounded callback actually finish.
    match tokio::spawn(async move {
        let _permit = permit;
        node.accept_join(request, deadline).await
    })
    .await
    {
        Ok(Ok(reply)) => axum::Json(reply).into_response(),
        Ok(Err(_)) => status(StatusCode::FORBIDDEN),
        Err(_) => status(StatusCode::SERVICE_UNAVAILABLE),
    }
}

async fn admission_policy(
    State(state): State<AppState>,
    body: axum::body::Bytes,
) -> Response<Body> {
    let Some(a) = state.mesh.as_ref().and_then(|m| m.admission.as_ref()) else {
        return status(StatusCode::NOT_FOUND);
    };
    // Root signatures authorize this endpoint independently of node admission.
    let Ok((issuer, incoming)) = aih_swarm::admission::verify_revocations(&body, &a.swarm) else {
        return status(StatusCode::FORBIDDEN);
    };
    match a.accept_policy(body.to_vec()) {
        Ok(_) => status(StatusCode::NO_CONTENT),
        Err(_) => {
            // Return the signed newer snapshot to a stale sender, including
            // a revoked node no longer selected for outgoing mesh exchanges.
            // Persistence failures must remain retryable, not look delivered.
            if let Ok(blobs) = a.policy_blobs() {
                for blob in blobs {
                    if aih_swarm::admission::verify_revocations(&blob, &a.swarm).is_ok_and(
                        |(root, p)| {
                            root == issuer && p.sequence >= incoming.sequence && blob != body
                        },
                    ) {
                        return Response::builder()
                            .status(StatusCode::CONFLICT)
                            .body(Body::from(blob))
                            .unwrap();
                    }
                }
            }
            status(StatusCode::SERVICE_UNAVAILABLE)
        }
    }
}

async fn release_get(State(state): State<AppState>, Path(channel): Path<String>) -> Response<Body> {
    let Some(runtime) = state.mesh.as_ref().and_then(|m| m.releases.clone()) else {
        return status(StatusCode::NOT_FOUND);
    };
    let Ok(channel) = serde_json::from_value::<aih_swarm::release::Channel>(channel.into()) else {
        return status(StatusCode::NOT_FOUND);
    };
    match releases::work(move || runtime.current(channel)).await {
        Ok(Some(blob)) => Response::builder()
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::from(blob))
            .unwrap(),
        Ok(None) => status(StatusCode::NOT_FOUND),
        Err(_) => status(StatusCode::SERVICE_UNAVAILABLE),
    }
}

async fn artifact_get(State(state): State<AppState>, Path(hash): Path<String>) -> Response<Body> {
    let Some(mesh) = &state.mesh else {
        return status(StatusCode::NOT_FOUND);
    };
    let (Some(directory), Some(releases), Some(admission)) = (
        mesh.artifact_dir.clone(),
        mesh.releases.clone(),
        mesh.admission.clone(),
    ) else {
        return status(StatusCode::NOT_FOUND);
    };
    static SLOTS: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
        std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(2)));
    let Ok(permit) = SLOTS.clone().try_acquire_owned() else {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    };
    let opened = releases::work(move || {
        admission.artifact_permission()?;
        releases
            .open_artifact(&directory, &hash)
            .map(|(file, length)| (file, length, permit))
    })
    .await;
    let (file, length, permit) = match opened {
        Ok(Ok(opened)) => opened,
        Ok(Err(_)) => return status(StatusCode::NOT_FOUND),
        Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let (sender, receiver) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, std::io::Error>>(1);
    // Producer owns a permit even while a slow HTTP reader stops polling its
    // body. The absolute timeout then releases the slot and closes the stream.
    tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let _permit = permit;
        let mut file = tokio::fs::File::from_std(file).take(length);
        let _ = tokio::time::timeout(Duration::from_secs(60), async move {
            loop {
                let mut chunk = vec![0; 64 * 1024];
                match file.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => {
                        chunk.truncate(n);
                        if sender.send(Ok(chunk.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(error) => {
                        let _ = sender.send(Err(error)).await;
                        break;
                    }
                }
            }
        })
        .await;
    });
    let stream = futures_util::stream::unfold(receiver, |mut receiver| async move {
        receiver.recv().await.map(|chunk| (chunk, receiver))
    });
    Response::builder()
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, length)
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from_stream(stream))
        .unwrap()
}

async fn release_put(
    State(state): State<AppState>,
    Path(channel): Path<String>,
    body: axum::body::Bytes,
) -> Response<Body> {
    let Some(mesh) = &state.mesh else {
        return status(StatusCode::NOT_FOUND);
    };
    let (Some(runtime), Some(swarm)) = (&mesh.releases, &mesh.swarm) else {
        return status(StatusCode::NOT_FOUND);
    };
    let Ok(channel) = serde_json::from_value::<aih_swarm::release::Channel>(channel.into()) else {
        return status(StatusCode::NOT_FOUND);
    };
    let runtime = runtime.clone();
    let swarm = swarm.clone();
    // Root signatures authorize announcement injection; no relay credential
    // grants executable authority. Expired announcements still carry floors.
    match releases::work(move || {
        let Ok(release) = aih_swarm::release::verify(&body, &swarm) else {
            return status(StatusCode::FORBIDDEN);
        };
        if release.manifest().channel != channel {
            return status(StatusCode::BAD_REQUEST);
        }
        match runtime.accept(&body) {
            Ok(()) => status(StatusCode::NO_CONTENT),
            Err(_) => match runtime.current(channel) {
                Some(current)
                    if aih_swarm::release::verify(&current, &swarm).is_ok_and(|v| {
                        v.manifest().sequence >= release.manifest().sequence && current != body
                    }) =>
                {
                    Response::builder()
                        .status(StatusCode::CONFLICT)
                        .body(Body::from(current))
                        .unwrap()
                }
                _ => status(StatusCode::SERVICE_UNAVAILABLE),
            },
        }
    })
    .await
    {
        Ok(reply) => reply,
        Err(_) => status(StatusCode::SERVICE_UNAVAILABLE),
    }
}

async fn gossip_exchange_v3(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response<Body> {
    let Some(mesh) = &state.mesh else {
        return status(StatusCode::NOT_FOUND);
    };
    let Some(a) = &mesh.admission else {
        return status(StatusCode::NOT_FOUND);
    };
    let field = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    if field(SWARM_HEADER) != Some(a.swarm.id.as_str()) {
        return status(StatusCode::FORBIDDEN);
    }
    let gzip = match field("content-encoding") {
        None => false,
        Some("gzip") => true,
        _ => return status(StatusCode::BAD_REQUEST),
    };
    let (Some(nonce), Some(proof)) = (field(admission::NONCE), field(admission::PROOF)) else {
        return status(StatusCode::UNAUTHORIZED);
    };
    let (peer, nonce, next_nonce) = match a.authenticate_next(
        nonce,
        proof,
        &body,
        gzip,
        field(admission::NEXT) == Some("1"),
    ) {
        Ok(peer) => peer,
        Err(_) => return status(StatusCode::UNAUTHORIZED),
    };
    let msg = match gossip_wire::decode(body.as_ref(), gzip.then_some("gzip")) {
        Ok(msg) => msg,
        Err(_) => return status(StatusCode::BAD_REQUEST),
    };
    if validate_delta(mesh, &msg.delta).is_err() {
        return status(StatusCode::FORBIDDEN);
    }
    let release_reply = match (&mesh.releases, msg.releases) {
        (Some(local), Some(remote)) => {
            let local = local.clone();
            match releases::work(move || local.respond(&remote, remote.known.is_some())).await {
                Ok(Ok(reply)) => Some(reply),
                Ok(Err(_)) => return status(StatusCode::BAD_REQUEST),
                Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
            }
        }
        _ => None,
    };
    let reply = {
        let mut cluster = mesh.cluster.lock().unwrap();
        cluster.apply(msg.delta);
        cluster.apply_pulses(msg.pulses);
        let (delta, pulses) = msg
            .digest
            .as_ref()
            .map(|d| cluster.delta_with_pulses(d, msg.pulse_version == Some(1)))
            .unwrap_or_default();
        GossipMsg {
            next_nonce,
            pulse_version: Some(1),
            pulses,
            digest: msg.digest.as_ref().map(|_| cluster.digest()),
            releases: release_reply,
            delta,
        }
    };
    let (payload, gzip) = match gossip_wire::encode(&reply, mesh.compression) {
        Ok(encoded) => encoded,
        Err(_) => return status(StatusCode::PAYLOAD_TOO_LARGE),
    };
    let proof = match a.response_proof(peer, nonce, &payload, gzip) {
        Ok(proof) => proof,
        Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    state.stats.add(
        NODE_KEY,
        Class::Control,
        body.len() as u64,
        payload.len() as u64,
    );
    let mut response = Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .header(admission::PROOF, proof);
    if gzip {
        response = response.header(header::CONTENT_ENCODING, "gzip");
    }
    swarm_response(mesh, response.body(Body::from(payload)).unwrap())
}

fn gossip_reply(
    state: &AppState,
    headers: &HeaderMap,
    msg: GossipMsg,
    size: usize,
    compact: bool,
) -> Response<Body> {
    let Some(mesh) = &state.mesh else {
        return status(StatusCode::NOT_FOUND);
    };
    if let Err(code) = gossip_auth(mesh, headers) {
        return status(code);
    }
    if validate_delta(mesh, &msg.delta).is_err() {
        return status(StatusCode::BAD_REQUEST);
    }
    let reply = {
        let mut c = mesh.cluster.lock().unwrap();
        c.apply(msg.delta);
        c.apply_pulses(msg.pulses);
        let (delta, pulses) = msg
            .digest
            .as_ref()
            .map(|d| c.delta_with_pulses(d, msg.pulse_version == Some(1)))
            .unwrap_or_default();
        GossipMsg {
            next_nonce: None,
            pulse_version: Some(1),
            pulses,
            // ACKs terminate the exchange; another full digest is wasted.
            releases: None,
            digest: msg.digest.as_ref().map(|_| c.digest()),
            delta,
        }
    };
    let (payload, gzip) = match gossip_wire::encode(&reply, compact && mesh.compression) {
        Ok(encoded) => encoded,
        Err(_) => return status(StatusCode::PAYLOAD_TOO_LARGE),
    };
    state
        .stats
        .add(NODE_KEY, Class::Control, size as u64, payload.len() as u64);
    let mut response = Response::builder().header(header::CONTENT_TYPE, "application/json");
    if mesh.compression {
        response = response.header(GOSSIP_WIRE_HEADER, "2");
    }
    if gzip {
        response = response.header(header::CONTENT_ENCODING, "gzip");
    }
    swarm_response(mesh, response.body(Body::from(payload)).unwrap())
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
    swarm_response(mesh, axum::Json(&rows).into_response().map(Body::new))
}

/// Redirect a verified routing lookup to its owner.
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
    if state.drain.active() {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    }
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
    let lease = match &state.auth {
        Some(auth) => {
            let ticket = headers
                .get("x-aih-tunnel-ticket")
                .and_then(|h| h.to_str().ok())
                .unwrap_or("");
            let id = headers.get("x-aih-ohttp-id").and_then(|h| h.to_str().ok());
            let proof = headers
                .get("x-aih-ohttp-proof")
                .and_then(|h| h.to_str().ok());
            match auth.consume(ticket, &secret, id, proof) {
                Ok(lease) => Some(lease),
                Err(_) => {
                    return (
                        StatusCode::UNAUTHORIZED,
                        axum::Json(serde_json::json!({"error":"login_required"})),
                    )
                        .into_response()
                }
            }
        }
        None => None,
    };
    state.stats.report_type(
        &sha256_hex(secret.as_bytes()),
        headers.get("x-aih-herd-type").and_then(|v| v.to_str().ok()),
    );
    let ohttp_id = accept_ohttp_id(&headers, &secret);
    let scratch = headers
        .get("x-aih-herd-type")
        .is_some_and(|v| v == "scratch");
    // Most tunnels carry small updates. The default eagerly allocates 128 KiB
    // per socket; 8 KiB keeps idle herds cheap and still grows for large frames.
    ws.read_buffer_size(8 * 1024)
        .on_upgrade(move |socket| serve_tunnel(state, secret, ohttp_id, socket, lease, scratch))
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

/// Leave connection credit for every admitted stream and two presence/control
/// requests. Otherwise a few unread 2-MiB streams exhaust hyper's 5-MiB
/// connection window and block unrelated clients despite free admission slots.
fn tunnel_h2_windows(inflight: usize, requested: u32) -> (u32, u32) {
    let streams = inflight.min(4096) as u32 + 2;
    let stream = requested.min(0x7fff_ffff / streams);
    (stream, streams * stream)
}

async fn serve_tunnel(
    state: AppState,
    secret: String,
    ohttp_id: Option<String>,
    socket: WebSocket,
    lease: Option<Arc<AtomicU64>>,
    scratch: bool,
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
    let (stream_window, connection_window) =
        tunnel_h2_windows(state.max_inflight, state.tunnel_stream_window_bytes);
    let (send, conn) = match hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .initial_stream_window_size(stream_window)
        .initial_connection_window_size(connection_window)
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
        // hyper reports a clean end as `Ok`; anything else is worth the reason,
        // decoded down to the h2 GOAWAY/RST code where Display hides it.
        async move { conn.await.err().map(|e| err_chain(&e)) },
        lease,
        scratch,
    )
    .await;
}

/// Recheck placement after asynchronous transport setup, under the same lock
/// as insertion. Several admitted handshakes may have passed the early check.
fn place_tunnel(state: &AppState, secret: &str, tunnel: Tunnel, scratch: bool) -> bool {
    let mut placements = state.tunnels.lock().unwrap();
    if state.drain.active() {
        return false;
    }
    if at_capacity(
        placements.len(),
        state.max_tunnels,
        placements.contains_key(secret),
    ) {
        warn!("tunnel refused: at --max-tunnels after handshake");
        return false;
    }
    state
        .stats
        .connected(&sha256_hex(secret.as_bytes()), scratch);
    placements.insert(secret.to_owned(), tunnel);
    true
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
    lease: Option<Arc<AtomicU64>>,
    scratch: bool,
) {
    let t_up = std::time::Instant::now();
    let close_quic = match &send {
        Sender::Quic(conn, _) => Some(conn.clone()),
        _ => None,
    };
    let bytes_snap = Arc::clone(&bytes);
    let generation = state.generations.fetch_add(1, Ordering::Relaxed);
    let account = state
        .auth
        .as_ref()
        .zip(lease.as_ref())
        .and_then(|(auth, lease)| auth.account_for_lease(lease));
    let bandwidth_account = state
        .auth
        .as_ref()
        .zip(lease.as_ref())
        .and_then(|(auth, lease)| auth.bandwidth_for_lease(lease));
    let connected_at = stats::now_secs();
    let herd_hash = gossip::sha256_hex(secret.as_bytes());
    if !place_tunnel(
        &state,
        &secret,
        Tunnel {
            send,
            inflight: Arc::new(Semaphore::new(state.max_inflight)),
            generation,
            bytes,
            transport,
            account: account.clone(),
            bandwidth_account,
            connected_at,
        },
        scratch,
    ) {
        if let Some(lease) = lease {
            lease.store(0, Ordering::Relaxed);
        }
        if let Some(conn) = close_quic {
            conn.close(0u32.into(), b"tunnel placement unavailable");
        }
        return;
    }
    {
        // Registration and mesh publication belong to this generation. A newer
        // handshake may have replaced it after placement.
        let tunnels = state.tunnels.lock().unwrap();
        if tunnels
            .get(&secret)
            .is_some_and(|t| t.generation == generation)
        {
            if let Some(id) = &ohttp_id {
                state
                    .ohttp_ids
                    .lock()
                    .unwrap()
                    .insert(id.clone(), secret.clone());
            }
            if let Some(mesh) = state
                .mesh
                .as_ref()
                .filter(|m| !m.swarm.as_ref().is_some_and(|s| s.replica_routes()))
            {
                let mut c = mesh.cluster.lock().unwrap();
                c.set(&reg_key(&secret), Some("1".into()));
                if let Some(id) = &ohttp_id {
                    c.set(&format!("att/{id}"), Some("1".into()));
                }
            }
        }
    }
    info!(%herd_hash, generation, transport, account = account.as_deref().unwrap_or(""), connected_at, "tunnel up");

    // Poll the connection driver alongside probes: H2 cannot answer without it.
    let reason = tokio::select! {
        reason = ended => reason,
        _ = auth::expired(lease.clone()) => Some("login authorization expired".into()),
        _ = presence::monitor(&state, &secret, generation) => None,
    };
    let (rx, tx) = bytes_snap.snapshot();
    let up_s = t_up.elapsed().as_secs();
    match reason {
        Some(e) => {
            warn!(%e, %herd_hash, generation, transport, account = account.as_deref().unwrap_or(""), connected_at, up_s, rx, tx, "tunnel closed")
        }
        None => {
            info!(%herd_hash, generation, transport, account = account.as_deref().unwrap_or(""), connected_at, up_s, rx, tx, "tunnel closed")
        }
    }

    if let Some(lease) = lease {
        lease.store(0, Ordering::Relaxed);
    }
    if let Some(conn) = close_quic {
        conn.close(0u32.into(), b"tunnel ended");
    }
    evict(&state, &secret, generation);
}

/// Only evict ourselves: a reconnect may already have taken our place. The
/// ids and the mesh keys go under the same `tunnels` lock as the generation
/// check, because a reconnect registers with the *same* secret, and pruning
/// by secret after the lock was released took a replacement's route with it.
fn evict(state: &AppState, secret: &str, generation: u64) {
    let mut tunnels = state.tunnels.lock().unwrap();
    if !tunnels
        .get(secret)
        .is_some_and(|t| t.generation == generation)
    {
        return;
    }
    tunnels.remove(secret);
    state.stats.disconnected(&sha256_hex(secret.as_bytes()));
    // Every id, not just the one claimed at dial: a tunnel may have picked
    // up more while it was up, and an id left pointing at a dead tunnel
    // answers 502 instead of routing to the herd's reconnection.
    let orphans: Vec<String> = {
        let mut ids = state.ohttp_ids.lock().unwrap();
        let mine: Vec<String> = ids.owned(secret).cloned().collect();
        for id in &mine {
            ids.remove(id);
        }
        mine
    };
    if let Some(mesh) = state
        .mesh
        .as_ref()
        .filter(|m| !m.swarm.as_ref().is_some_and(|s| s.replica_routes()))
    {
        let mut c = mesh.cluster.lock().unwrap();
        c.set(&reg_key(secret), None);
        for id in &orphans {
            c.set(&format!("att/{id}"), None);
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

    // Keep aliases and their publication under the live generation's lock,
    // in the same order as presence and eviction.
    let tunnels = state.tunnels.lock().unwrap();
    if !tunnels.contains_key(&secret) {
        return status(StatusCode::BAD_GATEWAY);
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
    if let Some(mesh) = state
        .mesh
        .as_ref()
        .filter(|m| !m.swarm.as_ref().is_some_and(|s| s.replica_routes()))
    {
        let mut c = mesh.cluster.lock().unwrap();
        c.set(&format!("att/{id}"), claimed.then(|| "1".into()));
    }
    status(StatusCode::NO_CONTENT)
}

// Plaintext application forwarding is deliberately unavailable. The tunnel
// credential belongs to the relay control plane, not to a paired device.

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

    #[test]
    fn tunnel_samples_reset_on_generation_and_forget_departed_identities() {
        let mut last = HashMap::from([
            ("same".to_owned(), (1, 10, 20)),
            ("reconnected".to_owned(), (1, 10, 20)),
            ("gone".to_owned(), (1, 100, 200)),
        ]);
        let samples = vec![
            TunnelSample {
                key: "same".into(),
                generation: 1,
                rx: 15,
                tx: 30,
            },
            TunnelSample {
                key: "reconnected".into(),
                generation: 2,
                rx: 100,
                tx: 200,
            },
        ];
        assert_eq!(
            tunnel_sample_deltas(&mut last, samples),
            vec![("same".into(), 5, 10), ("reconnected".into(), 100, 200),]
        );
        assert_eq!(last.len(), 2);
        assert!(!last.contains_key("gone"));
        assert!(tunnel_sample_deltas(&mut last, vec![]).is_empty());
        assert!(last.is_empty());
    }

    #[test]
    fn fresh_identity_churn_does_not_accumulate_sampler_watermarks() {
        let mut last = HashMap::new();
        for round in 0..1000 {
            let samples = (0..32)
                .map(|i| TunnelSample {
                    key: format!("{round}-{i}"),
                    generation: round,
                    rx: 10,
                    tx: 20,
                })
                .collect();
            assert_eq!(tunnel_sample_deltas(&mut last, samples).len(), 32);
            assert_eq!(last.len(), 32);
        }
    }

    async fn guarded_relay() -> (std::net::SocketAddr, tempfile::TempDir) {
        let cache = tempfile::tempdir().unwrap();
        let state = rustls_acme::AcmeConfig::new(["localhost"])
            .cache(rustls_acme::caches::DirCache::new(cache.path().to_owned()))
            .directory_lets_encrypt(false)
            .state();
        let tls = rustls_acme::rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(state.resolver());
        let acceptor = state.axum_acceptor(Arc::new(tls));
        let handle = axum_server::Handle::new();
        let server = axum_server::bind("127.0.0.1:0".parse().unwrap())
            .handle(handle.clone())
            .acceptor(Guarded {
                inner: acceptor,
                deadline: Duration::from_millis(300),
                idle: Duration::from_secs(300),
            })
            .serve(Router::new().into_make_service());
        tokio::spawn(server);
        (handle.listening().await.unwrap(), cache)
    }

    async fn closed_within(mut conn: tokio::net::TcpStream, limit: Duration) {
        use tokio::io::AsyncReadExt;
        let mut buf = [0u8; 64];
        match tokio::time::timeout(limit, conn.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {}
            Ok(Ok(n)) => panic!("server sent {n} bytes to a stalled handshake"),
            Err(_) => panic!("server held the connection past {limit:?}"),
        }
    }

    #[tokio::test]
    async fn silent_client_is_dropped() {
        let (addr, _cache) = guarded_relay().await;
        let conn = tokio::net::TcpStream::connect(addr).await.unwrap();
        closed_within(conn, Duration::from_secs(3)).await;
    }

    #[tokio::test]
    async fn partial_client_hello_is_dropped() {
        use tokio::io::AsyncWriteExt;
        let (addr, _cache) = guarded_relay().await;
        let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
        conn.write_all(&[0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc])
            .await
            .unwrap();
        closed_within(conn, Duration::from_secs(3)).await;
    }

    #[derive(Clone)]
    struct Passthrough;

    impl<S: Send + 'static> axum_server::accept::Accept<Idle<tokio::net::TcpStream>, S>
        for Passthrough
    {
        type Stream = Idle<tokio::net::TcpStream>;
        type Service = S;
        type Future = std::future::Ready<io::Result<(Idle<tokio::net::TcpStream>, S)>>;
        fn accept(&self, stream: Idle<tokio::net::TcpStream>, service: S) -> Self::Future {
            std::future::ready(Ok((stream, service)))
        }
    }

    async fn plain_guarded_relay() -> std::net::SocketAddr {
        let router = bounded(Router::new().route("/", get(|| async { "ok" })).route(
            "/up",
            axum::routing::post(|_: axum::body::Bytes| async { "ok" }),
        ));
        let handle = axum_server::Handle::new();
        let server = guarded_server("127.0.0.1:0".parse().unwrap(), Passthrough)
            .handle(handle.clone())
            .serve(router.into_make_service());
        tokio::spawn(server);
        handle.listening().await.unwrap()
    }

    async fn until_closed(mut conn: tokio::net::TcpStream) -> (String, Duration) {
        use tokio::io::AsyncReadExt;
        let start = tokio::time::Instant::now();
        let mut out = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            match tokio::time::timeout(Duration::from_secs(1), conn.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => break,
                Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
                Err(_) if start.elapsed() > Duration::from_secs(1000) => {
                    panic!("connection still open after 1000s")
                }
                Err(_) => {}
            }
        }
        (String::from_utf8_lossy(&out).into_owned(), start.elapsed())
    }

    #[tokio::test(start_paused = true)]
    async fn partial_headers_are_dropped() {
        use tokio::io::AsyncWriteExt;
        let addr = plain_guarded_relay().await;
        let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
        conn.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n")
            .await
            .unwrap();
        let (_, elapsed) = until_closed(conn).await;
        assert!(
            elapsed >= Duration::from_secs(30) && elapsed < Duration::from_secs(60),
            "{elapsed:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn slow_body_gets_408() {
        use tokio::io::AsyncWriteExt;
        let addr = plain_guarded_relay().await;
        let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
        conn.write_all(b"POST /up HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n")
            .await
            .unwrap();
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_secs(10)).await;
            if conn.write_all(b"x").await.is_err() {
                break;
            }
        }
        let (response, elapsed) = until_closed(conn).await;
        assert!(response.starts_with("HTTP/1.1 408"), "{response}");
        assert!(elapsed < Duration::from_secs(300), "{elapsed:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn idle_keepalive_connection_is_dropped() {
        use tokio::io::AsyncWriteExt;
        let addr = plain_guarded_relay().await;
        let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
        conn.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let (response, elapsed) = until_closed(conn).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(elapsed <= Duration::from_secs(301), "{elapsed:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn idle_connection_times_out_and_traffic_extends_it() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut peer, io) = tokio::io::duplex(64);
        let mut idle = Idle::new(io, Duration::from_secs(300));
        let mut buf = [0u8; 8];

        tokio::time::sleep(Duration::from_secs(200)).await;
        idle.write_all(b"ping").await.unwrap();
        tokio::time::sleep(Duration::from_secs(200)).await;
        peer.write_all(b"pong").await.unwrap();
        assert_eq!(idle.read(&mut buf).await.unwrap(), 4);

        let start = tokio::time::Instant::now();
        let err = idle.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(start.elapsed(), Duration::from_secs(300));
    }

    #[test]
    fn admit_sweeps_expired_entries_and_refuses_when_full() {
        let mut map: HashMap<String, Vec<u8>> = (0..10_000)
            .map(|i| (i.to_string(), vec![u8::from(i % 2 == 0)]))
            .collect();
        let live = |_: &str, b: &[u8]| b[0] == 1;
        assert!(admit(&mut map, "5", live));
        assert!(admit(&mut map, "new", live));
        assert_eq!(map.len(), 5_000);
        map.retain(|_, b| b[0] == 1);
        map.extend((0..5_000).map(|i| (format!("x{i}"), vec![1])));
        assert!(!admit(&mut map, "new", live));
    }

    #[tokio::test]
    async fn accepted_socket_has_keepalive() {
        use axum_server::accept::Accept;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let guarded = Guarded {
            inner: Passthrough,
            deadline: Duration::from_secs(1),
            idle: Duration::from_secs(300),
        };
        let (server, ()) = guarded.accept(server, ()).await.unwrap();
        let sock = socket2::SockRef::from(&server.io);
        assert!(sock.keepalive().unwrap());
        assert_eq!(sock.tcp_keepalive_time().unwrap(), Duration::from_secs(60));
        assert_eq!(
            sock.tcp_keepalive_interval().unwrap(),
            Duration::from_secs(10)
        );
        assert_eq!(sock.tcp_keepalive_retries().unwrap(), 6);
    }
    use http_body_util::BodyExt;
    use tower::util::ServiceExt;

    async fn h2_sender() -> Sender {
        let (a, _b) = tokio::io::duplex(4096);
        let (send, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .handshake::<_, Body>(TokioIo::new(a))
            .await
            .unwrap();
        tokio::spawn(conn);
        Sender::H2(send)
    }

    async fn placement_fixture(generation: u64) -> Tunnel {
        Tunnel {
            send: h2_sender().await,
            inflight: Arc::new(Semaphore::new(1)),
            generation,
            bytes: Arc::new(wsio::Bytes::default()),
            transport: "ws",
            account: None,
            bandwidth_account: None,
            connected_at: 0,
        }
    }

    #[tokio::test]
    async fn concurrent_completed_handshakes_cannot_overfill_placements() {
        let mut state = mesh_state("https://capacity.example");
        state.max_tunnels = 1;
        let barrier = Arc::new(tokio::sync::Barrier::new(8));
        let mut attempts = Vec::new();
        for i in 0..8 {
            let state = state.clone();
            let barrier = barrier.clone();
            attempts.push(tokio::spawn(async move {
                let tunnel = placement_fixture(i).await;
                barrier.wait().await;
                place_tunnel(&state, &format!("secret-{i}"), tunnel, true)
            }));
        }
        let mut placed = 0;
        for attempt in attempts {
            placed += usize::from(attempt.await.unwrap());
        }
        assert_eq!(placed, 1);
        assert_eq!(state.tunnels.lock().unwrap().len(), 1);
        assert_eq!(state.stats.snapshot().herds_by_type.scratch, 1);
    }

    #[tokio::test]
    async fn final_capacity_check_allows_replacement_but_respects_drain() {
        let mut state = mesh_state("https://capacity.example");
        state.max_tunnels = 1;
        assert!(place_tunnel(
            &state,
            "same",
            placement_fixture(1).await,
            true
        ));
        assert!(place_tunnel(
            &state,
            "same",
            placement_fixture(2).await,
            false
        ));
        assert!(!place_tunnel(
            &state,
            "other",
            placement_fixture(3).await,
            true
        ));
        assert_eq!(state.tunnels.lock().unwrap()["same"].generation, 2);
        assert_eq!(state.stats.snapshot().herds_by_type.scratch, 1);
        {
            let _placements = state.tunnels.lock().unwrap();
            state.drain.begin(10);
        }
        assert!(!place_tunnel(
            &state,
            "same",
            placement_fixture(4).await,
            true
        ));
    }

    /// A reconnect registers with the same secret, so the old tunnel's eviction
    /// must not take the replacement's route with it — and its own eviction
    /// must take everything.
    #[tokio::test]
    async fn eviction_spares_the_replacement_and_clears_itself() {
        let state = mesh_state("https://a.example");
        let secret = "s".repeat(32);
        let id = "ab".repeat(16);
        for generation in [1, 2] {
            state.tunnels.lock().unwrap().insert(
                secret.clone(),
                Tunnel {
                    send: h2_sender().await,
                    inflight: Arc::new(Semaphore::new(1)),
                    generation,
                    bytes: Arc::new(wsio::Bytes::default()),
                    transport: "ws",
                    account: Some("test-account".into()),
                    bandwidth_account: None,
                    connected_at: 123,
                },
            );
            state
                .ohttp_ids
                .lock()
                .unwrap()
                .insert(id.clone(), secret.clone());
        }
        state.stats.connected(&sha256_hex(secret.as_bytes()), true);
        let snap = stats_json(&state);
        let herd = snap
            .herds
            .iter()
            .find(|h| h.id == sha256_hex(secret.as_bytes()))
            .unwrap();
        assert_eq!(herd.account.as_deref(), Some("test-account"));
        assert_eq!(herd.connected_at, Some(123));
        assert_eq!(herd.generation, Some(2));
        evict(&state, &secret, 1);
        assert!(state.tunnels.lock().unwrap().contains_key(&secret));
        assert_eq!(state.ohttp_ids.lock().unwrap().get(&id), Some(&secret));
        for i in 0..300 {
            state
                .stats
                .add(&format!("history{i}"), Class::Control, 1, 1);
        }
        assert!(state
            .stats
            .snapshot()
            .herds
            .iter()
            .any(|h| h.id == sha256_hex(secret.as_bytes())
                && h.herd_type == Some(stats::HerdType::Scratch)));
        evict(&state, &secret, 2);
        assert!(!state.tunnels.lock().unwrap().contains_key(&secret));
        assert!(state.ohttp_ids.lock().unwrap().get(&id).is_none());
    }

    pub(crate) fn mesh_state(url: &str) -> AppState {
        let fairness = fairness::Limiter::new(Default::default());
        let bandwidth = bandwidth::Runtime::memory(fairness.clone());
        AppState {
            drain: Arc::new(drain::State::default()),
            fairness,
            bandwidth,
            tunnel_stream_window_bytes: 1024 * 1024,
            auth: None,
            tunnels: Arc::new(Mutex::new(HashMap::new())),
            generations: Arc::new(AtomicU64::new(0)),
            max_tunnels: 8,
            max_inflight: 8,
            mesh: Some(Arc::new(Mesh {
                artifact_dir: None,
                admission: None,
                releases: None,
                compression: true,
                compressed_peers: Mutex::new(Default::default()),
                swarm: None,
                cluster: Mutex::new(Cluster::new(url, "203.0.113.7")),
                seeds: vec![],
                key: None,
                agent: ureq::AgentBuilder::new().build(),
            })),
            ohttp_ids: Arc::new(Mutex::new(presence::Aliases::default())),
            records: Arc::new(Mutex::new(HashMap::new())),
            locations: Arc::new(Mutex::new(HashMap::new())),
            directory: Arc::new(Mutex::new(aih_swarm::directory::Replicas::default())),
            record_directory: Arc::new(Mutex::new(aih_swarm::directory::Replicas::for_kind(
                aih_swarm::directory::Kind::EncryptionRecord,
                aih_swarm::directory::MAX_RECORDS,
            ))),
            route_directory: Arc::new(Mutex::new(aih_swarm::directory::Replicas::for_kind(
                aih_swarm::directory::Kind::Route,
                aih_swarm::directory::MAX_RECORDS,
            ))),
            presence: Arc::new(Mutex::new(presence::History::default())),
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

    #[tokio::test(start_paused = true)]
    async fn tcp_request_deadline_excludes_account_pacing_but_keeps_body_bounded() {
        let limiter = fairness::Limiter::new(Default::default());
        limiter
            .set_account(
                "account",
                &aih_auth::crypto::BandwidthPolicy {
                    version: 1,
                    mode: aih_auth::crypto::BandwidthMode::Limited,
                    bytes_per_second: 1024,
                    burst_bytes: 1024,
                },
                1,
            )
            .unwrap();
        let router = Router::new()
            .route(
                "/",
                axum::routing::post(
                    |body: axum::body::Bytes| async move { body.len().to_string() },
                ),
            )
            .layer(axum::middleware::from_fn(
                move |mut request: Request<Body>, next: axum::middleware::Next| {
                    let limiter = limiter.clone();
                    async move {
                        let lease = limiter
                            .acquire_account(None, "herd".into(), Some("account".into()), 64)
                            .unwrap();
                        lease.set_pacing_clock(
                            request
                                .extensions()
                                .get::<fairness::PacingClock>()
                                .unwrap()
                                .clone(),
                        );
                        let (parts, body) = request.into_parts();
                        request = Request::from_parts(parts, lease.body(body));
                        next.run(request).await
                    }
                },
            ));
        let started = tokio::time::Instant::now();
        let response = bounded(router)
            .oneshot(
                Request::post("/")
                    .body(Body::from(vec![42; 256 * 1024]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(started.elapsed() >= Duration::from_secs(256));
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "262144"
        );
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
        let mut ids = presence::Aliases::default();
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

    #[tokio::test]
    async fn an_ack_does_not_send_another_full_digest() {
        let state = mesh_state("http://a.test");
        let response = post_gossip(&app(state, None), &GossipMsg::default()).await;
        assert!(response.digest.is_none());
        assert!(response.delta.is_empty());
    }

    #[tokio::test]
    async fn gossip_route_requires_explicit_pulse_negotiation() {
        let state = mesh_state("http://a.test");
        let mesh = state.mesh.clone().unwrap();
        let digest = mesh.cluster.lock().unwrap().digest();
        mesh.cluster.lock().unwrap().bump_heartbeat();
        let router = app(state, None);
        for capability in [None, Some(99), Some(1)] {
            let reply = post_gossip(
                &router,
                &GossipMsg {
                    next_nonce: None,
                    digest: Some(digest.clone()),
                    pulse_version: capability,
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(reply.pulse_version, Some(1));
            if capability == Some(1) {
                assert!(reply.delta.is_empty());
                assert_eq!(reply.pulses.len(), 1);
            } else {
                assert!(reply.pulses.is_empty());
                assert_eq!(reply.delta.len(), 1);
            }
        }
    }

    /// Learning a tunnel through gossip must not revive plaintext forwarding,
    /// either on its owner or on a sibling relay.
    #[tokio::test]
    async fn plaintext_requests_are_refused_even_when_gossip_knows_the_owner() {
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
            next_nonce: None,
            pulse_version: None,
            pulses: vec![],
            releases: None,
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
                next_nonce: None,
                pulse_version: None,
                pulses: vec![],
                releases: None,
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
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let resp = app(b.clone(), None)
            .oneshot(held("/api/questions"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(!resp.headers().contains_key(header::LOCATION));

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

    #[test]
    fn newer_verified_gossip_record_supersedes_a_valid_local_copy() {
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
        state.records.lock().unwrap().insert(keys.id(), blob(5));
        let mut peer = Cluster::new("http://b.test", "");
        peer.set(&format!("rec/{}", keys.id()), Some(hexs(&blob(6))));
        state
            .mesh
            .as_ref()
            .unwrap()
            .cluster
            .lock()
            .unwrap()
            .apply(peer.delta_for(&[]));
        let read = || {
            freshest(&state, &state.records, "rec", &keys.id(), |b| {
                aih_ohttp::verify_record(&keys.id(), b, unix_now()).is_ok()
            })
            .unwrap()
        };
        assert_eq!(record_seq(&read()), 6);
        let mut corrupt = blob(100);
        corrupt[32] ^= 1;
        peer.set(&format!("rec/{}", keys.id()), Some(hexs(&corrupt)));
        state
            .mesh
            .as_ref()
            .unwrap()
            .cluster
            .lock()
            .unwrap()
            .apply(peer.delta_for(&[]));
        // The claimed sequence is not authority without a valid signature.
        assert_eq!(record_seq(&read()), 6);
    }

    #[tokio::test]
    async fn replica_swarm_disables_full_gossip_location_endpoints() {
        assert_replica_endpoints("replicas-v1").await;
    }

    #[tokio::test]
    async fn record_replica_swarm_disables_legacy_record_endpoints_and_gossip() {
        assert_replica_endpoints("replicas-v2").await;
    }

    #[tokio::test]
    async fn route_replica_swarm_disables_attachment_gossip() {
        assert_replica_endpoints("replicas-v3").await;
    }

    async fn assert_replica_endpoints(mode: &str) {
        let roots: Vec<_> = [3, 4]
            .into_iter()
            .map(|seed| {
                let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
                hexs(key.verifying_key().as_bytes())
            })
            .collect();
        let bytes = serde_json::to_vec(&serde_json::json!({
            "version": 2, "name": "replicas", "local_only": true,
            "bootstrap": ["http://127.0.0.1:9"],
            "admission_roots": [roots[0]], "release_roots": [roots[1]],
            "directory": mode
        }))
        .unwrap();
        let swarm = Arc::new(aih_swarm::bootstrap::Swarm::from_bytes(&bytes).unwrap());
        let mut state = mesh_state("http://127.0.0.1:9");
        Arc::get_mut(state.mesh.as_mut().unwrap()).unwrap().swarm = Some(swarm);
        for method in ["GET", "PUT"] {
            let response = app(state.clone(), None)
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(format!("/v1/loc/{}", "11".repeat(32)))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::GONE);
        }
        assert!(state.locations.lock().unwrap().is_empty());
        for method in ["GET", "PUT"] {
            let response = app(state.clone(), None)
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(format!("/v1/reg/{}", "11".repeat(16)))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                if mode != "replicas-v1" {
                    StatusCode::GONE
                } else if method == "GET" {
                    StatusCode::NOT_FOUND
                } else {
                    StatusCode::FORBIDDEN
                }
            );
        }
        let mut peer = Cluster::new("http://127.0.0.1:10", "");
        peer.set("rec/example", Some("signed-or-forged".into()));
        assert_eq!(
            validate_delta(state.mesh.as_ref().unwrap(), &peer.delta_for(&[])).is_err(),
            mode != "replicas-v1"
        );
        assert!(state.records.lock().unwrap().is_empty());
        for prefix in ["reg/", "att/"] {
            let mut peer = Cluster::new("http://127.0.0.1:10", "");
            peer.set(&format!("{prefix}example"), Some("1".into()));
            assert_eq!(
                validate_delta(state.mesh.as_ref().unwrap(), &peer.delta_for(&[])).is_err(),
                mode == "replicas-v3"
            );
        }
    }

    #[tokio::test]
    async fn genesis_endpoint_preserves_exact_bytes_and_never_serves_another_swarm() {
        let mut bytes = serde_json::to_vec(&aih_swarm::bootstrap::Genesis {
            directory: None,
            version: 1,
            name: "metadata".into(),
            local_only: true,
            bootstrap: vec!["http://127.0.0.1:9".into()],
            admission_roots: vec!["01".repeat(32)],
            release_roots: vec!["02".repeat(32)],
            ..Default::default()
        })
        .unwrap();
        bytes.extend_from_slice(b" \n");
        let swarm = Arc::new(aih_swarm::bootstrap::Swarm::from_bytes(&bytes).unwrap());
        let mut state = mesh_state("http://127.0.0.1:9");
        Arc::get_mut(state.mesh.as_mut().unwrap()).unwrap().swarm = Some(swarm.clone());
        let response = app(state.clone(), None)
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/swarm/{}", swarm.id))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .as_ref(),
            bytes
        );
        for (state, id) in [
            (state, "00".repeat(32)),
            (mesh_state("http://127.0.0.1:9"), swarm.id.clone()),
        ] {
            let response = app(state, None)
                .oneshot(
                    Request::builder()
                        .uri(format!("/v1/swarm/{id}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }
    }

    #[tokio::test]
    async fn signed_location_is_idempotent_monotonic_and_available_from_a_sibling() {
        let a = mesh_state("http://a.test");
        let b = mesh_state("http://b.test");
        let key = aih_ohttp::Keys::derive(&[9; 32]);
        let mut record = aih_swarm::location::Location {
            sequence: 10,
            expiry: unix_now() + 90,
            body: aih_swarm::location::Body {
                version: 1,
                swarm: location_namespace(&a),
                herd: "ab".repeat(16),
                issued: unix_now(),
                min_protocol: 1,
                max_protocol: 1,
                relays: vec!["https://a.test".into()],
            },
        };
        let blob = aih_swarm::location::sign(&key.sig, &record).unwrap();
        let id = aih_swarm::location::key_id(&blob).unwrap();
        let put = |body: Vec<u8>| location_put(State(a.clone()), Path(id.clone()), body.into());
        assert_eq!(put(blob.clone()).await.status(), StatusCode::NO_CONTENT);
        assert_eq!(put(blob.clone()).await.status(), StatusCode::NO_CONTENT);
        record.body.relays.clear();
        assert_eq!(
            put(aih_swarm::location::sign(&key.sig, &record).unwrap())
                .await
                .status(),
            StatusCode::CONFLICT
        );
        record.sequence = 9;
        assert_eq!(
            put(aih_swarm::location::sign(&key.sig, &record).unwrap())
                .await
                .status(),
            StatusCode::CONFLICT
        );
        record.sequence = 11;
        record.body.swarm = "00".repeat(32);
        assert_eq!(
            put(aih_swarm::location::sign(&key.sig, &record).unwrap())
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        let mut corrupt = blob.clone();
        corrupt[32] ^= 1;
        assert_eq!(put(corrupt).await.status(), StatusCode::FORBIDDEN);
        let docs = a
            .mesh
            .as_ref()
            .unwrap()
            .cluster
            .lock()
            .unwrap()
            .delta_for(&[]);
        b.mesh.as_ref().unwrap().cluster.lock().unwrap().apply(docs);
        let response = location_get(State(b), Path(id)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = http_body_util::BodyExt::collect(response.into_body())
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(body.as_ref(), blob.as_slice());
    }

    #[test]
    fn location_selection_ignores_forged_versions_and_verifies_each_distinct_candidate_once() {
        let state = mesh_state("http://a.test");
        let key = aih_ohttp::Keys::derive(&[9; 32]);
        let mut record = aih_swarm::location::Location {
            sequence: 10,
            expiry: unix_now() + 90,
            body: aih_swarm::location::Body {
                version: 1,
                swarm: location_namespace(&state),
                herd: "ab".repeat(16),
                issued: unix_now(),
                min_protocol: 1,
                max_protocol: 1,
                relays: vec!["https://a.test".into()],
            },
        };
        let old = aih_swarm::location::sign(&key.sig, &record).unwrap();
        let id = aih_swarm::location::key_id(&old).unwrap();
        record.sequence = 11;
        let current = aih_swarm::location::sign(&key.sig, &record).unwrap();
        record.sequence = 12;
        record.expiry = unix_now() - 1;
        record.body.issued = record.expiry - 90;
        let expired = aih_swarm::location::sign(&key.sig, &record).unwrap();
        let mut forged = current.clone();
        forged[96..104].copy_from_slice(&13u64.to_be_bytes());
        record.sequence = 14;
        record.expiry = unix_now() + 90;
        record.body.issued = unix_now();
        record.body.swarm = "00".repeat(32);
        let foreign = aih_swarm::location::sign(&key.sig, &record).unwrap();
        let mut copies = vec![old, current.clone(), expired.clone(), foreign.clone()];
        copies.extend(std::iter::repeat_n(forged.clone(), 32));
        copies.extend(std::iter::repeat_n(current.clone(), 32));
        let mut checked = Vec::new();
        let selected = newest_verified(copies, |blob| {
            checked.push(record_seq(blob));
            verified_location(&state, &id, blob).is_some()
        });
        assert_eq!(selected, Some(current));
        assert_eq!(checked, vec![14, 13, 12, 11]);
        assert!(
            newest_verified(vec![expired, forged, foreign, vec![]], |blob| {
                verified_location(&state, &id, blob).is_some()
            })
            .is_none()
        );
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
            next_nonce: None,
            pulse_version: None,
            pulses: vec![],
            releases: None,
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
                next_nonce: None,
                pulse_version: None,
                pulses: vec![],
                releases: None,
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
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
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
        for origin in [
            "https://share.aiherd.dev",
            "https://talk.aiherd.dev",
            "https://expose.aiherd.dev",
        ] {
            for path in ["/v1/q/abc", "/v1/reg/abc", "/v1/proxies", "/v1/version"] {
                assert_eq!(allow(path, origin).await.as_deref(), Some(origin));
            }
            for path in ["/v1/stats", "/tunnel", "/v1/claim/abc"] {
                assert_eq!(allow(path, origin).await, None);
            }
        }
        assert_eq!(
            allow("/v1/q/abc", "https://talk.aiherd.dev.evil.example").await,
            None
        );
        assert_eq!(
            allow("/v1/q/abc", "https://expose.aiherd.dev.evil.example").await,
            None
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
            artifact_dir: None,
            releases: None,
            admission: None,
            compression: true,
            compressed_peers: Mutex::new(Default::default()),
            swarm: None,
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
        assert_eq!(v["herds_retained"], 1);
        assert_eq!(v["herds_live"], 0);
        assert_eq!(v["herds_by_type"]["real"], 1);
        assert_eq!(v["herds"][0]["herd_type"], "real");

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

    #[test]
    fn legacy_admission_option_is_rejected() {
        let error = Args::try_parse_from(["aih-relay", "--legacy-herds", "legacy.json"])
            .err()
            .expect("removed login bypass flag was accepted");
        assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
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

        // Removed plaintext forwarding has a uniform refusal, not a route lookup.
        assert_eq!(
            api("/api/questions", vec![(SECRET_HEADER, "nope")]).await,
            (StatusCode::UNAUTHORIZED, None)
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
        let state = mesh_state("http://a.test");
        let server_state = state.clone();
        tokio::spawn(async move {
            axum::serve(listener, app(server_state, None))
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
                     X-Aih-Herd-Type: scratch\r\n\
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
        assert_eq!(state.stats.snapshot().herds_by_type.scratch, 1);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("stats.json");
        state.stats.save(&path);
        let raw: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let key = sha256_hex(b"0123456789abcdef0123456789abcdef");
        let persisted = raw["herds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|h| h["id"] == key)
            .unwrap();
        assert_eq!(persisted["reported_type"], "scratch");
        let restored = Stats::load(&path, 90).snapshot();
        let herd = restored.herds.iter().find(|h| h.id == key).unwrap();
        assert_eq!(herd.herd_type, Some(stats::HerdType::Scratch));
        assert_eq!(herd.type_source, "reported");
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
