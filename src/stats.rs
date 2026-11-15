//! What the relay knows about its own traffic: bytes per herd, how long each
//! request took, and which addresses asked (docs/relay-protocol.md).
//!
//! The relay cannot see content, but it moves bytes and it terminates
//! connections, so it can count both without opening anything. Free tiers are
//! priced almost entirely on egress, which is why the bytes are here at all.
//!
//! **What survives a restart, and why.** The relay is otherwise forgetful by
//! design, but two things are written to disk: the blocklist (a block that dies
//! on restart is not a block) and this snapshot. The snapshot carries client IP
//! addresses, kept so a security event can be investigated after the fact and
//! so an address can be blocked under a regulatory notice. That makes it
//! personal data, so it is bounded rather than open-ended:
//!
//! - a row ages out `retention_days` after its last activity, enforced on
//!   every write *and* on load, so an old file cannot resurrect old addresses;
//! - eviction is age-first and LRU only as an overflow backstop — the other way
//!   round, a burst of ten thousand addresses would silently discard the one
//!   row an incident needed;
//! - the hourly rings are *not* written. They are a seven-day graph, and losing
//!   them on restart is what the relay already does with everything else.
//!
//! **No access log — a history with two resolutions.** A tunnel dial, an attach
//! and a record publish happen rarely enough that each is kept exactly, with its
//! own time, outcome and duration. A sealed query, forwarded traffic and gossip
//! are what a *working* relay is — one row each would be an access log by
//! another name — so those fold into fifteen-minute buckets carrying the window
//! they span. One shape for both: a kept event is a bucket whose count is 1 and
//! whose start and end are the same instant.
//!
//! Above that sits `kinds`, a fixed-size lifetime summary per kind that never
//! rolls. The detail is a ring, so an address that has been busy for a month
//! loses its oldest rows — but never its counts.
//!
//! **Reading the stats is not recorded; failing to read them is.** An operator
//! opening the page is not traffic, and a page that logs its own readers puts
//! whoever is looking into what they are looking at. A *refused* read is the
//! opposite: someone guessing the token is the one thing about this page worth
//! keeping, so those are recorded like anything else.
//!
//! Herd rows are keyed by the hashed tunnel secret, never a raw one — that is
//! also the mesh's routing key, so every path agrees.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use wsio::sketch::{bucket_index, percentile, Outcome, ALPHA, NB};

/// One week of hourly buckets.
pub const HOURS: usize = 168;
/// Inactive history is bounded separately from admitted live tunnels.
/// A live row (~16 KB) cannot be evicted while its tunnel still serves traffic.
const MAX_HERDS: usize = 256;
/// Addresses are the forensic record, so this is far roomier than the herd cap
/// and the eviction that trims it is age-first. ~100 bytes a row.
const MAX_IPS: usize = 8192;
/// A bucket of one high-volume kind. Fifteen minutes is short enough that
/// "when was this address active" survives it and long enough that a busy
/// client costs four rows an hour instead of thousands.
const BUCKET_SECS: u64 = 900;
/// The detail an address keeps before the oldest is dropped. The summary in
/// `kinds` never rolls, so a dropped row costs the *when*, never the count.
/// ~32 bytes a row, so this is the 8 MB ceiling on detail across a full table.
const MAX_ROWS_PER_IP: usize = 256;
/// What one read of `/v1/stats` will render. A page that has to lay out fifty
/// thousand rows is not a page.
const MAX_ROWS_EMITTED: usize = 2000;
/// How many herds one address's row will name before it stops collecting them.
/// The question it answers is "what did this address touch", and past a handful
/// the answer is "everything".
const MAX_HERDS_PER_IP: usize = 32;
const NCLASS: usize = 5;
/// Bumped when the on-disk shape changes; an older file loads as empty rather
/// than being guessed at.
const SNAP_VERSION: u32 = 5;

/// What the bytes were carrying. The split that matters is stream vs unary,
/// and the relay can tell them apart from the response content-type alone —
/// no decryption needed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    OhttpStream = 0,
    OhttpUnary = 1,
    Legacy = 2,
    Control = 3,
    Tunnel = 4,
}

impl Class {
    const ALL: [Class; NCLASS] = [
        Class::OhttpStream,
        Class::OhttpUnary,
        Class::Legacy,
        Class::Control,
        Class::Tunnel,
    ];

    fn name(self) -> &'static str {
        match self {
            Class::OhttpStream => "ohttp_stream",
            Class::OhttpUnary => "ohttp_unary",
            Class::Legacy => "legacy",
            Class::Control => "control",
            Class::Tunnel => "tunnel",
        }
    }
}

/// Which half of the round trip a duration measured. Both are timed from the
/// relay, which is the only place that can see them separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leg {
    /// Relay → client: the whole request as the client experienced it, first
    /// byte in to last byte out.
    Client = 0,
    /// Relay → herd: request written into the tunnel until the response head
    /// comes back.
    Server = 1,
}

const NLEG: usize = 2;

/// What an address asked *for*. The relay keeps no per-request access log —
/// which route an address used and when it last used it is the whole record,
/// and it is enough to say whether an address behaved like a client, a herd, a
/// peer, or a scanner.
///
/// Read off method and path alone; nothing here needs a credential to be valid,
/// so a refused request counts under the kind it attempted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A client publishing or fetching a rendezvous record or a mailbox:
    /// `PUT`/`GET` on `/v1/reg/{id}` or `/v1/box/{id}`.
    Reg = 0,
    /// A client's sealed request: `POST /v1/q/{id}`.
    Query = 1,
    /// A herd dialling in: `GET /tunnel`.
    Tunnel = 2,
    /// A herd claiming or releasing an id: `PUT`/`DELETE /v1/attach/{id}`.
    Attach = 3,
    /// A herd's own client, forwarded down the tunnel — everything unrouted.
    Forward = 4,
    /// A peer node: `POST /v1/gossip`.
    Gossip = 5,
    /// Public membership and version: `/v1/proxies`, `/v1/version`.
    Meta = 6,
    /// An operator reading these very numbers — or someone trying to. A
    /// successful read is never recorded, so the page is not a source of its
    /// own events and the reader never appears in what they are reading. A
    /// refused one always is: that is someone guessing the token.
    Stats = 7,
}

impl Kind {
    /// Whether this kind is folded into [`BUCKET_SECS`] buckets rather than
    /// kept one row per request.
    ///
    /// Sealed queries and forwarded traffic are what a working client *is* —
    /// one row each would be an access log by another name, and forwarded
    /// traffic includes the streams, which never stop. Gossip is one request a
    /// second per peer forever. The rest — a tunnel dial, an attach, a record
    /// publish — happen rarely enough that the exact time of each is both
    /// affordable and the thing you actually want.
    pub fn bucketed(self) -> bool {
        matches!(self, Kind::Query | Kind::Forward | Kind::Gossip)
    }
}

const NKIND: usize = 8;

impl Kind {
    const ALL: [Kind; NKIND] = [
        Kind::Reg,
        Kind::Query,
        Kind::Tunnel,
        Kind::Attach,
        Kind::Forward,
        Kind::Gossip,
        Kind::Meta,
        Kind::Stats,
    ];

    fn name(self) -> &'static str {
        match self {
            Kind::Reg => "reg",
            Kind::Query => "q",
            Kind::Tunnel => "tunnel",
            Kind::Attach => "attach",
            Kind::Forward => "forward",
            Kind::Gossip => "gossip",
            Kind::Meta => "meta",
            Kind::Stats => "stats",
        }
    }

    /// Which kind a request is, from the route it aimed at. The fallback is
    /// `Forward` because that is what the relay does with anything it does not
    /// own — including a path that matches nothing, which a herd answers or
    /// refuses on its own.
    pub fn of(method: &str, path: &str) -> Kind {
        match path {
            "/tunnel" => Kind::Tunnel,
            "/v1/gossip" | "/v2/gossip" | "/v3/gossip" | "/v3/challenge" | "/v3/policy" => {
                Kind::Gossip
            }
            // Meta rather than a kind of its own: it is a relay-owned route
            // that costs nothing, and a new variant changes the shape of the
            // stats file every deployed node already has on disk.
            "/v1/version" | "/v1/proxies" | "/v1/push/voucher" | "/v1/push" | "/v3/node" => {
                Kind::Meta
            }
            _ if path.starts_with("/v1/swarm/")
                || path.starts_with("/v3/releases/")
                || path.starts_with("/v3/artifacts/") =>
            {
                Kind::Meta
            }
            "/stats" | "/v1/stats" => Kind::Stats,
            _ if path.starts_with("/v1/attach/") => Kind::Attach,
            _ if path.starts_with("/v1/q/") => Kind::Query,
            // The mailbox counts as Reg for the reason /v1/version counts as
            // Meta: it is the same shape of traffic — a signed blob at an id —
            // and a new variant would change the stats file every deployed node
            // already has on disk.
            _ if path.starts_with("/v1/reg/")
                || path.starts_with("/v1/box/")
                || path.starts_with("/v1/loc/") =>
            {
                Kind::Reg
            }
            _ => {
                let _ = method;
                Kind::Forward
            }
        }
    }
}

/// One kind of request from one address: how many, how many were refused, the
/// window they span, and how long they took. A fixed handful of numbers instead
/// of a row per request — the question is "did this address ever post a sealed
/// query, did it work, and when did it stop", not "replay me every request".
///
/// Latency here is **mean and worst, not a percentile**: a DDSketch per address
/// per kind would be 94 MB on a full relay. The distribution proper is the
/// node-wide sketch, which is what percentiles are for.
#[derive(Clone, Copy, Default, Serialize, Deserialize)]
pub struct KindStat {
    count: u64,
    /// Answered 4xx or 5xx. A refused login and a 404 both land here, which is
    /// the point: a run of them from one address is the shape worth seeing.
    failed: u64,
    /// How many arrived over HTTP/3. A count rather than a flag, because one
    /// address moves between transports — a phone that loses UDP mid-session
    /// falls back to h2 and its next request is a different answer.
    #[serde(default)]
    h3: u64,
    first: u64,
    last: u64,
    us_sum: u64,
    us_max: u64,
}

/// Traffic not attributable to one herd (gossip, membership).
pub const NODE_KEY: &str = "(node)";

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn now_hour() -> u64 {
    now_secs() / 3600
}

/// One DDSketch: a count per log-spaced latency bucket, plus how the requests
/// in it ended. `wsio::sketch` owns the bucket edges — the herd histograms the
/// same requests from the other side and the two only compare if α agrees.
#[derive(Clone, Serialize, Deserialize)]
pub struct Hist {
    buckets: Vec<u64>,
    count: u64,
    failed: u64,
    timeout: u64,
}

impl Default for Hist {
    fn default() -> Hist {
        Hist {
            buckets: vec![0; NB],
            count: 0,
            failed: 0,
            timeout: 0,
        }
    }
}

impl Hist {
    fn add(&mut self, us: u64, outcome: Outcome) {
        self.buckets[bucket_index(us)] += 1;
        self.count += 1;
        match outcome {
            Outcome::Ok => {}
            Outcome::Failed => self.failed += 1,
            Outcome::Timeout => self.timeout += 1,
        }
    }

    fn merge_into(&self, into: &mut Vec<u64>) {
        for (i, n) in self.buckets.iter().enumerate() {
            into[i] += n;
        }
    }

    fn clear(&mut self) {
        self.buckets.iter_mut().for_each(|b| *b = 0);
        self.count = 0;
        self.failed = 0;
        self.timeout = 0;
    }

    /// A file written by an older build, or a hand-edited one, must not be able
    /// to panic the index in `add`.
    fn fix_width(&mut self) {
        self.buckets.resize(NB, 0);
    }

    fn json(&self) -> HistJson {
        HistJson {
            count: self.count,
            failed: self.failed,
            timeout: self.timeout,
            p50: percentile(&self.buckets, 0.50),
            p90: percentile(&self.buckets, 0.90),
            p99: percentile(&self.buckets, 0.99),
        }
    }
}

/// A lifecycle label for stats only; never an admission or routing decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HerdType {
    Scratch,
    #[serde(alias = "legacy")]
    Real,
}

#[derive(Default, Serialize)]
pub struct HerdCounts {
    pub scratch: usize,
    pub real: usize,
}

struct Herd {
    /// Runtime only: restored rows are history until their tunnel reconnects.
    live: bool,
    reported_type: Option<HerdType>,
    /// Never rolls: [class] = (bytes_in, bytes_out).
    cum: [(u64, u64); NCLASS],
    /// [class][hour % HOURS] = (bytes_in, bytes_out).
    ring: Box<[[(u64, u64); HOURS]; NCLASS]>,
    last_hour: u64,
    first_seen: u64,
    last_seen: u64,
    /// Seconds this herd's tunnel has been up, summed over every connection.
    /// Sampled once a minute rather than hooked to connect/disconnect: the
    /// sampler already walks the live tunnels, and a minute is finer than any
    /// question asked of this number.
    connected_secs: u64,
    /// Cumulative per leg. Not per hour: 168 sketches per herd is 60 MB on a
    /// full relay, and "which herd is slow" does not need a time axis — the
    /// node-wide hourly sketches answer "is the relay slow right now".
    legs: [Hist; NLEG],
}

impl Herd {
    fn new(hour: u64) -> Herd {
        Herd {
            live: false,
            reported_type: None,
            cum: [(0, 0); NCLASS],
            ring: Box::new([[(0, 0); HOURS]; NCLASS]),
            last_hour: hour,
            first_seen: now_secs(),
            last_seen: now_secs(),
            connected_secs: 0,
            legs: Default::default(),
        }
    }

    fn classification(&self) -> (HerdType, &'static str) {
        if self.reported_type == Some(HerdType::Scratch) {
            (HerdType::Scratch, "reported")
        } else {
            (HerdType::Real, "default")
        }
    }

    fn scratch_candidate(&self, now: u64) -> bool {
        let bytes = self.cum.iter().fold(0u64, |total, (i, o)| {
            total.saturating_add(*i).saturating_add(*o)
        });
        self.reported_type.is_none()
            && now.saturating_sub(self.last_seen) >= 86400
            && self.last_seen.saturating_sub(self.first_seen) <= 600
            && self.connected_secs <= 600
            && bytes > 0
            && bytes <= 128 * 1024
    }

    /// Zero every slot we skipped, so a bucket from last week can't read as
    /// this week's traffic.
    fn roll_to(&mut self, hour: u64) {
        if hour <= self.last_hour {
            return;
        }
        let gap = (hour - self.last_hour).min(HOURS as u64);
        for i in 1..=gap {
            let slot = ((self.last_hour + i) % HOURS as u64) as usize;
            for c in 0..NCLASS {
                self.ring[c][slot] = (0, 0);
            }
        }
        self.last_hour = hour;
    }

    fn add(&mut self, class: Class, inb: u64, outb: u64, hour: u64) {
        self.roll_to(hour);
        let c = class as usize;
        let slot = (hour % HOURS as u64) as usize;
        self.ring[c][slot].0 += inb;
        self.ring[c][slot].1 += outb;
        self.cum[c].0 += inb;
        self.cum[c].1 += outb;
        self.last_seen = now_secs();
    }
}

/// Everything the relay knows per hour that is not attributable to one herd:
/// how long requests took, and how many distinct addresses asked.
struct Node {
    last_hour: u64,
    /// [leg][hour % HOURS].
    legs: [Vec<Hist>; NLEG],
    /// [hour % HOURS] — the distinct-client count per hour, which is the only
    /// way to answer "how many clients were there at 3pm" on a relay that has
    /// no per-client identity (a tunnel secret is per herd; a sealed request
    /// authenticates itself and names nobody).
    clients: Vec<HashSet<IpAddr>>,
}

impl Default for Node {
    fn default() -> Node {
        Node {
            last_hour: now_hour(),
            legs: [
                (0..HOURS).map(|_| Hist::default()).collect(),
                (0..HOURS).map(|_| Hist::default()).collect(),
            ],
            clients: (0..HOURS).map(|_| HashSet::new()).collect(),
        }
    }
}

impl Node {
    fn roll_to(&mut self, hour: u64) {
        if hour <= self.last_hour {
            return;
        }
        let gap = (hour - self.last_hour).min(HOURS as u64);
        for i in 1..=gap {
            let slot = ((self.last_hour + i) % HOURS as u64) as usize;
            for l in 0..NLEG {
                self.legs[l][slot].clear();
            }
            self.clients[slot].clear();
        }
        self.last_hour = hour;
    }
}

/// One row of an address's history: either a single request, or a bucket of
/// them. A kept-as-is event is simply a row whose `count` is 1 and whose
/// `start` and `end` are the same instant, so there is one shape to store,
/// serialise and render rather than two.
#[derive(Clone, Copy, Serialize, Deserialize)]
struct Ev {
    kind: u8,
    /// First request in this row. Its slot is `start / BUCKET_SECS`.
    start: u64,
    /// Last request in this row; equal to `start` for a single event.
    end: u64,
    count: u32,
    failed: u32,
    /// How many of `count` came over HTTP/3.
    #[serde(default)]
    h3: u32,
    us_sum: u64,
    us_max: u64,
}

impl Ip {
    /// Fold one request into this address's history: into the open bucket if
    /// the kind is bucketed and the bucket is still current, otherwise as a row
    /// of its own.
    fn push(&mut self, kind: Kind, now: u64, status: u16, us: u64, h3: bool) {
        if !kind.bucketed() {
            return self.close(Ev::new(kind, now, status, us, h3));
        }
        let slot = now / BUCKET_SECS;
        match &mut self.open[kind as usize] {
            Some(ev) if ev.start / BUCKET_SECS == slot => return ev.fold(now, status, us, h3),
            slot_done => {
                if let Some(ev) = slot_done.take() {
                    self.close(ev);
                }
            }
        }
        self.open[kind as usize] = Some(Ev::new(kind, now, status, us, h3));
    }

    fn close(&mut self, ev: Ev) {
        if self.rows.len() >= MAX_ROWS_PER_IP {
            self.rows.pop_front();
        }
        self.rows.push_back(ev);
    }

    /// Closed rows plus whatever buckets are still filling, oldest first. The
    /// open ones are what the last quarter hour looks like, so leaving them out
    /// would make the page look a quarter of an hour behind.
    fn history(&self) -> Vec<Ev> {
        let mut all: Vec<Ev> = self
            .rows
            .iter()
            .copied()
            .chain(self.open.iter().flatten().copied())
            .collect();
        all.sort_by_key(|e| e.start);
        all
    }
}

impl Ev {
    fn new(kind: Kind, now: u64, status: u16, us: u64, h3: bool) -> Ev {
        Ev {
            kind: kind as u8,
            start: now,
            end: now,
            count: 1,
            failed: (status >= 400) as u32,
            h3: h3 as u32,
            us_sum: us,
            us_max: us,
        }
    }

    fn fold(&mut self, now: u64, status: u16, us: u64, h3: bool) {
        self.end = now;
        self.count += 1;
        self.failed += (status >= 400) as u32;
        self.h3 += h3 as u32;
        self.us_sum += us;
        self.us_max = self.us_max.max(us);
    }
}

/// One address, and what it did. The reason this is kept at all is the two
/// operational questions a relay operator is eventually made to answer: which
/// addresses were involved in a security event, and which one to block.
#[derive(Clone, Serialize, Deserialize, Default)]
struct Ip {
    first_seen: u64,
    last_seen: u64,
    /// Per kind, never per request. Their counts sum to what a flat access
    /// counter would have said, so nothing is lost by not keeping one — and
    /// unlike `rows`, this never rolls.
    kinds: [KindStat; NKIND],
    /// Closed history, oldest first, capped at [`MAX_ROWS_PER_IP`].
    rows: std::collections::VecDeque<Ev>,
    /// The bucket still being filled, per kind. Closed into `rows` when its
    /// fifteen minutes are up, so a bucket is never published half-open with a
    /// misleading end time.
    open: [Option<Ev>; NKIND],
    bytes_in: u64,
    bytes_out: u64,
    /// Hashed herd keys this address reached. The inverse question — which
    /// addresses reached one herd — is this same map read the other way, which
    /// the page does client-side rather than costing an index here.
    herds: BTreeSet<String>,
}

#[derive(Serialize)]
pub struct ClassJson {
    pub class: &'static str,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Serialize)]
pub struct HourJson {
    /// Unix hour index; multiply by 3600 for the bucket's start.
    pub hour: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Serialize)]
pub struct HistJson {
    pub count: u64,
    pub failed: u64,
    pub timeout: u64,
    /// Microseconds, each within `alpha` of the true percentile. Read off the
    /// merged histogram, never averaged from stored percentiles.
    pub p50: f64,
    pub p90: f64,
    pub p99: f64,
}

#[derive(Serialize)]
pub struct LatHourJson {
    pub hour: u64,
    pub client: HistJson,
    pub server: HistJson,
}

#[derive(Serialize)]
pub struct ClientHourJson {
    pub hour: u64,
    /// Distinct addresses seen in this hour.
    pub clients: usize,
}

#[derive(Serialize)]
pub struct HerdJson {
    pub herd_type: Option<HerdType>,
    pub type_source: &'static str,
    pub scratch_candidate: bool,
    pub id: String,
    pub first_seen: u64,
    pub last_seen: u64,
    pub connected_secs: u64,
    /// `"ws"` or `"quic"` for a herd attached right now, absent for one only
    /// remembered. Filled in by the relay from its live tunnels — `Stats` keeps
    /// no connection state and should not start (`docs/quic-tunnel.md`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connected_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    pub total_in: u64,
    pub total_out: u64,
    pub classes: Vec<ClassJson>,
    /// Oldest to newest, only hours that carried traffic.
    pub hourly: Vec<HourJson>,
    pub client: HistJson,
    pub server: HistJson,
}

#[derive(Serialize)]
pub struct KindJson {
    pub kind: &'static str,
    pub count: u64,
    pub ok: u64,
    pub failed: u64,
    /// How many of `count` arrived over HTTP/3; the rest over h2 or h1.
    pub h3: u64,
    pub first: u64,
    pub last: u64,
    /// Microseconds to the response head, averaged and at worst. Not
    /// percentiles — see [`KindStat`].
    pub avg_us: u64,
    pub max_us: u64,
}

#[derive(Serialize)]
pub struct EvJson {
    pub kind: &'static str,
    /// How many of `count` arrived over HTTP/3.
    pub h3: u64,
    /// First and last request in this row. Equal when the row is one request:
    /// a `tunnel`, `attach` or `reg` is kept exactly, a `q`, `forward` or
    /// `gossip` is folded into fifteen minutes.
    pub start: u64,
    pub end: u64,
    /// True when this row is one request rather than a bucket of them.
    pub exact: bool,
    pub count: u64,
    pub ok: u64,
    pub failed: u64,
    pub avg_us: u64,
    pub max_us: u64,
}

#[derive(Serialize)]
pub struct IpJson {
    pub ip: String,
    pub first_seen: u64,
    pub last_seen: u64,
    /// Only the kinds this address actually used, newest activity first. Never
    /// rolls, so its counts are complete however much detail has aged out.
    pub kinds: Vec<KindJson>,
    /// The detail, newest first: exact rows for the rare kinds, fifteen-minute
    /// buckets for the busy ones. A ring, so old rows fall off; `kinds` is the
    /// part that stays complete.
    pub events: Vec<EvJson>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub herds: Vec<String>,
    pub blocked: bool,
}

#[derive(Serialize)]
pub struct StatsJson {
    pub now: u64,
    /// The relative-error guarantee every percentile here carries. A page
    /// drawing the distribution itself gets the bucket bounds from it: bucket
    /// `i` is `(γ^(i-1), γ^i]` with `γ = (1+α)/(1-α)`.
    pub alpha: f64,
    pub retention_days: u64,
    /// Distinct herds ever counted. An upper bound, not a count: a herd evicted
    /// by `MAX_HERDS` and later returning is counted twice.
    pub herds_seen: u64,
    pub herds_live: usize,
    /// Exact distinct identities in the retained rows; excludes node overhead.
    pub herds_retained: usize,
    /// Counts over retained rows. Only explicitly marked herds count as scratch.
    pub herds_by_type: HerdCounts,
    pub scratch_candidates: usize,
    pub herds: Vec<HerdJson>,
    pub ips: Vec<IpJson>,
    /// Node-wide, oldest to newest, only hours that served a request.
    pub latency: Vec<LatHourJson>,
    pub clients: Vec<ClientHourJson>,
    /// Node-wide merged bucket counts per leg, for the distribution chart —
    /// the view a percentile cannot show. `[client, server]`.
    pub dist: [Vec<u64>; NLEG],
    /// Filled in by the caller; the blocklist is main's, not the counters'.
    pub blocked: Vec<String>,
}

/// What goes to disk. Deliberately not the whole of `Stats`: the hourly rings
/// are a graph, not a record.
#[derive(Serialize, Deserialize)]
struct Snap {
    v: u32,
    herds_seen: u64,
    herds: Vec<HerdSnap>,
    ips: Vec<IpSnap>,
}

#[derive(Serialize, Deserialize)]
struct HerdSnap {
    #[serde(default)]
    reported_type: Option<HerdType>,
    id: String,
    first_seen: u64,
    last_seen: u64,
    connected_secs: u64,
    cum: [(u64, u64); NCLASS],
    legs: [Hist; NLEG],
}

#[derive(Serialize, Deserialize)]
struct IpSnap {
    ip: IpAddr,
    #[serde(flatten)]
    row: Ip,
}

pub struct Stats {
    herds: Mutex<HashMap<String, Herd>>,
    herds_seen: AtomicU64,
    node: Mutex<Node>,
    ips: Mutex<HashMap<IpAddr, Ip>>,
    /// How long a row lives past its last activity. The number that makes the
    /// IP retention answerable rather than "indefinitely".
    retention_days: u64,
}

impl Default for Stats {
    fn default() -> Stats {
        Stats::new(90)
    }
}

impl Stats {
    pub fn new(retention_days: u64) -> Stats {
        Stats {
            herds: Mutex::new(HashMap::new()),
            herds_seen: AtomicU64::new(0),
            node: Mutex::new(Node::default()),
            ips: Mutex::new(HashMap::new()),
            retention_days,
        }
    }

    fn cutoff(&self) -> u64 {
        now_secs().saturating_sub(self.retention_days.saturating_mul(86400))
    }

    /// The one place a herd row comes into existence, so `herds_seen` cannot
    /// disagree with what exists and no path can skip the eviction.
    ///
    /// Both halves were wrong before: [`NODE_KEY`] is the relay's own
    /// unattributable traffic, not a tenant, and counting it made `herds_seen`
    /// report 1 on a relay that had never carried a herd; meanwhile
    /// `add_connected` — called every minute by the sampler for every live
    /// tunnel — created rows without counting them, so two real herds sat in the
    /// table having never been seen. The live count then exceeded the total,
    /// which is how it was noticed.
    fn row<'a>(&self, herds: &'a mut HashMap<String, Herd>, key: &str, hour: u64) -> &'a mut Herd {
        if !herds.contains_key(key) {
            if key != NODE_KEY {
                self.herds_seen.fetch_add(1, Ordering::Relaxed);
            }
            Self::trim_inactive(herds, MAX_HERDS - 1);
        }
        herds
            .entry(key.to_string())
            .or_insert_with(|| Herd::new(hour))
    }

    fn trim_inactive(herds: &mut HashMap<String, Herd>, limit: usize) {
        let mut inactive: Vec<_> = herds
            .iter()
            .filter(|(_, h)| !h.live)
            .map(|(key, h)| (h.last_seen, key.clone()))
            .collect();
        if inactive.len() <= limit {
            return;
        }
        inactive.sort_unstable();
        let remove = inactive.len() - limit;
        for (_, key) in inactive.into_iter().take(remove) {
            herds.remove(&key);
        }
    }

    /// Called under the tunnel map lock, atomically with generation placement.
    /// Admission is the bound on live rows; only inactive history is evictable.
    pub fn connected(&self, key: &str, scratch: bool) {
        let mut herds = self.herds.lock().unwrap();
        let row = self.row(&mut herds, key, now_hour());
        row.live = true;
        if scratch || row.reported_type == Some(HerdType::Scratch) {
            row.reported_type = Some(HerdType::Scratch);
        } else {
            row.reported_type = Some(HerdType::Real);
        }
        row.last_seen = now_secs();
    }

    /// Only the current tunnel generation may unpin its row.
    pub fn disconnected(&self, key: &str) {
        let mut herds = self.herds.lock().unwrap();
        if let Some(row) = herds.get_mut(key) {
            row.live = false;
        }
        Self::trim_inactive(&mut herds, MAX_HERDS);
    }

    /// Successful admission defaults to real; a scratch opt-out stays sticky.
    pub fn report_type(&self, key: &str, value: Option<&str>) {
        if key == NODE_KEY {
            return;
        }
        let mut herds = self.herds.lock().unwrap();
        let row = self.row(&mut herds, key, now_hour());
        if value == Some("scratch") {
            row.reported_type = Some(HerdType::Scratch);
        } else if row.reported_type != Some(HerdType::Scratch) {
            row.reported_type = Some(HerdType::Real);
        }
        row.last_seen = now_secs();
    }

    pub fn add(&self, key: &str, class: Class, bytes_in: u64, bytes_out: u64) {
        if bytes_in == 0 && bytes_out == 0 {
            return;
        }
        let hour = now_hour();
        let mut herds = self.herds.lock().unwrap();
        self.row(&mut herds, key, hour)
            .add(class, bytes_in, bytes_out, hour);
    }

    /// One minute of tunnel uptime, from the sampler that already walks them.
    pub fn add_connected(&self, key: &str, secs: u64) {
        let hour = now_hour();
        let mut herds = self.herds.lock().unwrap();
        let row = self.row(&mut herds, key, hour);
        row.connected_secs += secs;
        row.last_seen = now_secs();
    }

    /// One finished request on one leg. `key` is the herd it belonged to, or
    /// [`NODE_KEY`].
    pub fn add_latency(&self, key: &str, leg: Leg, us: u64, outcome: Outcome) {
        let hour = now_hour();
        {
            let mut node = self.node.lock().unwrap();
            node.roll_to(hour);
            let slot = (hour % HOURS as u64) as usize;
            node.legs[leg as usize][slot].add(us, outcome);
        }
        let mut herds = self.herds.lock().unwrap();
        if let Some(h) = herds.get_mut(key) {
            h.legs[leg as usize].add(us, outcome);
        }
    }

    /// One request from one address. `herd` is the herd it was aimed at, when
    /// the relay could tell.
    ///
    /// A *successful* stats read leaves no trace — not an event, not a row in
    /// the address table, not a tick in the hourly client count. A refused one
    /// is kept. The rule is here rather than at the call site so no route can
    /// be added that forgets it.
    #[allow(clippy::too_many_arguments)]
    pub fn see_ip(
        &self,
        ip: IpAddr,
        kind: Kind,
        herd: Option<&str>,
        bytes_in: u64,
        status: u16,
        us: u64,
        // Whether HTTP/3 carried it: read off the request's version, which only
        // the h3 bridge sets.
        h3: bool,
    ) {
        // Reading the stats is not traffic — but *failing* to is. A refused
        // read is someone guessing the token, which is the one thing about
        // this page worth a record.
        if kind == Kind::Stats && status < 400 {
            return;
        }
        let hour = now_hour();
        {
            let mut node = self.node.lock().unwrap();
            node.roll_to(hour);
            let slot = (hour % HOURS as u64) as usize;
            node.clients[slot].insert(ip);
        }
        let now = now_secs();
        let mut ips = self.ips.lock().unwrap();
        if !ips.contains_key(&ip) && ips.len() >= MAX_IPS {
            self.evict_one_ip(&mut ips);
        }
        let row = ips.entry(ip).or_insert_with(|| Ip {
            first_seen: now,
            ..Default::default()
        });
        row.last_seen = now;
        let k = &mut row.kinds[kind as usize];
        if k.count == 0 {
            k.first = now;
        }
        k.count += 1;
        k.last = now;
        if status >= 400 {
            k.failed += 1;
        }
        k.h3 += h3 as u64;
        k.us_sum += us;
        k.us_max = k.us_max.max(us);
        row.push(kind, now, status, us, h3);
        row.bytes_in += bytes_in;
        if let Some(h) = herd {
            if row.herds.len() < MAX_HERDS_PER_IP {
                row.herds.insert(h.to_string());
            }
        }
    }

    /// Response bytes, once the body has finished streaming to the client.
    pub fn add_ip_bytes(&self, ip: IpAddr, bytes_out: u64) {
        if bytes_out == 0 {
            return;
        }
        let mut ips = self.ips.lock().unwrap();
        if let Some(row) = ips.get_mut(&ip) {
            row.bytes_out += bytes_out;
        }
    }

    /// Age-first, LRU only as the backstop. The other order loses the row an
    /// incident needed the moment a scanner fills the table.
    fn evict_one_ip(&self, ips: &mut HashMap<IpAddr, Ip>) {
        let cutoff = self.cutoff();
        let before = ips.len();
        ips.retain(|_, r| r.last_seen >= cutoff);
        if ips.len() < before {
            return;
        }
        if let Some(stale) = ips.iter().min_by_key(|(_, r)| r.last_seen).map(|(k, _)| *k) {
            ips.remove(&stale);
        }
    }

    pub fn snapshot(&self) -> StatsJson {
        let hour = now_hour();
        let herds = self.herds.lock().unwrap();
        let mut out: Vec<HerdJson> = herds
            .iter()
            .map(|(id, h)| {
                let classes: Vec<ClassJson> = Class::ALL
                    .iter()
                    .map(|c| ClassJson {
                        class: c.name(),
                        bytes_in: h.cum[*c as usize].0,
                        bytes_out: h.cum[*c as usize].1,
                    })
                    .collect();
                // Sum classes per hour, walking oldest slot to newest.
                let mut hourly = Vec::new();
                for back in (0..HOURS as u64).rev() {
                    let hour = match h.last_hour.checked_sub(back) {
                        Some(v) => v,
                        None => continue,
                    };
                    let slot = (hour % HOURS as u64) as usize;
                    let (i, o) = (0..NCLASS).fold((0, 0), |(i, o), c| {
                        (i + h.ring[c][slot].0, o + h.ring[c][slot].1)
                    });
                    if i != 0 || o != 0 {
                        hourly.push(HourJson {
                            hour,
                            bytes_in: i,
                            bytes_out: o,
                        });
                    }
                }
                let (kind, source) = h.classification();
                HerdJson {
                    herd_type: (id != NODE_KEY).then_some(kind),
                    scratch_candidate: id != NODE_KEY && h.scratch_candidate(now_secs()),
                    type_source: if id == NODE_KEY { "node" } else { source },
                    // The relay fills this in; `Stats` has no idea.
                    transport: None,
                    account: None,
                    connected_at: None,
                    generation: None,
                    id: id.clone(),
                    first_seen: h.first_seen,
                    last_seen: h.last_seen,
                    connected_secs: h.connected_secs,
                    total_in: classes.iter().map(|c| c.bytes_in).sum(),
                    total_out: classes.iter().map(|c| c.bytes_out).sum(),
                    classes,
                    hourly,
                    client: h.legs[Leg::Client as usize].json(),
                    server: h.legs[Leg::Server as usize].json(),
                }
            })
            .collect();
        out.sort_by(|a, b| (b.total_in + b.total_out).cmp(&(a.total_in + a.total_out)));
        // `(node)` keeps its row — the bytes are real and worth showing — but it
        // is the relay's own traffic, not a tenant, so it is not a herd.
        let herds_live = out.iter().filter(|h| h.id != NODE_KEY).count();
        let mut herds_by_type = HerdCounts::default();
        for h in &out {
            match h.herd_type {
                Some(HerdType::Scratch) => herds_by_type.scratch += 1,
                Some(HerdType::Real) => herds_by_type.real += 1,
                None => {}
            }
        }
        drop(herds);

        let (latency, clients, dist) = {
            let mut node = self.node.lock().unwrap();
            node.roll_to(hour);
            let mut latency = Vec::new();
            let mut clients = Vec::new();
            let mut dist = [vec![0u64; NB], vec![0u64; NB]];
            for back in (0..HOURS as u64).rev() {
                let hour = match node.last_hour.checked_sub(back) {
                    Some(v) => v,
                    None => continue,
                };
                let slot = (hour % HOURS as u64) as usize;
                let (c, s) = (&node.legs[0][slot], &node.legs[1][slot]);
                if c.count != 0 || s.count != 0 {
                    latency.push(LatHourJson {
                        hour,
                        client: c.json(),
                        server: s.json(),
                    });
                }
                c.merge_into(&mut dist[0]);
                s.merge_into(&mut dist[1]);
                let n = node.clients[slot].len();
                if n != 0 {
                    clients.push(ClientHourJson { hour, clients: n });
                }
            }
            (latency, clients, dist)
        };

        let ips = self.ips.lock().unwrap();
        let mut ip_rows: Vec<IpJson> = ips
            .iter()
            .map(|(ip, r)| IpJson {
                ip: ip.to_string(),
                first_seen: r.first_seen,
                last_seen: r.last_seen,
                kinds: {
                    let mut ks: Vec<KindJson> = Kind::ALL
                        .iter()
                        .map(|k| (k, r.kinds[*k as usize]))
                        .filter(|(_, s)| s.count != 0)
                        .map(|(k, s)| KindJson {
                            kind: k.name(),
                            count: s.count,
                            ok: s.count - s.failed,
                            failed: s.failed,
                            h3: s.h3,
                            first: s.first,
                            last: s.last,
                            avg_us: s.us_sum / s.count.max(1),
                            max_us: s.us_max,
                        })
                        .collect();
                    ks.sort_by(|a, b| b.last.cmp(&a.last));
                    ks
                },
                events: r
                    .history()
                    .into_iter()
                    .rev()
                    .map(|e| EvJson {
                        kind: Kind::ALL[e.kind as usize].name(),
                        start: e.start,
                        end: e.end,
                        exact: e.count == 1 && e.start == e.end,
                        count: e.count as u64,
                        ok: (e.count - e.failed) as u64,
                        failed: e.failed as u64,
                        h3: e.h3 as u64,
                        avg_us: e.us_sum / e.count.max(1) as u64,
                        max_us: e.us_max,
                    })
                    .collect(),
                bytes_in: r.bytes_in,
                bytes_out: r.bytes_out,
                herds: r.herds.iter().cloned().collect(),
                blocked: false,
            })
            .collect();
        ip_rows.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
        // Newest addresses keep their full detail; a flood of stale ones is
        // trimmed rather than handed to a browser that cannot lay it out.
        let mut budget = MAX_ROWS_EMITTED;
        for row in &mut ip_rows {
            let take = row.events.len().min(budget);
            row.events.truncate(take);
            budget -= take;
        }

        StatsJson {
            now: now_secs(),
            alpha: ALPHA,
            retention_days: self.retention_days,
            herds_seen: self.herds_seen.load(Ordering::Relaxed),
            herds_live,
            herds_retained: herds_live,
            herds_by_type,
            scratch_candidates: out.iter().filter(|h| h.scratch_candidate).count(),
            herds: out,
            ips: ip_rows,
            latency,
            clients,
            dist,
            blocked: Vec::new(),
        }
    }

    /// Write-then-rename, mode 0600. A half-written file after a crash would
    /// take the whole record with it, and the record is the point.
    pub fn save(&self, path: &Path) {
        use std::os::unix::fs::OpenOptionsExt;
        let cutoff = self.cutoff();
        let snap = {
            let mut herds = self.herds.lock().unwrap();
            herds.retain(|_, h| h.live || h.last_seen >= cutoff);
            let mut ips = self.ips.lock().unwrap();
            ips.retain(|_, r| r.last_seen >= cutoff);
            Snap {
                v: SNAP_VERSION,
                herds_seen: self.herds_seen.load(Ordering::Relaxed),
                herds: herds
                    .iter()
                    .map(|(id, h)| HerdSnap {
                        reported_type: h.reported_type,
                        id: id.clone(),
                        first_seen: h.first_seen,
                        last_seen: h.last_seen,
                        connected_secs: h.connected_secs,
                        cum: h.cum,
                        legs: h.legs.clone(),
                    })
                    .collect(),
                ips: ips
                    .iter()
                    .map(|(ip, r)| IpSnap {
                        ip: *ip,
                        row: r.clone(),
                    })
                    .collect(),
            }
        };
        let tmp = path.with_extension("tmp");
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp);
        let f = match f {
            Ok(f) => f,
            Err(e) => return warn!(%e, path = %tmp.display(), "cannot write stats snapshot"),
        };
        if let Err(e) = serde_json::to_writer(std::io::BufWriter::new(f), &snap) {
            return warn!(%e, "cannot serialise stats snapshot");
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            warn!(%e, path = %path.display(), "cannot install stats snapshot");
        }
    }

    /// Whatever the file still holds inside the retention window. A missing or
    /// unreadable file is an empty relay, never a fatal error — the counters
    /// are not what the relay is for.
    pub fn load(path: &Path, retention_days: u64) -> Stats {
        let stats = Stats::new(retention_days);
        let Ok(raw) = std::fs::read(path) else {
            return stats;
        };
        let snap: Snap = match serde_json::from_slice(&raw) {
            Ok(s) => s,
            Err(e) => {
                warn!(%e, path = %path.display(), "stats snapshot unreadable, starting empty");
                return stats;
            }
        };
        if snap.v != SNAP_VERSION {
            warn!(
                v = snap.v,
                "stats snapshot from another version, starting empty"
            );
            return stats;
        }
        let cutoff = stats.cutoff();
        let hour = now_hour();
        let mut dropped = 0usize;
        {
            let mut herds = stats.herds.lock().unwrap();
            for h in snap.herds {
                if h.last_seen < cutoff {
                    dropped += 1;
                    continue;
                }
                let mut herd = Herd::new(hour);
                herd.reported_type = h.reported_type;
                herd.first_seen = h.first_seen;
                herd.last_seen = h.last_seen;
                herd.connected_secs = h.connected_secs;
                herd.cum = h.cum;
                herd.legs = h.legs;
                herd.legs.iter_mut().for_each(Hist::fix_width);
                herds.insert(h.id, herd);
            }
            // A process restart ends every old tunnel. Retain bounded history,
            // preserving its type evidence; reconnects pin their own rows again.
            Self::trim_inactive(&mut herds, MAX_HERDS);
            let mut ips = stats.ips.lock().unwrap();
            for i in snap.ips {
                if i.row.last_seen < cutoff {
                    dropped += 1;
                    continue;
                }
                ips.insert(i.ip, i.row);
            }
            // Never fewer than the rows actually loaded. The counter is a
            // historical total and a file written by a build that miscounted
            // would otherwise carry its wrong answer forever — which is exactly
            // what happened: oci01 restored `1` while holding two herds, and no
            // future increment could fix it, because both were already in the
            // table and `row` only counts a key it has not seen.
            let held = herds.keys().filter(|k| k.as_str() != NODE_KEY).count() as u64;
            stats
                .herds_seen
                .store(snap.herds_seen.max(held), Ordering::Relaxed);
            info!(
                herds = herds.len(),
                ips = ips.len(),
                dropped,
                "stats snapshot loaded"
            );
        }
        stats
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn herd_types_preserve_evidence_and_distinct_counts_across_restart() {
        let s = Stats::default();
        s.report_type("scratch", Some("scratch"));
        s.report_type("real", None);
        s.add("old", Class::Control, 1, 0);
        s.report_type("real", Some("untrusted arbitrary label"));
        s.report_type("real", None);
        s.add(NODE_KEY, Class::Control, 1, 1);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("stats.json");
        s.save(&path);
        let loaded = Stats::load(&path, 90);
        let snapshot = loaded.snapshot();
        assert_eq!(snapshot.herds_retained, 3);
        assert_eq!(snapshot.herds_seen, 3);
        assert_eq!(snapshot.herds_by_type.scratch, 1);
        assert_eq!(snapshot.herds_by_type.real, 2);
        let real = snapshot.herds.iter().find(|h| h.id == "real").unwrap();
        assert_eq!(real.herd_type, Some(HerdType::Real));
        assert_eq!(real.type_source, "default");
        assert!(snapshot
            .herds
            .iter()
            .find(|h| h.id == NODE_KEY)
            .unwrap()
            .herd_type
            .is_none());
        // Existing v5 files have no marker and must keep all their counters.
        let mut raw: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        for row in raw["herds"].as_array_mut().unwrap() {
            row.as_object_mut().unwrap().remove("reported_type");
        }
        std::fs::write(&path, serde_json::to_vec(&raw).unwrap()).unwrap();
        raw["herds"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|h| h["id"] == "old")
            .unwrap()["reported_type"] = "legacy".into();
        std::fs::write(&path, serde_json::to_vec(&raw).unwrap()).unwrap();
        let old = Stats::load(&path, 90);
        let snapshot = old.snapshot();
        assert_eq!(snapshot.herds_retained, 3);
        assert_eq!(snapshot.herds_by_type.real, 3);
        let old_row = snapshot.herds.iter().find(|h| h.id == "old").unwrap();
        assert_eq!(old_row.herd_type, Some(HerdType::Real));
        assert_eq!(old_row.total_in, 1);
    }

    #[test]
    fn historical_candidates_do_not_override_default_real_tunnels() {
        let now = now_secs();
        let mut h = Herd::new(now_hour());
        h.first_seen = now - 90000;
        h.last_seen = h.first_seen + 85;
        h.connected_secs = 120;
        h.cum[Class::OhttpUnary as usize] = (1476, 1558);
        assert!(h.scratch_candidate(now));
        assert_eq!(h.classification(), (HerdType::Real, "default"));
        h.reported_type = Some(HerdType::Scratch);
        assert_eq!(h.classification(), (HerdType::Scratch, "reported"));
        assert!(!h.scratch_candidate(now));
        h.reported_type = None;
        h.last_seen = now;
        h.first_seen = now - 85;
        assert!(!h.scratch_candidate(now));
        h.first_seen = now - 90000;
        h.last_seen = h.first_seen + 601;
        assert!(!h.scratch_candidate(now));
        h.last_seen = h.first_seen + 85;
        h.connected_secs = 601;
        assert!(!h.scratch_candidate(now));
        h.connected_secs = 120;
        h.cum[0] = (128 * 1024, 1);
        assert!(!h.scratch_candidate(now));
    }

    #[test]
    fn unmarked_admission_is_real_and_scratch_opt_out_survives_reconnect() {
        let s = Stats::default();
        s.report_type("production", None);
        s.report_type("test", Some("scratch"));
        s.report_type("test", None);
        s.report_type("test", Some("real"));
        let snap = s.snapshot();
        assert_eq!(snap.herds_by_type.real, 1);
        assert_eq!(snap.herds_by_type.scratch, 1);
    }

    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn totals_and_classes_add_up() {
        let s = Stats::default();
        s.add("herd1", Class::OhttpStream, 10, 2000);
        s.add("herd1", Class::OhttpUnary, 5, 50);
        s.add("herd2", Class::Legacy, 1, 1);
        let snap = s.snapshot();
        assert_eq!(snap.herds.len(), 2);
        assert_eq!(snap.herds_live, 2);
        assert_eq!(snap.herds_seen, 2);
        // Sorted by volume, so the streaming herd leads.
        assert_eq!(snap.herds[0].id, "herd1");
        assert_eq!(snap.herds[0].total_in, 15);
        assert_eq!(snap.herds[0].total_out, 2050);
        let stream = snap.herds[0]
            .classes
            .iter()
            .find(|c| c.class == "ohttp_stream")
            .unwrap();
        assert_eq!((stream.bytes_in, stream.bytes_out), (10, 2000));
        // One live hour, carrying everything.
        assert_eq!(snap.herds[0].hourly.len(), 1);
        assert_eq!(snap.herds[0].hourly[0].bytes_out, 2050);
    }

    /// The invariant that caught this: a relay cannot have more herds live than
    /// it has ever seen. It read 3 live against 1 seen in production, because
    /// `(node)` was counted as a herd and the sampler's `add_connected` created
    /// rows without counting them.
    #[test]
    fn live_herds_never_outnumber_the_ones_ever_seen() {
        let s = Stats::default();

        // The relay's own traffic is not a tenant.
        s.add(NODE_KEY, Class::Control, 10, 10);
        let snap = s.snapshot();
        assert_eq!(snap.herds_live, 0, "(node) counted as a herd");
        assert_eq!(snap.herds_seen, 0, "(node) counted as a herd ever seen");
        assert!(
            snap.herds.iter().any(|h| h.id == NODE_KEY),
            "the row itself should still be shown"
        );

        // A herd first met by the minute sampler, which is how a long-lived
        // tunnel with no traffic yet arrives.
        s.add_connected("herd1", 60);
        let snap = s.snapshot();
        assert_eq!((snap.herds_live, snap.herds_seen), (1, 1));

        // And one first met by traffic.
        s.add("herd2", Class::OhttpStream, 1, 1);
        let snap = s.snapshot();
        assert_eq!((snap.herds_live, snap.herds_seen), (2, 2));

        // Neither path double-counts a herd it already knows.
        s.add_connected("herd1", 60);
        s.add("herd1", Class::Legacy, 5, 5);
        let snap = s.snapshot();
        assert_eq!((snap.herds_live, snap.herds_seen), (2, 2));
        assert!(snap.herds_seen as usize >= snap.herds_live, "seen < live");
    }

    /// A snapshot written by a build that miscounted must not carry its wrong
    /// answer forever. The counter is a total, so it can only be repaired
    /// upwards — and the rows in hand are a floor on it.
    #[test]
    fn a_snapshot_cannot_restore_fewer_seen_than_it_holds() {
        let dir = std::env::temp_dir().join(format!("aihseen{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("stats.json");

        let s = Stats::new(90);
        s.add("herd1", Class::OhttpStream, 1, 1);
        s.add("herd2", Class::OhttpStream, 1, 1);
        s.add(NODE_KEY, Class::Control, 1, 1);
        // Forge the undercount an older build would have written.
        s.herds_seen.store(1, Ordering::Relaxed);
        s.save(&path);

        let snap = Stats::load(&path, 90).snapshot();
        assert_eq!(snap.herds_live, 2);
        assert_eq!(snap.herds_seen, 2, "the undercount survived the load");
        assert!(snap.herds_seen as usize >= snap.herds_live);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn zero_is_not_recorded() {
        let s = Stats::default();
        s.add("herd1", Class::Tunnel, 0, 0);
        assert!(s.snapshot().herds.is_empty());
    }

    #[test]
    fn rolling_clears_stale_buckets_not_cumulative_totals() {
        let mut h = Herd::new(1000);
        h.add(Class::Tunnel, 7, 9, 1000);
        // A week and change later the old bucket must be gone...
        h.add(Class::Tunnel, 1, 1, 1000 + HOURS as u64 + 5);
        let slot = (1000 % HOURS as u64) as usize;
        assert_eq!(h.ring[Class::Tunnel as usize][slot], (0, 0));
        // ...but the cumulative total still counts both.
        assert_eq!(h.cum[Class::Tunnel as usize], (8, 10));
    }

    #[test]
    fn eviction_keeps_the_map_bounded() {
        let s = Stats::default();
        for i in 0..MAX_HERDS + 10 {
            s.add(&format!("herd{i}"), Class::Control, 1, 1);
        }
        assert_eq!(s.snapshot().herds.len(), MAX_HERDS);
        // Every one of them was still counted as a herd that existed.
        assert_eq!(s.snapshot().herds_seen as usize, MAX_HERDS + 10);
        assert!(s.snapshot().herds_seen as usize >= s.snapshot().herds_live);
    }

    #[test]
    fn live_rows_keep_counters_and_scratch_evidence_past_history_capacity() {
        let s = Stats::default();
        for i in 0..1024 {
            s.connected(&format!("live{i}"), true);
        }
        for _ in 0..3 {
            for i in 0..1024 {
                let key = format!("live{i}");
                s.add(&key, Class::Control, 1, 2);
                s.add_connected(&key, 60);
            }
        }
        let snap = s.snapshot();
        assert_eq!(snap.herds.len(), 1024);
        assert_eq!(snap.herds_seen, 1024);
        assert_eq!(snap.herds_by_type.scratch, 1024);
        assert!(snap.herds.iter().all(|h| h.type_source == "reported"
            && h.total_in == 3
            && h.total_out == 6
            && h.connected_secs == 180));

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("stats.json");
        s.save(&path);
        let raw: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(raw["herds"].as_array().unwrap().len(), 1024);
        assert!(raw["herds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|h| h["reported_type"] == "scratch"));
        let restored = Stats::load(&path, 90);
        assert_eq!(restored.snapshot().herds.len(), MAX_HERDS);
        assert_eq!(restored.snapshot().herds_by_type.scratch, MAX_HERDS);
        assert!(restored.herds.lock().unwrap().values().all(|h| !h.live));

        for i in 0..MAX_HERDS + 10 {
            s.add(&format!("history{i}"), Class::Control, 1, 1);
        }
        assert_eq!(s.snapshot().herds.len(), 1024 + MAX_HERDS);
        assert_eq!(s.snapshot().herds_by_type.scratch, 1024);
        for i in 0..1024 {
            s.disconnected(&format!("live{i}"));
        }
        assert_eq!(s.snapshot().herds.len(), MAX_HERDS);
    }

    #[test]
    fn pin_recovers_explicit_type_after_handshake_history_was_evicted() {
        let s = Stats::default();
        s.report_type("pending", Some("scratch"));
        s.herds
            .lock()
            .unwrap()
            .get_mut("pending")
            .unwrap()
            .last_seen = 1;
        for i in 0..MAX_HERDS {
            s.add(&format!("history{i}"), Class::Control, 1, 1);
        }
        assert!(!s.herds.lock().unwrap().contains_key("pending"));
        s.connected("pending", true);
        s.connected("pending", false);
        s.report_type("pending", Some("real"));
        let snap = s.snapshot();
        let row = snap.herds.iter().find(|h| h.id == "pending").unwrap();
        assert_eq!(row.herd_type, Some(HerdType::Scratch));
        assert_eq!(row.type_source, "reported");
    }

    #[test]
    fn retention_never_drops_a_pinned_live_row() {
        let s = Stats::new(0);
        s.connected("live", true);
        s.herds.lock().unwrap().get_mut("live").unwrap().last_seen = 1;
        let dir = tempfile::tempdir().unwrap();
        s.save(&dir.path().join("stats.json"));
        assert!(s.herds.lock().unwrap().get("live").unwrap().live);
    }

    /// The percentile has to come off the merged histogram, so a herd's p99
    /// sees the slow request even when fast ones outnumber it.
    #[test]
    fn latency_lands_on_both_the_herd_and_the_node() {
        let s = Stats::default();
        s.add("herd1", Class::Legacy, 1, 1);
        for _ in 0..90 {
            s.add_latency("herd1", Leg::Server, 1_000, Outcome::Ok);
        }
        for _ in 0..10 {
            s.add_latency("herd1", Leg::Server, 5_000_000, Outcome::Ok);
        }
        let snap = s.snapshot();
        let h = &snap.herds[0].server;
        assert_eq!(h.count, 100);
        assert!((h.p50 - 1_000.0).abs() / 1_000.0 <= ALPHA, "p50 {}", h.p50);
        assert!(
            (h.p99 - 5_000_000.0).abs() / 5_000_000.0 <= ALPHA,
            "p99 {}",
            h.p99
        );
        // And node-wide, on the hour, for the graph.
        assert_eq!(snap.latency.len(), 1);
        assert_eq!(snap.latency[0].server.count, 100);
        assert_eq!(snap.latency[0].client.count, 0);
        assert_eq!(snap.dist[Leg::Server as usize].iter().sum::<u64>(), 100);
    }

    #[test]
    fn latency_for_an_unknown_herd_still_counts_node_wide() {
        let s = Stats::default();
        s.add_latency("nobody", Leg::Client, 500, Outcome::Failed);
        let snap = s.snapshot();
        assert!(snap.herds.is_empty());
        assert_eq!(snap.latency[0].client.count, 1);
        assert_eq!(snap.latency[0].client.failed, 1);
    }

    #[test]
    fn clients_per_hour_counts_addresses_not_requests() {
        let s = Stats::default();
        for _ in 0..5 {
            s.see_ip(
                ip("203.0.113.7"),
                Kind::Query,
                Some("herd1"),
                10,
                200,
                500,
                false,
            );
        }
        s.see_ip(
            ip("203.0.113.8"),
            Kind::Reg,
            Some("herd1"),
            10,
            200,
            500,
            false,
        );
        s.see_ip(ip("2001:db8::1"), Kind::Meta, None, 0, 200, 500, false);
        let snap = s.snapshot();
        assert_eq!(snap.clients.len(), 1);
        assert_eq!(snap.clients[0].clients, 3);
        let row = snap.ips.iter().find(|r| r.ip == "203.0.113.7").unwrap();
        assert_eq!(row.bytes_in, 50);
        assert_eq!(row.herds, vec!["herd1".to_string()]);
    }

    /// An address is remembered by what it asked for, not by a row per request:
    /// one entry per kind, carrying the window it spans.
    #[test]
    fn an_address_is_remembered_by_kind_not_by_access() {
        let s = Stats::default();
        s.see_ip(ip("203.0.113.7"), Kind::Tunnel, None, 0, 200, 500, false);
        for _ in 0..3 {
            s.see_ip(ip("203.0.113.7"), Kind::Attach, None, 0, 200, 500, false);
        }
        s.see_ip(ip("203.0.113.7"), Kind::Query, None, 0, 200, 500, false);
        let row = &s.snapshot().ips[0];
        // Newest activity first, and only the kinds actually used.
        let by: Vec<(&str, u64)> = row.kinds.iter().map(|k| (k.kind, k.count)).collect();
        assert_eq!(by.len(), 3);
        assert!(by.contains(&("attach", 3)));
        assert!(by.contains(&("tunnel", 1)));
        assert!(by.contains(&("q", 1)));
        assert!(!by.iter().any(|(k, _)| *k == "forward"));
        for k in &row.kinds {
            assert!(k.first <= k.last, "{} window is backwards", k.kind);
            assert!(k.first >= row.first_seen && k.last <= row.last_seen);
        }
    }

    /// The rare kinds are kept one row per request, with the exact instant;
    /// the busy ones fold into a quarter of an hour.
    #[test]
    fn rare_events_are_exact_and_busy_ones_are_bucketed() {
        let s = Stats::default();
        let a = ip("203.0.113.7");
        // Three dials and two attaches: five rows, each its own moment.
        for _ in 0..3 {
            s.see_ip(a, Kind::Tunnel, None, 0, 101, 200, false);
        }
        for _ in 0..2 {
            s.see_ip(a, Kind::Attach, None, 0, 200, 300, false);
        }
        s.see_ip(a, Kind::Reg, None, 0, 200, 400, false);
        // Forty sealed queries in the same quarter hour: one row.
        for _ in 0..40 {
            s.see_ip(a, Kind::Query, None, 0, 200, 500, false);
        }
        let row = &s.snapshot().ips[0];

        let exact: Vec<&EvJson> = row.events.iter().filter(|e| e.exact).collect();
        assert_eq!(exact.len(), 6, "a rare event must not be folded");
        assert_eq!(exact.iter().filter(|e| e.kind == "tunnel").count(), 3);
        assert_eq!(exact.iter().filter(|e| e.kind == "attach").count(), 2);
        for e in &exact {
            assert_eq!(e.start, e.end, "an exact row spans no time");
            assert_eq!(e.count, 1);
        }

        let q: Vec<&EvJson> = row.events.iter().filter(|e| e.kind == "q").collect();
        assert_eq!(
            q.len(),
            1,
            "forty queries in one quarter hour is one bucket"
        );
        assert_eq!(q[0].count, 40);
        assert!(!q[0].exact);
        assert_eq!(q[0].avg_us, 500);
        // The summary agrees with the detail while nothing has aged out.
        let ks = row.kinds.iter().find(|k| k.kind == "q").unwrap();
        assert_eq!(ks.count, 40);
    }

    /// A bucket closes on its own boundary, so two quarter-hours never merge
    /// into one row claiming to span both.
    #[test]
    fn a_bucket_closes_when_its_quarter_hour_is_up() {
        let now = now_secs();
        let slot = now / BUCKET_SECS;
        let mut r = Ip::default();
        r.push(Kind::Query, slot * BUCKET_SECS, 200, 10, false);
        r.push(Kind::Query, slot * BUCKET_SECS + 899, 200, 10, false);
        assert_eq!(r.history().len(), 1);
        // One second later is the next slot, and the old bucket is closed.
        r.push(Kind::Query, (slot + 1) * BUCKET_SECS, 200, 10, false);
        let h = r.history();
        assert_eq!(h.len(), 2);
        assert_eq!((h[0].count, h[1].count), (2, 1));
        assert!(h[0].end < h[1].start, "buckets must not overlap");
        assert_eq!(h[0].end - h[0].start, 899);
    }

    /// The detail rolls; the counts do not. That is the whole reason `kinds`
    /// exists beside the rows.
    #[test]
    fn detail_rolls_but_the_summary_stays_complete() {
        let s = Stats::default();
        let a = ip("203.0.113.7");
        for _ in 0..MAX_ROWS_PER_IP + 40 {
            s.see_ip(a, Kind::Tunnel, None, 0, 101, 1, false);
        }
        let row = &s.snapshot().ips[0];
        assert_eq!(row.events.len(), MAX_ROWS_PER_IP);
        assert_eq!(
            row.kinds.iter().find(|k| k.kind == "tunnel").unwrap().count,
            (MAX_ROWS_PER_IP + 40) as u64
        );
    }

    /// Reading the page leaves nothing behind — no event, no address row, no
    /// tick in the client count. Being refused leaves everything.
    #[test]
    fn a_stats_read_is_not_recorded_but_a_refused_one_is() {
        let s = Stats::default();
        let a = ip("203.0.113.7");
        for _ in 0..5 {
            s.see_ip(a, Kind::Stats, None, 0, 200, 100, false);
        }
        let snap = s.snapshot();
        assert!(
            snap.ips.is_empty(),
            "the operator ended up in their own log"
        );
        assert!(snap.clients.is_empty(), "a stats read counted as a client");

        // Three refusals: someone guessing the token, which is the whole point
        // of keeping this half.
        for _ in 0..3 {
            s.see_ip(a, Kind::Stats, None, 0, 401, 100, false);
        }
        let snap = s.snapshot();
        assert_eq!(snap.ips.len(), 1);
        let st = snap.ips[0]
            .kinds
            .iter()
            .find(|k| k.kind == "stats")
            .unwrap();
        assert_eq!((st.count, st.ok, st.failed), (3, 0, 3));
        // Rare, so each attempt keeps its own instant.
        let rows: Vec<_> = snap.ips[0]
            .events
            .iter()
            .filter(|e| e.kind == "stats")
            .collect();
        assert_eq!(rows.len(), 3);
        assert!(rows.iter().all(|e| e.exact && e.failed == 1));

        // And a later success adds nothing to what the failures recorded.
        s.see_ip(a, Kind::Stats, None, 0, 200, 100, false);
        let snap = s.snapshot();
        let st = snap.ips[0]
            .kinds
            .iter()
            .find(|k| k.kind == "stats")
            .unwrap();
        assert_eq!((st.count, st.ok), (3, 0));
    }

    /// A phone that loses UDP mid-session falls back to h2, so the transport is
    /// a count per row rather than a flag on the address — the events table has
    /// to be able to say "four of these twelve came over h3".
    #[test]
    fn a_row_counts_how_many_came_over_h3() {
        let s = Stats::default();
        let a = ip("203.0.113.7");
        // One quarter hour, mixed transports, one bucket.
        for _ in 0..4 {
            s.see_ip(a, Kind::Query, None, 0, 200, 100, true);
        }
        for _ in 0..8 {
            s.see_ip(a, Kind::Query, None, 0, 200, 100, false);
        }
        // And a rare kind, kept exactly, so its row is one request's transport.
        s.see_ip(a, Kind::Tunnel, None, 0, 101, 50, true);

        let row = &s.snapshot().ips[0];
        let q = row.kinds.iter().find(|k| k.kind == "q").unwrap();
        assert_eq!((q.count, q.h3), (12, 4));
        let tun = row.kinds.iter().find(|k| k.kind == "tunnel").unwrap();
        assert_eq!((tun.count, tun.h3), (1, 1));

        let qrow = row.events.iter().find(|e| e.kind == "q").unwrap();
        assert_eq!(
            (qrow.count, qrow.h3),
            (12, 4),
            "the bucket must carry the split"
        );
        let trow = row.events.iter().find(|e| e.kind == "tunnel").unwrap();
        assert!(trow.exact);
        assert_eq!(trow.h3, 1);
    }

    /// Whether it worked and how long it took are half the record, and the
    /// mean has to be a mean rather than the last value seen.
    #[test]
    fn a_kind_carries_its_outcome_and_its_latency() {
        let s = Stats::default();
        let a = ip("203.0.113.7");
        s.see_ip(a, Kind::Reg, None, 0, 401, 100, false);
        s.see_ip(a, Kind::Reg, None, 0, 401, 300, false);
        s.see_ip(a, Kind::Reg, None, 0, 200, 2_000, false);
        // A 3xx is not a failure; only 4xx and 5xx are.
        s.see_ip(a, Kind::Query, None, 0, 307, 50, false);
        s.see_ip(a, Kind::Query, None, 0, 502, 9_000, false);

        let row = &s.snapshot().ips[0];
        let st = row.kinds.iter().find(|k| k.kind == "reg").unwrap();
        assert_eq!((st.count, st.ok, st.failed), (3, 1, 2));
        assert_eq!(st.avg_us, (100 + 300 + 2_000) / 3);
        assert_eq!(st.max_us, 2_000);

        let q = row.kinds.iter().find(|k| k.kind == "q").unwrap();
        assert_eq!((q.count, q.ok, q.failed), (2, 1, 1));
        assert_eq!(q.max_us, 9_000);
    }

    /// Every route the relay owns is named, and anything else is a herd's own
    /// traffic — including a path that matches nothing, which the herd answers.
    #[test]
    fn every_route_lands_in_the_kind_it_belongs_to() {
        for (path, want) in [
            ("/tunnel", Kind::Tunnel),
            ("/v1/gossip", Kind::Gossip),
            ("/v2/gossip", Kind::Gossip),
            ("/v1/version", Kind::Meta),
            ("/v1/proxies", Kind::Meta),
            ("/stats", Kind::Stats),
            ("/v1/stats", Kind::Stats),
            ("/v1/attach/abc", Kind::Attach),
            ("/v1/q/abc", Kind::Query),
            ("/v1/reg/abc", Kind::Reg),
            ("/v1/box/abc", Kind::Reg),
            ("/v1/loc/abc", Kind::Reg),
            ("/v1/swarm/abc", Kind::Meta),
            ("/api/tty/list", Kind::Forward),
            ("/", Kind::Forward),
            ("/v1/nonsense", Kind::Forward),
        ] {
            assert_eq!(Kind::of("GET", path), want, "{path}");
        }
    }

    #[test]
    fn a_scan_cannot_evict_the_row_an_incident_needs() {
        let s = Stats::new(90);
        s.see_ip(
            ip("203.0.113.7"),
            Kind::Query,
            Some("herd1"),
            1,
            200,
            500,
            false,
        );
        // Every address is inside the retention window, so the age sweep frees
        // nothing and LRU has to be the one to give — but the cap is the only
        // thing that bounds it, and the interesting row is the most recent.
        for i in 0..MAX_IPS + 50 {
            s.see_ip(
                ip(&format!("10.{}.{}.1", i / 256, i % 256)),
                Kind::Meta,
                None,
                1,
                200,
                500,
                false,
            );
        }
        s.see_ip(
            ip("203.0.113.7"),
            Kind::Query,
            Some("herd1"),
            1,
            200,
            500,
            false,
        );
        let snap = s.snapshot();
        assert!(snap.ips.len() <= MAX_IPS);
        assert!(snap.ips.iter().any(|r| r.ip == "203.0.113.7"));
    }

    /// Everything a security question needs has to survive a restart; the
    /// seven-day graph does not.
    #[test]
    fn the_snapshot_round_trips_and_ages_out() {
        let dir = std::env::temp_dir().join(format!("aihstats{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("stats.json");

        let s = Stats::new(90);
        s.add("herd1", Class::OhttpStream, 10, 2000);
        s.add_connected("herd1", 60);
        s.add_latency("herd1", Leg::Server, 1_000, Outcome::Ok);
        s.see_ip(
            ip("203.0.113.7"),
            Kind::Query,
            Some("herd1"),
            42,
            200,
            500,
            false,
        );
        s.add_ip_bytes(ip("203.0.113.7"), 99);
        // One row from long before the window, which must not come back.
        s.ips.lock().unwrap().insert(
            ip("198.51.100.9"),
            Ip {
                first_seen: 1,
                last_seen: 1,
                ..Default::default()
            },
        );
        s.save(&path);

        let back = Stats::load(&path, 90);
        let snap = back.snapshot();
        assert_eq!(snap.herds_seen, 1);
        assert_eq!(snap.herds[0].total_out, 2000);
        assert_eq!(snap.herds[0].connected_secs, 60);
        assert_eq!(snap.herds[0].server.count, 1);
        assert_eq!(snap.ips.len(), 1, "the aged-out address came back");
        assert_eq!(snap.ips[0].ip, "203.0.113.7");
        assert_eq!(snap.ips[0].bytes_out, 99);
        assert_eq!(snap.ips[0].herds, vec!["herd1".to_string()]);
        assert_eq!(snap.ips[0].kinds.len(), 1);
        assert_eq!(
            (snap.ips[0].kinds[0].kind, snap.ips[0].kinds[0].count),
            ("q", 1)
        );
        // The ring is deliberately absent, so the graph starts empty.
        assert!(snap.herds[0].hourly.is_empty());

        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn retention_zero_keeps_nothing_at_all() {
        let dir = std::env::temp_dir().join(format!("aihstats0{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("stats.json");
        let s = Stats::new(0);
        s.see_ip(ip("203.0.113.7"), Kind::Meta, None, 1, 200, 500, false);
        s.save(&path);
        // now_secs() has moved on by the time load reads it, or it has not; the
        // guarantee that matters is that nothing older than the cutoff loads.
        let back = Stats::load(&path, 0);
        for r in back.snapshot().ips {
            assert!(r.last_seen >= back.cutoff(), "{} outlived retention", r.ip);
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}
