//! Bounded forwarding budgets. Identity is a source IPv4 address/IPv6 /64,
//! not an OHTTP device. Queued byte grants rotate by source, not connection.
use aih_auth::crypto::{BandwidthMode, BandwidthPolicy};
use axum::body::Body;
use bytes::Bytes;
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    sync::{oneshot, Notify},
    time::Instant,
};

const QUANTUM: usize = 16 * 1024;
const BURST: f64 = 64. * 1024.;
const SOURCE_CAP: usize = 4096;
const HERD_CAP: usize = 8192;
const PAIR_CAP: usize = 16384;
const ACCOUNT_CAP: usize = 8192;
const TTL: Duration = Duration::from_secs(30);

#[derive(clap::Args, Clone, Debug)]
pub struct Config {
    /// Aggregate forwarded request+response bytes/second per source IPv4 or IPv6 /64.
    #[arg(long, default_value_t = 8*1024*1024, value_parser=clap::value_parser!(u64).range(1..))]
    pub client_bytes_per_second: u64,
    /// Aggregate forwarded bytes/second for all routing IDs of one herd.
    #[arg(long, default_value_t = 32*1024*1024, value_parser=clap::value_parser!(u64).range(1..))]
    pub herd_bytes_per_second: u64,
    /// Aggregate forwarded bytes/second on this relay (excludes transport overhead).
    #[arg(long, default_value_t = 64*1024*1024, value_parser=clap::value_parser!(u64).range(1..))]
    pub relay_bytes_per_second: u64,
    /// Aggregate byte credit retained across scheduler delays; source/herd bursts stay 64 KiB.
    #[arg(long, default_value_t = 256*1024, value_parser=clap::value_parser!(u64).range(16*1024..=16*1024*1024))]
    pub relay_burst_bytes: u64,
    /// Forwarding requests/second per source, shared by connections and herds.
    #[arg(long, default_value_t = 1000, value_parser=clap::value_parser!(u64).range(1..))]
    pub client_requests_per_second: u64,
    /// Forwarding requests/second per herd, shared by all source addresses.
    #[arg(long, default_value_t = 2000, value_parser=clap::value_parser!(u64).range(1..))]
    pub herd_requests_per_second: u64,
}
impl Config {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.client_bytes_per_second == 0
            || self.herd_bytes_per_second == 0
            || self.relay_bytes_per_second == 0
            || self.client_requests_per_second == 0
            || self.herd_requests_per_second == 0
        {
            return Err("forwarding budgets must be positive");
        }
        if !(QUANTUM as u64..=16 * 1024 * 1024).contains(&self.relay_burst_bytes) {
            return Err("relay burst must be between 16 KiB and 16 MiB");
        }
        if self.client_bytes_per_second > self.herd_bytes_per_second / 2
            || self.herd_bytes_per_second > self.relay_bytes_per_second / 2
        {
            return Err("forwarding byte budgets must leave headroom: client <= herd/2 <= relay/4");
        }
        Ok(())
    }
}
impl Default for Config {
    fn default() -> Self {
        Self {
            client_bytes_per_second: 8 * 1024 * 1024,
            herd_bytes_per_second: 32 * 1024 * 1024,
            relay_bytes_per_second: 64 * 1024 * 1024,
            relay_burst_bytes: 256 * 1024,
            client_requests_per_second: 1000,
            herd_requests_per_second: 2000,
        }
    }
}
#[derive(Clone, Copy, Hash, Eq, PartialEq, Debug)]
enum Source {
    Address(IpAddr),
    Unknown,
}
fn source(ip: Option<IpAddr>) -> Source {
    Source::Address(match ip {
        None => return Source::Unknown,
        Some(IpAddr::V4(v)) => IpAddr::V4(v),
        Some(IpAddr::V6(v)) => match v.to_ipv4_mapped() {
            Some(v) => IpAddr::V4(v),
            None => {
                let mut octets = v.octets();
                octets[8..].fill(0);
                IpAddr::V6(octets.into())
            }
        },
    })
}
struct Bucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    updated: Instant,
}
impl Bucket {
    fn new(rate: u64, burst: f64, now: Instant) -> Self {
        Self {
            rate: rate as f64,
            burst,
            tokens: burst,
            updated: now,
        }
    }
    fn available(&self, now: Instant) -> f64 {
        (self.tokens + now.saturating_duration_since(self.updated).as_secs_f64() * self.rate)
            .min(self.burst)
    }
    fn wait(&self, n: usize, now: Instant) -> f64 {
        ((n as f64 - self.available(now)) / self.rate).max(0.)
    }
    fn spend(&mut self, n: usize, now: Instant) {
        self.tokens = (self.available(now) - n as f64).max(0.);
        self.updated = now;
    }
    fn refund(&mut self, n: usize, now: Instant) {
        self.tokens = (self.available(now) + n as f64).min(self.burst);
        self.updated = now;
    }
}
struct Pending {
    herd: String,
    account: Option<String>,
    bytes: usize,
    ready: oneshot::Sender<()>,
}
struct Peer {
    bytes: Bucket,
    requests: Bucket,
    active: usize,
    seen: Instant,
    pending: VecDeque<Pending>,
}
struct Herd {
    bytes: Bucket,
    requests: Bucket,
    active: usize,
    seen: Instant,
}
struct Account {
    policy: BandwidthPolicy,
    bytes: Bucket,
    uploaded: u64,
    downloaded: u64,
}
impl Account {
    fn wait(&self, n: usize, now: Instant) -> f64 {
        match self.policy.mode {
            BandwidthMode::Unlimited => 0.,
            BandwidthMode::Blocked => f64::INFINITY,
            // A pending grant may predate a share reduction. Let at most its
            // old quantum borrow beyond the new burst, then repay that debt
            // before granting anything else. Otherwise n > burst never wakes.
            BandwidthMode::Limited => self.bytes.wait(n.min(self.bytes.burst as usize), now),
        }
    }
    fn spend(&mut self, n: usize, now: Instant) {
        if self.policy.mode == BandwidthMode::Limited {
            self.bytes.tokens = self.bytes.available(now) - n as f64;
            self.bytes.updated = now;
        }
    }
}
struct State {
    global: Bucket,
    peers: HashMap<Source, Peer>,
    herds: HashMap<String, Herd>,
    accounts: HashMap<String, Account>,
    pairs: HashMap<(Source, String), usize>,
    active: usize,
    queue: VecDeque<Source>,
    driving: bool,
    cleaned: Instant,
}
pub struct Limiter {
    config: Config,
    state: Mutex<State>,
    notify: Arc<Notify>,
}
/// A request deadline counts client/handler time, not time deliberately spent
/// waiting for forwarding credits. Ongoing waits count too, so a single low-rate
/// chunk can take longer than the normal upload deadline without being aborted.
#[derive(Clone, Default)]
pub struct PacingClock(Arc<Mutex<PacingTime>>);
#[derive(Default)]
struct PacingTime {
    waiting: usize,
    since: Option<Instant>,
    paused: Duration,
}
struct PacingPause(PacingClock);
impl PacingClock {
    fn paused(&self) -> Duration {
        let s = self.0.lock().unwrap();
        s.paused
            .saturating_add(s.since.map_or(Duration::ZERO, |since| {
                Instant::now().saturating_duration_since(since)
            }))
    }
    fn pause(&self) -> PacingPause {
        let mut s = self.0.lock().unwrap();
        if s.waiting == 0 {
            s.since = Some(Instant::now());
        }
        s.waiting += 1;
        PacingPause(self.clone())
    }
    pub async fn timeout<F: std::future::Future>(
        &self,
        budget: Duration,
        future: F,
    ) -> Result<F::Output, ()> {
        let started = Instant::now();
        let initial_pause = self.paused();
        tokio::pin!(future);
        loop {
            let paced = self.paused().saturating_sub(initial_pause);
            let elapsed = Instant::now()
                .saturating_duration_since(started)
                .saturating_sub(paced);
            let remaining = budget.saturating_sub(elapsed);
            if remaining.is_zero() {
                return Err(());
            }
            if let Ok(result) = tokio::time::timeout(remaining, &mut future).await {
                return Ok(result);
            }
            // The timer may have elapsed during an ongoing credit wait. Recheck
            // actual unpaced time; do not restart the whole client stall budget.
        }
    }
}
impl Drop for PacingPause {
    fn drop(&mut self) {
        let mut s = self.0 .0.lock().unwrap();
        s.waiting -= 1;
        if s.waiting == 0 {
            let since = s.since.take().unwrap();
            s.paused = s
                .paused
                .saturating_add(Instant::now().saturating_duration_since(since));
        }
    }
}

#[derive(Clone)]
pub struct Lease(Arc<LeaseInner>);
struct LeaseInner {
    limiter: Arc<Limiter>,
    source: Source,
    herd: String,
    account: Option<String>,
    pacing_clock: Mutex<PacingClock>,
}
impl Limiter {
    pub fn new(config: Config) -> Arc<Self> {
        let now = Instant::now();
        Arc::new(Self {
            state: Mutex::new(State {
                global: Bucket::new(
                    config.relay_bytes_per_second,
                    config.relay_burst_bytes as f64,
                    now,
                ),
                peers: HashMap::new(),
                herds: HashMap::new(),
                accounts: HashMap::new(),
                pairs: HashMap::new(),
                active: 0,
                queue: VecDeque::new(),
                driving: false,
                cleaned: now,
            }),
            config,
            notify: Arc::new(Notify::new()),
        })
    }
    /// Install the verified policy and this node's current gossip-derived share.
    /// Version zero is reserved internally for a legacy credential with no
    /// entitlement; only unlimited/zero byte fields are allowed. It never
    /// establishes a signed policy floor. Auth rejects version zero on the wire.
    /// Account buckets never refill merely because membership or credentials
    /// change, and are retained until restart so reconnects cannot reset them.
    pub fn set_account(
        &self,
        key: &str,
        policy: &BandwidthPolicy,
        participants: usize,
    ) -> Result<(), ()> {
        let legacy = policy.version == 0
            && policy.mode == BandwidthMode::Unlimited
            && policy.bytes_per_second == 0
            && policy.burst_bytes == 0;
        if !legacy {
            policy.validate().map_err(|_| ())?;
        }
        if key.is_empty() || key.len() > 256 {
            return Err(());
        }
        let now = Instant::now();
        let mut s = self.state.lock().unwrap();
        if !s.accounts.contains_key(key) && s.accounts.len() >= ACCOUNT_CAP {
            return Err(());
        }
        let account = s.accounts.entry(key.into()).or_insert_with(|| Account {
            policy: policy.clone(),
            bytes: Bucket {
                rate: 0.,
                burst: 0.,
                tokens: 0.,
                updated: now,
            },
            uploaded: 0,
            downloaded: 0,
        });
        if policy.version == account.policy.version && policy != &account.policy {
            return Err(());
        }
        if policy.version > account.policy.version {
            account.policy = policy.clone();
        }
        let tokens = account.bytes.available(now);
        let peers = participants.max(1) as f64;
        let (rate, burst) = match account.policy.mode {
            BandwidthMode::Limited => (
                account.policy.bytes_per_second as f64 / peers,
                (account.policy.burst_bytes as f64 / peers).max(1.),
            ),
            _ => (0., 0.),
        };
        account.bytes = Bucket {
            rate,
            burst,
            tokens: tokens.min(burst),
            updated: now,
        };
        drop(s);
        self.notify.notify_one();
        Ok(())
    }
    pub fn account_usage(&self) -> Vec<(String, u64, u64)> {
        self.state
            .lock()
            .unwrap()
            .accounts
            .iter()
            .map(|(key, account)| (key.clone(), account.uploaded, account.downloaded))
            .collect()
    }
    pub fn account_budget(&self, key: &str) -> Option<(f64, f64)> {
        self.state
            .lock()
            .unwrap()
            .accounts
            .get(key)
            .map(|a| (a.bytes.rate, a.bytes.burst))
    }
    pub fn account_allowed(&self, key: &str) -> bool {
        self.state
            .lock()
            .unwrap()
            .accounts
            .get(key)
            .is_some_and(|a| a.policy.mode != BandwidthMode::Blocked)
    }
    /// An admitted request owns one lease through upload, headers and body.
    /// Rejected requests do not debit another source/herd's request allowance.
    pub fn acquire(
        self: &Arc<Self>,
        ip: Option<IpAddr>,
        herd: String,
        tunnel_limit: usize,
    ) -> Result<Lease, ()> {
        self.acquire_account(ip, herd, None, tunnel_limit)
    }
    /// Account identity is resolved from the admitted tunnel, never the request.
    pub fn acquire_account(
        self: &Arc<Self>,
        ip: Option<IpAddr>,
        herd: String,
        account: Option<String>,
        tunnel_limit: usize,
    ) -> Result<Lease, ()> {
        let source = source(ip);
        let now = Instant::now();
        let mut s = self.state.lock().unwrap();
        if now.duration_since(s.cleaned) >= TTL
            || (now.duration_since(s.cleaned) >= Duration::from_secs(1)
                && (s.peers.len() >= SOURCE_CAP || s.herds.len() >= HERD_CAP))
        {
            s.peers.retain(|_, p| {
                p.active > 0
                    || !p.pending.is_empty()
                    || now.duration_since(p.seen) < TTL
                    || p.bytes.available(now) < p.bytes.burst
                    || p.requests.available(now) < p.requests.burst
            });
            s.herds.retain(|_, h| {
                h.active > 0
                    || now.duration_since(h.seen) < TTL
                    || h.bytes.available(now) < h.bytes.burst
                    || h.requests.available(now) < h.requests.burst
            });
            s.cleaned = now;
        }
        if account.as_ref().is_some_and(|key| {
            s.accounts
                .get(key)
                .is_none_or(|a| a.policy.mode == BandwidthMode::Blocked)
        }) || tunnel_limit == 0
            || s.active >= 4096
            || s.herds.get(&herd).is_some_and(|h| h.active >= tunnel_limit)
            || s.peers.get(&source).is_some_and(|p| p.active >= 64)
            || s.pairs.get(&(source, herd.clone())).copied().unwrap_or(0)
                >= (tunnel_limit / 4).clamp(1, 16)
            || (!s.peers.contains_key(&source) && s.peers.len() >= SOURCE_CAP)
            || (!s.herds.contains_key(&herd) && s.herds.len() >= HERD_CAP)
            || (!s.pairs.contains_key(&(source, herd.clone())) && s.pairs.len() >= PAIR_CAP)
        {
            return Err(());
        }
        s.peers.entry(source).or_insert_with(|| Peer {
            bytes: Bucket::new(self.config.client_bytes_per_second, BURST, now),
            requests: Bucket::new(self.config.client_requests_per_second, 64., now),
            active: 0,
            seen: now,
            pending: VecDeque::new(),
        });
        s.herds.entry(herd.clone()).or_insert_with(|| Herd {
            bytes: Bucket::new(self.config.herd_bytes_per_second, BURST, now),
            requests: Bucket::new(self.config.herd_requests_per_second, 128., now),
            active: 0,
            seen: now,
        });
        if s.peers[&source].requests.wait(1, now) > 0. || s.herds[&herd].requests.wait(1, now) > 0.
        {
            return Err(());
        }
        let p = s.peers.get_mut(&source).unwrap();
        p.requests.spend(1, now);
        p.active += 1;
        p.seen = now;
        let h = s.herds.get_mut(&herd).unwrap();
        h.requests.spend(1, now);
        h.active += 1;
        h.seen = now;
        *s.pairs.entry((source, herd.clone())).or_default() += 1;
        s.active += 1;
        Ok(Lease(Arc::new(LeaseInner {
            limiter: self.clone(),
            source,
            herd,
            account,
            pacing_clock: Mutex::new(PacingClock::default()),
        })))
    }
    fn wait(
        s: &State,
        source: Source,
        herd: &str,
        account: Option<&str>,
        n: usize,
        now: Instant,
    ) -> f64 {
        s.global
            .wait(n, now)
            .max(s.peers[&source].bytes.wait(n, now))
            .max(s.herds[herd].bytes.wait(n, now))
            .max(account.map_or(0., |key| s.accounts[key].wait(n, now)))
    }
    fn spend(
        s: &mut State,
        source: Source,
        herd: &str,
        account: Option<&str>,
        n: usize,
        now: Instant,
    ) {
        s.global.spend(n, now);
        let p = s.peers.get_mut(&source).unwrap();
        p.bytes.spend(n, now);
        p.seen = now;
        let h = s.herds.get_mut(herd).unwrap();
        h.bytes.spend(n, now);
        h.seen = now;
        if let Some(key) = account {
            s.accounts.get_mut(key).unwrap().spend(n, now);
        }
    }
    #[cfg(test)]
    fn grant(
        self: &Arc<Self>,
        source: Source,
        herd: &str,
        n: usize,
    ) -> Option<oneshot::Receiver<()>> {
        self.grant_account(source, herd, None, n)
    }
    fn grant_account(
        self: &Arc<Self>,
        source: Source,
        herd: &str,
        account: Option<&str>,
        n: usize,
    ) -> Option<oneshot::Receiver<()>> {
        debug_assert!(n <= QUANTUM);
        let now = Instant::now();
        let mut s = self.state.lock().unwrap();
        // Do not let a newly polled stream jump ahead of waiting sources.
        if s.queue.is_empty() && Self::wait(&s, source, herd, account, n, now) == 0. {
            Self::spend(&mut s, source, herd, account, n, now);
            return None;
        }
        let (tx, rx) = oneshot::channel();
        let p = s.peers.get_mut(&source).unwrap();
        let empty = p.pending.is_empty();
        p.pending.push_back(Pending {
            herd: herd.into(),
            account: account.map(str::to_owned),
            bytes: n,
            ready: tx,
        });
        if empty {
            s.queue.push_back(source)
        }
        if !s.driving {
            s.driving = true;
            let weak = Arc::downgrade(self);
            tokio::spawn(async move {
                loop {
                    let Some(limiter) = weak.upgrade() else {
                        return;
                    };
                    let wake = limiter.notify.clone().notified_owned();
                    let delay = {
                        let mut s = limiter.state.lock().unwrap();
                        let now = Instant::now();
                        let mut earliest = f64::INFINITY;
                        let count = s.queue.len();
                        let mut granted = false;
                        for _ in 0..count {
                            let source = s.queue.pop_front().unwrap();
                            let pending_count = s.peers[&source].pending.len();
                            // A source's blocked herd must not hold its other
                            // destinations behind it. At most 64 leases/source.
                            for _ in 0..pending_count {
                                let pending = s
                                    .peers
                                    .get_mut(&source)
                                    .unwrap()
                                    .pending
                                    .pop_front()
                                    .unwrap();
                                if pending.ready.is_closed() {
                                    continue;
                                }
                                let wait = Self::wait(
                                    &s,
                                    source,
                                    &pending.herd,
                                    pending.account.as_deref(),
                                    pending.bytes,
                                    now,
                                );
                                if wait == 0. {
                                    Self::spend(
                                        &mut s,
                                        source,
                                        &pending.herd,
                                        pending.account.as_deref(),
                                        pending.bytes,
                                        now,
                                    );
                                    if pending.ready.send(()).is_err() {
                                        s.global.refund(pending.bytes, now);
                                        s.peers
                                            .get_mut(&source)
                                            .unwrap()
                                            .bytes
                                            .refund(pending.bytes, now);
                                        s.herds
                                            .get_mut(&pending.herd)
                                            .unwrap()
                                            .bytes
                                            .refund(pending.bytes, now);
                                        if let Some(key) = &pending.account {
                                            s.accounts
                                                .get_mut(key)
                                                .unwrap()
                                                .bytes
                                                .refund(pending.bytes, now);
                                        }
                                    }
                                    granted = true;
                                    break;
                                }
                                earliest = earliest.min(wait);
                                s.peers.get_mut(&source).unwrap().pending.push_back(pending);
                            }
                            if !s.peers[&source].pending.is_empty() {
                                s.queue.push_back(source);
                            }
                            // Preserve the cursor after the served source. A
                            // full round before sleeping would reset it and
                            // let early sources monopolize each token refill.
                            if granted {
                                break;
                            }
                        }
                        if s.queue.is_empty() {
                            s.driving = false;
                            return;
                        }
                        // A completed round must be followed by another fair
                        // round even when global burst credit remains.
                        if granted {
                            Duration::ZERO
                        } else if earliest.is_finite() {
                            Duration::from_secs_f64(earliest.clamp(0.00005, 30.))
                        } else {
                            // A blocked account has no timed refill. Wait for
                            // a policy change/cancellation rather than spinning.
                            Duration::from_secs(30)
                        }
                    };
                    drop(limiter);
                    if delay.is_zero() {
                        tokio::task::yield_now().await;
                        continue;
                    }
                    tokio::select! {_=wake=>{},_=tokio::time::sleep(delay)=>{}}
                }
            });
        }
        drop(s);
        self.notify.notify_one();
        Some(rx)
    }
}
impl Drop for LeaseInner {
    fn drop(&mut self) {
        let now = Instant::now();
        let mut s = self.limiter.state.lock().unwrap();
        s.active -= 1;
        let p = s.peers.get_mut(&self.source).unwrap();
        p.active -= 1;
        p.seen = now;
        let h = s.herds.get_mut(&self.herd).unwrap();
        h.active -= 1;
        h.seen = now;
        let key = (self.source, self.herd.clone());
        let pair = s.pairs.get_mut(&key).unwrap();
        *pair -= 1;
        if *pair == 0 {
            s.pairs.remove(&key);
        }
        drop(s);
        self.limiter.notify.notify_one();
    }
}
impl Lease {
    pub fn set_pacing_clock(&self, clock: PacingClock) {
        *self.0.pacing_clock.lock().unwrap() = clock;
    }
    pub fn pacing_clock(&self) -> PacingClock {
        self.0.pacing_clock.lock().unwrap().clone()
    }
    pub fn matches_target(&self, herd: &str, account: Option<&str>) -> bool {
        self.0.herd == herd && self.account_key() == account
    }
    pub fn account_key(&self) -> Option<&str> {
        self.0.account.as_deref()
    }
    pub fn body(&self, body: Body) -> Body {
        self.direction_body(body, false)
    }
    pub fn response_body(&self, body: Body) -> Body {
        self.direction_body(body, true)
    }
    fn direction_body(&self, body: Body, download: bool) -> Body {
        Body::new(Limited {
            body,
            lease: self.clone(),
            pending: Bytes::new(),
            waiting: None,
            done: false,
            download,
        })
    }
    fn quantum(&self) -> usize {
        let s = self.0.limiter.state.lock().unwrap();
        self.0
            .account
            .as_ref()
            .and_then(|key| s.accounts.get(key))
            .filter(|a| a.policy.mode == BandwidthMode::Limited)
            .map_or(QUANTUM, |a| {
                // Make progress about once per second even when a generous
                // burst accompanies a tiny rate. Fractional rates necessarily
                // wait longer for the smallest possible one-byte chunk.
                (a.bytes.burst as usize)
                    .min((a.bytes.rate as usize).max(1))
                    .clamp(1, QUANTUM)
            })
    }
    fn record(&self, n: usize, download: bool) {
        if let Some(key) = &self.0.account {
            let mut s = self.0.limiter.state.lock().unwrap();
            let account = s.accounts.get_mut(key).unwrap();
            let counter = if download {
                &mut account.downloaded
            } else {
                &mut account.uploaded
            };
            *counter = counter.saturating_add(n as u64);
        }
    }
    /// H3 gates uploads before its existing bounded body collection.
    pub async fn pace(&self, mut n: usize) -> Result<(), std::io::Error> {
        while n > 0 {
            let part = n.min(self.quantum());
            if let Some(wait) = self.0.limiter.grant_account(
                self.0.source,
                &self.0.herd,
                self.0.account.as_deref(),
                part,
            ) {
                let _pause = self.pacing_clock().pause();
                wait.await
                    .map_err(|_| std::io::Error::other("forwarding budget stopped"))?;
            }
            self.record(part, false);
            n -= part;
        }
        Ok(())
    }
}
struct Limited {
    body: Body,
    lease: Lease,
    pending: Bytes,
    waiting: Option<(usize, oneshot::Receiver<()>, Option<PacingPause>)>,
    done: bool,
    download: bool,
}
impl Drop for Limited {
    fn drop(&mut self) {
        self.waiting.take();
        self.lease.0.limiter.notify.notify_one();
    }
}
impl HttpBody for Limited {
    type Data = Bytes;
    type Error = axum::Error;
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        use std::future::Future;
        let me = self.get_mut();
        if me.done {
            return Poll::Ready(None);
        }
        if me.pending.is_empty() {
            match Pin::new(&mut me.body).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(data) if !data.is_empty() => me.pending = data,
                    Ok(data) => return Poll::Ready(Some(Ok(Frame::data(data)))),
                    Err(frame) => return Poll::Ready(Some(Ok(frame))),
                },
                Poll::Ready(None) => {
                    me.done = true;
                    return Poll::Ready(None);
                }
                other => return other,
            }
        }
        // A queued grant retains its original size even if the share changes
        // between polls; never charge one length and emit another.
        let n = me
            .waiting
            .as_ref()
            .map_or_else(|| me.pending.len().min(me.lease.quantum()), |(n, _, _)| *n);
        if me.waiting.is_none() {
            if let Some(wait) = me.lease.0.limiter.grant_account(
                me.lease.0.source,
                &me.lease.0.herd,
                me.lease.0.account.as_deref(),
                n,
            ) {
                let pause = (!me.download).then(|| me.lease.pacing_clock().pause());
                me.waiting = Some((n, wait, pause));
            }
        }
        if let Some((_, wait, _)) = &mut me.waiting {
            match Pin::new(wait).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(_)) => {
                    return Poll::Ready(Some(Err(axum::Error::new(std::io::Error::other(
                        "forwarding budget stopped",
                    )))))
                }
            }
            me.waiting = None;
        }
        me.lease.record(n, me.download);
        Poll::Ready(Some(Ok(Frame::data(me.pending.split_to(n)))))
    }
    fn is_end_stream(&self) -> bool {
        self.done || (self.pending.is_empty() && self.body.is_end_stream())
    }
    fn size_hint(&self) -> SizeHint {
        if self.done {
            let mut hint = SizeHint::new();
            hint.set_exact(0);
            return hint;
        }
        let inner = self.body.size_hint();
        let mut hint = SizeHint::new();
        hint.set_lower(inner.lower().saturating_add(self.pending.len() as u64));
        if let Some(n) = inner.upper() {
            hint.set_upper(n.saturating_add(self.pending.len() as u64));
        }
        hint
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    fn ip(n: u32) -> Option<IpAddr> {
        Some(IpAddr::V4(std::net::Ipv4Addr::from(n)))
    }
    async fn settle() {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    }
    #[test]
    fn relay_burst_configuration_bounds_match_cli_and_runtime() {
        use clap::Parser;
        #[derive(Parser)]
        struct Options {
            #[command(flatten)]
            config: Config,
        }
        assert_eq!(
            Options::parse_from(["relay"]).config.relay_burst_bytes,
            256 * 1024
        );
        for value in [QUANTUM as u64, 64 * 1024, 256 * 1024, 16 * 1024 * 1024] {
            let parsed =
                Options::try_parse_from(["relay", "--relay-burst-bytes", &value.to_string()])
                    .unwrap();
            assert!(parsed.config.validate().is_ok());
        }
        for value in [0, QUANTUM as u64 - 1, 16 * 1024 * 1024 + 1, u64::MAX] {
            assert!(
                Options::try_parse_from(["relay", "--relay-burst-bytes", &value.to_string(),])
                    .is_err()
            );
            assert!(Config {
                relay_burst_bytes: value,
                ..Default::default()
            }
            .validate()
            .is_err());
        }
    }
    #[tokio::test(start_paused = true)]
    async fn relay_credit_is_bounded_and_actor_bursts_do_not_increase() {
        for burst in [64 * 1024, 256 * 1024] {
            let limiter = Limiter::new(Config {
                relay_burst_bytes: burst,
                ..Default::default()
            });
            let leases = (1..=32)
                .map(|n| limiter.acquire(ip(n), format!("h{n}"), 64).unwrap())
                .collect::<Vec<_>>();
            let started = Instant::now();
            let quanta = burst as usize / QUANTUM;
            for n in 1..=quanta {
                assert!(limiter
                    .grant(source(ip(n as u32)), &format!("h{n}"), QUANTUM)
                    .is_none());
            }
            let n = quanta + 1;
            let mut pending = limiter
                .grant(source(ip(n as u32)), &format!("h{n}"), QUANTUM)
                .unwrap();
            settle().await;
            assert!(matches!(
                pending.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            tokio::time::advance(Duration::from_millis(1)).await;
            settle().await;
            assert!(pending.try_recv().is_ok());
            let elapsed = Instant::now().duration_since(started).as_secs_f64();
            assert!(
                (quanta + 1) as f64 * QUANTUM as f64
                    <= burst as f64 + elapsed * 64. * 1024. * 1024.
            );
            {
                let mut s = limiter.state.lock().unwrap();
                let now = Instant::now();
                assert_eq!(s.peers[&source(ip(32))].bytes.burst, BURST);
                assert_eq!(s.herds["h32"].bytes.burst, BURST);
                s.global.refund(usize::MAX, now);
                assert_eq!(s.global.available(now), burst as f64);
            }
            drop(leases);
            tokio::time::advance(Duration::from_secs(60)).await;
            assert_eq!(
                limiter
                    .state
                    .lock()
                    .unwrap()
                    .global
                    .available(Instant::now()),
                burst as f64
            );
        }
    }
    #[tokio::test(start_paused = true)]
    async fn actor_limits_and_cancelled_grants_preserve_larger_relay_credit() {
        let limiter = Limiter::new(Default::default());
        let _a = limiter.acquire(ip(1), "a".into(), 64).unwrap();
        let _b = limiter.acquire(ip(2), "a".into(), 64).unwrap();
        let _c = limiter.acquire(ip(1), "c".into(), 64).unwrap();
        for _ in 0..4 {
            assert!(limiter.grant(source(ip(1)), "a", QUANTUM).is_none());
        }
        // One actor's 64-KiB allowance is unchanged even with global headroom.
        let herd_wait = limiter.grant(source(ip(2)), "a", QUANTUM).unwrap();
        let source_wait = limiter.grant(source(ip(1)), "c", QUANTUM).unwrap();
        drop((herd_wait, source_wait));
        settle().await;
        let s = limiter.state.lock().unwrap();
        assert_eq!(s.global.available(Instant::now()), 192. * 1024.);
        assert!(s.queue.is_empty());
        assert!(!s.driving);
    }
    #[test]
    fn address_groups_are_not_connection_or_ipv6_host_identities() {
        assert_eq!(
            source(Some("192.0.2.1".parse().unwrap())),
            source(Some("::ffff:192.0.2.1".parse().unwrap()))
        );
        assert_eq!(
            source(Some("2001:db8:1:2::1".parse().unwrap())),
            source(Some("2001:db8:1:2::ffff".parse().unwrap()))
        );
        assert_ne!(
            source(Some("2001:db8:1:2::1".parse().unwrap())),
            source(Some("2001:db8:1:3::1".parse().unwrap()))
        );
        assert_eq!(source(None), Source::Unknown);
        assert!(Config::default().validate().is_ok());
        assert!(Config {
            client_bytes_per_second: 64 * 1024 * 1024,
            ..Default::default()
        }
        .validate()
        .is_err());
    }
    #[tokio::test(start_paused = true)]
    async fn slots_are_shared_across_connections_and_release_on_last_body_drop() {
        let limiter = Limiter::new(Default::default());
        let mut leases = (0..16)
            .map(|_| limiter.acquire(ip(1), "herd".into(), 64).unwrap())
            .collect::<Vec<_>>();
        assert!(limiter.acquire(ip(1), "herd".into(), 64).is_err());
        let other = limiter.acquire(ip(2), "herd".into(), 64).unwrap();
        let held = leases.pop().unwrap();
        let body = held.body(Body::from("x"));
        drop(held);
        assert!(limiter.acquire(ip(1), "herd".into(), 64).is_err());
        drop(body);
        assert!(limiter.acquire(ip(1), "herd".into(), 64).is_ok());
        drop(leases);
        drop(other);
        assert_eq!(limiter.state.lock().unwrap().active, 0);
        tokio::time::advance(Duration::from_secs(1)).await;
        let mut held = Vec::new();
        for h in 0..4 {
            for _ in 0..16 {
                held.push(limiter.acquire(ip(1), format!("h{h}"), 64).unwrap())
            }
        }
        assert!(limiter.acquire(ip(1), "fifth".into(), 64).is_err());
        drop(held);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(limiter.acquire(ip(1), "fifth".into(), 64).is_ok());
    }
    #[tokio::test(start_paused = true)]
    async fn reconnect_and_cancellation_do_not_reset_request_or_byte_credits() {
        let limiter = Limiter::new(Config {
            client_requests_per_second: 1,
            ..Default::default()
        });
        for _ in 0..64 {
            drop(limiter.acquire(ip(1), "herd".into(), 64).unwrap());
        }
        assert!(limiter.acquire(ip(1), "herd".into(), 64).is_err());
        tokio::time::advance(Duration::from_secs(1)).await;
        let lease = limiter.acquire(ip(1), "herd".into(), 64).unwrap();
        for _ in 0..4 {
            assert!(limiter.grant(source(ip(1)), "herd", QUANTUM).is_none());
        }
        let wait = limiter.grant(source(ip(1)), "herd", QUANTUM).unwrap();
        drop(wait);
        drop(lease);
        settle().await;
        let s = limiter.state.lock().unwrap();
        assert_eq!(s.active, 0);
        assert!(s.queue.is_empty());
        assert!(!s.driving);
        assert_eq!(s.peers[&source(ip(1))].bytes.available(Instant::now()), 0.);
    }
    #[tokio::test(start_paused = true)]
    async fn global_refills_rotate_sources_even_with_many_queued_connections() {
        let limiter = Limiter::new(Default::default());
        let mut leases = Vec::new();
        let mut pending = Vec::new();
        for n in [1, 2] {
            for _ in 0..3 {
                leases.push(limiter.acquire(ip(n), format!("h{n}"), 64).unwrap());
            }
        }
        {
            let mut s = limiter.state.lock().unwrap();
            s.global.tokens = 0.;
            s.global.rate = QUANTUM as f64;
        }
        for n in [1, 1, 1, 2, 2, 2] {
            pending.push((
                n,
                Some(
                    limiter
                        .grant(source(ip(n)), &format!("h{n}"), QUANTUM)
                        .unwrap(),
                ),
            ));
        }
        settle().await;
        let mut order = Vec::new();
        for _ in 0..6 {
            tokio::time::advance(Duration::from_secs(1)).await;
            settle().await;
            for (n, rx) in &mut pending {
                if rx.as_mut().is_some_and(|rx| rx.try_recv().is_ok()) {
                    order.push(*n);
                    *rx = None;
                }
            }
        }
        assert_eq!(order, vec![1, 2, 1, 2, 1, 2]);
        drop(leases);
    }
    #[tokio::test(start_paused = true)]
    async fn accumulated_relay_burst_rotates_sources_with_unequal_backlogs() {
        let limiter = Limiter::new(Default::default());
        let leases = (1..=8)
            .map(|n| limiter.acquire(ip(n), format!("h{n}"), 64).unwrap())
            .collect::<Vec<_>>();
        limiter.state.lock().unwrap().global.tokens = 0.;
        let mut pending = Vec::new();
        for n in 1..=8 {
            // Extra requests from the first source must not buy extra turns.
            let count = if n == 1 { 8 } else { 3 };
            for _ in 0..count {
                pending.push((
                    n,
                    limiter
                        .grant(source(ip(n)), &format!("h{n}"), QUANTUM)
                        .unwrap(),
                ));
            }
        }
        settle().await;
        tokio::time::advance(Duration::from_millis(4)).await;
        settle().await;
        let mut granted = [0; 8];
        for (n, receiver) in &mut pending {
            if receiver.try_recv().is_ok() {
                granted[*n as usize - 1] += 1;
            }
        }
        assert_eq!(granted, [2; 8]);
        {
            let state = limiter.state.lock().unwrap();
            assert_eq!(state.global.available(Instant::now()), 0.);
            assert_eq!(state.queue.len(), 8);
        }
        drop(pending);
        drop(leases);
        settle().await;
        assert!(!limiter.state.lock().unwrap().driving);
    }
    #[tokio::test(start_paused = true)]
    async fn blocked_herd_does_not_hold_other_herds_or_sources() {
        let limiter = Limiter::new(Default::default());
        let a = limiter.acquire(ip(1), "slow".into(), 64).unwrap();
        let b = limiter.acquire(ip(1), "fast".into(), 64).unwrap();
        let c = limiter.acquire(ip(2), "other".into(), 64).unwrap();
        {
            let mut s = limiter.state.lock().unwrap();
            let h = s.herds.get_mut("slow").unwrap();
            h.bytes.tokens = 0.;
            h.bytes.rate = 1.;
        }
        let slow = limiter.grant(source(ip(1)), "slow", QUANTUM).unwrap();
        let mut fast = limiter.grant(source(ip(1)), "fast", QUANTUM).unwrap();
        let mut other = limiter.grant(source(ip(2)), "other", QUANTUM).unwrap();
        settle().await;
        assert!(fast.try_recv().is_ok());
        assert!(other.try_recv().is_ok());
        drop((slow, a, b, c));
        settle().await;
        assert!(!limiter.state.lock().unwrap().driving);
    }
    #[tokio::test(start_paused = true)]
    async fn registry_refuses_new_keys_instead_of_evicting_live_or_recent_buckets() {
        let limiter = Limiter::new(Default::default());
        let mut held = Vec::new();
        for n in 1..=SOURCE_CAP {
            held.push(limiter.acquire(ip(n as u32), format!("h{n}"), 64).unwrap());
        }
        assert!(limiter.acquire(ip(9000), "new".into(), 64).is_err());
        let live = held.pop().unwrap();
        drop(held);
        assert!(limiter.acquire(ip(9000), "new".into(), 64).is_err());
        tokio::time::advance(TTL + Duration::from_secs(1)).await;
        assert!(limiter.acquire(ip(9000), "new".into(), 64).is_ok());
        assert_eq!(limiter.state.lock().unwrap().peers.len(), 2);
        drop(live);
    }
    #[tokio::test(start_paused = true)]
    async fn sliced_bodies_preserve_bytes_size_hints_trailers_and_share_upload_download_budget() {
        let limiter = Limiter::new(Config {
            client_bytes_per_second: QUANTUM as u64,
            ..Default::default()
        });
        let lease = limiter.acquire(ip(1), "herd".into(), 64).unwrap();
        let payload = Bytes::from(vec![42; QUANTUM * 5 + 3]);
        let mut trailers = axum::http::HeaderMap::new();
        trailers.insert("x-check", axum::http::HeaderValue::from_static("kept"));
        let frames = futures_util::stream::iter(vec![
            Ok::<_, std::io::Error>(Frame::data(payload.clone())),
            Ok(Frame::trailers(trailers)),
        ]);
        let mut body = lease.body(Body::new(http_body_util::StreamBody::new(frames)));
        let mut seen = Vec::new();
        let mut trailer = false;
        while let Some(frame) = body.frame().await {
            let frame = frame.unwrap();
            if let Some(data) = frame.data_ref() {
                assert!(data.len() <= QUANTUM);
                seen.extend_from_slice(data);
            }
            if let Some(t) = frame.trailers_ref() {
                trailer = t["x-check"] == "kept";
            }
        }
        assert_eq!(seen, payload);
        assert!(trailer);
        assert!(body.is_end_stream());
        // A second connection/direction uses the same source credit.
        let next = Bytes::from(vec![43; QUANTUM]);
        let mut download = lease.body(Body::from(next.clone()));
        let before = Instant::now();
        assert_eq!(
            download
                .frame()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap(),
            next
        );
        assert!(Instant::now() > before);
        drop(download);
        drop(body);
        drop(lease);
        assert_eq!(limiter.state.lock().unwrap().active, 0);
    }
    #[tokio::test(start_paused = true)]
    async fn low_rates_retain_depleted_credit_past_registry_ttl() {
        let limiter = Limiter::new(Config {
            client_requests_per_second: 1,
            client_bytes_per_second: 1,
            ..Default::default()
        });
        for _ in 0..64 {
            drop(limiter.acquire(ip(1), "a".into(), 64).unwrap());
        }
        tokio::time::advance(TTL + Duration::from_secs(1)).await;
        drop(limiter.acquire(ip(2), "b".into(), 64).unwrap());
        let s = limiter.state.lock().unwrap();
        assert!(s.peers.contains_key(&source(ip(1))));
        assert_eq!(
            s.peers[&source(ip(1))].requests.available(Instant::now()),
            31.
        );
    }
    #[tokio::test]
    async fn custom_tunnel_capacity_keeps_a_source_below_the_whole_tunnel() {
        let limiter = Limiter::new(Default::default());
        let a = limiter.acquire(ip(1), "small".into(), 8).unwrap();
        let b = limiter.acquire(ip(1), "small".into(), 8).unwrap();
        assert!(limiter.acquire(ip(1), "small".into(), 8).is_err());
        assert!(limiter.acquire(ip(2), "small".into(), 8).is_ok());
        drop((a, b));
    }
    fn policy(rate: u64, burst: u64) -> BandwidthPolicy {
        BandwidthPolicy {
            version: 1,
            mode: BandwidthMode::Limited,
            bytes_per_second: rate,
            burst_bytes: burst,
        }
    }
    fn account_lease(limiter: &Arc<Limiter>, address: u32, herd: &str, account: &str) -> Lease {
        limiter
            .acquire_account(ip(address), herd.into(), Some(account.into()), 64)
            .unwrap()
    }
    #[tokio::test(start_paused = true)]
    async fn accounts_aggregate_herds_sources_and_directions_without_holding_other_accounts() {
        let limiter = Limiter::new(Default::default());
        limiter.set_account("one", &policy(100, 100), 1).unwrap();
        limiter.set_account("two", &policy(100, 100), 1).unwrap();
        let a = account_lease(&limiter, 1, "a", "one");
        let b = account_lease(&limiter, 2, "b", "one");
        let c = account_lease(&limiter, 1, "c", "two");
        assert!(a.matches_target("a", Some("one")));
        assert!(!a.matches_target("a", Some("two")));
        let before = Instant::now();
        let first = a.body(Body::from(vec![1; 100])).collect();
        let second = b.response_body(Body::from(vec![2; 100])).collect();
        let other = c.body(Body::from(vec![3; 100])).collect();
        let (first, second, other) = tokio::join!(first, second, other);
        assert_eq!(first.unwrap().to_bytes().len(), 100);
        assert_eq!(second.unwrap().to_bytes().len(), 100);
        assert_eq!(other.unwrap().to_bytes().len(), 100);
        assert_eq!(Instant::now() - before, Duration::from_secs(2));
        let usage = limiter.account_usage();
        assert!(usage.contains(&("one".into(), 100, 100)));
        assert!(usage.contains(&("two".into(), 100, 0)));
    }
    #[tokio::test(start_paused = true)]
    async fn membership_and_reconnect_preserve_credit_and_fractional_rates() {
        let limiter = Limiter::new(Default::default());
        let rule = policy(100, 100);
        limiter.set_account("one", &rule, 1).unwrap();
        let lease = account_lease(&limiter, 1, "a", "one");
        lease.pace(100).await.unwrap();
        drop(lease);
        limiter.set_account("one", &rule, 2).unwrap();
        assert_eq!(limiter.account_budget("one"), Some((50., 50.)));
        let next = account_lease(&limiter, 2, "b", "one");
        let before = Instant::now();
        next.pace(100).await.unwrap();
        assert_eq!(Instant::now() - before, Duration::from_secs(2));
        limiter.set_account("one", &rule, 1).unwrap();
        assert_eq!(
            limiter.state.lock().unwrap().accounts["one"].bytes.tokens,
            0.
        );
        let before = Instant::now();
        next.pace(100).await.unwrap();
        assert_eq!(Instant::now() - before, Duration::from_secs(1));
        limiter.set_account("tiny", &policy(1, 1), 2).unwrap();
        let tiny = account_lease(&limiter, 3, "c", "tiny");
        let before = Instant::now();
        tiny.pace(1).await.unwrap();
        assert_eq!(Instant::now() - before, Duration::from_secs(2));
    }
    #[tokio::test(start_paused = true)]
    async fn shrinking_a_share_with_an_older_queued_chunk_repay_debt_and_keep_length() {
        let limiter = Limiter::new(Default::default());
        let rule = policy(100, 100);
        limiter.set_account("one", &rule, 1).unwrap();
        let lease = account_lease(&limiter, 1, "a", "one");
        let mut body = lease.body(Body::from(vec![7; 100]));
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);
        assert!(Pin::new(&mut body).poll_frame(&mut context).is_pending());
        limiter.set_account("one", &rule, 10).unwrap();
        let before = Instant::now();
        let bytes = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(bytes.len(), 100);
        assert_eq!(Instant::now() - before, Duration::from_secs(1));
        assert_eq!(
            limiter.state.lock().unwrap().accounts["one"].bytes.tokens,
            -90.
        );
        let before = Instant::now();
        lease.pace(10).await.unwrap();
        assert_eq!(Instant::now() - before, Duration::from_secs(10));
        assert!(limiter.account_usage().contains(&("one".into(), 110, 0)));
    }
    #[tokio::test(start_paused = true)]
    async fn policy_block_and_unblock_wake_existing_stream_without_reset_or_rollback() {
        let limiter = Limiter::new(Default::default());
        let limited = policy(100, 100);
        limiter.set_account("one", &limited, 1).unwrap();
        let lease = account_lease(&limiter, 1, "a", "one");
        let blocked = BandwidthPolicy {
            version: 2,
            mode: BandwidthMode::Blocked,
            bytes_per_second: 0,
            burst_bytes: 0,
        };
        limiter.set_account("one", &blocked, 1).unwrap();
        assert!(!limiter.account_allowed("one"));
        assert!(limiter
            .acquire_account(ip(2), "b".into(), Some("one".into()), 64)
            .is_err());
        let mut wait = limiter
            .grant_account(source(ip(1)), "a", Some("one"), 100)
            .unwrap();
        settle().await;
        tokio::time::advance(Duration::from_secs(60)).await;
        settle().await;
        assert!(wait.try_recv().is_err());
        limiter.set_account("one", &limited, 1).unwrap();
        assert!(!limiter.account_allowed("one"));
        let resumed = BandwidthPolicy {
            version: 3,
            ..limited
        };
        limiter.set_account("one", &resumed, 1).unwrap();
        settle().await;
        assert!(wait.try_recv().is_err());
        tokio::time::advance(Duration::from_secs(1)).await;
        settle().await;
        assert!(wait.try_recv().is_ok());
        // A reservation alone is not a usage report.
        assert!(limiter.account_usage().contains(&("one".into(), 0, 0)));
        drop(lease);
    }
    #[tokio::test(start_paused = true)]
    async fn abandoned_account_body_does_not_charge_usage_or_consume_account_tokens() {
        let limiter = Limiter::new(Default::default());
        limiter.set_account("one", &policy(1, 1), 1).unwrap();
        let lease = account_lease(&limiter, 1, "a", "one");
        let mut body = lease.body(Body::from("a"));
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);
        assert!(Pin::new(&mut body).poll_frame(&mut context).is_pending());
        drop(body);
        settle().await;
        assert!(!limiter.state.lock().unwrap().driving);
        tokio::time::advance(Duration::from_secs(1)).await;
        lease.pace(1).await.unwrap();
        assert!(limiter.account_usage().contains(&("one".into(), 1, 0)));
    }
    #[test]
    fn legacy_placeholder_cannot_conflict_with_or_override_a_signed_policy() {
        let limiter = Limiter::new(Default::default());
        let legacy = BandwidthPolicy {
            version: 0,
            ..Default::default()
        };
        limiter.set_account("one", &legacy, 1).unwrap();
        limiter.set_account("one", &policy(100, 100), 1).unwrap();
        limiter.set_account("one", &legacy, 1).unwrap();
        assert_eq!(limiter.account_budget("one"), Some((100., 100.)));
        let invalid = BandwidthPolicy {
            version: 0,
            ..policy(100, 100)
        };
        assert!(limiter.set_account("invalid", &invalid, 1).is_err());
    }
    #[tokio::test]
    async fn account_registry_rejects_unknown_invalid_conflicting_and_excess_policies() {
        let limiter = Limiter::new(Default::default());
        assert!(limiter
            .acquire_account(ip(1), "a".into(), Some("missing".into()), 64)
            .is_err());
        assert!(limiter.set_account("bad", &policy(0, 1), 1).is_err());
        for n in 0..ACCOUNT_CAP {
            limiter
                .set_account(&format!("a{n}"), &policy(1, 1), 1)
                .unwrap();
        }
        assert!(limiter.set_account("excess", &policy(1, 1), 1).is_err());
        assert!(limiter.set_account("a0", &policy(2, 1), 1).is_err());
        assert!(limiter.set_account("a0", &policy(1, 1), 2).is_ok());
    }
    #[tokio::test(start_paused = true)]
    async fn pacing_deadline_allows_slow_upload_but_still_bounds_client_stalls() {
        use futures_util::StreamExt;
        let limiter = Limiter::new(Default::default());
        limiter
            .set_account("one", &policy(1024, 64 * 1024), 1)
            .unwrap();
        let lease = account_lease(&limiter, 1, "a", "one");
        let clock = lease.pacing_clock();
        assert_eq!(lease.quantum(), 1024);
        let before = Instant::now();
        let body = lease.body(Body::from(vec![1; 256 * 1024]));
        let result = clock
            .timeout(Duration::from_secs(120), body.collect())
            .await;
        assert_eq!(result.unwrap().unwrap().to_bytes().len(), 256 * 1024);
        assert_eq!(Instant::now() - before, Duration::from_secs(256));
        // An attacker cannot earn extra stall time through previous pacing.
        // Pause accounting is relative to this request's deadline start.
        let stalled = futures_util::stream::iter(vec![Ok::<_, std::io::Error>(Frame::data(
            Bytes::from(vec![2; 1024]),
        ))])
        .chain(futures_util::stream::pending());
        let body = lease.body(Body::new(http_body_util::StreamBody::new(stalled)));
        let before = Instant::now();
        assert!(clock
            .timeout(Duration::from_secs(120), body.collect())
            .await
            .is_err());
        assert_eq!(Instant::now() - before, Duration::from_secs(121));
        drop(lease);
        assert_eq!(limiter.state.lock().unwrap().active, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn pacing_deadline_rechecks_ongoing_wait_and_cancellation_ends_pause() {
        let limiter = Limiter::new(Default::default());
        limiter.set_account("one", &policy(1, 100), 1).unwrap();
        let lease = account_lease(&limiter, 1, "a", "one");
        let clock = lease.pacing_clock();
        // The timer expires repeatedly before this first grant completes.
        let before = Instant::now();
        assert!(clock
            .timeout(Duration::from_millis(100), lease.pace(1))
            .await
            .is_ok());
        assert_eq!(Instant::now() - before, Duration::from_secs(1));
        let mut body = lease.body(Body::from("x"));
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);
        assert!(Pin::new(&mut body).poll_frame(&mut context).is_pending());
        tokio::time::advance(Duration::from_millis(50)).await;
        drop(body);
        assert_eq!(clock.0.lock().unwrap().waiting, 0);
        assert_eq!(clock.paused(), Duration::from_millis(1050));
        let before = Instant::now();
        assert!(clock
            .timeout(Duration::from_millis(100), std::future::pending::<()>())
            .await
            .is_err());
        assert_eq!(Instant::now() - before, Duration::from_millis(100));
    }

    #[tokio::test(start_paused = true)]
    async fn overlapping_pacing_waits_count_wall_time_once() {
        let clock = PacingClock::default();
        let before = Instant::now();
        let future = async {
            let first = clock.pause();
            tokio::time::sleep(Duration::from_secs(5)).await;
            let second = clock.pause();
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(first);
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(second);
            tokio::time::sleep(Duration::from_secs(11)).await;
        };
        assert!(clock
            .timeout(Duration::from_secs(10), future)
            .await
            .is_err());
        assert_eq!(Instant::now() - before, Duration::from_secs(25));
        assert_eq!(clock.paused(), Duration::from_secs(15));
    }
}
