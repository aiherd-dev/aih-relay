//! Soft account-wide bandwidth limits. Auth signs policy once; authenticated
//! relay gossip converges participation and cumulative usage without a leader.
use aih_auth::crypto::BandwidthPolicy;
use anyhow::{ensure, Context};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::Instant;

pub const HEARTBEAT: Duration = Duration::from_secs(5);
pub const EXPIRY: Duration = Duration::from_secs(30);
const MAX_ACCOUNTS: usize = 1024;
const MAX_ORIGINS: usize = 256;
const MAX_STATE_BYTES: usize = 64 * 1024 * 1024;
const PREFIX: &str = "bw/";

pub fn account_key(issuer: &str, account: &str) -> String {
    crate::gossip::sha256_hex(format!("{issuer}\0{account}").as_bytes())
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Counter {
    uploaded: u64,
    downloaded: u64,
}
impl Counter {
    fn merge(&mut self, other: &Self) {
        self.uploaded = self.uploaded.max(other.uploaded);
        self.downloaded = self.downloaded.max(other.downloaded);
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Account {
    issuer: String,
    account: String,
    policy: BandwidthPolicy,
    #[serde(default)]
    usage: HashMap<String, Counter>,
    #[serde(default)]
    usage_truncated: bool,
}

#[derive(Clone, Serialize, Deserialize)]
struct Saved {
    schema_version: u32,
    node: String,
    epoch: String,
    accounts: HashMap<String, Account>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Advertisement {
    issuer: String,
    account: String,
    policy: BandwidthPolicy,
    active: bool,
    epoch: String,
    uploaded: u64,
    downloaded: u64,
}

struct Presence {
    incarnation: u64,
    version: u64,
    seen: Instant,
    active: bool,
}

struct State {
    saved: Saved,
    /// Durable totals at process start. The limiter counts this process only.
    baseline: HashMap<String, Counter>,
    presence: HashMap<(String, String), Presence>,
    local_active: HashSet<String>,
    participants: HashMap<String, usize>,
}

pub struct Runtime {
    path: Option<PathBuf>,
    issuer: Option<String>,
    limiter: Arc<crate::fairness::Limiter>,
    state: Mutex<State>,
}

impl Runtime {
    pub fn load(
        path: Option<PathBuf>,
        node: String,
        issuer: Option<String>,
        limiter: Arc<crate::fairness::Limiter>,
    ) -> anyhow::Result<Arc<Self>> {
        let path = path.map(std::path::absolute).transpose()?;
        let saved = match path.as_ref().map(std::fs::read).transpose() {
            Ok(Some(bytes)) => {
                ensure!(bytes.len() <= MAX_STATE_BYTES, "bandwidth state too large");
                let saved: Saved =
                    serde_json::from_slice(&bytes).context("invalid bandwidth state")?;
                ensure!(
                    saved.schema_version == 1 && saved.node == node,
                    "bandwidth state belongs to another relay/schema"
                );
                ensure!(
                    saved.accounts.len() <= MAX_ACCOUNTS,
                    "too many bandwidth accounts"
                );
                for (key, account) in &saved.accounts {
                    ensure!(
                        issuer.as_deref().is_none_or(|want| want == account.issuer),
                        "bandwidth state belongs to another issuer"
                    );
                    validate(key, &account.issuer, &account.account, &account.policy)?;
                    ensure!(account.usage.len() <= MAX_ORIGINS, "too many usage origins");
                }
                saved
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => Saved {
                schema_version: 1,
                node,
                epoch: aih_auth::crypto::random(),
                accounts: HashMap::new(),
            },
        };
        let origin = format!("{}/{}", saved.node, saved.epoch);
        let baseline = saved
            .accounts
            .iter()
            .map(|(key, a)| {
                (
                    key.clone(),
                    a.usage.get(&origin).cloned().unwrap_or_default(),
                )
            })
            .collect();
        for (key, account) in &saved.accounts {
            limiter
                .set_account(key, &account.policy, 1)
                .map_err(|_| anyhow::anyhow!("invalid persisted account budget"))?;
        }
        let this = Arc::new(Self {
            path,
            issuer,
            limiter,
            state: Mutex::new(State {
                saved,
                baseline,
                presence: HashMap::new(),
                local_active: HashSet::new(),
                participants: HashMap::new(),
            }),
        });
        this.save()?;
        Ok(this)
    }

    #[cfg(test)]
    pub fn memory(limiter: Arc<crate::fairness::Limiter>) -> Arc<Self> {
        Self::load(None, "test".into(), None, limiter).unwrap()
    }

    /// Only call with an auth-verified credential or explicit signed update.
    /// Persist policy floors before acknowledging admission/update.
    pub fn accept(
        &self,
        issuer: &str,
        account: &str,
        policy: Option<&BandwidthPolicy>,
    ) -> anyhow::Result<String> {
        let key = account_key(issuer, account);
        ensure!(
            self.issuer.as_deref().is_none_or(|want| want == issuer),
            "wrong policy issuer"
        );
        let mut s = self.state.lock().unwrap();
        let policy = policy
            .cloned()
            .or_else(|| s.saved.accounts.get(&key).map(|a| a.policy.clone()))
            .unwrap_or(BandwidthPolicy {
                version: 0,
                ..Default::default()
            });
        validate(&key, issuer, account, &policy)?;
        let previous = s.saved.accounts.get(&key).cloned();
        if merge_policy(&mut s.saved, &key, issuer, account, &policy)? {
            if let Err(error) = self.save_locked(&s) {
                if let Some(previous) = previous {
                    s.saved.accounts.insert(key.clone(), previous);
                } else {
                    s.saved.accounts.remove(&key);
                }
                return Err(error);
            }
        }
        let count = s.participants.get(&key).copied().unwrap_or(1);
        self.limiter
            .set_account(&key, &s.saved.accounts[&key].policy, count)
            .map_err(|_| anyhow::anyhow!("account budget capacity"))?;
        Ok(key)
    }

    fn save_locked(&self, s: &State) -> anyhow::Result<()> {
        if let Some(path) = &self.path {
            let bytes = serde_json::to_vec(&s.saved)?;
            ensure!(bytes.len() <= MAX_STATE_BYTES, "bandwidth state too large");
            aih_platform::atomic_write(path, &bytes)?;
        }
        Ok(())
    }
    pub fn save(&self) -> anyhow::Result<()> {
        self.save_locked(&self.state.lock().unwrap())
    }
    pub fn flush(&self) -> anyhow::Result<()> {
        self.sample();
        self.save()
    }

    /// Merge only bandwidth KV from authenticated cluster documents. A repeated
    /// delta or unrelated node heartbeat never refreshes account participation.
    fn merge(&self, docs: &[crate::gossip::NodeDoc], active: HashSet<String>, now: Instant) {
        let mut s = self.state.lock().unwrap();
        let me = s.saved.node.clone();
        s.local_active = active;
        for doc in docs {
            if doc.node_id == me {
                continue;
            }
            if doc.node_id.len() > 64 {
                continue;
            }
            for (name, entry) in &doc.kv {
                let Some(key) = name.strip_prefix(PREFIX) else {
                    continue;
                };
                let Some(raw) = &entry.value else {
                    continue;
                };
                if raw.len() > 2048 {
                    continue;
                }
                let Ok(ad): Result<Advertisement, _> = serde_json::from_str(raw) else {
                    continue;
                };
                if validate(key, &ad.issuer, &ad.account, &ad.policy).is_err()
                    || self.issuer.as_deref().is_some_and(|want| want != ad.issuer)
                    || ad.epoch.len() > 64
                    || ad.epoch.is_empty()
                {
                    continue;
                }
                let pkey = (key.to_string(), doc.node_id.clone());
                if s.presence
                    .get(&pkey)
                    .is_some_and(|p| (doc.incarnation, entry.version) <= (p.incarnation, p.version))
                {
                    continue;
                }
                if !s.presence.contains_key(&pkey) && s.presence.len() >= MAX_ACCOUNTS * MAX_ORIGINS
                {
                    continue;
                }
                if merge_policy(&mut s.saved, key, &ad.issuer, &ad.account, &ad.policy).is_err() {
                    continue;
                }
                let account = s.saved.accounts.get_mut(key).unwrap();
                let origin = format!("{}/{}", doc.node_id, ad.epoch);
                if ad.uploaded > 0 || ad.downloaded > 0 {
                    // Keep room for our own counter. Reporting capacity must
                    // never hide a serving relay from the participation count.
                    if account.usage.contains_key(&origin) || account.usage.len() < MAX_ORIGINS - 1
                    {
                        account.usage.entry(origin).or_default().merge(&Counter {
                            uploaded: ad.uploaded,
                            downloaded: ad.downloaded,
                        });
                    } else {
                        account.usage_truncated = true;
                    }
                }
                s.presence.insert(
                    pkey,
                    Presence {
                        incarnation: doc.incarnation,
                        version: entry.version,
                        seen: now,
                        active: ad.active,
                    },
                );
            }
        }
        let keys: Vec<_> = s.saved.accounts.keys().cloned().collect();
        if let Err(error) = self.save_locked(&s) {
            tracing::error!(%error, "cannot persist gossiped bandwidth policy; retaining effective budgets");
            return;
        }
        for key in keys {
            let peers = s
                .presence
                .iter()
                .filter(|((account, _), p)| {
                    account == &key && p.active && now.duration_since(p.seen) < EXPIRY
                })
                .count();
            // Reserve one local share even before its first tunnel is placed.
            let count = (peers + usize::from(s.local_active.contains(&key))).max(1);
            s.participants.insert(key.clone(), count);
            let _ = self
                .limiter
                .set_account(&key, &s.saved.accounts[&key].policy, count);
        }
    }

    fn sample(&self) {
        let counters = self.limiter.account_usage();
        let mut s = self.state.lock().unwrap();
        let origin = format!("{}/{}", s.saved.node, s.saved.epoch);
        for (key, up, down) in counters {
            if up == 0 && down == 0 {
                continue;
            }
            let base = s.baseline.get(&key).cloned().unwrap_or_default();
            if let Some(account) = s.saved.accounts.get_mut(&key) {
                if !account.usage.contains_key(&origin) && account.usage.len() >= MAX_ORIGINS {
                    account.usage_truncated = true;
                    continue;
                }
                account
                    .usage
                    .entry(origin.clone())
                    .or_default()
                    .merge(&Counter {
                        uploaded: base.uploaded.saturating_add(up),
                        downloaded: base.downloaded.saturating_add(down),
                    });
            }
        }
    }

    fn advertisements(&self) -> Vec<(String, String)> {
        let s = self.state.lock().unwrap();
        let origin = format!("{}/{}", s.saved.node, s.saved.epoch);
        s.saved
            .accounts
            .iter()
            .map(|(key, a)| {
                let usage = a.usage.get(&origin).cloned().unwrap_or_default();
                (
                    format!("{PREFIX}{key}"),
                    serde_json::to_string(&Advertisement {
                        issuer: a.issuer.clone(),
                        account: a.account.clone(),
                        policy: a.policy.clone(),
                        active: s.local_active.contains(key),
                        epoch: s.saved.epoch.clone(),
                        uploaded: usage.uploaded,
                        downloaded: usage.downloaded,
                    })
                    .unwrap(),
                )
            })
            .collect()
    }

    pub fn snapshot(&self) -> serde_json::Value {
        self.sample();
        let s = self.state.lock().unwrap();
        let origin = format!("{}/{}", s.saved.node, s.saved.epoch);
        let mut accounts: Vec<_> = s.saved.accounts.iter().map(|(key, a)| {
            let local = a.usage.get(&origin).cloned().unwrap_or_default();
            let (up, down) = a.usage.values().fold((0u64, 0u64), |(up, down), c| (up.saturating_add(c.uploaded), down.saturating_add(c.downloaded)));
            let (rate, burst) = self.limiter.account_budget(key).unwrap_or((0., 0.));
            serde_json::json!({"key":key,"issuer":a.issuer,"account":a.account,"policy":a.policy,
                "participants":s.participants.get(key).copied().unwrap_or(1),
                "local_bytes_per_second":rate,"local_burst_bytes":burst,
                "uploaded_bytes":up,"downloaded_bytes":down,
                "usage_truncated":a.usage_truncated,
                "local_uploaded_bytes":local.uploaded,"local_downloaded_bytes":local.downloaded})
        }).collect();
        accounts.sort_by_key(|a| a["key"].as_str().unwrap_or_default().to_string());
        serde_json::json!({"accounts":accounts,"heartbeat_seconds":HEARTBEAT.as_secs(),"expiry_seconds":EXPIRY.as_secs()})
    }
}

fn validate(
    key: &str,
    issuer: &str,
    account: &str,
    policy: &BandwidthPolicy,
) -> anyhow::Result<()> {
    ensure!(
        !account.is_empty() && account.len() <= 128 && issuer.len() <= 256,
        "invalid bandwidth identity"
    );
    ensure!(
        key == account_key(issuer, account),
        "bandwidth identity hash mismatch"
    );
    // Absent claims on pre-feature credentials are a synthetic version-zero
    // unlimited baseline, never a signed policy floor. A first signed v1 wins.
    if policy.version == 0
        && policy.mode == aih_auth::crypto::BandwidthMode::Unlimited
        && policy.bytes_per_second == 0
        && policy.burst_bytes == 0
    {
        return Ok(());
    }
    policy.validate()
}

fn merge_policy(
    saved: &mut Saved,
    key: &str,
    issuer: &str,
    account: &str,
    policy: &BandwidthPolicy,
) -> anyhow::Result<bool> {
    if let Some(old) = saved.accounts.get_mut(key) {
        ensure!(
            old.policy.version != policy.version || old.policy == *policy,
            "conflicting policy version"
        );
        if policy.version > old.policy.version {
            old.policy = policy.clone();
            return Ok(true);
        }
        return Ok(false);
    }
    ensure!(
        saved.accounts.len() < MAX_ACCOUNTS,
        "account policy capacity"
    );
    saved.accounts.insert(
        key.into(),
        Account {
            issuer: issuer.into(),
            account: account.into(),
            policy: policy.clone(),
            usage: HashMap::new(),
            usage_truncated: false,
        },
    );
    Ok(true)
}

pub fn tick(state: &crate::AppState) {
    let active = state
        .tunnels
        .lock()
        .unwrap()
        .values()
        .filter_map(|t| t.bandwidth_account.clone())
        .collect();
    let docs = state
        .mesh
        .as_ref()
        .filter(|m| m.key.is_some() || m.admission.is_some())
        .map(|m| {
            m.cluster
                .lock()
                .unwrap()
                .alive()
                .into_iter()
                .cloned()
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    state.bandwidth.merge(&docs, active, Instant::now());
    state.bandwidth.sample();
    if let Err(error) = state.bandwidth.save() {
        tracing::error!(%error,"cannot persist account bandwidth state");
        return;
    }
    if let Some(mesh) = state
        .mesh
        .as_ref()
        .filter(|m| m.key.is_some() || m.admission.is_some())
    {
        let ads = state.bandwidth.advertisements();
        let mut cluster = mesh.cluster.lock().unwrap();
        for (key, value) in ads {
            cluster.set(&key, Some(value));
        }
    }
}

pub async fn run(state: crate::AppState) {
    let mut interval = tokio::time::interval(HEARTBEAT);
    loop {
        interval.tick().await;
        let state = state.clone();
        let _ = tokio::task::spawn_blocking(move || tick(&state)).await;
    }
}

pub async fn get(
    axum::extract::State(state): axum::extract::State<crate::AppState>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if let Err(response) = crate::stats_auth(&state, &headers) {
        return response;
    }
    axum::Json(state.bandwidth.snapshot()).into_response()
}

#[derive(Deserialize)]
pub struct Update {
    token: String,
}
pub async fn put(
    axum::extract::State(state): axum::extract::State<crate::AppState>,
    headers: axum::http::HeaderMap,
    axum::Json(update): axum::Json<Update>,
) -> axum::response::Response {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    if let Err(response) = crate::stats_auth(&state, &headers) {
        return response;
    }
    let Some(auth) = &state.auth else {
        return crate::status(StatusCode::SERVICE_UNAVAILABLE);
    };
    let Ok(policy) = auth.verify_bandwidth(&update.token) else {
        return crate::status(StatusCode::FORBIDDEN);
    };
    let bandwidth = state.bandwidth.clone();
    let result = tokio::task::spawn_blocking(move || {
        bandwidth.accept(&policy.iss, &policy.sub, Some(&policy.bandwidth))
    })
    .await;
    match result.unwrap_or_else(|e| Err(e.into())) {
        Ok(key) => {
            let version = state.bandwidth.state.lock().unwrap().saved.accounts[&key]
                .policy
                .version;
            axum::Json(serde_json::json!({"account_key":key,"accepted_version":version}))
                .into_response()
        }
        Err(error) => {
            tracing::warn!(%error,"bandwidth update refused");
            crate::status(StatusCode::CONFLICT)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{fairness::Limiter, gossip::Cluster};
    use aih_auth::crypto::BandwidthMode;
    use axum::body::Body;
    use http_body_util::BodyExt;

    const ISSUER: &str = "https://auth.example";
    const ACCOUNT: &str = "shared-account";

    fn policy(version: u64, rate: u64) -> BandwidthPolicy {
        BandwidthPolicy {
            version,
            mode: BandwidthMode::Limited,
            bytes_per_second: rate,
            burst_bytes: rate,
        }
    }
    fn relay(name: &str, path: Option<PathBuf>) -> (Cluster, Arc<Runtime>, Arc<Limiter>) {
        let cluster = Cluster::new(&format!("http://{name}"), "");
        let limiter = Limiter::new(Default::default());
        let runtime = Runtime::load(
            path,
            cluster.self_id.clone(),
            Some(ISSUER.into()),
            limiter.clone(),
        )
        .unwrap();
        (cluster, runtime, limiter)
    }
    fn active(key: &str) -> HashSet<String> {
        HashSet::from([key.into()])
    }
    fn advertise(cluster: &mut Cluster, runtime: &Runtime) {
        runtime.sample();
        for (key, value) in runtime.advertisements() {
            cluster.set(&key, Some(value));
        }
    }
    fn receive(target: &mut Cluster, source: &Cluster) {
        target.apply(source.delta_for(&target.digest()));
    }
    fn merge(runtime: &Runtime, cluster: &Cluster, key: &str) {
        runtime.merge(&cluster.delta_for(&[]), active(key), Instant::now());
    }
    fn row(runtime: &Runtime, key: &str) -> serde_json::Value {
        runtime.snapshot()["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["key"] == key)
            .unwrap()
            .clone()
    }
    async fn bytes(limiter: &Arc<Limiter>, key: &str, up: usize, down: usize) {
        let lease = limiter
            .acquire_account(
                Some("192.0.2.1".parse().unwrap()),
                "test-herd".into(),
                Some(key.into()),
                64,
            )
            .unwrap();
        lease.pace(up).await.unwrap();
        let result = lease
            .response_body(Body::from(vec![42; down]))
            .collect()
            .await
            .unwrap();
        assert_eq!(result.to_bytes().len(), down);
    }

    #[test]
    fn account_keys_scope_identity_to_issuer_and_account() {
        assert_ne!(account_key(ISSUER, "one"), account_key(ISSUER, "two"));
        assert_ne!(
            account_key(ISSUER, ACCOUNT),
            account_key("https://other.example", ACCOUNT)
        );
        assert_eq!(account_key(ISSUER, ACCOUNT).len(), 64);
    }

    #[test]
    fn durable_policy_floor_preserves_current_policy_for_old_and_legacy_credentials() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp
            .path()
            .canonicalize()
            .unwrap()
            .join("private/bandwidth.json");
        let (_, runtime, _) = relay("a", Some(path.clone()));
        // A legacy credential is not an explicit signed unlimited policy.
        // In particular, it must not conflict with an installed version1 limit.
        let key = runtime
            .accept(ISSUER, ACCOUNT, Some(&policy(1, 100)))
            .unwrap();
        assert_eq!(runtime.accept(ISSUER, ACCOUNT, None).unwrap(), key);
        runtime
            .accept(ISSUER, ACCOUNT, Some(&policy(4, 40)))
            .unwrap();
        drop(runtime);
        let (_, restored, limiter) = relay("a", Some(path));
        restored
            .accept(ISSUER, ACCOUNT, Some(&policy(1, 100)))
            .unwrap();
        restored.accept(ISSUER, ACCOUNT, None).unwrap();
        assert_eq!(row(&restored, &key)["policy"]["version"], 4);
        assert_eq!(limiter.account_budget(&key), Some((40., 40.)));
        assert!(restored
            .accept(ISSUER, ACCOUNT, Some(&policy(4, 99)))
            .is_err());
        assert_eq!(limiter.account_budget(&key), Some((40., 40.)));
    }

    #[test]
    fn legacy_first_then_explicit_policy_does_not_create_a_false_version_conflict() {
        let (_, runtime, limiter) = relay("a", None);
        let key = runtime.accept(ISSUER, ACCOUNT, None).unwrap();
        runtime
            .accept(ISSUER, ACCOUNT, Some(&policy(1, 100)))
            .unwrap();
        assert_eq!(
            row(&runtime, &key)["policy"],
            serde_json::to_value(policy(1, 100)).unwrap()
        );
        assert_eq!(limiter.account_budget(&key), Some((100., 100.)));
        assert!(runtime
            .accept("https://wrong.example", ACCOUNT, Some(&policy(1, 100)))
            .is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn independent_relays_split_then_recover_full_rate_after_failed_peer_expires() {
        let (mut ca, a, la) = relay("a", None);
        let (mut cb, b, lb) = relay("b", None);
        let key = a.accept(ISSUER, ACCOUNT, Some(&policy(1, 100))).unwrap();
        b.accept(ISSUER, ACCOUNT, Some(&policy(1, 100))).unwrap();
        merge(&a, &ca, &key);
        merge(&b, &cb, &key);
        assert_eq!(la.account_budget(&key), Some((100., 100.)));
        assert_eq!(lb.account_budget(&key), Some((100., 100.)));
        advertise(&mut ca, &a);
        advertise(&mut cb, &b);
        receive(&mut ca, &cb);
        receive(&mut cb, &ca);
        merge(&a, &ca, &key);
        merge(&b, &cb, &key);
        assert_eq!(row(&a, &key)["participants"], 2);
        assert_eq!(row(&b, &key)["participants"], 2);
        assert_eq!(la.account_budget(&key), Some((50., 50.)));
        assert_eq!(lb.account_budget(&key), Some((50., 50.)));
        // B stops emitting account heartbeats. A's membership converges without
        // asking auth or a coordinator for permission to reclaim its share.
        tokio::time::advance(EXPIRY).await;
        merge(&a, &ca, &key);
        assert_eq!(row(&a, &key)["participants"], 1);
        assert_eq!(la.account_budget(&key), Some((100., 100.)));
        // A fresh account advertisement from the recovered peer splits again.
        advertise(&mut cb, &b);
        receive(&mut ca, &cb);
        merge(&a, &ca, &key);
        assert_eq!(la.account_budget(&key), Some((50., 50.)));
    }

    #[tokio::test(start_paused = true)]
    async fn duplicate_old_and_unrelated_node_heartbeats_never_renew_account_presence() {
        let (mut ca, a, la) = relay("a", None);
        let (mut cb, b, _) = relay("b", None);
        let key = a.accept(ISSUER, ACCOUNT, Some(&policy(1, 100))).unwrap();
        b.accept(ISSUER, ACCOUNT, Some(&policy(1, 100))).unwrap();
        merge(&a, &ca, &key);
        merge(&b, &cb, &key);
        advertise(&mut cb, &b);
        let old = cb.delta_for(&[]);
        receive(&mut ca, &cb);
        merge(&a, &ca, &key);
        tokio::time::advance(Duration::from_secs(20)).await;
        // Exact replay, unrelated heartbeat, unrelated KV advancement, and an
        // out-of-order lower account version must all leave the original TTL.
        a.merge(&old, active(&key), Instant::now());
        cb.bump_heartbeat();
        cb.set("unrelated/key", Some("value".into()));
        receive(&mut ca, &cb);
        merge(&a, &ca, &key);
        let mut stale = old.clone();
        stale[0]
            .kv
            .get_mut(&format!("{PREFIX}{key}"))
            .unwrap()
            .version = 0;
        a.merge(&stale, active(&key), Instant::now());
        tokio::time::advance(Duration::from_secs(11)).await;
        merge(&a, &ca, &key);
        assert_eq!(la.account_budget(&key), Some((100., 100.)));
        assert_eq!(row(&a, &key)["participants"], 1);
    }

    #[tokio::test(start_paused = true)]
    async fn usage_replay_and_durable_restart_are_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp
            .path()
            .canonicalize()
            .unwrap()
            .join("private/bandwidth.json");
        let (mut ca, a, la) = relay("a", Some(path.clone()));
        let (mut cb, b, lb) = relay("b", None);
        let key = a.accept(ISSUER, ACCOUNT, Some(&policy(1, 1000))).unwrap();
        b.accept(ISSUER, ACCOUNT, Some(&policy(1, 1000))).unwrap();
        merge(&a, &ca, &key);
        merge(&b, &cb, &key);
        bytes(&la, &key, 10, 20).await;
        bytes(&lb, &key, 30, 40).await;
        advertise(&mut ca, &a);
        advertise(&mut cb, &b);
        let old = cb.delta_for(&[]);
        receive(&mut ca, &cb);
        merge(&a, &ca, &key);
        a.merge(&old, active(&key), Instant::now());
        a.merge(&old, active(&key), Instant::now());
        assert_eq!(row(&a, &key)["uploaded_bytes"], 40);
        assert_eq!(row(&a, &key)["downloaded_bytes"], 60);
        a.save().unwrap();
        let epoch = a.state.lock().unwrap().saved.epoch.clone();
        drop((a, la));
        let (_, restored, limiter) = relay("a", Some(path));
        assert_eq!(restored.state.lock().unwrap().saved.epoch, epoch);
        bytes(&limiter, &key, 5, 7).await;
        restored.merge(&old, active(&key), Instant::now());
        assert_eq!(row(&restored, &key)["uploaded_bytes"], 45);
        assert_eq!(row(&restored, &key)["downloaded_bytes"], 67);
        assert_eq!(row(&restored, &key)["local_uploaded_bytes"], 15);
        assert_eq!(row(&restored, &key)["local_downloaded_bytes"], 27);
        restored.sample();
        restored.sample();
        assert_eq!(row(&restored, &key)["uploaded_bytes"], 45);
        assert_eq!(row(&restored, &key)["downloaded_bytes"], 67);
    }

    #[tokio::test(start_paused = true)]
    async fn newer_policy_gossip_converges_and_conflicting_version_cannot_replace_it() {
        let (mut ca, a, la) = relay("a", None);
        let (mut cb, b, lb) = relay("b", None);
        let key = a.accept(ISSUER, ACCOUNT, Some(&policy(1, 100))).unwrap();
        b.accept(ISSUER, ACCOUNT, Some(&policy(1, 100))).unwrap();
        merge(&a, &ca, &key);
        merge(&b, &cb, &key);
        a.accept(ISSUER, ACCOUNT, Some(&policy(2, 40))).unwrap();
        advertise(&mut ca, &a);
        receive(&mut cb, &ca);
        merge(&b, &cb, &key);
        assert_eq!(row(&b, &key)["policy"]["version"], 2);
        assert_eq!(lb.account_budget(&key), Some((20., 20.)));
        advertise(&mut cb, &b);
        receive(&mut ca, &cb);
        merge(&a, &ca, &key);
        assert_eq!(la.account_budget(&key), Some((20., 20.)));
        // Even a newer gossip entry may not rewrite an equal policy version.
        let mut forged = cb.delta_for(&[]);
        let doc = forged.iter_mut().find(|d| d.node_id == cb.self_id).unwrap();
        let kv = doc.kv.get_mut(&format!("{PREFIX}{key}")).unwrap();
        let mut ad: Advertisement = serde_json::from_str(kv.value.as_deref().unwrap()).unwrap();
        ad.policy = policy(2, 900);
        kv.value = Some(serde_json::to_string(&ad).unwrap());
        kv.version += 1;
        a.merge(&forged, active(&key), Instant::now());
        assert_eq!(la.account_budget(&key), Some((20., 20.)));
    }

    #[tokio::test(start_paused = true)]
    async fn reporting_capacity_never_hides_an_active_peer_from_the_budget() {
        let (mut ca, a, la) = relay("a", None);
        let (mut cb, b, lb) = relay("b", None);
        let key = a.accept(ISSUER, ACCOUNT, Some(&policy(1, 1000))).unwrap();
        b.accept(ISSUER, ACCOUNT, Some(&policy(1, 1000))).unwrap();
        merge(&a, &ca, &key);
        merge(&b, &cb, &key);
        {
            let mut state = a.state.lock().unwrap();
            let usage = &mut state.saved.accounts.get_mut(&key).unwrap().usage;
            for i in 0..MAX_ORIGINS {
                usage.insert(
                    format!("old-{i}"),
                    Counter {
                        uploaded: 1,
                        downloaded: 0,
                    },
                );
            }
        }
        bytes(&lb, &key, 10, 0).await;
        advertise(&mut cb, &b);
        receive(&mut ca, &cb);
        merge(&a, &ca, &key);
        assert_eq!(la.account_budget(&key), Some((500., 500.)));
        assert_eq!(row(&a, &key)["participants"], 2);
        assert_eq!(row(&a, &key)["usage_truncated"], true);
        assert_eq!(
            a.state.lock().unwrap().saved.accounts[&key].usage.len(),
            MAX_ORIGINS
        );
    }

    #[test]
    fn unchanged_admission_needs_no_disk_write_and_failed_update_keeps_old_policy() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = tmp.path().canonicalize().unwrap().join("private");
        let path = parent.join("bandwidth.json");
        let (_, runtime, limiter) = relay("a", Some(path.clone()));
        let key = runtime
            .accept(ISSUER, ACCOUNT, Some(&policy(2, 100)))
            .unwrap();
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(&parent).unwrap();
        std::fs::write(parent, "simulate unavailable state directory").unwrap();
        assert!(runtime
            .accept(ISSUER, ACCOUNT, Some(&policy(2, 100)))
            .is_ok());
        assert!(runtime.accept(ISSUER, ACCOUNT, None).is_ok());
        assert!(runtime
            .accept(ISSUER, ACCOUNT, Some(&policy(3, 50)))
            .is_err());
        assert_eq!(row(&runtime, &key)["policy"]["version"], 2);
        assert_eq!(limiter.account_budget(&key), Some((100., 100.)));
    }

    #[test]
    fn relative_state_path_persists_policy_and_reloads() {
        let tmp = tempfile::tempdir_in(".").unwrap();
        let path = PathBuf::from(tmp.path().file_name().unwrap()).join("private/bandwidth.json");
        assert!(!path.is_absolute());
        let (_, runtime, _) = relay("a", Some(path.clone()));
        let key = runtime
            .accept(ISSUER, ACCOUNT, Some(&policy(2, 100)))
            .unwrap();
        drop(runtime);
        let (_, restored, _) = relay("a", Some(path));
        assert_eq!(row(&restored, &key)["policy"]["version"], 2);
    }
}
