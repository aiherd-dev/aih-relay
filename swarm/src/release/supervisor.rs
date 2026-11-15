//! Linux local supervisor. Only a private operator config controls argv/paths.
//! Gossip supplies signed bytes, never process IDs, executable paths or commands.
use super::{download, store::Store, Channel, MAX_ARTIFACT_BYTES, MAX_MANIFEST_BYTES};
use crate::{
    admission::{self, probe, Role},
    bootstrap::Swarm,
};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    io::Read,
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::Arc,
    time::{Duration, Instant},
};

const TARGET: &str = env!("AIH_BUILD_TARGET");
const PROTOCOL: u32 = 3;
const MAX_STATE: usize = 512 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub genesis: PathBuf,
    pub state_dir: PathBuf,
    pub bootstrap_binary: PathBuf,
    pub node_key: PathBuf,
    pub node_certificate: PathBuf,
    pub admission_policy: Vec<PathBuf>,
    pub advertise: String,
    pub listen: String,
    pub peers: Vec<String>,
    pub channel: Channel,
    pub poll_seconds: u64,
    pub health_seconds: u64,
    pub drain_seconds: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Asset {
    hash: String,
    length: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    version: u32,
    context: String,
    current: Asset,
    previous: Option<Asset>,
    pending: Option<Asset>,
    failed: BTreeSet<String>,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn error(e: impl std::fmt::Display) -> String {
    e.to_string()
}

async fn blocking<T: Send + 'static>(
    action: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let permit = SLOTS
        .try_acquire()
        .map_err(|_| "supervisor storage workers busy")?;
    tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            action()
        }),
    )
    .await
    .map_err(|_| "supervisor storage deadline exceeded")?
    .map_err(error)?
}

impl Journal {
    fn validate(&self, context: &str) -> Result<(), String> {
        if self.version != 1 || self.context != context || self.failed.len() > 128 {
            return Err("invalid supervisor journal context or capacity".into());
        }
        for asset in std::iter::once(&self.current)
            .chain(self.previous.iter())
            .chain(self.pending.iter())
        {
            admission::decode_key(&asset.hash)?;
            if asset.length == 0 || asset.length > MAX_ARTIFACT_BYTES {
                return Err("invalid installed artifact size".into());
            }
        }
        for hash in &self.failed {
            admission::decode_key(hash)?;
        }
        Ok(())
    }
    fn save(&self, root: &Path) -> Result<(), String> {
        let bytes = serde_json::to_vec(self).map_err(error)?;
        if bytes.len() > MAX_STATE {
            return Err("supervisor journal too large".into());
        }
        aih_platform::atomic_write(&root.join("supervisor.json"), &bytes).map_err(error)
    }
    fn reject_pending(&mut self, root: &Path) -> Result<(), String> {
        if let Some(pending) = self.pending.take() {
            if self.failed.len() >= 128 && !self.failed.contains(&pending.hash) {
                return Err(
                    "failed release history is full; operator intervention required".into(),
                );
            }
            self.failed.insert(pending.hash);
        }
        self.save(root)
    }
}

fn digest(mut file: impl Read) -> Result<Asset, String> {
    let mut hash = Sha256::new();
    let mut length = 0;
    let mut buffer = [0; 64 * 1024];
    loop {
        let n = file.read(&mut buffer).map_err(error)?;
        if n == 0 {
            break;
        }
        length += n as u64;
        if length > MAX_ARTIFACT_BYTES {
            return Err("executable exceeds size limit".into());
        }
        hash.update(&buffer[..n]);
    }
    if length == 0 {
        return Err("empty executable".into());
    }
    Ok(Asset {
        hash: admission::hex(&hash.finalize()),
        length,
    })
}

fn executable(root: &Path, asset: &Asset) -> Result<PathBuf, String> {
    admission::decode_key(&asset.hash)?;
    let path = root.join("bin").join(&asset.hash);
    let file = aih_platform::open_private_bounded(&path, asset.length).map_err(error)?;
    if file.metadata().map_err(error)?.permissions().mode() & 0o777 != 0o500
        || digest(file)? != *asset
    {
        return Err("installed executable integrity or mode mismatch".into());
    }
    Ok(path)
}

/// A trusted bootstrap path is the only unsigned input, selected explicitly in
/// the private local config. All subsequent copies require an expected digest.
fn prepare(root: &Path, source: &Path, expected: Option<&Asset>) -> Result<Asset, String> {
    let directory = root.join("bin");
    aih_platform::private_dir(&directory).map_err(error)?;
    if let Some(asset) = expected {
        if executable(root, asset).is_ok() {
            return Ok(asset.clone());
        }
    }
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(error)?;
    let temporary = directory.join(format!(".install-{}", admission::hex(&random)));
    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _cleanup = Temp(temporary.clone());
    let mut source = if expected.is_some() {
        aih_platform::open_private_bounded(source, MAX_ARTIFACT_BYTES).map_err(error)?
    } else {
        // Nonblocking open also lets us reject a FIFO chosen by mistake.
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(source)
            .map_err(error)?
    };
    if !source.metadata().map_err(error)?.is_file() {
        return Err("bootstrap must be a regular file".into());
    }
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(error)?;
    std::io::copy(&mut (&mut source).take(MAX_ARTIFACT_BYTES + 1), &mut output).map_err(error)?;
    drop(output);
    let file = aih_platform::open_private_bounded(&temporary, MAX_ARTIFACT_BYTES).map_err(error)?;
    let asset = digest(file)?;
    if expected.is_some_and(|e| e != &asset) {
        return Err("staged executable digest mismatch".into());
    }
    let destination = directory.join(&asset.hash);
    if destination.symlink_metadata().is_ok() {
        executable(root, &asset)?;
        return Ok(asset);
    }
    let file = aih_platform::open_private_bounded(&temporary, asset.length).map_err(error)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o500))
        .map_err(error)?;
    file.sync_all().map_err(error)?;
    std::fs::rename(&temporary, &destination).map_err(error)?;
    File::open(&directory)
        .and_then(|f| f.sync_all())
        .map_err(error)?;
    Ok(asset)
}

struct Owned(Child);
impl Drop for Owned {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}
impl Owned {
    fn alive(&mut self) -> Result<bool, String> {
        Ok(self.0.try_wait().map_err(error)?.is_none())
    }
    fn drain(&mut self) -> Result<(), String> {
        if !self.alive()? {
            return Err("relay exited before drain".into());
        }
        // Unreaped owned children cannot have their PID reused between checks.
        if unsafe { libc::kill(self.0.id() as i32, libc::SIGUSR1) } != 0 {
            return Err(error(std::io::Error::last_os_error()));
        }
        Ok(())
    }
}

fn launch(cfg: &Config, asset: &Asset) -> Result<Owned, String> {
    let path = executable(&cfg.state_dir, asset)?;
    let mut command = Command::new(path);
    command.args(["--listen", &cfg.listen, "--advertise", &cfg.advertise]);
    command
        .arg("--swarm")
        .arg(&cfg.genesis)
        .arg("--node-key")
        .arg(&cfg.node_key)
        .arg("--node-certificate")
        .arg(&cfg.node_certificate)
        .arg("--admission-state")
        .arg(cfg.state_dir.join("relay-admission.json"))
        .arg("--stats-file")
        .arg(cfg.state_dir.join("relay-stats.json"))
        .arg("--blocklist")
        .arg(cfg.state_dir.join("blocked.txt"))
        .arg("--drain-seconds")
        .arg(cfg.drain_seconds.to_string());
    for policy in &cfg.admission_policy {
        command.arg("--admission-policy").arg(policy);
    }
    command
        .env_remove("AIH_CLUSTER_KEY")
        .env_remove("AIHERD_SWARM")
        .env("AIHERD_SWARM_CACHE", cfg.state_dir.join("genesis-cache"));
    let parent = std::process::id() as i32;
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::getppid() != parent {
                return Err(std::io::Error::from_raw_os_error(libc::ECHILD));
            }
            Ok(())
        });
    }
    let child = command.spawn().map_err(error)?;
    eprintln!(
        "supervisor started relay pid={} hash={}",
        child.id(),
        asset.hash
    );
    Ok(Owned(child))
}

async fn proof(
    cfg: &Config,
    swarm: Arc<Swarm>,
    policy: Arc<admission::store::Store>,
    node: &str,
) -> Result<(), String> {
    let mut audience = [0; 32];
    let mut nonce = [0; 32];
    getrandom::fill(&mut audience).map_err(error)?;
    getrandom::fill(&mut nonce).map_err(error)?;
    let request = probe::Request {
        target: None,
        version: 1,
        swarm: swarm.id.clone(),
        origin: cfg.advertise.clone(),
        role: Role::Relay,
        audience: admission::hex(&audience),
        nonce: admission::hex(&nonce),
    };
    let bytes = download::bytes(
        &format!("{}/v3/node", cfg.advertise),
        "POST",
        serde_json::to_vec(&request).map_err(error)?,
        probe::MAX_REPLY_BYTES,
    )
    .await?;
    let reply: probe::Reply = serde_json::from_slice(&bytes).map_err(error)?;
    if reply.drain_until.is_some() {
        return Err("new relay reports draining".into());
    }
    let expected = node.to_owned();
    blocking(move || {
        let admitted = policy.admit_probe(&request, &reply, &swarm, now())?;
        if admission::node_id(&admitted.certificate().node_key)? != expected {
            return Err("health endpoint belongs to another node".into());
        }
        Ok(())
    })
    .await
}

async fn healthy(
    child: &mut Owned,
    cfg: &Config,
    swarm: Arc<Swarm>,
    policy: Arc<admission::store::Store>,
    node: &str,
) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(cfg.health_seconds + 10);
    let mut since = None;
    while Instant::now() < deadline {
        if !child.alive()? {
            return Err("candidate relay exited during health check".into());
        }
        if matches!(
            tokio::time::timeout(
                Duration::from_secs(2).min(deadline.saturating_duration_since(Instant::now())),
                proof(cfg, swarm.clone(), policy.clone(), node)
            )
            .await,
            Ok(Ok(()))
        ) {
            let start = since.get_or_insert_with(Instant::now);
            if start.elapsed() >= Duration::from_secs(cfg.health_seconds) && child.alive()? {
                return Ok(());
            }
        } else {
            since = None;
        }
        tokio::time::sleep(
            Duration::from_millis(250).min(deadline.saturating_duration_since(Instant::now())),
        )
        .await;
    }
    Err("candidate relay failed authenticated health window".into())
}

async fn exited(child: &mut Owned) -> Result<std::process::ExitStatus, String> {
    loop {
        if let Some(status) = child.0.try_wait().map_err(error)? {
            return Ok(status);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

pub async fn run(config: &Path) -> Result<(), String> {
    let raw = aih_platform::read_private_bounded(config, 64 * 1024).map_err(error)?;
    let cfg: Config = serde_json::from_slice(&raw).map_err(error)?;
    if ![
        &cfg.genesis,
        &cfg.state_dir,
        &cfg.bootstrap_binary,
        &cfg.node_key,
        &cfg.node_certificate,
    ]
    .iter()
    .all(|p| p.is_absolute())
        || cfg.admission_policy.is_empty()
        || cfg.admission_policy.len() > 16
        || cfg.admission_policy.iter().any(|p| !p.is_absolute())
        || cfg.peers.is_empty()
        || cfg.peers.len() > 4
        || !(1..=300).contains(&cfg.poll_seconds)
        || !(2..=60).contains(&cfg.health_seconds)
        || !(10..=300).contains(&cfg.drain_seconds)
    {
        return Err("invalid supervisor paths, peers or timing bounds".into());
    }
    aih_platform::private_dir(&cfg.state_dir).map_err(error)?;
    let _lock =
        aih_platform::Lock::try_acquire(&cfg.state_dir.join("supervisor.lock")).map_err(error)?;
    let swarm = Arc::new(Swarm::load(&cfg.genesis)?);
    if swarm.genesis.version != 2 || swarm.endpoint(&cfg.advertise)? != cfg.advertise {
        return Err("supervision requires normalized admitted swarm origin".into());
    }
    for peer in &cfg.peers {
        swarm.endpoint(peer)?;
    }
    let seed: [u8; 32] = aih_platform::read_private_bounded(&cfg.node_key, 32)
        .map_err(error)?
        .try_into()
        .map_err(|_| "invalid node key")?;
    let node = admission::node_id(&admission::hex(
        SigningKey::from_bytes(&seed).verifying_key().as_bytes(),
    ))?;
    let context = admission::hex(&Sha256::digest(
        serde_json::to_vec(&(&swarm.id, &node, TARGET)).map_err(error)?,
    ));
    let journal_path = cfg.state_dir.join("supervisor.json");
    let mut journal = match aih_platform::read_private_bounded(&journal_path, MAX_STATE) {
        Ok(bytes) => {
            let j: Journal = serde_json::from_slice(&bytes).map_err(error)?;
            j.validate(&context)?;
            j
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let current = prepare(&cfg.state_dir, &cfg.bootstrap_binary, None)?;
            let j = Journal {
                version: 1,
                context,
                current,
                previous: None,
                pending: None,
                failed: BTreeSet::new(),
            };
            j.save(&cfg.state_dir)?;
            j
        }
        Err(e) => return Err(error(e)),
    };
    // An interrupted trial never becomes trusted on restart. Keep the known
    // good pointer and quarantine the interrupted candidate before launching.
    if journal.pending.is_some() {
        journal.reject_pending(&cfg.state_dir)?;
    }
    let floors = Arc::new(Store::new(cfg.state_dir.join("releases.json")));
    let policy = Arc::new(admission::store::Store::new(
        cfg.state_dir.join("admission.json"),
    ));
    let mut child = launch(&cfg, &journal.current)?;
    healthy(&mut child, &cfg, swarm.clone(), policy.clone(), &node).await?;
    loop {
        let discovery = async {
            tokio::time::sleep(Duration::from_secs(cfg.poll_seconds)).await;
            for peer in &cfg.peers {
                let channel = match cfg.channel {
                    Channel::Stable => "stable",
                    Channel::Canary => "canary",
                };
                if let Ok(Ok(blob)) = tokio::time::timeout(
                    Duration::from_secs(2),
                    download::bytes(
                        &format!("{peer}/v3/releases/{channel}"),
                        "GET",
                        Vec::new(),
                        MAX_MANIFEST_BYTES,
                    ),
                )
                .await
                {
                    let store = floors.clone();
                    let swarm = swarm.clone();
                    let _ = blocking(move || store.observe(&blob, &swarm, now())).await;
                }
            }
            let store = floors.clone();
            let context = swarm.clone();
            let snapshot = blocking(move || store.snapshot(&context)).await?;
            let Some(blob) = snapshot.get(&cfg.channel) else {
                return Ok::<_, String>(None);
            };
            let verified = super::verify(blob, &swarm)?;
            let artifact = verified.artifact(cfg.channel, TARGET, PROTOCOL, &node, now())?;
            if artifact.sha256 == journal.current.hash || journal.failed.contains(&artifact.sha256)
            {
                return Ok(None);
            }
            let asset = Asset {
                hash: artifact.sha256.clone(),
                length: artifact.length,
            };
            let staged = tokio::time::timeout(
                Duration::from_secs(62),
                download::stage(
                    swarm.clone(),
                    blob.clone(),
                    &cfg.state_dir,
                    cfg.channel,
                    TARGET,
                    PROTOCOL,
                    &node,
                    &cfg.peers,
                ),
            )
            .await
            .map_err(|_| "release staging deadline exceeded")??;
            let root = cfg.state_dir.clone();
            let wanted = asset.clone();
            blocking(move || prepare(&root, &staged, Some(&wanted))).await?;
            Ok(Some((blob.clone(), asset)))
        };
        let candidate = tokio::select! {
            candidate = discovery => match candidate {Ok(c) => c, Err(e) => {eprintln!("supervisor update deferred: {e}"); None}},
            status = exited(&mut child) => {
                eprintln!("supervisor relay exited: {:?}; restarting known-good executable", status?);
                tokio::time::sleep(Duration::from_secs(1)).await;
                child = launch(&cfg, &journal.current)?;
                healthy(&mut child, &cfg, swarm.clone(), policy.clone(), &node).await?;
                continue;
            }
        };
        let Some((blob, asset)) = candidate else {
            continue;
        };
        // Recheck immediately before drain and again after grace. Remote
        // metadata can never lower these durable floors during a rollback.
        let permitted = || {
            let floors = floors.clone();
            let blob = blob.clone();
            let swarm = swarm.clone();
            let channel = cfg.channel;
            let node = node.clone();
            blocking(move || {
                floors.observe(&blob, &swarm, now())?.artifact(
                    channel,
                    TARGET,
                    PROTOCOL,
                    &node,
                    now(),
                )?;
                Ok(())
            })
        };
        if let Err(e) = permitted().await {
            eprintln!("supervisor update superseded: {e}");
            continue;
        }
        journal.pending = Some(asset.clone());
        journal.save(&cfg.state_dir)?;
        let drained = match child.drain() {
            Ok(()) => {
                matches!(tokio::time::timeout(Duration::from_secs(cfg.drain_seconds+2), exited(&mut child)).await, Ok(Ok(status)) if status.success())
            }
            Err(_) => false,
        };
        drop(child);
        if !drained || permitted().await.is_err() {
            journal.pending = None;
            journal.save(&cfg.state_dir)?;
            child = launch(&cfg, &journal.current)?;
            healthy(&mut child, &cfg, swarm.clone(), policy.clone(), &node).await?;
            continue;
        }
        let trial = launch(&cfg, &asset);
        let mut trial = match trial {
            Ok(child) => Some(child),
            Err(e) => {
                eprintln!("supervisor candidate failed to launch: {e}");
                None
            }
        };
        let healthy_trial = match &mut trial {
            Some(child) => healthy(child, &cfg, swarm.clone(), policy.clone(), &node)
                .await
                .is_ok(),
            None => false,
        };
        if healthy_trial && permitted().await.is_ok() {
            journal.previous = Some(journal.current.clone());
            journal.current = asset;
            journal.pending = None;
            journal.save(&cfg.state_dir)?;
            child = trial.take().unwrap();
            eprintln!("supervisor update committed hash={}", journal.current.hash);
        } else {
            drop(trial);
            journal.reject_pending(&cfg.state_dir)?;
            eprintln!(
                "supervisor candidate rejected; rolling back to hash={}",
                journal.current.hash
            );
            child = launch(&cfg, &journal.current)?;
            healthy(&mut child, &cfg, swarm.clone(), policy.clone(), &node).await?;
        }
    }
}
