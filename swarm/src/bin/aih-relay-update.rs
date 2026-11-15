//! Signed release staging and the Linux local installation supervisor.
use aih_swarm::{bootstrap::Swarm, release};
use std::{io::Read, path::PathBuf, sync::Arc};

fn run(args: Vec<String>) -> Result<serde_json::Value, String> {
    if args.len() == 2 && args[0] == "supervise" {
        #[cfg(target_os = "linux")]
        {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .max_blocking_threads(4)
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            let result = runtime.block_on(release::supervisor::run(std::path::Path::new(&args[1])));
            runtime.shutdown_background();
            result?;
            return Ok(serde_json::json!({"stopped":true}));
        }
        #[cfg(not(target_os = "linux"))]
        return Err("relay supervision currently requires Linux parent-death signaling".into());
    }
    if !(9..=12).contains(&args.len()) || args[0] != "stage" {
        return Err("usage: aih-relay-update supervise <private-config.json>\n       aih-relay-update stage <genesis> <manifest> <state-dir> <stable|canary> <target> <protocol> <node-id> <peer> [peer ...]".into());
    }
    let swarm = Arc::new(Swarm::load(std::path::Path::new(&args[1]))?);
    let mut manifest = Vec::new();
    std::fs::File::open(&args[2])
        .map_err(|e| e.to_string())?
        .take((release::MAX_MANIFEST_BYTES + 1) as u64)
        .read_to_end(&mut manifest)
        .map_err(|e| e.to_string())?;
    let state = std::env::current_dir()
        .map_err(|e| e.to_string())?
        .join(PathBuf::from(&args[3]));
    let channel = serde_json::from_value(args[4].clone().into()).map_err(|e| e.to_string())?;
    let protocol = args[6].parse().map_err(|_| "invalid protocol number")?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let result = runtime.block_on(async {
        tokio::time::timeout(
            std::time::Duration::from_secs(62),
            release::download::stage(
                swarm,
                manifest,
                &state,
                channel,
                &args[5],
                protocol,
                &args[7],
                &args[8..],
            ),
        )
        .await
        .map_err(|_| "artifact staging deadline exceeded".to_string())?
    });
    // A cancelled OS file operation may finish in the background, but can
    // only publish a hash-verified cache entry, never an installed executable.
    runtime.shutdown_background();
    Ok(serde_json::json!({"staged": result?, "installed":false}))
}
fn main() {
    match run(std::env::args().skip(1).collect()) {
        Ok(value) => println!("{value}"),
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    }
}
