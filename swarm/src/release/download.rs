//! Bounded artifact acquisition. No executable is installed or launched here.
use super::{artifacts, store::Store, Channel};
use crate::{
    admission::{self, probe, Role},
    bootstrap::Swarm,
};
use http_body_util::BodyExt;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::io::AsyncWriteExt;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) async fn bytes(
    url: &str,
    method: &str,
    body: Vec<u8>,
    limit: usize,
) -> Result<Vec<u8>, String> {
    let mut exchange = crate::fetch::request(url, method, body).await?;
    if exchange.response.status() != 200
        || exchange.response.headers().contains_key("content-encoding")
    {
        return Err("peer returned a non-200 or encoded response".into());
    }
    let mut bytes = Vec::new();
    while let Some(frame) = exchange.response.body_mut().frame().await {
        let frame = frame.map_err(|e| e.to_string())?;
        if let Some(data) = frame.data_ref() {
            if bytes.len().saturating_add(data.len()) > limit {
                return Err("peer response exceeds limit".into());
            }
            bytes.extend_from_slice(data);
        }
    }
    Ok(bytes)
}

/// Tries at most four origins, serially, with a complete 15-second budget per
/// origin. Roots, role and fresh node possession are checked before artifact
/// I/O; the release hash remains authoritative even for an admitted peer.
pub async fn stage(
    swarm: Arc<Swarm>,
    manifest: Vec<u8>,
    state_dir: &Path,
    channel: Channel,
    target: &str,
    protocol: u32,
    node_id: &str,
    peers: &[String],
) -> Result<PathBuf, String> {
    if peers.is_empty() || peers.len() > 4 {
        return Err("provide one to four artifact peers".into());
    }
    let cache = state_dir.join("artifacts");
    let floors = Arc::new(Store::new(state_dir.join("releases.json")));
    let admission = Arc::new(admission::store::Store::new(
        state_dir.join("admission.json"),
    ));
    // Storage and signature work cannot block the async network deadline.
    let accept = |blob: Vec<u8>| {
        let floors = floors.clone();
        let swarm = swarm.clone();
        tokio::task::spawn_blocking(move || floors.observe(&blob, &swarm, now()))
    };
    let verified = accept(manifest.clone())
        .await
        .map_err(|e| e.to_string())??;
    let artifact = verified
        .artifact(channel, target, protocol, node_id, now())?
        .clone();
    let mut last = "no artifact peer succeeded".to_string();
    for origin in peers {
        let origin = swarm.endpoint(origin)?;
        let attempt = async {
            let mut nonce = [0; 32];
            let mut audience = [0; 32];
            getrandom::fill(&mut nonce).map_err(|e| e.to_string())?;
            getrandom::fill(&mut audience).map_err(|e| e.to_string())?;
            let request = probe::Request {
                target: None,
                version: 1,
                swarm: swarm.id.clone(),
                origin: origin.clone(),
                role: Role::Artifact,
                nonce: admission::hex(&nonce),
                audience: admission::hex(&audience),
            };
            let reply = bytes(
                &format!("{origin}/v3/node"),
                "POST",
                serde_json::to_vec(&request).unwrap(),
                probe::MAX_REPLY_BYTES,
            )
            .await?;
            let reply: probe::Reply = serde_json::from_slice(&reply).map_err(|e| e.to_string())?;
            let policy = admission.clone();
            let context = swarm.clone();
            tokio::task::spawn_blocking(move || {
                policy.admit_probe(&request, &reply, &context, now())
            })
            .await
            .map_err(|e| e.to_string())??;
            let mut exchange = crate::fetch::request(
                &format!("{origin}/v3/artifacts/{}", artifact.sha256),
                "GET",
                Vec::new(),
            )
            .await?;
            if exchange.response.status() != 200
                || exchange.response.headers().contains_key("content-encoding")
            {
                return Err("artifact peer returned a non-200 or encoded response".into());
            }
            if let Some(length) = exchange.response.headers().get("content-length") {
                if length.to_str().ok().and_then(|v| v.parse::<u64>().ok()) != Some(artifact.length)
                {
                    return Err("artifact content length mismatch".into());
                }
            }
            let cache = cache.clone();
            let verified = verified.clone();
            let target_owned = target.to_owned();
            let (staging, file) = tokio::task::spawn_blocking(move || {
                artifacts::Staging::new(&cache, &verified, &target_owned)
            })
            .await
            .map_err(|e| e.to_string())??;
            let mut file = tokio::fs::File::from_std(file);
            let mut length = 0u64;
            while let Some(frame) = exchange.response.body_mut().frame().await {
                let frame = frame.map_err(|e| e.to_string())?;
                if let Some(data) = frame.data_ref() {
                    length = length.saturating_add(data.len() as u64);
                    if length > artifact.length {
                        return Err("artifact exceeds signed length".into());
                    }
                    file.write_all(data).await.map_err(|e| e.to_string())?;
                }
            }
            if length != artifact.length {
                return Err("artifact is truncated".into());
            }
            file.flush().await.map_err(|e| e.to_string())?;
            drop(file);
            let path = tokio::task::spawn_blocking(move || staging.commit())
                .await
                .map_err(|e| e.to_string())??;
            // Metadata may have expired or another process may have learned a
            // newer release during download. Staging does not override it.
            let current = accept(manifest.clone())
                .await
                .map_err(|e| e.to_string())??;
            current.artifact(channel, target, protocol, node_id, now())?;
            Ok(path)
        };
        match tokio::time::timeout(Duration::from_secs(15), attempt).await {
            Ok(Ok(path)) => return Ok(path),
            Ok(Err(error)) => last = error,
            Err(_) => last = "artifact peer deadline exceeded".into(),
        }
    }
    Err(last)
}
