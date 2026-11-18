//! Offline authority tooling. Never prints private keys, serves a listener,
//! updates running relays, or grants release authority to admitted node keys.
use aih_swarm::{
    admission::{self, store::Store, Certificate, Revocations, Role},
    bootstrap::Swarm,
};
use ed25519_dalek::SigningKey;
use std::{
    io::Read,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const USAGE: &str = "usage:
  aih-swarm-admin keygen <private-key-file>
  aih-swarm-admin validate-profile <org-swarm.json>
  aih-swarm-admin pinned-genesis <out.json> <name> <tailnet-suffix|-> <origin> <relay-key-file> [<origin> <relay-key-file> ...]
  aih-swarm-admin issue-node <genesis> <root-key-file> <body.json> <certificate.bin>
  aih-swarm-admin issue-revocations <genesis> <root-key-file> <body.json> <revocations.bin>
  aih-swarm-admin issue-release <genesis> <release-key-file> <body.json> <release.bin>
  aih-swarm-admin observe-release <genesis> <state.json> <release.bin>
  aih-swarm-admin import-artifact <genesis> <release.bin> <target> <binary> <cache-dir>
  aih-swarm-admin authorize <genesis> <state.json> <role> <origin> <certificate.bin> [revocations.bin ...]

Roles: mesh, relay, directory, artifact. authorize checks permission only;
the transport must separately challenge the node to prove key possession.
Issuance persists an increasing sequence beside the private root key before
signing. A body's sequence is a requested minimum (zero is allowed).";

fn absolute(path: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(path);
    if path.is_absolute() {
        Ok(path)
    } else {
        Ok(std::env::current_dir()
            .map_err(|e| e.to_string())?
            .join(path))
    }
}

fn read(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|e| e.to_string())?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > limit {
        return Err("input exceeds byte limit".into());
    }
    Ok(bytes)
}

fn load_key(path: &Path) -> Result<SigningKey, String> {
    let bytes = aih_platform::read_private_bounded(path, 32).map_err(|e| e.to_string())?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "private key must be exactly 32 raw bytes")?;
    Ok(SigningKey::from_bytes(&seed))
}

fn same_file(a: &Path, b: &Path) -> bool {
    a == b
        || std::fs::canonicalize(a)
            .ok()
            .zip(std::fs::canonicalize(b).ok())
            .is_some_and(|(a, b)| a == b)
}

fn run(args: &[String]) -> Result<serde_json::Value, String> {
    match args.first().map(String::as_str) {
        Some("validate-profile") if args.len() == 2 => {
            let swarm = Swarm::load(Path::new(&args[1]))?;
            if !swarm.pinned() {
                return Err("an organization profile requires genesis version 3".into());
            }
            Ok(serde_json::json!({"swarm": swarm.id}))
        }
        Some("keygen") if args.len() == 2 => {
            let path = absolute(&args[1])?;
            aih_platform::private_dir(path.parent().ok_or("key has no parent")?)
                .map_err(|e| e.to_string())?;
            let _lock = aih_platform::Lock::acquire(&path.with_extension("keygen.lock"))
                .map_err(|e| e.to_string())?;
            if path.symlink_metadata().is_ok() {
                return Err("refusing to replace an existing key".into());
            }
            let mut seed = [0; 32];
            getrandom::fill(&mut seed).map_err(|e| e.to_string())?;
            let key = SigningKey::from_bytes(&seed);
            aih_platform::atomic_write(&path, &seed).map_err(|e| e.to_string())?;
            Ok(
                serde_json::json!({"public_key": admission::hex(key.verifying_key().as_bytes()), "key_path": path}),
            )
        }
        Some("pinned-genesis") if args.len() >= 6 && args.len() % 2 == 0 => {
            let out = absolute(&args[1])?;
            let mut bootstrap = Vec::new();
            let mut relay_keys = Vec::new();
            for pair in args[4..].chunks(2) {
                bootstrap.push(pair[0].clone());
                let key = load_key(&absolute(&pair[1])?)?;
                relay_keys.push(admission::hex(key.verifying_key().as_bytes()));
            }
            let mut doc = serde_json::json!({
                "version": 3,
                "name": args[2],
                "local_only": bootstrap.iter().all(|o| o.starts_with("http://")),
                "bootstrap": bootstrap,
                "relay_keys": relay_keys,
                "auth": "tailnet",
                "push": "off",
            });
            if args[3] != "-" {
                doc["network"] = serde_json::json!({ "tailscale": args[3] });
            }
            let bytes = serde_json::to_vec_pretty(&doc).map_err(|e| e.to_string())?;
            let swarm = Swarm::from_bytes(&bytes)?;
            std::fs::write(&out, &bytes).map_err(|e| e.to_string())?;
            Ok(serde_json::json!({"swarm": swarm.id, "relay_keys": relay_keys, "path": out}))
        }
        Some(command @ ("issue-node" | "issue-revocations" | "issue-release"))
            if args.len() == 5 =>
        {
            let swarm = Swarm::load(Path::new(&args[1]))?;
            let key_path = absolute(&args[2])?;
            let key = load_key(&key_path)?;
            // Serialize the complete issuance, including the output write.
            let _lock = aih_platform::Lock::acquire(&key_path.with_extension("issuer.lock"))
                .map_err(|e| e.to_string())?;
            let issuer =
                aih_platform::SequenceIssuer::start(key_path.with_extension("issuance.json"))
                    .map_err(|e| e.to_string())?;
            let body = read(Path::new(&args[3]), admission::MAX_REVOCATION_BYTES)?;
            let (sequence, blob) = if command == "issue-node" {
                let mut certificate: Certificate =
                    serde_json::from_slice(&body).map_err(|e| e.to_string())?;
                certificate.sequence = issuer
                    .next(certificate.sequence)
                    .map_err(|e| e.to_string())?;
                (
                    certificate.sequence,
                    admission::sign_certificate(&key, &certificate, &swarm)?,
                )
            } else if command == "issue-revocations" {
                let mut policy: Revocations =
                    serde_json::from_slice(&body).map_err(|e| e.to_string())?;
                policy.sequence = issuer.next(policy.sequence).map_err(|e| e.to_string())?;
                (
                    policy.sequence,
                    admission::sign_revocations(&key, &policy, &swarm)?,
                )
            } else {
                let mut manifest: aih_swarm::release::Manifest =
                    serde_json::from_slice(&body).map_err(|e| e.to_string())?;
                manifest.sequence = issuer.next(manifest.sequence).map_err(|e| e.to_string())?;
                (
                    manifest.sequence,
                    aih_swarm::release::sign(&key, &manifest, &swarm)?,
                )
            };
            let output = absolute(&args[4])?;
            // Never turn an output typo into destruction of a key, issuance
            // counter, or input. atomic_write also rejects links and unsafe files.
            for input in [&args[1], &args[2], &args[3]] {
                if same_file(&output, &absolute(input)?) {
                    return Err("output must differ from inputs".into());
                }
            }
            if [
                "issuance.json",
                "issuer.lock",
                "issuance.sequence.lock",
                "keygen.lock",
            ]
            .iter()
            .any(|extension| same_file(&output, &key_path.with_extension(extension)))
            {
                return Err("output must not overwrite issuer state".into());
            }
            aih_platform::atomic_write(&output, &blob).map_err(|e| e.to_string())?;
            Ok(serde_json::json!({"sequence": sequence, "output": output}))
        }
        Some("import-artifact") if args.len() == 6 => {
            let swarm = Swarm::load(Path::new(&args[1]))?;
            let manifest = read(Path::new(&args[2]), aih_swarm::release::MAX_MANIFEST_BYTES)?;
            let verified = aih_swarm::release::verify(&manifest, &swarm)?;
            let file = std::fs::File::open(&args[4]).map_err(|e| e.to_string())?;
            if !file.metadata().map_err(|e| e.to_string())?.is_file() {
                return Err("artifact must be a regular file".into());
            }
            let path = aih_swarm::release::artifacts::import(
                &absolute(&args[5])?,
                &verified,
                &args[3],
                file,
            )?;
            Ok(serde_json::json!({"artifact":path, "installed":false}))
        }
        Some("observe-release") if args.len() == 4 => {
            let swarm = Swarm::load(Path::new(&args[1]))?;
            let state = aih_swarm::release::store::Store::new(absolute(&args[2])?);
            let blob = read(Path::new(&args[3]), aih_swarm::release::MAX_MANIFEST_BYTES)?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|e| e.to_string())?
                .as_secs();
            let release = state.observe(&blob, &swarm, now)?;
            Ok(serde_json::json!({"observed": true, "manifest": release.manifest()}))
        }
        Some("authorize") if args.len() >= 6 && args.len() <= 22 => {
            let swarm = Swarm::load(Path::new(&args[1]))?;
            let state = Store::new(absolute(&args[2])?);
            let role: Role = serde_json::from_value(serde_json::Value::String(args[3].clone()))
                .map_err(|e| e.to_string())?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|e| e.to_string())?
                .as_secs();
            for path in &args[6..] {
                state.observe_revocations(
                    read(Path::new(path), admission::MAX_REVOCATION_BYTES)?,
                    &swarm,
                    now,
                )?;
            }
            let certificate = read(Path::new(&args[5]), admission::MAX_CERTIFICATE_BYTES)?;
            let allowed = state.authorize(certificate, &swarm, role, &args[4], now)?;
            Ok(serde_json::json!({"permission_only": true,
                "node_id": admission::node_id(&allowed.certificate().node_key)?,
                "sequence": allowed.certificate().sequence, "role": role}))
        }
        _ => Err(USAGE.into()),
    }
}

fn main() {
    match run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        Ok(value) => println!("{value}"),
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    }
}
