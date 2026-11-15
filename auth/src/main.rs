use aih_auth::{
    client,
    crypto::{BandwidthMode, SigningKey},
    provider,
    store::Store,
    web::{self, App},
};
use anyhow::Result;
use clap::{Parser, Subcommand};
use std::{net::SocketAddr, path::PathBuf};

#[derive(Parser)]
#[command(about = "AIHerd authentication service and herd sign-in")]
struct Args {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Inspect or change the local issuer's account bandwidth policies.
    Bandwidth {
        #[command(subcommand)]
        command: BandwidthCommand,
    },
    Serve {
        #[arg(long, env = "AIH_AUTH_LISTEN", default_value = "127.0.0.1:8101")]
        listen: SocketAddr,
        #[arg(long,env="AIH_AUTH_ISSUER",default_value=client::ISSUER)]
        issuer: String,
        #[arg(long, env = "AIH_AUTH_STATE_DIR")]
        state_dir: PathBuf,
        #[arg(long, env = "AIH_AUTH_PROVIDERS")]
        providers: Option<PathBuf>,
        /// Require renewal after this many days; omitted means unlimited.
        #[arg(long, env = "AIH_AUTH_RENEWAL_AFTER_DAYS", value_parser = clap::value_parser!(u64).range(1..=36500))]
        renewal_after_days: Option<u64>,
    },
    Login {
        /// Reauthenticate the same account without signing out or stopping relays.
        #[arg(long)]
        again: bool,
        #[arg(long,default_value=client::ISSUER)]
        issuer: String,
        #[arg(long)]
        credentials_dir: Option<PathBuf>,
    },
    Logout {
        #[arg(long)]
        credentials_dir: Option<PathBuf>,
    },
    Status {
        #[arg(long)]
        credentials_dir: Option<PathBuf>,
    },
}

#[derive(clap::Args)]
struct BandwidthAccount {
    #[arg(long, env = "AIH_AUTH_STATE_DIR")]
    state_dir: PathBuf,
    /// Stable auth account ID, not an email or enrollment ID.
    #[arg(long)]
    account: String,
}

#[derive(Subcommand)]
enum BandwidthCommand {
    /// Print the stored policy as JSON.
    Get {
        #[command(flatten)]
        target: BandwidthAccount,
    },
    /// Update the policy and increment its version. Export it to update relays.
    Set {
        #[command(flatten)]
        target: BandwidthAccount,
        #[arg(long)]
        mode: BandwidthMode,
        #[arg(long, default_value_t = 0)]
        bytes_per_second: u64,
        #[arg(long, default_value_t = 0)]
        burst_bytes: u64,
    },
    /// Print a signed policy update; it cannot authenticate a tunnel.
    Export {
        #[command(flatten)]
        target: BandwidthAccount,
        #[arg(long, env = "AIH_AUTH_ISSUER", default_value = client::ISSUER)]
        issuer: String,
    },
}

fn bandwidth(command: BandwidthCommand) -> Result<()> {
    let target = match &command {
        BandwidthCommand::Get { target }
        | BandwidthCommand::Set { target, .. }
        | BandwidthCommand::Export { target, .. } => target,
    };
    let path = target.state_dir.join("auth.sqlite3");
    anyhow::ensure!(path.is_file(), "existing auth database required");
    let store = Store::open(&path)?;
    let policy = match &command {
        BandwidthCommand::Set {
            mode,
            bytes_per_second,
            burst_bytes,
            ..
        } => store.set_bandwidth_policy(&target.account, *mode, *bytes_per_second, *burst_bytes)?,
        _ => store.bandwidth_policy(&target.account)?,
    };
    match &command {
        BandwidthCommand::Export { issuer, .. } => {
            let key_path = target.state_dir.join("signing-key.der");
            anyhow::ensure!(key_path.is_file(), "existing issuer signing key required");
            let signer = SigningKey::load(&key_path)?;
            println!(
                "{}",
                signer.bandwidth_entitlement(
                    issuer.trim_end_matches('/'),
                    &target.account,
                    &policy
                )?
            );
        }
        _ => println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "account": target.account,
                "bandwidth": policy,
            }))?
        ),
    }
    Ok(())
}
#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "aih_auth=info".into()),
        )
        .init();
    match Args::parse().command {
        Command::Bandwidth { command } => bandwidth(command)?,
        Command::Serve {
            listen,
            issuer,
            state_dir,
            providers,
            renewal_after_days,
        } => {
            anyhow::ensure!(
                listen.ip().is_loopback(),
                "bind loopback behind cloudflared"
            );
            std::fs::create_dir_all(&state_dir)?;
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700))?;
            let signer = SigningKey::load(&state_dir.join("signing-key.der"))?;
            let store = Store::open(&state_dir.join("auth.sqlite3"))?;
            std::fs::set_permissions(
                state_dir.join("auth.sqlite3"),
                std::fs::Permissions::from_mode(0o600),
            )?;
            let app = App::with_renewal(
                issuer,
                store,
                signer,
                provider::load(providers.as_deref())?,
                renewal_after_days,
            )?;
            if app.providers.is_empty() {
                tracing::warn!("No OAuth providers configured; sign-in unavailable");
            }
            let gc = app.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                    // Private deployment backups expire after thirty days.
                    if let Ok(entries) = std::fs::read_dir(&state_dir) {
                        for entry in entries.flatten() {
                            let name = entry.file_name();
                            let name = name.to_string_lossy();
                            if name.starts_with("auth-before-upgrade-")
                                && name.ends_with(".sqlite3")
                                && entry
                                    .metadata()
                                    .ok()
                                    .and_then(|m| m.modified().ok())
                                    .and_then(|t| t.elapsed().ok())
                                    .is_some_and(|age| age.as_secs() > 30 * 86400)
                            {
                                if std::fs::remove_file(entry.path()).is_err() {
                                    tracing::warn!("backup cleanup failed");
                                }
                            }
                        }
                    }
                    if gc.store.cleanup().is_err() {
                        tracing::warn!("state cleanup failed");
                    }
                }
            });
            let listener = tokio::net::TcpListener::bind(listen).await?;
            tracing::info!(%listen,issuer=%app.issuer,"authentication service ready");
            axum::serve(listener, web::router(app))
                .with_graceful_shutdown(async {
                    let mut term =
                        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                            .expect("SIGTERM");
                    tokio::select! {_=term.recv()=>{},_=tokio::signal::ctrl_c()=>{}}
                })
                .await?;
        }
        Command::Login {
            again,
            issuer,
            credentials_dir,
        } => {
            let dir = credentials_dir.unwrap_or_else(client::default_dir);
            if again {
                client::relogin(issuer.trim_end_matches('/'), &dir).await?
            } else {
                client::login(issuer.trim_end_matches('/'), &dir).await?
            }
        }
        Command::Logout { credentials_dir } => {
            client::logout(&credentials_dir.unwrap_or_else(client::default_dir)).await?
        }
        Command::Status { credentials_dir } => println!(
            "{}",
            client::status(&credentials_dir.unwrap_or_else(client::default_dir)).await
        ),
    }
    Ok(())
}
