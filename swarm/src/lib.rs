//! Transport-independent swarm policy shared by relays, herds and clients.
pub mod admission;
pub mod attachments;
pub mod bootstrap;
pub mod directory;
pub mod discovery;
#[cfg(feature = "network")]
mod fetch;
pub mod health;
pub mod location;
#[cfg(feature = "storage")]
pub mod record;
pub mod release;
pub mod route;
#[cfg(feature = "network")]
pub mod tls;

/// Stable namespace for legacy discovery; explicit genesis always overrides it.
pub fn namespace(swarm: Option<&bootstrap::Swarm>) -> String {
    use sha2::{Digest, Sha256};
    swarm.map(|s| s.id.clone()).unwrap_or_else(|| {
        Sha256::digest(b"aiherd/default-swarm/v1")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    })
}

/// Process-wide selection. Load once so an edited file cannot silently move
/// a running client or server into another swarm. Errors never select default.
pub fn selected() -> Result<Option<&'static bootstrap::Swarm>, &'static str> {
    static SELECTED: std::sync::OnceLock<Result<Option<bootstrap::Swarm>, String>> =
        std::sync::OnceLock::new();
    match SELECTED.get_or_init(|| match std::env::var_os("AIHERD_SWARM") {
        Some(selection) => bootstrap::Swarm::load_selection(&selection).map(Some),
        None => Ok(None),
    }) {
        Ok(swarm) => Ok(swarm.as_ref()),
        Err(e) => Err(e),
    }
}
