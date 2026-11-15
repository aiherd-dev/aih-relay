pub mod client;
pub mod crypto;
#[cfg(feature = "server")]
pub mod native;
#[cfg(feature = "server")]
pub mod provider;
#[cfg(feature = "server")]
pub mod store;
#[cfg(feature = "server")]
pub mod web;

/// Account identity shared by the device client and the issuer.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct AccountEmail {
    pub provider: String,
    pub email: String,
    pub verified: bool,
}
