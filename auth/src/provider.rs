use crate::{
    crypto::{hash, now},
    store::Flow,
};
use anyhow::{bail, Context, Result};
use jsonwebtoken::{
    decode, decode_header, Algorithm, DecodingKey, EncodingKey, Header, Validation,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};
use url::Url;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct Email {
    pub email: String,
    pub verified: bool,
}
#[derive(Debug)]
pub struct Identity {
    pub apple_refresh_token: Option<String>,
    pub subject: String,
    pub display: String,
    pub emails: Vec<Email>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub team_id: Option<String>,
    pub key_id: Option<String>,
    pub private_key_file: Option<PathBuf>,
}
pub type Providers = HashMap<String, Provider>;
pub fn load(path: Option<&Path>) -> Result<Providers> {
    let Some(path) = path else {
        return Ok(HashMap::new());
    };
    let providers: Providers = serde_json::from_slice(&std::fs::read(path)?)?;
    for (name, p) in &providers {
        anyhow::ensure!(
            ["github", "google", "apple"].contains(&name.as_str()),
            "unknown provider {name}"
        );
        anyhow::ensure!(!p.client_id.is_empty(), "empty client ID for {name}");
        if name == "apple" {
            anyhow::ensure!(
                p.team_id.as_ref().is_some_and(|s| !s.is_empty())
                    && p.key_id.as_ref().is_some_and(|s| !s.is_empty()),
                "Apple requires team_id and key_id"
            );
            EncodingKey::from_ec_pem(&std::fs::read(
                p.private_key_file
                    .as_ref()
                    .context("Apple requires private_key_file")?,
            )?)?;
        } else {
            anyhow::ensure!(
                p.client_secret.as_ref().is_some_and(|s| !s.is_empty()),
                "missing client secret for {name}"
            );
        }
    }
    Ok(providers)
}
impl Provider {
    pub fn authorize(
        &self,
        name: &str,
        issuer: &str,
        state: &str,
        verifier: &str,
        nonce: &str,
    ) -> Result<Url> {
        let endpoint = match name {
            "github" => "https://github.com/login/oauth/authorize",
            "google" => "https://accounts.google.com/o/oauth2/v2/auth",
            "apple" => "https://appleid.apple.com/auth/authorize",
            _ => bail!("unsupported provider"),
        };
        let mut u = Url::parse(endpoint)?;
        let callback = format!("{issuer}/callback/{name}");
        u.query_pairs_mut().extend_pairs([
            ("client_id", self.client_id.as_str()),
            ("redirect_uri", &callback),
            ("response_type", "code"),
            ("state", state),
        ]);
        if name != "apple" {
            u.query_pairs_mut().extend_pairs([
                ("code_challenge", hash(verifier).as_str()),
                ("code_challenge_method", "S256"),
            ]);
        }
        match name {
            "google" => {
                u.query_pairs_mut().extend_pairs([
                    ("scope", "openid profile email"),
                    ("nonce", nonce),
                    ("prompt", "select_account"),
                ]);
            }
            "apple" => {
                u.query_pairs_mut().extend_pairs([
                    ("response_mode", "form_post"),
                    ("nonce", nonce),
                    ("scope", "email"),
                ]);
            }
            "github" => {
                u.query_pairs_mut().append_pair("scope", "user:email");
            }
            _ => {}
        }
        Ok(u)
    }
    fn secret(&self, name: &str) -> Result<String> {
        if name != "apple" {
            return self.client_secret.clone().context("missing secret");
        }
        let key = EncodingKey::from_ec_pem(&std::fs::read(
            self.private_key_file
                .as_ref()
                .context("missing Apple key")?,
        )?)?;
        let mut h = Header::new(Algorithm::ES256);
        h.kid = self.key_id.clone();
        Ok(jsonwebtoken::encode(
            &h,
            &json!({"iss":self.team_id,"sub":self.client_id,"aud":"https://appleid.apple.com","iat":now(),"exp":now()+300}),
            &key,
        )?)
    }
    pub async fn revoke_apple(&self, client: &reqwest::Client, token: &str) -> Result<()> {
        let response = client
            .post("https://appleid.apple.com/auth/revoke")
            .form(&[
                ("client_id", self.client_id.as_str()),
                ("client_secret", &self.secret("apple")?),
                ("token", token),
                ("token_type_hint", "refresh_token"),
            ])
            .send()
            .await?;
        anyhow::ensure!(
            response.status().is_success(),
            "Apple token revocation failed"
        );
        Ok(())
    }
    pub async fn identity(
        &self,
        client: &reqwest::Client,
        issuer: &str,
        flow: &Flow,
        code: &str,
    ) -> Result<Identity> {
        let name = flow.provider.as_str();
        let endpoint = match name {
            "github" => "https://github.com/login/oauth/access_token",
            "google" => "https://oauth2.googleapis.com/token",
            "apple" => "https://appleid.apple.com/auth/token",
            _ => bail!("unsupported provider"),
        };
        let mut fields = vec![
            ("grant_type", "authorization_code".to_owned()),
            ("client_id", self.client_id.clone()),
            ("client_secret", self.secret(name)?),
            ("redirect_uri", format!("{issuer}/callback/{name}")),
            ("code", code.into()),
        ];
        if name != "apple" {
            fields.push(("code_verifier", flow.verifier.clone()));
        }
        let token: Value = client
            .post(endpoint)
            .header("Accept", "application/json")
            .form(&fields)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        if name == "github" {
            let access = token["access_token"].as_str().context("no access token")?;
            let user: Value = client
                .get("https://api.github.com/user")
                .bearer_auth(access)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            let id = user["id"].as_u64().context("missing GitHub ID")?;
            let emails: Vec<Value> = client
                .get("https://api.github.com/user/emails")
                .bearer_auth(access)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            return Ok(Identity {
                apple_refresh_token: None,
                subject: id.to_string(),
                display: user["login"].as_str().unwrap_or("GitHub user").to_owned(),
                emails: emails
                    .iter()
                    .filter_map(|e| {
                        Some(Email {
                            email: e["email"].as_str()?.to_owned(),
                            verified: e["verified"].as_bool().unwrap_or(false),
                        })
                    })
                    .collect(),
            });
        }
        let jwks_uri = if name == "google" {
            "https://www.googleapis.com/oauth2/v3/certs"
        } else {
            "https://appleid.apple.com/auth/keys"
        };
        let id = token["id_token"].as_str().context("no ID token")?;
        let keys: Value = client
            .get(jwks_uri)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let mut identity = verify_identity_token(id, &keys, name, &self.client_id, &flow.nonce)?;
        if name == "apple" {
            identity.apple_refresh_token = Some(
                token["refresh_token"]
                    .as_str()
                    .context("missing Apple revocation token")?
                    .to_owned(),
            );
        }
        Ok(identity)
    }
}

/// Verify an upstream ID token against keys fetched from its fixed provider URL.
pub fn verify_identity_token(
    id: &str,
    keys: &Value,
    name: &str,
    client_id: &str,
    nonce: &str,
) -> Result<Identity> {
    let expected_issuer = match name {
        "google" => "https://accounts.google.com",
        "apple" => "https://appleid.apple.com",
        _ => bail!("unsupported OIDC provider"),
    };
    let h = decode_header(id)?;
    if h.alg != Algorithm::RS256 {
        bail!("unexpected ID token algorithm")
    }
    let kid = h.kid.context("missing kid")?;
    let jwk = keys["keys"]
        .as_array()
        .context("invalid provider keys")?
        .iter()
        .find(|k| k["kid"] == kid)
        .context("unknown provider key")?;
    let mut v = Validation::new(Algorithm::RS256);
    v.set_audience(&[client_id]);
    if name == "google" {
        v.set_issuer(&[expected_issuer, "accounts.google.com"])
    } else {
        v.set_issuer(&[expected_issuer])
    }
    let claims = decode::<Value>(
        id,
        &DecodingKey::from_jwk(&serde_json::from_value(jwk.clone())?)?,
        &v,
    )?
    .claims;
    if claims["nonce"].as_str() != Some(nonce)
        || claims["iat"].as_u64().is_none_or(|t| t > now() + 60)
    {
        bail!("invalid ID token nonce/time")
    }
    if (claims["aud"].as_array().is_some_and(|v| v.len() > 1) || claims.get("azp").is_some())
        && claims["azp"] != client_id
    {
        bail!("invalid authorized party")
    }
    let sub = claims["sub"]
        .as_str()
        .filter(|s| !s.is_empty())
        .context("missing subject")?;
    let emails = claims["email"]
        .as_str()
        .filter(|e| !e.is_empty())
        .map(|email| Email {
            email: email.to_owned(),
            // Apple's claim can be a string; Google uses a JSON boolean.
            verified: claims["email_verified"].as_bool() == Some(true)
                || (name == "apple" && claims["email_verified"].as_str() == Some("true")),
        })
        .into_iter()
        .collect();
    Ok(Identity {
        apple_refresh_token: None,
        subject: sub.to_owned(),
        display: claims["name"]
            .as_str()
            .unwrap_or(if name == "apple" {
                "Apple user"
            } else {
                "Google user"
            })
            .to_owned(),
        emails,
    })
}
