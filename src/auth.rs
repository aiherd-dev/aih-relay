//! OAuth admission shared by WebSocket and QUIC. No provider credentials here.
use aih_auth::crypto::{self, Claims};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{post, put},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
};

pub struct Auth {
    issuer: String,
    audience: String,
    keys: Mutex<Value>,
    sessions: Mutex<HashMap<String, Session>>,
    proofs: Mutex<HashMap<String, u64>>,
    revoked: Mutex<HashSet<String>>,
    bandwidth: Arc<crate::bandwidth::Runtime>,
    cache: Option<std::path::PathBuf>,
}
#[derive(serde::Serialize, serde::Deserialize)]
struct AuthCache {
    issuer: String,
    keys: Value,
    revoked: HashSet<String>,
}
struct Session {
    ticket: String,
    ticket_expires: u64,
    secret_hash: String,
    ohttp_id: String,
    proof: String,
    sub: String,
    bandwidth_account: String,
    jkt: String,
    used: bool,
    credential_id: Option<String>,
    issued_at: u64,
    lease: Arc<AtomicU64>,
}
#[derive(Debug)]
pub struct Error(StatusCode, &'static str);
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let mut r = (self.0, Json(json!({"error":self.1}))).into_response();
        r.headers_mut()
            .insert("cache-control", "no-store".parse().unwrap());
        if self.0 == StatusCode::UNAUTHORIZED {
            r.headers_mut().insert(
                "www-authenticate",
                "DPoP error=\"invalid_token\"".parse().unwrap(),
            );
        }
        r
    }
}
fn denied() -> Error {
    Error(StatusCode::UNAUTHORIZED, "login_required")
}
impl Auth {
    pub async fn new(
        issuer: &str,
        audience: &str,
        bandwidth: Arc<crate::bandwidth::Runtime>,
        cache: Option<std::path::PathBuf>,
    ) -> anyhow::Result<Arc<Self>> {
        let cache = cache.map(std::path::absolute).transpose()?;
        let u = url_origin(issuer)?;
        let a = url_origin(audience)?;
        let cached = cache
            .as_ref()
            .map(|path| aih_platform::read_private(path))
            .transpose();
        let (keys, revoked) = match cached {
            Ok(Some(bytes)) => {
                let saved: AuthCache = serde_json::from_slice(&bytes)?;
                anyhow::ensure!(
                    saved.issuer == u
                        && saved.keys["keys"]
                            .as_array()
                            .is_some_and(|keys| !keys.is_empty()),
                    "invalid cached issuer keys"
                );
                tracing::info!(
                    "using persisted signing keys and revocations; refresh is asynchronous"
                );
                (saved.keys, saved.revoked)
            }
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
            _ => (
                Self::fetch_keys(&u).await?,
                Self::fetch_revocations(&u).await?,
            ),
        };
        tracing::info!(issuer = %u, revoked_credentials = revoked.len(), "OAuth admission ready");
        let auth = Arc::new(Self {
            issuer: u,
            audience: a,
            keys: Mutex::new(keys),
            sessions: Mutex::new(HashMap::new()),
            proofs: Mutex::new(HashMap::new()),
            revoked: Mutex::new(revoked),
            bandwidth,
            cache,
        });
        auth.save_cache()?;
        let weak = Arc::downgrade(&auth);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                let Some(auth) = weak.upgrade() else { return };
                match Self::fetch_revocations(&auth.issuer).await {
                    Ok(revoked) => auth.apply_revocations(revoked),
                    Err(_) => tracing::warn!(
                        "credential revocation refresh failed; retaining cached revocations"
                    ),
                }
                match Self::fetch_keys(&auth.issuer).await {
                    Ok(keys) => *auth.keys.lock().unwrap() = keys,
                    Err(_) => {
                        tracing::warn!("auth signing-key refresh failed; retaining cached keys")
                    }
                }
                if let Err(error) = auth.save_cache() {
                    tracing::warn!(%error,"cannot persist issuer cache");
                }
            }
        });
        Ok(auth)
    }
    fn save_cache(&self) -> anyhow::Result<()> {
        if let Some(path) = &self.cache {
            let saved = AuthCache {
                issuer: self.issuer.clone(),
                keys: self.keys.lock().unwrap().clone(),
                revoked: self.revoked.lock().unwrap().clone(),
            };
            aih_platform::atomic_write(path, &serde_json::to_vec(&saved)?)?;
        }
        Ok(())
    }
    pub fn verify_bandwidth(&self, token: &str) -> anyhow::Result<crypto::BandwidthEntitlement> {
        crypto::verify_bandwidth_entitlement(token, &self.issuer, &self.keys.lock().unwrap())
    }
    async fn fetch_revocations(issuer: &str) -> anyhow::Result<HashSet<String>> {
        #[derive(Deserialize)]
        struct Revocations {
            revoked: HashSet<String>,
        }
        let response: Revocations = aih_auth::client::http()?
            .get(format!("{issuer}/v1/credential-revocations"))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(response.revoked)
    }
    fn apply_revocations(&self, revoked: HashSet<String>) {
        // Keep the same lock order as admission. Revocation is permanent.
        let mut known = self.revoked.lock().unwrap();
        known.extend(revoked);
        for s in self.sessions.lock().unwrap().values() {
            if s.credential_id
                .as_ref()
                .is_some_and(|id| known.contains(id))
            {
                tracing::info!(
                    issued_at = s.issued_at,
                    "closing revoked herd authorization"
                );
                s.lease.store(0, Ordering::Relaxed);
            }
        }
    }
    async fn fetch_keys(issuer: &str) -> anyhow::Result<Value> {
        let keys: Value = aih_auth::client::http()?
            .get(format!("{issuer}/jwks.json"))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        anyhow::ensure!(
            keys["keys"].as_array().is_some_and(|k| !k.is_empty()),
            "empty auth keys"
        );
        Ok(keys)
    }
    fn claims(&self, headers: &HeaderMap, method: &str, path: &str) -> Result<Claims, Error> {
        let access = headers
            .get("authorization")
            .and_then(|h| h.to_str().ok())
            .and_then(|h| h.strip_prefix("DPoP "))
            .ok_or_else(denied)?;
        if access.len() > 8192 {
            return Err(denied());
        }
        let claims = crypto::verify_access(access, &self.issuer, &self.keys.lock().unwrap())
            .map_err(|_| denied())?;
        let proof = headers
            .get("dpop")
            .and_then(|h| h.to_str().ok())
            .ok_or_else(denied)?;
        let (jkt, p) = crypto::verify_dpop(
            proof,
            method,
            &format!("{}{path}", self.audience),
            Some(access),
        )
        .map_err(|_| denied())?;
        if claims.cnf.jkt != jkt
            || claims
                .credential_id
                .as_ref()
                .is_some_and(|id| self.revoked.lock().unwrap().contains(id))
        {
            return Err(denied());
        }
        let mut spent = self.proofs.lock().unwrap();
        spent.retain(|_, exp| *exp > crypto::now());
        if spent.len() >= 10000
            || spent
                .insert(
                    crypto::hash(&format!("{jkt}:{}", p.jti)),
                    crypto::now() + 120,
                )
                .is_some()
        {
            return Err(denied());
        }
        Ok(claims)
    }
    pub fn account_for_lease(&self, lease: &Arc<AtomicU64>) -> Option<String> {
        self.sessions
            .lock()
            .unwrap()
            .values()
            .find(|session| Arc::ptr_eq(&session.lease, lease))
            .map(|session| session.sub.clone())
    }
    pub fn bandwidth_for_lease(&self, lease: &Arc<AtomicU64>) -> Option<String> {
        self.sessions
            .lock()
            .unwrap()
            .values()
            .find(|session| Arc::ptr_eq(&session.lease, lease))
            .map(|session| session.bandwidth_account.clone())
    }

    pub fn consume(
        &self,
        ticket: &str,
        secret: &str,
        id: Option<&str>,
        proof: Option<&str>,
    ) -> Result<Arc<AtomicU64>, StatusCode> {
        let revoked = self.revoked.lock().unwrap();
        let mut sessions = self.sessions.lock().unwrap();
        let digest = crypto::hash(ticket);
        let Some(session) = sessions.values_mut().find(|s| s.ticket == digest) else {
            return Err(StatusCode::UNAUTHORIZED);
        };
        if session
            .credential_id
            .as_ref()
            .is_some_and(|id| revoked.contains(id))
            || session.used
            || session.ticket_expires <= crypto::now()
            || session.lease.load(Ordering::Relaxed) <= crypto::now()
            || session.secret_hash != crate::gossip::sha256_hex(secret.as_bytes())
            || id != Some(&session.ohttp_id)
            || proof != Some(&session.proof)
            || crate::accept_ohttp_id_raw(&session.ohttp_id, &session.proof, secret).is_none()
        {
            return Err(StatusCode::UNAUTHORIZED);
        }
        session.used = true;
        tracing::info!(herd_hash = %session.secret_hash, account = %session.sub, credential_id = ?session.credential_id, admission = "oauth", "herd admitted");
        Ok(session.lease.clone())
    }
}
fn url_origin(value: &str) -> anyhow::Result<String> {
    let uri: axum::http::Uri = value.parse()?;
    anyhow::ensure!(
        uri.scheme_str() == Some("https")
            && uri.authority().is_some()
            && uri.path() == "/"
            && uri.query().is_none(),
        "auth and relay URLs must be HTTPS origins"
    );
    Ok(value.trim_end_matches('/').into())
}
fn deadline_json(c: &Claims) -> Option<u64> {
    (c.deadline() != u64::MAX).then_some(c.deadline())
}
pub fn routes(auth: Arc<Auth>) -> Router {
    Router::new()
        .route("/v1/tunnel-sessions", post(create))
        .route("/v1/tunnel-sessions/{id}/authorization", put(renew))
        .layer(axum::extract::DefaultBodyLimit::max(8192))
        .with_state(auth)
}
#[derive(Deserialize)]
struct Create {
    tunnel_secret_sha256: String,
    ohttp_id: String,
    ohttp_proof: String,
}
async fn create(
    State(auth): State<Arc<Auth>>,
    headers: HeaderMap,
    Json(f): Json<Create>,
) -> Result<impl IntoResponse, Error> {
    let c = auth.claims(&headers, "POST", "/v1/tunnel-sessions")?;
    if f.tunnel_secret_sha256.len() != 64
        || !f
            .tunnel_secret_sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
        || f.ohttp_id.len() != 32
        || !f.ohttp_id.bytes().all(|b| b.is_ascii_hexdigit())
        || f.ohttp_proof.len() > 1024
    {
        return Err(Error(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    let bandwidth = auth.bandwidth.clone();
    let issuer = c.iss.clone();
    let account = c.sub.clone();
    let policy = c.bandwidth.clone();
    let bandwidth_account =
        tokio::task::spawn_blocking(move || bandwidth.accept(&issuer, &account, policy.as_ref()))
            .await
            .map_err(|_| {
                Error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "bandwidth_policy_unavailable",
                )
            })?
            .map_err(|_| {
                Error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "bandwidth_policy_unavailable",
                )
            })?;
    let id = crypto::random();
    let ticket = crypto::random();
    let revoked = auth.revoked.lock().unwrap();
    if c.credential_id
        .as_ref()
        .is_some_and(|id| revoked.contains(id))
    {
        return Err(denied());
    }
    let mut sessions = auth.sessions.lock().unwrap();
    sessions.retain(|_, s| {
        s.lease.load(Ordering::Relaxed) > crypto::now()
            && (if s.used {
                Arc::strong_count(&s.lease) > 1
            } else {
                s.ticket_expires > crypto::now()
            })
    });
    if sessions.len() >= 4096 || sessions.values().filter(|s| s.sub == c.sub).count() >= 32 {
        return Err(Error(StatusCode::TOO_MANY_REQUESTS, "too_many_sessions"));
    }
    let deadline = deadline_json(&c);
    let issued_at = c.iat;
    let lease = c.deadline();
    tracing::info!(issued_at, renewal_required_at = ?deadline, "herd authorization issued");
    sessions.insert(
        id.clone(),
        Session {
            ticket: crypto::hash(&ticket),
            ticket_expires: crypto::now() + 30,
            secret_hash: f.tunnel_secret_sha256,
            ohttp_id: f.ohttp_id,
            proof: f.ohttp_proof,
            sub: c.sub,
            bandwidth_account,
            jkt: c.cnf.jkt,
            used: false,
            credential_id: c.credential_id,
            issued_at,
            lease: Arc::new(AtomicU64::new(lease)),
        },
    );
    Ok((
        [("cache-control", "no-store")],
        Json(
            json!({"session_id":id,"ticket":ticket,"ticket_expires_in":30,"authorization_expires_at":deadline,"issued_at":issued_at}),
        ),
    ))
}
async fn renew(
    State(auth): State<Arc<Auth>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, Error> {
    let c = auth.claims(
        &headers,
        "PUT",
        &format!("/v1/tunnel-sessions/{id}/authorization"),
    )?;
    let revoked = auth.revoked.lock().unwrap();
    if c.credential_id
        .as_ref()
        .is_some_and(|id| revoked.contains(id))
    {
        return Err(denied());
    }
    let mut sessions = auth.sessions.lock().unwrap();
    let s = sessions.get_mut(&id).ok_or_else(denied)?;
    if !s.used
        || s.sub != c.sub
        || s.jkt != c.cnf.jkt
        || s.lease.load(Ordering::Relaxed) <= crypto::now()
    {
        return Err(denied());
    }
    auth.bandwidth
        .accept(&c.iss, &c.sub, c.bandwidth.as_ref())
        .map_err(|_| {
            Error(
                StatusCode::SERVICE_UNAVAILABLE,
                "bandwidth_policy_unavailable",
            )
        })?;
    s.lease.store(c.deadline(), Ordering::Relaxed);
    s.credential_id = c.credential_id.clone();
    s.issued_at = c.iat;
    Ok(Json(
        json!({"authorization_expires_at":deadline_json(&c),"issued_at":c.iat}),
    ))
}
pub async fn expired(lease: Option<Arc<AtomicU64>>) {
    let Some(lease) = lease else {
        std::future::pending::<()>().await;
        return;
    };
    loop {
        let exp = lease.load(Ordering::Relaxed);
        if exp <= crypto::now() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_secs(
            exp.saturating_sub(crypto::now()).clamp(1, 30),
        ))
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    fn fixture() -> (
        tempfile::TempDir,
        Arc<Auth>,
        aih_auth::crypto::SigningKey,
        aih_auth::crypto::ProofKey,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let signer = aih_auth::crypto::SigningKey::load(&dir.path().join("sign.der")).unwrap();
        let key = aih_auth::crypto::ProofKey::load(&dir.path().join("proof.der")).unwrap();
        let auth = Arc::new(Auth {
            issuer: "https://auth.example".into(),
            audience: "https://relay.example".into(),
            keys: Mutex::new(json!({"keys":[signer.jwk]})),
            sessions: Mutex::new(HashMap::new()),
            proofs: Mutex::new(HashMap::new()),
            revoked: Mutex::new(HashSet::new()),
            bandwidth: crate::bandwidth::Runtime::memory(crate::fairness::Limiter::new(
                Default::default(),
            )),
            cache: None,
        });
        (dir, auth, signer, key)
    }
    fn token(signer: &aih_auth::crypto::SigningKey, key: &aih_auth::crypto::ProofKey) -> String {
        let p = key
            .proof("POST", "https://auth.example/oauth/token", None)
            .unwrap();
        let (jkt, _) =
            crypto::verify_dpop(&p, "POST", "https://auth.example/oauth/token", None).unwrap();
        signer
            .access("https://auth.example", "account", &jkt)
            .unwrap()
    }
    async fn create_ticket(
        auth: Arc<Auth>,
        signer: &aih_auth::crypto::SigningKey,
        key: &aih_auth::crypto::ProofKey,
        secret: &str,
        keys: &aih_ohttp::Keys,
    ) -> (Value, String) {
        let token = token(signer, key);
        let proof = aih_ohttp::hex(&aih_ohttp::attach_proof(keys, secret.as_bytes()));
        let req=Request::post("/v1/tunnel-sessions").header("authorization",format!("DPoP {token}")).header("dpop",key.proof("POST","https://relay.example/v1/tunnel-sessions",Some(&token)).unwrap()).header("content-type","application/json").body(Body::from(json!({"tunnel_secret_sha256":crate::gossip::sha256_hex(secret.as_bytes()),"ohttp_id":keys.id(),"ohttp_proof":proof}).to_string())).unwrap();
        let r = routes(auth).oneshot(req).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        (
            serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap(),
            proof,
        )
    }
    #[tokio::test]
    async fn ticket_is_bound_and_single_use_on_quic_too() {
        let (_dir, auth, signer, key) = fixture();
        let secret = "x".repeat(64);
        let keys = aih_ohttp::Keys::derive(&[9; 32]);
        let (v, proof) = create_ticket(auth.clone(), &signer, &key, &secret, &keys).await;
        let ticket = v["ticket"].as_str().unwrap();
        assert!(auth
            .consume(ticket, "wrong", Some(&keys.id()), Some(&proof))
            .is_err());
        let mut state = crate::tests::mesh_state("https://relay.example");
        state.auth = Some(auth.clone());
        let mut hello = crate::qtunnel::Hello {
            herd_type: None,
            api: crate::RELAY_API,
            secret: secret.clone(),
            ticket: None,
            ohttp_id: Some(keys.id()),
            proof: Some(proof.clone()),
        };
        let peer = "127.0.0.1:9999".parse().unwrap();
        assert_eq!(
            crate::qtunnel::admit(&state, peer, &hello).unwrap_err(),
            StatusCode::UNAUTHORIZED
        );
        hello.ticket = Some(ticket.into());
        let admitted = crate::qtunnel::admit(&state, peer, &hello).unwrap();
        assert!(admitted.lease.is_some());
        assert_eq!(
            auth.account_for_lease(admitted.lease.as_ref().unwrap())
                .as_deref(),
            Some("account")
        );
        assert!(auth
            .account_for_lease(&Arc::new(AtomicU64::new(u64::MAX)))
            .is_none());
        assert!(auth
            .consume(ticket, &secret, Some(&keys.id()), Some(&proof))
            .is_err());
        assert!(crate::qtunnel::admit(&state, peer, &hello).is_err());
    }
    #[tokio::test]
    async fn admission_requires_token_and_nonreplayed_proof() {
        let (_dir, auth, signer, key) = fixture();
        let r=routes(auth.clone()).oneshot(Request::post("/v1/tunnel-sessions").header("content-type","application/json").body(Body::from(json!({"tunnel_secret_sha256":"00".repeat(32),"ohttp_id":"00".repeat(16),"ohttp_proof":""}).to_string())).unwrap()).await.unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        let token = token(&signer, &key);
        let mut h = HeaderMap::new();
        h.insert("authorization", format!("DPoP {token}").parse().unwrap());
        h.insert(
            "dpop",
            key.proof(
                "POST",
                "https://relay.example/v1/tunnel-sessions",
                Some(&token),
            )
            .unwrap()
            .parse()
            .unwrap(),
        );
        assert!(auth.claims(&h, "POST", "/v1/tunnel-sessions").is_ok());
        assert!(auth.claims(&h, "POST", "/v1/tunnel-sessions").is_err());
    }
    #[tokio::test]
    async fn renewal_requires_same_account_key_and_live_session() {
        let (dir, auth, signer, key) = fixture();
        let keys = aih_ohttp::Keys::derive(&[3; 32]);
        let secret = "z".repeat(64);
        let (v, proof) = create_ticket(auth.clone(), &signer, &key, &secret, &keys).await;
        let lease = auth
            .consume(
                v["ticket"].as_str().unwrap(),
                &secret,
                Some(&keys.id()),
                Some(&proof),
            )
            .unwrap();
        let id = v["session_id"].as_str().unwrap();
        let path = format!("/v1/tunnel-sessions/{id}/authorization");
        let other = aih_auth::crypto::ProofKey::load(&dir.path().join("other.der")).unwrap();
        for (key, want) in [(&other, StatusCode::UNAUTHORIZED), (&key, StatusCode::OK)] {
            let t = token(&signer, key);
            let req = Request::put(&path)
                .header("authorization", format!("DPoP {t}"))
                .header(
                    "dpop",
                    key.proof("PUT", &format!("https://relay.example{path}"), Some(&t))
                        .unwrap(),
                )
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                routes(auth.clone()).oneshot(req).await.unwrap().status(),
                want
            );
        }
        lease.store(crypto::now(), Ordering::Relaxed);
        tokio::time::timeout(std::time::Duration::from_secs(1), expired(Some(lease)))
            .await
            .unwrap();
        let t = token(&signer, &key);
        let req = Request::put(&path)
            .header("authorization", format!("DPoP {t}"))
            .header(
                "dpop",
                key.proof("PUT", &format!("https://relay.example{path}"), Some(&t))
                    .unwrap(),
            )
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            routes(auth).oneshot(req).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }
    #[tokio::test]
    async fn permanent_admission_preserves_issuance_revokes_and_reclaims_disconnected_sessions() {
        let (_dir, auth, signer, key) = fixture();
        let short = token(&signer, &key);
        let c = crypto::verify_access(&short, &auth.issuer, &json!({"keys":[signer.jwk]})).unwrap();
        let issued = crypto::now() - 86400 * 365;
        let token = signer
            .device(
                &auth.issuer,
                "account",
                &c.cnf.jkt,
                "device-1",
                issued,
                None,
            )
            .unwrap();
        let keys = aih_ohttp::Keys::derive(&[42; 32]);
        let secret = "s".repeat(64);
        let proof = aih_ohttp::hex(&aih_ohttp::attach_proof(&keys, secret.as_bytes()));
        let mut last_lease = None;
        for _ in 0..40 {
            drop(last_lease.take());
            let request = Request::post("/v1/tunnel-sessions")
                .header("authorization",format!("DPoP {token}"))
                .header("dpop",key.proof("POST","https://relay.example/v1/tunnel-sessions",Some(&token)).unwrap())
                .header("content-type","application/json")
                .body(Body::from(json!({"tunnel_secret_sha256":crate::gossip::sha256_hex(secret.as_bytes()),"ohttp_id":keys.id(),"ohttp_proof":proof}).to_string())).unwrap();
            let r = routes(auth.clone()).oneshot(request).await.unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            let v: Value =
                serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
            assert!(v["authorization_expires_at"].is_null());
            assert_eq!(v["issued_at"], issued);
            let lease = auth
                .consume(
                    v["ticket"].as_str().unwrap(),
                    &secret,
                    Some(&keys.id()),
                    Some(&proof),
                )
                .unwrap();
            assert_eq!(lease.load(Ordering::Relaxed), u64::MAX);
            last_lease = Some(lease);
        }
        assert_eq!(auth.sessions.lock().unwrap().len(), 1);
        auth.apply_revocations(HashSet::from(["device-1".into()]));
        assert_eq!(last_lease.unwrap().load(Ordering::Relaxed), 0);
        let mut headers = HeaderMap::new();
        headers.insert("authorization", format!("DPoP {token}").parse().unwrap());
        headers.insert(
            "dpop",
            key.proof(
                "POST",
                "https://relay.example/v1/tunnel-sessions",
                Some(&token),
            )
            .unwrap()
            .parse()
            .unwrap(),
        );
        assert!(auth
            .claims(&headers, "POST", "/v1/tunnel-sessions")
            .is_err());
    }

    #[test]
    fn every_herd_requires_a_ticket_including_scratch() {
        let (_dir, auth, _, _) = fixture();
        let mut state = crate::tests::mesh_state("https://relay.example");
        state.auth = Some(auth.clone());
        for secret in ["old-herd".repeat(8), "new-herd".repeat(8)] {
            assert_eq!(
                auth.consume("", &secret, None, None).unwrap_err(),
                StatusCode::UNAUTHORIZED
            );
            for marker in [None, Some("scratch".into())] {
                let hello = crate::qtunnel::Hello {
                    herd_type: marker,
                    api: crate::RELAY_API,
                    secret: secret.clone(),
                    ticket: None,
                    ohttp_id: None,
                    proof: None,
                };
                assert_eq!(
                    crate::qtunnel::admit(&state, "127.0.0.1:9000".parse().unwrap(), &hello)
                        .unwrap_err(),
                    StatusCode::UNAUTHORIZED
                );
            }
        }
        assert_eq!(state.stats.snapshot().herds_retained, 0);
    }
    #[tokio::test(flavor = "multi_thread")]
    async fn websocket_requires_a_bound_single_use_ticket_for_every_herd() {
        use std::io::{Read, Write};
        let (_dir, auth, signer, key) = fixture();
        let old = "o".repeat(64);
        let keys = aih_ohttp::Keys::derive(&[7; 32]);
        let (ticket, proof) = create_ticket(auth.clone(), &signer, &key, &old, &keys).await;
        let ticket_headers = format!(
            "X-Aih-Tunnel-Ticket: {}\r\nX-Aih-Ohttp-Id: {}\r\nX-Aih-Ohttp-Proof: {}\r\n",
            ticket["ticket"].as_str().unwrap(),
            keys.id(),
            proof
        );
        let mut state = crate::tests::mesh_state("https://relay.example");
        let stats = state.stats.clone();
        state.auth = Some(auth);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, crate::app(state, None))
                .await
                .unwrap()
        });
        for (secret, extra, status) in [
            (old.clone(), String::new(), 401),
            ("n".repeat(64), String::new(), 401),
            (old.clone(), "X-Aih-Herd-Type: scratch\r\n".into(), 401),
            (old.clone(), ticket_headers.clone(), 101),
            (old, ticket_headers, 401),
        ] {
            let head = tokio::task::spawn_blocking(move || {
                let mut socket = std::net::TcpStream::connect(addr).unwrap();
                socket.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
                socket.write_all(format!("GET /tunnel HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nAuthorization: Bearer {secret}\r\n{extra}\r\n").as_bytes()).unwrap();
                let mut bytes=Vec::new(); let mut byte=[0;1];
                while !bytes.ends_with(b"\r\n\r\n") && socket.read(&mut byte).unwrap()==1 {bytes.push(byte[0]);}
                String::from_utf8(bytes).unwrap().to_lowercase()
            }).await.unwrap();
            assert!(head.starts_with(&format!("http/1.1 {status}")), "{head}");
            assert!(head.contains("x-aih-relay-api: 1\r\n"), "{head}");
        }
        assert_eq!(stats.snapshot().herds_retained, 1);
        assert_eq!(stats.snapshot().herds_by_type.real, 1);
        task.abort();
    }

    #[tokio::test]
    async fn signed_bandwidth_update_is_operator_only_offline_and_never_rolls_back() {
        let (_dir, auth, signer, _key) = fixture();
        let mut state = crate::tests::mesh_state("https://relay.example");
        state.auth = Some(auth.clone());
        state.bandwidth = auth.bandwidth.clone();
        state.stats_token = Arc::new(Some(crate::stats_token("operator")));
        let policy = crypto::BandwidthPolicy {
            version: 2,
            mode: crypto::BandwidthMode::Limited,
            bytes_per_second: 1000,
            burst_bytes: 100,
        };
        let signed = signer
            .bandwidth_entitlement("https://auth.example", "account", &policy)
            .unwrap();
        let app = crate::app(state.clone(), None);
        let update = |token: &str, authorized: bool| {
            let mut request = axum::http::Request::put("/v1/bandwidth/policy")
                .header("content-type", "application/json");
            if authorized {
                request = request.header(
                    "authorization",
                    format!("Bearer {}", crate::stats_token("operator")),
                );
            }
            request
                .body(axum::body::Body::from(json!({"token": token}).to_string()))
                .unwrap()
        };
        assert_eq!(
            app.clone()
                .oneshot(update(&signed, false))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            app.clone()
                .oneshot(update("forged", true))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            app.clone()
                .oneshot(update(&signed, true))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let old = signer
            .bandwidth_entitlement(
                "https://auth.example",
                "account",
                &crypto::BandwidthPolicy::default(),
            )
            .unwrap();
        assert_eq!(
            app.clone()
                .oneshot(update(&old, true))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            state.bandwidth.snapshot()["accounts"][0]["policy"]["version"],
            2
        );
        assert!(
            crypto::verify_access(&signed, "https://auth.example", &auth.keys.lock().unwrap())
                .is_err()
        );
    }

    #[tokio::test]
    async fn restart_uses_persisted_issuer_cache_when_auth_is_unavailable() {
        let (dir, auth, signer, _key) = fixture();
        let issuer = "https://127.0.0.1:1";
        let cache = dir
            .path()
            .canonicalize()
            .unwrap()
            .join("private/issuer-cache.json");
        let saved = AuthCache {
            issuer: issuer.into(),
            keys: json!({"keys":[signer.jwk]}),
            revoked: HashSet::from(["revoked-enrollment".into()]),
        };
        aih_platform::atomic_write(&cache, &serde_json::to_vec(&saved).unwrap()).unwrap();
        let restarted = Auth::new(
            issuer,
            "https://relay.example",
            auth.bandwidth.clone(),
            Some(cache.clone()),
        )
        .await
        .unwrap();
        let token = signer
            .bandwidth_entitlement(issuer, "account", &crypto::BandwidthPolicy::default())
            .unwrap();
        assert!(restarted.verify_bandwidth(&token).is_ok());
        assert!(restarted
            .revoked
            .lock()
            .unwrap()
            .contains("revoked-enrollment"));
        let wrong = Auth::new(
            "https://127.0.0.1:2",
            "https://relay.example",
            auth.bandwidth.clone(),
            Some(cache),
        )
        .await;
        assert!(wrong.is_err());
    }
}
