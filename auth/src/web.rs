use crate::{
    crypto::{self, hash, now, random, SigningKey, ACCESS_TTL},
    provider::Providers,
    store::{GrantError, Store},
};
use axum::{
    extract::{DefaultBodyLimit, MatchedPath, Path, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Form, Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

pub struct App {
    pub issuer: String,
    pub renewal_after_days: Option<u64>,
    pub store: Store,
    pub signer: SigningKey,
    pub providers: Providers,
    pub http: reqwest::Client,
    rates: Mutex<RateLimits>,
}

#[derive(Default)]
struct RateLimits(HashMap<String, (u64, u32)>, Option<u64>);
impl RateLimits {
    fn allow(&mut self, ip: &str, bucket: &str, minute: u64) -> bool {
        // All buckets use the same fixed window. Clear once on rollover,
        // rather than scanning every source while holding the request mutex.
        if self.1 != Some(minute) {
            self.0.clear();
            self.1 = Some(minute);
        }
        let global_key = format!("{bucket}:global");
        // Do not retain new sources after capacity is exhausted. Otherwise
        // rejected traffic from rotating IPs can grow this map without limit.
        if self.0.get(&global_key).is_some_and(|(_, n)| *n >= 1200) {
            return false;
        }
        let row = self
            .0
            .entry(format!("{bucket}:ip:{ip}"))
            .or_insert((minute, 0));
        if row.1 >= 120 {
            return false;
        }
        row.1 += 1;
        // Refused traffic from one IP must not consume other clients' budget.
        let global = self.0.entry(global_key).or_insert((minute, 0));
        global.1 += 1;
        true
    }
}

fn rate_bucket(path: &str) -> &'static str {
    match path {
        "/healthz"
        | "/jwks.json"
        | "/v1/credential-revocations"
        | "/.well-known/oauth-authorization-server" => "metadata",
        _ => "auth",
    }
}

#[cfg(test)]
mod rate_tests {
    use super::*;

    #[test]
    fn blocked_ip_cannot_exhaust_other_clients_budget() {
        let mut rates = RateLimits::default();
        for n in 0..10_000 {
            assert_eq!(rates.allow("attacker", "auth", 42), n < 120);
        }
        assert!(rates.allow("fresh-client", "auth", 42));
        assert!(rates.allow("attacker", "auth", 43), "window resets");
    }

    #[test]
    fn global_capacity_is_bounded_and_metadata_is_independent() {
        let mut rates = RateLimits::default();
        for ip in 0..10 {
            for _ in 0..120 {
                assert!(rates.allow(&ip.to_string(), rate_bucket("/oauth/token"), 42));
            }
        }
        assert!(!rates.allow("fresh-client", "auth", 42));
        for path in [
            "/healthz",
            "/jwks.json",
            "/v1/credential-revocations",
            "/.well-known/oauth-authorization-server",
        ] {
            assert!(rates.allow("fresh-client", rate_bucket(path), 42), "{path}");
        }
        assert!(rates.allow("fresh-client", "auth", 43));
    }

    #[test]
    fn rejected_new_sources_do_not_grow_rate_state() {
        let mut rates = RateLimits::default();
        for ip in 0..1200 {
            assert!(rates.allow(&format!("2001:db8::{ip:x}"), "auth", 42));
        }
        let admitted_rows = rates.0.len();
        for ip in 1200..3600 {
            assert!(!rates.allow(&format!("2001:db8::{ip:x}"), "auth", 42));
        }
        assert_eq!(rates.0.len(), admitted_rows);
        assert!(rates.allow("fresh-client", "metadata", 42));
        assert!(rates.allow("fresh-client", "auth", 43));
        assert_eq!(rates.0.len(), 2, "expired sources are discarded");
    }
}
impl App {
    pub fn new(
        issuer: String,
        store: Store,
        signer: SigningKey,
        providers: Providers,
    ) -> anyhow::Result<Arc<Self>> {
        Self::with_renewal(issuer, store, signer, providers, None)
    }
    pub fn with_renewal(
        issuer: String,
        store: Store,
        signer: SigningKey,
        providers: Providers,
        renewal_after_days: Option<u64>,
    ) -> anyhow::Result<Arc<Self>> {
        anyhow::ensure!(
            renewal_after_days.is_none_or(|d| d > 0 && d <= 36500),
            "renewal days must be 1..36500"
        );
        let u = url::Url::parse(&issuer)?;
        anyhow::ensure!(
            u.scheme() == "https"
                && u.path() == "/"
                && u.query().is_none()
                && u.fragment().is_none()
                && u.username().is_empty()
                && u.password().is_none(),
            "issuer must be an HTTPS origin"
        );
        Ok(Arc::new(Self {
            issuer: issuer.trim_end_matches('/').into(),
            store,
            renewal_after_days,
            signer,
            providers,
            http: reqwest::Client::builder()
                .use_preconfigured_tls((*aih_swarm::tls::config()).clone())
                .redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_secs(15))
                .user_agent("aih-auth/0.1")
                .build()?,
            rates: Mutex::new(RateLimits::default()),
        }))
    }
}
pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/", get(activate))
        .route("/activate", get(activate))
        .route(
            "/privacy",
            get(|| async { page(include_str!("../static/privacy.html")) }),
        )
        .route(
            "/terms",
            get(|| async { page(include_str!("../static/terms.html")) }),
        )
        .route(
            "/icon.png",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "image/png")],
                    include_bytes!("../static/icon.png").as_slice(),
                )
            }),
        )
        .route("/healthz", get(health))
        .route("/jwks.json", get(jwks))
        .route("/v1/account", get(account).delete(delete_account))
        .route(
            "/v1/herd-entry",
            get(get_herd_entry)
                .put(put_herd_entry)
                .delete(delete_herd_entry),
        )
        .route("/v1/herds", get(list_herds))
        .route("/oauth/authorize", get(crate::native::authorize))
        .route("/account", get(crate::native::management))
        .route("/account/login", get(crate::native::management_login))
        .route("/account/revoke", post(crate::native::management_revoke))
        .route("/account/logout", post(crate::native::management_logout))
        .route(
            "/account/delete",
            get(crate::native::delete_confirm).post(crate::native::delete_apply),
        )
        .route(
            "/account/link",
            get(crate::native::link_confirm).post(crate::native::link_apply),
        )
        .route(
            "/v1/credential-revocations",
            get(|State(app): State<Arc<App>>| async move {
                Ok::<_, Error>((
                    [("cache-control", "no-store")],
                    Json(json!({"revoked":app.store.revoked()?})),
                ))
            }),
        )
        .route("/.well-known/oauth-authorization-server", get(metadata))
        .route("/oauth/device_authorization", post(device))
        .route("/oauth/token", post(token))
        .route("/oauth/revoke", post(revoke))
        .route("/login/{provider}", post(login))
        .route(
            "/callback/{provider}",
            get(callback_get).post(callback_post),
        )
        .route("/consent", get(consent).post(decide))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(middleware::from_fn_with_state(app.clone(), guard))
        .with_state(app)
}

#[derive(Debug)]
pub struct Error(pub StatusCode, pub &'static str);
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let mut response = (self.0, Json(json!({"error":self.1}))).into_response();
        response.extensions_mut().insert(AuthFailure(self.1));
        response
    }
}
impl From<anyhow::Error> for Error {
    fn from(_: anyhow::Error) -> Self {
        tracing::warn!("authentication operation failed");
        Self(StatusCode::INTERNAL_SERVER_ERROR, "server_error")
    }
}
type Result<T> = std::result::Result<T, Error>;
#[derive(Clone)]
struct AuthFailure(&'static str);

/// Correlate stages without recording connection codes or browser credentials.
pub(crate) fn attempt(code: &str) -> String {
    hash(&crate::store::normalize(code))[..16].to_owned()
}
pub(crate) fn bad(error: &'static str) -> Error {
    Error(StatusCode::BAD_REQUEST, error)
}
fn restart_login(reason: &'static str) -> Response {
    tracing::warn!(
        stage = "browser_session",
        outcome = "restart_required",
        reason,
        "sign-in result"
    );
    (StatusCode::BAD_REQUEST, page("<h1>Start a new sign-in</h1><p>This sign-in request expired, was already used, or was opened in a different browser.</p><p>Run <code>aih login</code> again on your herd, then open the new link in this browser. Connection codes expire after ten minutes. If you needed to create an Apple account, you can now use that account with a new connection code.</p><p>The standalone client can also start a new request with <code>aih-auth login</code>.</p><a href='/activate'>Enter a new connection code</a>")).into_response()
}
pub(crate) fn cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .find_map(|p| p.trim().strip_prefix("__Host-aih-login="))
        .filter(|v| {
            v.len() == 43
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}
pub(crate) fn csrf(app: &App, headers: &HeaderMap, value: &str) -> Result<String> {
    let browser = cookie(headers).ok_or(bad("invalid_session"))?;
    if value != hash(browser)
        || headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(&app.issuer)
    {
        return Err(bad("invalid_csrf"));
    }
    Ok(browser.into())
}
fn dpop(app: &App, headers: &HeaderMap, path: &str) -> Result<String> {
    let raw = headers
        .get("dpop")
        .and_then(|v| v.to_str().ok())
        .ok_or(bad("invalid_dpop_proof"))?;
    let (jkt, proof) = crypto::verify_dpop(raw, "POST", &format!("{}{path}", app.issuer), None)
        .map_err(|_| bad("invalid_dpop_proof"))?;
    if !app.store.proof(&jkt, &proof.jti)? {
        return Err(bad("invalid_dpop_proof"));
    }
    Ok(jkt)
}
#[derive(Clone)]
struct NativeRedirect;
async fn guard(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    // MatchedPath excludes OAuth codes, state, PKCE values and other URL query data.
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_owned())
        .unwrap_or_else(|| "unmatched".into());
    let audited = matches!(
        route.as_str(),
        "/oauth/authorize"
            | "/oauth/device_authorization"
            | "/oauth/token"
            | "/activate"
            | "/login/{provider}"
            | "/callback/{provider}"
            | "/consent"
            | "/account/login"
    );
    let request_id = random();
    let method = req.method().clone();
    let started = std::time::Instant::now();
    if audited {
        tracing::info!(%request_id, %method, %route, "sign-in request started");
    }
    let minute = now() / 60;
    let limited = {
        let mut rates = app.rates.lock().unwrap();
        // Origin binds loopback; Cloudflare overwrites this header on public requests.
        let ip = req
            .headers()
            .get("cf-connecting-ip")
            .and_then(|h| h.to_str().ok())
            .unwrap_or("local");
        !rates.allow(ip, rate_bucket(&route), minute)
    };
    let mut res = if limited {
        Error(StatusCode::TOO_MANY_REQUESTS, "rate_limited").into_response()
    } else {
        next.run(req).await
    };
    if audited {
        let error = res
            .extensions()
            .get::<AuthFailure>()
            .map(|e| e.0)
            .unwrap_or("");
        tracing::info!(%request_id, %method, %route, status = res.status().as_u16(), elapsed_ms = started.elapsed().as_millis() as u64, error, "sign-in request completed");
    }
    // Preserve Origin on browser form POSTs for CSRF checks. Only the origin,
    // never paths or query strings containing login codes, may be a referrer.
    // Chrome applies form-action to redirects too, so allow the fixed provider
    // origins used by our POST /login handlers.
    for (k,v) in [
        ("cache-control","no-store"),("pragma","no-cache"),("referrer-policy","strict-origin"),
        ("x-content-type-options","nosniff"),("x-frame-options","DENY"),
        ("strict-transport-security","max-age=31536000"),
        ("content-security-policy","default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; form-action 'self' https://github.com https://accounts.google.com https://appleid.apple.com; frame-ancestors 'none'; base-uri 'none'")
    ] {res.headers_mut().insert(k,HeaderValue::from_static(v));}
    if res.extensions().get::<NativeRedirect>().is_some() {
        res.headers_mut().insert("content-security-policy", HeaderValue::from_static("default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; form-action 'self' https://aiherd.dev; frame-ancestors 'none'; base-uri 'none'"));
    }
    res
}
async fn health(State(app): State<Arc<App>>) -> Json<Value> {
    let mut configured = app.providers.keys().cloned().collect::<Vec<_>>();
    configured.sort();
    Json(json!({"status":"ok","providers":configured}))
}
async fn jwks(State(app): State<Arc<App>>) -> Json<Value> {
    Json(json!({"keys":[app.signer.jwk]}))
}
async fn account(State(app): State<Arc<App>>, headers: HeaderMap) -> Result<Json<Value>> {
    let invalid = || Error(StatusCode::UNAUTHORIZED, "invalid_token");
    let credential = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("DPoP "))
        .filter(|v| v.len() <= 8192)
        .ok_or_else(invalid)?;
    let claims = crypto::verify_access(credential, &app.issuer, &json!({"keys":[app.signer.jwk]}))
        .or_else(|_| {
            crypto::verify_mobile(credential, &app.issuer, &json!({"keys":[app.signer.jwk]}))
        })
        .map_err(|_| invalid())?;
    let id = claims.credential_id.as_deref().ok_or_else(invalid)?;
    let proof = headers
        .get("dpop")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| bad("invalid_dpop_proof"))?;
    let (jkt, proof) = crypto::verify_dpop(
        proof,
        "GET",
        &format!("{}/v1/account", app.issuer),
        Some(credential),
    )
    .map_err(|_| bad("invalid_dpop_proof"))?;
    if jkt != claims.cnf.jkt {
        return Err(bad("invalid_dpop_proof"));
    }
    if !app.store.active_enrollment(id, &claims.sub, &jkt)? {
        return Err(invalid());
    }
    if !app.store.proof(&jkt, &proof.jti)? {
        return Err(bad("invalid_dpop_proof"));
    }
    let who = app.store.account(&claims.sub)?;
    Ok(Json(
        json!({"id":who.id,"provider":who.provider,"display":who.display,"emails":who.emails}),
    ))
}
fn bound(
    app: &App,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    mobile: bool,
) -> Result<crypto::Claims> {
    let invalid = || Error(StatusCode::UNAUTHORIZED, "invalid_token");
    let credential = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("DPoP "))
        .filter(|v| v.len() <= 8192)
        .ok_or_else(invalid)?;
    let jwks = json!({"keys":[app.signer.jwk]});
    let claims = if mobile {
        crypto::verify_mobile(credential, &app.issuer, &jwks)
    } else {
        crypto::verify_access(credential, &app.issuer, &jwks)
    }
    .map_err(|_| invalid())?;
    let id = claims.credential_id.as_deref().ok_or_else(invalid)?;
    let proof = headers
        .get("dpop")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| bad("invalid_dpop_proof"))?;
    let (jkt, proof) = crypto::verify_dpop(
        proof,
        method,
        &format!("{}{path}", app.issuer),
        Some(credential),
    )
    .map_err(|_| bad("invalid_dpop_proof"))?;
    if jkt != claims.cnf.jkt {
        return Err(bad("invalid_dpop_proof"));
    }
    if !app.store.active_enrollment(id, &claims.sub, &jkt)? {
        return Err(invalid());
    }
    if !app.store.proof(&jkt, &proof.jti)? {
        return Err(bad("invalid_dpop_proof"));
    }
    Ok(claims)
}
pub(crate) async fn erase_account(app: &App, account: &str) -> Result<()> {
    for token in app.store.apple_tokens(account)? {
        let token = token.ok_or(Error(StatusCode::CONFLICT, "reauthenticate_apple"))?;
        let provider = app.providers.get("apple").ok_or(Error(
            StatusCode::SERVICE_UNAVAILABLE,
            "provider_unavailable",
        ))?;
        provider
            .revoke_apple(&app.http, &app.signer.open_private(&token)?)
            .await?;
    }
    app.store.delete_account(account)?;
    Ok(())
}
async fn delete_account(State(app): State<Arc<App>>, headers: HeaderMap) -> Result<StatusCode> {
    let claims = bound(&app, &headers, "DELETE", "/v1/account", true)
        .or_else(|_| bound(&app, &headers, "DELETE", "/v1/account", false))?;
    erase_account(&app, &claims.sub).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn get_herd_entry(State(app): State<Arc<App>>, headers: HeaderMap) -> Result<Response> {
    let claims = bound(&app, &headers, "GET", "/v1/herd-entry", false)?;
    match app.store.entry(claims.credential_id.as_deref().unwrap())? {
        Some(blob) => Ok(([("content-type", "application/octet-stream")], blob).into_response()),
        None => Ok(StatusCode::NOT_FOUND.into_response()),
    }
}
async fn put_herd_entry(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<StatusCode> {
    let claims = bound(&app, &headers, "PUT", "/v1/herd-entry", false)?;
    if body.len() > 1024 {
        return Err(Error(StatusCode::PAYLOAD_TOO_LARGE, "entry_too_large"));
    }
    app.store
        .put_entry(claims.credential_id.as_deref().unwrap(), &claims.sub, &body)?;
    Ok(StatusCode::NO_CONTENT)
}
async fn delete_herd_entry(State(app): State<Arc<App>>, headers: HeaderMap) -> Result<StatusCode> {
    let claims = bound(&app, &headers, "DELETE", "/v1/herd-entry", false)?;
    app.store
        .delete_entry(claims.credential_id.as_deref().unwrap())?;
    Ok(StatusCode::NO_CONTENT)
}
async fn list_herds(State(app): State<Arc<App>>, headers: HeaderMap) -> Result<Json<Value>> {
    let claims = bound(&app, &headers, "GET", "/v1/herds", true)?;
    let herds: Vec<String> = app
        .store
        .entries(&claims.sub)?
        .iter()
        .map(|b| b.iter().map(|x| format!("{x:02x}")).collect())
        .collect();
    Ok(Json(json!({ "herds": herds })))
}
async fn metadata(State(app): State<Arc<App>>) -> Json<Value> {
    let i = &app.issuer;
    Json(
        json!({"issuer":i,"jwks_uri":format!("{i}/jwks.json"),"device_authorization_endpoint":format!("{i}/oauth/device_authorization"),"token_endpoint":format!("{i}/oauth/token"),"revocation_endpoint":format!("{i}/oauth/revoke"),"authorization_endpoint":format!("{i}/oauth/authorize"),"code_challenge_methods_supported":["S256"],"grant_types_supported":["urn:ietf:params:oauth:grant-type:device_code","refresh_token","authorization_code"],"response_types_supported":["code"],"token_endpoint_auth_methods_supported":["none"],"revocation_endpoint_auth_methods_supported":["none"],"scopes_supported":["relay:connect","herd:connect"],"dpop_signing_alg_values_supported":["ES256"]}),
    )
}
#[derive(Deserialize)]
struct DeviceRequest {
    client_id: String,
    scope: String,
}
async fn device(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(f): Form<DeviceRequest>,
) -> Result<Json<Value>> {
    if f.client_id != "aih-herd" {
        return Err(bad("invalid_client"));
    }
    if f.scope != "relay:connect" {
        return Err(bad("invalid_scope"));
    }
    if app.providers.is_empty() {
        return Err(Error(
            StatusCode::SERVICE_UNAVAILABLE,
            "providers_not_configured",
        ));
    }
    let jkt = dpop(&app, &headers, "/oauth/device_authorization")?;
    app.store.cleanup()?;
    let (secret, code) = app.store.device(&jkt)?;
    tracing::info!(attempt = %attempt(&code), client = "aih-herd", stage = "authorization", outcome = "started", "sign-in attempt");
    Ok(Json(
        json!({"device_code":secret,"user_code":code,"verification_uri":format!("{}/activate",app.issuer),"verification_uri_complete":format!("{}/activate?user_code={code}",app.issuer),"expires_in":600,"interval":5}),
    ))
}
#[derive(Deserialize)]
struct TokenRequest {
    grant_type: String,
    client_id: String,
    device_code: Option<String>,
    refresh_token: Option<String>,
    #[serde(flatten)]
    native: crate::native::Exchange,
}
async fn token(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(f): Form<TokenRequest>,
) -> Result<Json<Value>> {
    if f.client_id != "aih-herd" && crate::native::redirect(&f.client_id).is_none() {
        return Err(bad("invalid_client"));
    }
    let jkt = dpop(&app, &headers, "/oauth/token")?;
    let (account, refresh) = match f.grant_type.as_str() {
        "urn:ietf:params:oauth:grant-type:device_code" if f.client_id == "aih-herd" => app
            .store
            .poll_with_renewal(
                f.device_code.as_deref().ok_or(bad("invalid_request"))?,
                &jkt,
                app.renewal_after_days,
            )?
            .map_err(|e| {
                bad(match e {
                    GrantError::Pending => "authorization_pending",
                    GrantError::SlowDown => "slow_down",
                    GrantError::Expired => "expired_token",
                    GrantError::Denied => "access_denied",
                    GrantError::Invalid => "invalid_grant",
                })
            })?,
        "authorization_code" => crate::native::exchange(
            &app,
            &f.client_id,
            &jkt,
            f.native.code.as_deref().ok_or(bad("invalid_request"))?,
            f.native
                .code_verifier
                .as_deref()
                .ok_or(bad("invalid_request"))?,
            f.native
                .redirect_uri
                .as_deref()
                .ok_or(bad("invalid_request"))?,
        )?,
        "refresh_token" => {
            let refresh = f.refresh_token.as_deref().ok_or(bad("invalid_request"))?;
            if crate::native::enrollment_client(&app, refresh)?.as_deref() != Some(&f.client_id) {
                return Err(bad("invalid_grant"));
            }
            app.store
                .rotate(refresh, &jkt)?
                .ok_or(bad("invalid_grant"))?
        }
        _ => return Err(bad("unsupported_grant_type")),
    };
    let (id, issued_at, renewal) = app.store.enrollment(&refresh)?;
    let bandwidth = app.store.bandwidth_policy(&account)?;
    let device = app.signer.device_for_client_with_bandwidth(
        &app.issuer,
        &account,
        &jkt,
        &id,
        issued_at,
        renewal,
        &f.client_id,
        Some(&bandwidth),
    )?;
    let who = app.store.account(&account)?;
    let mobile = f.client_id != "aih-herd";
    let access = if mobile {
        device.clone()
    } else {
        app.signer
            .access_with_bandwidth(&app.issuer, &account, &jkt, Some(&bandwidth))?
    };
    let mut response = json!({"account":{"id":who.id,"provider":who.provider,"display":who.display,"emails":who.emails},"device_credential":device,"issued_at":issued_at,"renewal_required_at":renewal,"access_token":access,"token_type":"DPoP","expires_in":ACCESS_TTL,"refresh_token":refresh,"scope":if mobile {"herd:connect"}else{"relay:connect"}});
    if mobile {
        response.as_object_mut().unwrap().remove("expires_in");
    }
    tracing::info!(client = %f.client_id, grant = %f.grant_type, stage = "token", outcome = "success", "sign-in result");
    Ok(Json(response))
}

#[derive(Deserialize)]
struct RevokeRequest {
    token: String,
    client_id: String,
}
async fn revoke(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(f): Form<RevokeRequest>,
) -> Result<StatusCode> {
    if f.client_id != "aih-herd" && crate::native::redirect(&f.client_id).is_none() {
        return Err(bad("invalid_client"));
    }
    let jkt = dpop(&app, &headers, "/oauth/revoke")?;
    if crate::native::enrollment_client(&app, &f.token)?.is_some_and(|client| client != f.client_id)
    {
        return Err(bad("invalid_client"));
    }
    app.store.revoke(&f.token, &jkt)?;
    Ok(StatusCode::OK)
}

#[derive(Default, Deserialize)]
struct Activation {
    #[serde(default)]
    user_code: String,
}
async fn activate(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(f): Query<Activation>,
) -> Result<Response> {
    let browser = cookie(&headers).map(str::to_owned).unwrap_or_else(random);
    let content = if f.user_code.is_empty() {
        format!("<h1>Connect your herd</h1><p>AIHerd lets you monitor and control your coding agents across devices. This service signs you in and authorizes your herd to connect to AIHerd relays.</p><p>Enter the code shown by AIHerd on the machine you want to connect.</p><form action='/activate' method='get'><label for='code'>Connection code</label><input id='code' name='user_code' placeholder='ABCDE-12345' maxlength='20' required autocomplete='off'><button>Continue</button></form>{}",if app.providers.is_empty(){"<p class='notice'>Sign-in is being configured. Please check back soon.</p>"}else{""})
    } else if !app.store.code_valid(&f.user_code)? {
        tracing::info!(attempt = %attempt(&f.user_code), stage = "activation", outcome = "expired_or_unknown", "sign-in result");
        "<h1>Code expired or not found</h1><p>Start sign-in again from your herd to get a new code.</p><a href='/activate'>Enter another code</a>".into()
    } else {
        let mut text=format!("<h1>Sign in to AIHerd</h1><p>Continue the sign-in request showing code <strong>{}</strong>.</p><p>Only continue if you started this request yourself.</p>",escape(&f.user_code));
        for (name, label) in [
            ("github", "GitHub"),
            ("google", "Google"),
            ("apple", "Apple"),
        ] {
            if app.providers.contains_key(name) {
                text.push_str(&format!("<form method='post' action='/login/{name}'><input type='hidden' name='user_code' value='{}'><input type='hidden' name='csrf' value='{}'><button>Continue with {label}</button></form>",escape(&f.user_code),hash(&browser)));
            } else {
                text.push_str(&format!(
                    "<button disabled>Continue with {label} · unavailable</button>"
                ));
            }
        }
        text.push_str("<p class='fine'>Connection codes expire ten minutes after you start sign-in. If you need more time to create a provider account, finish that step and then start sign-in again for a new code.</p><p class='fine'>A herd sign-in enables relay access. A phone sign-in lets you connect to herds belonging to your account.</p>");
        text
    };
    let mut response = page(&content).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        format!("__Host-aih-login={browser}; Path=/; Secure; HttpOnly; SameSite=None; Max-Age=900")
            .parse()
            .unwrap(),
    );
    Ok(response)
}
#[derive(Deserialize)]
struct Login {
    user_code: String,
    csrf: String,
}
async fn login(
    State(app): State<Arc<App>>,
    Path(provider): Path<String>,
    headers: HeaderMap,
    Form(f): Form<Login>,
) -> Result<Response> {
    if cookie(&headers).is_none() {
        return Ok(restart_login("missing_cookie"));
    }
    let browser = csrf(&app, &headers, &f.csrf)?;
    let config = app
        .providers
        .get(&provider)
        .ok_or(bad("provider_unavailable"))?;
    let linking = f.user_code == "link";
    let code = if linking {
        format!(
            "link:{}",
            crate::native::browser_account(&app, &browser)?.ok_or(bad("invalid_session"))?
        )
    } else {
        f.user_code.clone()
    };
    if !linking && !app.store.code_valid(&f.user_code)? {
        return Ok(restart_login("expired_connection_code"));
    }
    let (state, verifier, nonce) = app.store.flow(&provider, &code, &browser)?;
    tracing::info!(attempt = %attempt(&code), %provider, stage = "provider", outcome = "started", "sign-in attempt");
    let u = config.authorize(&provider, &app.issuer, &state, &verifier, &nonce)?;
    Ok(Redirect::to(u.as_str()).into_response())
}
#[derive(Deserialize)]
struct Callback {
    state: String,
    code: Option<String>,
    error: Option<String>,
}
async fn callback_get(
    State(app): State<Arc<App>>,
    Path(p): Path<String>,
    h: HeaderMap,
    Query(f): Query<Callback>,
) -> Result<Response> {
    callback(app, p, h, f).await
}
async fn callback_post(
    State(app): State<Arc<App>>,
    Path(p): Path<String>,
    h: HeaderMap,
    Form(f): Form<Callback>,
) -> Result<Response> {
    callback(app, p, h, f).await
}
async fn callback(
    app: Arc<App>,
    provider: String,
    headers: HeaderMap,
    f: Callback,
) -> Result<Response> {
    let Some(browser) = cookie(&headers) else {
        return Ok(restart_login("missing_cookie"));
    };
    let Some(flow) = app.store.take_flow(&f.state, &provider, browser)? else {
        return Ok(restart_login("expired_provider_flow"));
    };
    if f.error.is_some() {
        tracing::info!(attempt = %attempt(&flow.code), %provider, stage = "provider", outcome = "cancelled", "sign-in result");
        return Ok(
            page("<h1>Sign-in cancelled</h1><p>Return to your herd to try again.</p>")
                .into_response(),
        );
    }
    let p = app
        .providers
        .get(&provider)
        .ok_or(bad("provider_unavailable"))?;
    let identity = p
        .identity(
            &app.http,
            &app.issuer,
            &flow,
            f.code.as_deref().ok_or(bad("invalid_request"))?,
        )
        .await;
    let identity = match identity {
        Ok(v) => v,
        Err(_) => {
            tracing::warn!(attempt = %attempt(&flow.code), %provider, stage = "provider", outcome = "verification_failed", "sign-in result");
            return Ok((StatusCode::BAD_GATEWAY,page("<h1>Sign-in could not be verified</h1><p>Return to your herd and start sign-in again.</p>")).into_response());
        }
    };
    if let Some(token) = &identity.apple_refresh_token {
        app.store
            .save_apple_token(&identity.subject, &app.signer.seal_private(token)?)?;
    }
    tracing::info!(attempt = %attempt(&flow.code), %provider, stage = "provider", outcome = "verified", "sign-in result");
    if let Some(account) = flow.code.strip_prefix("link:") {
        let id = crate::native::link_pending_with_emails(
            &app,
            browser,
            account,
            &provider,
            &identity.subject,
            &identity.display,
            &identity.emails,
        )?;
        return Ok(Redirect::to(&format!("/account/link?id={id}")).into_response());
    }
    let consent = app.store.consent_with_emails(
        &flow,
        &identity.subject,
        &identity.display,
        &identity.emails,
    )?;
    Ok(Redirect::to(&format!("/consent?id={consent}")).into_response())
}
#[derive(Deserialize)]
struct ConsentQuery {
    id: String,
}
async fn consent(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(f): Query<ConsentQuery>,
) -> Result<Response> {
    let Some(browser) = cookie(&headers) else {
        return Ok(restart_login("missing_cookie"));
    };
    let Some(c) = app.store.get_consent(&f.id, browser)? else {
        return Ok(restart_login("expired_consent"));
    };
    let (mobile, management): (bool, bool) = app.store.0.lock().unwrap().query_row(
        "SELECT EXISTS(SELECT 1 FROM native_requests WHERE code=?), EXISTS(SELECT 1 FROM devices WHERE code=? AND jkt='account-management')",
        rusqlite::params![c.code,c.code], |r| Ok((r.get(0)?,r.get(1)?))).map_err(anyhow::Error::from)?;
    let (title, rights, button) = if management {
        ("Manage your account?", "This browser will be able to list and revoke your enrollments and explicitly link another sign-in provider. The session expires after fifteen minutes.", "Open account")
    } else if mobile {
        ("Sign in on your phone?", "This phone will be able to find herds signed in to the same account. To pair, type the phone's six-digit PIN at the herd. Approved phones remain paired when the herd signs out; revoke them on the herd.", "Sign in on phone")
    } else {
        ("Connect this herd?", "This machine will be able to connect to AIHerd relays. Phones signed in to the same account can find this herd, then pair after you approve their six-digit PIN on the herd.", "Connect herd")
    };
    let mut response = page(&format!("<h1>{title}</h1><p>Signed in as <strong>{}</strong>.</p><p>Continue only if you started this request yourself. Connection code: <strong>{}-{}</strong>.</p><p>{rights}</p><form method='post' action='/consent'><input type='hidden' name='id' value='{}'><input type='hidden' name='csrf' value='{}'><button name='decision' value='allow'>{button}</button><button class='secondary' name='decision' value='deny'>Cancel</button></form>",escape(&c.display),escape(&c.code[..5]),escape(&c.code[5..]),escape(&f.id),hash(browser))).into_response();
    // The submitting document's policy governs the entire redirect chain.
    // Allow the fixed native callback before the user submits consent; setting
    // CSP only on the POST's 303 response cannot authorize that navigation.
    if mobile {
        response.extensions_mut().insert(NativeRedirect);
    }
    Ok(response)
}
#[derive(Deserialize)]
struct Decision {
    id: String,
    csrf: String,
    decision: String,
}
async fn decide(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(f): Form<Decision>,
) -> Result<Response> {
    if cookie(&headers).is_none() {
        return Ok(restart_login("missing_cookie"));
    }
    let browser = csrf(&app, &headers, &f.csrf)?;
    if !["allow", "deny"].contains(&f.decision.as_str()) {
        return Err(bad("invalid_request"));
    }
    let consent = app
        .store
        .get_consent(&f.id, &browser)?
        .ok_or(bad("invalid_request"))?;
    let management = app
        .store
        .0
        .lock()
        .unwrap()
        .query_row(
            "SELECT jkt='account-management' FROM devices WHERE code=?",
            [&consent.code],
            |r| r.get::<_, bool>(0),
        )
        .map_err(anyhow::Error::from)?;
    if !app.store.decide(&f.id, &browser, f.decision == "allow")? {
        return Ok(restart_login("expired_consent"));
    }
    tracing::info!(attempt = %attempt(&consent.code), stage = "consent", outcome = if f.decision == "allow" { "approved" } else { "denied" }, "sign-in result");
    if f.decision == "allow" {
        crate::native::remember(&app, &browser, &consent.account)?;
    }
    if let Some(url) = crate::native::finish(&app, &consent.code, f.decision == "allow")? {
        let mut response = Redirect::to(&url).into_response();
        response.extensions_mut().insert(NativeRedirect);
        return Ok(response);
    }
    if management && f.decision == "allow" {
        return Ok(Redirect::to("/account").into_response());
    }
    Ok(page(if f.decision == "allow" {
        "<h1>You’re connected</h1><p>Return to AIHerd. You can close this page.</p>"
    } else {
        "<h1>Connection cancelled</h1><p>This herd was not authorized.</p>"
    })
    .into_response())
}
pub fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
pub(crate) fn page(content: &str) -> Html<String> {
    Html(format!("<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>AIHerd · Sign in</title><link rel='icon' href='/icon.png' type='image/png'><style>body{{margin:0;background:#f4f5f2;color:#202b22;font:17px/1.55 system-ui,sans-serif}}main{{max-width:420px;margin:8vh auto;padding:32px;background:white;border:1px solid #dce2d9;border-radius:20px}}.brand{{font-weight:800;letter-spacing:.12em;color:#44664c}}h1{{line-height:1.2;font-size:30px}}label{{display:block}}input,button{{box-sizing:border-box;width:100%;font:inherit;padding:12px;margin:8px 0;border:1px solid #bac7b8;border-radius:8px}}button{{background:#264e37;color:white;cursor:pointer;font-weight:650}}button:disabled{{background:#edf0eb;color:#7a8377;cursor:default}}.secondary{{background:white;color:#264e37}}.fine{{font-size:14px;color:#60715f}}.notice{{background:#fff3d7;padding:14px;border-radius:8px}}a{{color:#264e37}}@media(max-width:520px){{main{{margin:20px;padding:24px}}}}</style></head><body><main><div class='brand'><img src='/icon.png' width='64' height='64' alt='AIHerd' style='vertical-align:middle;margin-right:12px'>AIHERD</div>{content}<footer class='fine' style='margin-top:32px'><a href='/'>Sign in</a> · <a href='/privacy'>Privacy</a> · <a href='/terms'>Terms</a> · <a href='https://aiherd.dev'>About AIHerd</a></footer></main></body></html>"))
}
