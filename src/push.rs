//! `push.aiherd.dev` and the one route the relay lends it — `docs/push-server.md`.
//!
//! Both halves live here because they share the voucher format and nothing
//! else: the relay mints, the push box verifies, and neither ever holds what
//! the other holds. `--push-only` is the second role of this binary, run on
//! its own host with the provider credentials the relay must never see.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Response, StatusCode};
use axum::response::IntoResponse;
use axum::Router;
use base64::Engine;
use ring::rand::SecureRandom;
use ring::{hmac, signature};
use serde::Deserialize;
use tracing::{info, warn};

use crate::{now_secs, status, Args};

/// How long a voucher is good for. Ten minutes bounds a stolen one; the herd
/// asks for the next only when it has something to send.
const WINDOW: u64 = 600;
/// A voucher near its end is not worth handing out, and the herd has no way to
/// know how long it waited between asking and needing it.
const FRESH: u64 = 60;
/// Sends before a voucher must be refetched. Thirty banners is the most a
/// stolen one is worth.
const SENDS_PER_VOUCHER: u32 = 30;
/// Sends per second across every caller — the backstop under the relay's own
/// per-tunnel throttle, since this box cannot tell one herd from another.
const GLOBAL_PER_SEC: u32 = 20;

pub const VOUCHER_HEADER: &str = "x-aih-push-voucher";

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

// ---------------------------------------------------------------- the voucher

/// `<exp>.<nonce>.<mac>` — an expiry, 16 random bytes and an HMAC over the two.
/// It names no herd on purpose: that is the whole reason the herd posts to the
/// push box itself rather than through the relay.
fn mint(key: &hmac::Key, exp: u64, nonce: &str) -> String {
    let mac = hmac::sign(key, format!("{exp}.{nonce}").as_bytes());
    format!("{exp}.{nonce}.{}", aih_ohttp::hex(mac.as_ref()))
}

/// The nonce, or `None` for anything expired, malformed or forged.
fn verify<'a>(key: &hmac::Key, voucher: &'a str, now: u64) -> Option<&'a str> {
    let (exp, rest) = voucher.split_once('.')?;
    let (nonce, mac) = rest.split_once('.')?;
    if exp.parse::<u64>().ok()? <= now {
        return None;
    }
    if nonce.len() != 32 || !nonce.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    hmac::verify(
        key,
        format!("{exp}.{nonce}").as_bytes(),
        &aih_ohttp::unhex(mac)?,
    )
    .ok()?;
    Some(nonce)
}

fn random_hex(n: usize) -> String {
    let mut buf = vec![0u8; n];
    ring::rand::SystemRandom::new()
        .fill(&mut buf)
        .expect("system rng");
    aih_ohttp::hex(&buf)
}

pub fn hmac_key(secret: &str) -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes())
}

// ------------------------------------------------------------- the relay half

/// `GET /v1/push/voucher` — the relay's entire part in a push. It lends the one
/// fact only it has, that the caller holds a live tunnel this second, and
/// learns in exchange that some herd asked at time T: not the device token, not
/// the badge, not whether anything was sent.
pub async fn voucher(State(state): State<crate::AppState>, headers: HeaderMap) -> Response<Body> {
    let Some(key) = state.push_key.as_ref() else {
        return status(StatusCode::NOT_FOUND);
    };
    let Some(secret) = headers
        .get(crate::SECRET_HEADER)
        .and_then(|v| v.to_str().ok())
    else {
        return status(StatusCode::UNAUTHORIZED);
    };
    if !state.tunnels.lock().unwrap().contains_key(secret) {
        // Same answer as a forwarded request with nobody home, and for the
        // same reason as `/v1/attach`: membership is the thing being lent.
        return status(StatusCode::BAD_GATEWAY);
    }
    let (voucher, exp) = issue(
        &mut state.vouchers.lock().unwrap(),
        key,
        crate::sha256_bytes(secret.as_bytes()),
        now_secs(),
    );
    axum::Json(serde_json::json!({ "voucher": voucher, "exp": exp })).into_response()
}

/// The one a tunnel already holds, unless it is spent or nearly so. A herd asks
/// only when it has a push to make, and minting a fresh ten minutes per
/// question would hand out a stream of them for no reason.
fn issue(
    held: &mut HashMap<[u8; 32], (String, u64)>,
    key: &hmac::Key,
    who: [u8; 32],
    now: u64,
) -> (String, u64) {
    held.retain(|_, (_, exp)| *exp > now + FRESH);
    held.entry(who)
        .or_insert_with(|| {
            let exp = now + WINDOW;
            (mint(key, exp, &random_hex(16)), exp)
        })
        .clone()
}

// -------------------------------------------------------------- the push half

#[derive(Deserialize)]
struct PushReq {
    platform: String,
    token: String,
    #[serde(default)]
    env: String,
    /// What the banner says. Empty falls back to [`TITLE`], which is what a
    /// herd too old to send one does.
    #[serde(default)]
    title: String,
    /// `"question"` (the default, and what an older herd sends) or `"done"`.
    /// A finish is news rather than something waiting on you, so it arrives
    /// silent and without lighting the screen — the same choice the mac app
    /// makes with `.passive` and no sound.
    #[serde(default)]
    kind: String,
    /// `"alert"`, `"quiet"` or `"silent"` — the device's own answer for this
    /// kind, which only it can know. Empty takes the kind's default: a question
    /// alerts, a finish is quiet.
    #[serde(default)]
    level: String,
    /// Where a tap should land: the pane, and the herd's canonical routing id,
    /// which is what both apps key a saved herd on. Without them a banner
    /// opens the app and leaves the user to find the pane themselves.
    #[serde(default)]
    tty: String,
    #[serde(default)]
    herd: String,
    /// The line *between* title and body on iOS — who runs the herd, on what.
    /// Android's tray has nowhere to put it and it is dropped there.
    #[serde(default)]
    subtitle: String,
    /// The line under it — the question itself, as the mac app shows it.
    /// Absent on a herd that has nothing extracted, and on one too old to send
    /// it, so the banner has to read as a banner without it.
    #[serde(default)]
    body: String,
    #[serde(default)]
    badge: u32,
    #[serde(default)]
    collapse: String,
}

/// A newline is a line break; every other control character is a way to make a
/// banner say something other than what it appears to say.
fn lines_only(s: &str) -> bool {
    !s.chars().any(|c| c.is_control() && c != '\n')
}

/// Nothing here arrives trusted: a voucher names no herd, so the caller is
/// anonymous by construction and every field is the boundary.
///
/// The reason comes back to the caller on a 400. It is about their own request
/// and it is the difference between a script that says what to fix and one
/// that prints an empty body, which is exactly what a `\n` in a title cost
/// once.
fn valid(r: &PushReq) -> Result<(), &'static str> {
    let word = |s: &str, max: usize| {
        !s.is_empty()
            && s.len() <= max
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':'))
    };
    match r.platform.as_str() {
        // Apple says token length varies: devices send 32 bytes, simulators 80.
        "ios"
            if !((64..=400).contains(&r.token.len())
                && r.token.len() % 2 == 0
                && r.token.chars().all(|c| c.is_ascii_hexdigit())) =>
        {
            return Err("token: an APNs device token is an even number of hex digits, 64 to 400")
        }
        "ios" if !matches!(r.env.as_str(), "sandbox" | "production") => {
            return Err("env: \"sandbox\" or \"production\" — it picks the APNs host")
        }
        "android" if !(r.token.len() >= 22 && word(&r.token, 200)) => {
            return Err("token: an FCM registration is 22-200 of [A-Za-z0-9_:-]")
        }
        "ios" | "android" => {}
        _ => return Err("platform: \"ios\" or \"android\""),
    }
    // A caller's own words on somebody's lock screen, so the floor is length
    // and control characters — enough that it cannot blow a provider's 4 KB
    // payload or smuggle a terminal escape onto a screen, and nothing about
    // what it may say. A **newline is allowed**: the body carries the
    // summarizer's paragraph under the question now, and a title over two
    // lines is the caller's business.
    if r.title.chars().count() > 100 {
        return Err("title: 100 characters at most");
    }
    if !lines_only(&r.title) {
        return Err("title: no control characters other than a newline");
    }
    // Room for two or three sentences of detail, still nowhere near 4 KB.
    if r.body.chars().count() > 1000 {
        return Err("body: 1000 characters at most");
    }
    if !lines_only(&r.body) {
        return Err("body: no control characters other than a newline");
    }
    // One line by construction — iOS draws it between the title and the body.
    if r.subtitle.chars().count() > 100 || r.subtitle.chars().any(char::is_control) {
        return Err("subtitle: 100 characters, no control characters");
    }
    if !matches!(r.kind.as_str(), "" | "question" | "done") {
        return Err("kind: \"question\" or \"done\"");
    }
    // `off` is a level the *herd* filters on rather than sends, but a caller
    // may say it and being refused for it would be a lie about the vocabulary.
    if !matches!(r.level.as_str(), "" | "alert" | "quiet" | "silent" | "off") {
        return Err("level: \"alert\", \"quiet\", \"silent\" or \"off\"");
    }
    if !r.tty.is_empty() && !word(&r.tty, 32) {
        return Err("tty: 32 of [A-Za-z0-9_:-] at most");
    }
    if !r.herd.is_empty() && !word(&r.herd, 64) {
        return Err("herd: 64 of [A-Za-z0-9_:-] at most");
    }
    if r.badge > 999 {
        return Err("badge: 0-999");
    }
    if !r.collapse.is_empty() && !word(&r.collapse, 32) {
        return Err("collapse: 32 of [A-Za-z0-9_:-] at most");
    }
    Ok(())
}

#[derive(Clone)]
pub struct PushState {
    key: Arc<hmac::Key>,
    /// One provider is enough to be useful — an Android-only deployment needs
    /// no `.p8` — so a missing one is a 502 for that platform rather than a
    /// refusal to start.
    apns: Option<Arc<Apns>>,
    fcm: Option<Arc<Fcm>>,
    /// Sends spent per voucher nonce, dropped when the voucher expires.
    spent: Arc<Mutex<HashMap<String, (u32, u64)>>>,
    /// (second, sends in it).
    rate: Arc<Mutex<(u64, u32)>>,
}

/// What the provider said, in the two fields the herd acts on.
struct Verdict {
    status: u16,
    reason: String,
}

impl Verdict {
    fn ok(&self) -> bool {
        self.status == 200
    }
}

async fn push(
    State(st): State<PushState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response<Body> {
    let now = now_secs();
    let Some(nonce) = headers
        .get(VOUCHER_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| verify(&st.key, v, now))
    else {
        return status(StatusCode::UNAUTHORIZED);
    };
    let Ok(req) = serde_json::from_slice::<PushReq>(&body) else {
        return status(StatusCode::BAD_REQUEST);
    };
    if let Err(why) = valid(&req) {
        return (StatusCode::BAD_REQUEST, why).into_response();
    }
    {
        let mut spent = st.spent.lock().unwrap();
        spent.retain(|_, (_, exp)| *exp > now);
        let e = spent.entry(nonce.to_string()).or_insert((0, now + WINDOW));
        e.0 += 1;
        if e.0 > SENDS_PER_VOUCHER {
            return status(StatusCode::TOO_MANY_REQUESTS);
        }
    }
    {
        let mut rate = st.rate.lock().unwrap();
        if rate.0 != now {
            *rate = (now, 0);
        }
        rate.1 += 1;
        if rate.1 > GLOBAL_PER_SEC {
            return status(StatusCode::TOO_MANY_REQUESTS);
        }
    }

    let v = match (req.platform.as_str(), &st.apns, &st.fcm) {
        ("ios", Some(apns), _) => apns.send(&req).await,
        ("android", _, Some(fcm)) => fcm.send(&req).await,
        _ => Err(format!("no credentials for {}", req.platform)),
    };
    let v = match v {
        Ok(v) => v,
        Err(e) => {
            warn!(%e, platform = %req.platform, "push failed before the provider answered");
            return status(StatusCode::BAD_GATEWAY);
        }
    };
    axum::Json(if v.ok() {
        serde_json::json!({ "ok": true })
    } else {
        serde_json::json!({ "ok": false, "status": v.status, "reason": v.reason })
    })
    .into_response()
}

/// The push box's credentials, from the flags. Panics rather than starting
/// half-configured: a box that cannot sign is a box that silently drops every
/// push, and it should say so at boot.
pub fn state(args: &Args) -> PushState {
    let key = args
        .push_voucher_key
        .as_deref()
        .map(hmac_key)
        .expect("serving pushes needs AIH_PUSH_VOUCHER_KEY");
    let apns =
        args.apns_key.is_some().then(|| {
            Arc::new(Apns::load(args).expect(
                "--apns-key needs --apns-key-id, --apns-team-id and --apns-topic beside it",
            ))
        });
    let fcm = args.fcm_service_account.is_some().then(|| {
        Arc::new(Fcm::load(args).expect("--fcm-service-account is not a service account"))
    });
    if apns.is_none() && fcm.is_none() {
        panic!("serving pushes needs --apns-key or --fcm-service-account");
    }
    info!(
        apns = apns.is_some(),
        fcm = fcm.is_some(),
        "push credentials"
    );
    PushState {
        key: Arc::new(key),
        apns,
        fcm,
        spent: Default::default(),
        rate: Arc::new(Mutex::new((0, 0))),
    }
}

/// `POST /v1/push`, and the 1 KB the whole message fits in. Merged into a
/// relay's own routes under `--push-also`, or served alone under `--push-only`.
pub fn route(st: PushState) -> Router {
    Router::new()
        .route("/v1/push", axum::routing::post(push))
        .layer(axum::extract::DefaultBodyLimit::max(1024))
        .with_state(st)
}

/// The whole server: one route, and a 404 for everything else that finds it.
pub async fn serve_push_only(args: Args) -> ! {
    let router = route(state(&args));
    let listen = crate::listen_addr(&args.listen, !args.acme_domain.is_empty());
    info!(%listen, "aih-push up");
    if args.acme_domain.is_empty() {
        let listener = tokio::net::TcpListener::bind(&listen)
            .await
            .unwrap_or_else(|e| panic!("cannot listen on {listen}: {e}"));
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    } else {
        crate::serve_tls(
            &args,
            &listen,
            router,
            None,
            None,
            Default::default(),
            Default::default(),
        )
        .await;
    }
    std::process::exit(0)
}

// -------------------------------------------------------------------- signing

fn pem_der(pem: &str) -> Option<Vec<u8>> {
    let body: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .join("");
    base64::engine::general_purpose::STANDARD
        .decode(body.trim())
        .ok()
}

fn jwt(header: &str, claims: &str, sign: impl Fn(&[u8]) -> Option<Vec<u8>>) -> Option<String> {
    let signed = format!("{}.{}", b64(header.as_bytes()), b64(claims.as_bytes()));
    let sig = sign(signed.as_bytes())?;
    Some(format!("{signed}.{}", b64(&sig)))
}

// ----------------------------------------------------------------------- APNs

struct Apns {
    key: signature::EcdsaKeyPair,
    kid: String,
    iss: String,
    topic: String,
    /// The provider token and when it was minted. Apple's refresh window is a
    /// range at both ends — stale past an hour, `429` under twenty minutes — so
    /// this is remade at 45 and both stay quiet.
    token: tokio::sync::Mutex<(String, u64)>,
    conns: tokio::sync::Mutex<HashMap<&'static str, hyper::client::conn::http2::SendRequest<Body>>>,
}

const APNS_REFRESH: u64 = 45 * 60;

impl Apns {
    fn load(args: &Args) -> Option<Self> {
        let pem = std::fs::read_to_string(args.apns_key.as_ref()?).ok()?;
        let der = pem_der(&pem)?;
        let key = signature::EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &der,
            &ring::rand::SystemRandom::new(),
        )
        .ok()?;
        Some(Self {
            key,
            kid: args.apns_key_id.clone()?,
            iss: args.apns_team_id.clone()?,
            topic: args.apns_topic.clone()?,
            token: tokio::sync::Mutex::new((String::new(), 0)),
            conns: Default::default(),
        })
    }

    async fn provider_token(&self) -> Option<String> {
        let now = now_secs();
        let mut held = self.token.lock().await;
        if !held.0.is_empty() && now < held.1 + APNS_REFRESH {
            return Some(held.0.clone());
        }
        let rng = ring::rand::SystemRandom::new();
        let t = jwt(
            &format!(r#"{{"alg":"ES256","kid":"{}"}}"#, self.kid),
            &format!(r#"{{"iss":"{}","iat":{now}}}"#, self.iss),
            |msg| self.key.sign(&rng, msg).ok().map(|s| s.as_ref().to_vec()),
        )?;
        *held = (t.clone(), now);
        Some(t)
    }

    async fn send(&self, req: &PushReq) -> Result<Verdict, String> {
        let host = if req.env == "sandbox" {
            "api.sandbox.push.apple.com"
        } else {
            "api.push.apple.com"
        };
        let token = self
            .provider_token()
            .await
            .ok_or("cannot mint a provider token")?;
        let mut alert = serde_json::json!({"title": title(req)});
        if !req.subtitle.is_empty() {
            alert["subtitle"] = req.subtitle.clone().into();
        }
        if !req.body.is_empty() {
            alert["body"] = req.body.clone().into();
        }
        let mut aps = serde_json::json!({"alert": alert, "badge": req.badge});
        // `passive` is what keeps a banner out of the way: Notification Centre,
        // no sound, no lit screen. `active` is the ordinary one, and a sound is
        // the only difference between it and "quiet".
        match level(req) {
            "silent" | "off" => aps["interruption-level"] = "passive".into(),
            "quiet" => {}
            _ => aps["sound"] = "default".into(),
        }
        // `kind`, `tty` and `herd` ride beside `aps`, which is where iOS puts
        // custom keys into `userInfo` — the app's delegate already reads all
        // three off a local banner.
        let mut payload = tap(req);
        payload["aps"] = aps;
        payload["kind"] = req.kind.clone().into();
        let body = payload.to_string();
        let mut http = hyper::Request::post(format!("https://{host}/3/device/{}", req.token))
            .header("authorization", format!("bearer {token}"))
            .header("apns-topic", &self.topic)
            .header("apns-push-type", "alert")
            .header("apns-priority", "10")
            .header("apns-expiration", (now_secs() + 3600).to_string());
        if !req.collapse.is_empty() {
            http = http.header("apns-collapse-id", &req.collapse);
        }
        let http = http
            .body(Body::from(body))
            .map_err(|e| format!("apns request: {e}"))?;

        let mut sender = self.sender(host).await?;
        let resp = sender
            .send_request(http)
            .await
            .map_err(|e| format!("apns send: {e}"))?;
        let code = resp.status().as_u16();
        let bytes = axum::body::to_bytes(Body::new(resp.into_body()), 4096)
            .await
            .unwrap_or_default();
        let reason = serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .and_then(|v| v.get("reason")?.as_str().map(str::to_string))
            .unwrap_or_default();
        Ok(Verdict {
            status: code,
            reason,
        })
    }

    /// One h2 connection per environment, redialled whenever the old one is
    /// gone. Not a pool: Apple "allows only one stream until you post a request
    /// with a valid authentication token", and a GOAWAY lands here as closed.
    async fn sender(
        &self,
        host: &'static str,
    ) -> Result<hyper::client::conn::http2::SendRequest<Body>, String> {
        let mut conns = self.conns.lock().await;
        if let Some(s) = conns.get(host) {
            if !s.is_closed() {
                return Ok(s.clone());
            }
        }
        let tcp = tokio::net::TcpStream::connect((host, 443))
            .await
            .map_err(|e| format!("apns connect: {e}"))?;
        let mut tls = tokio_rustls::rustls::ClientConfig::builder_with_provider(
            tokio_rustls::rustls::crypto::ring::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls: {e}"))?
        .with_root_certificates(aih_swarm::tls::root_store())
        .with_no_client_auth();
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let name = tokio_rustls::rustls::pki_types::ServerName::try_from(host)
            .map_err(|e| format!("sni: {e}"))?;
        let stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
            .connect(name, tcp)
            .await
            .map_err(|e| format!("apns tls: {e}"))?;
        let (sender, conn) = hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            hyper_util::rt::TokioIo::new(stream),
        )
        .await
        .map_err(|e| format!("apns h2: {e}"))?;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                warn!(%e, "apns connection closed");
            }
        });
        conns.insert(host, sender.clone());
        Ok(sender)
    }
}

/// What a banner says when the caller offered nothing.
const TITLE: &str = "Check the herd";

/// How loud, resolved: the device's answer if it gave one, else the kind's own
/// default. A question is something waiting on you; a finish is news.
fn level(req: &PushReq) -> &str {
    match req.level.as_str() {
        "" if req.kind == "done" => "quiet",
        "" => "alert",
        l => l,
    }
}

/// Where a tap should land, as the keys both apps already read back off a
/// notification (`tty` and `herd` in `userInfo` / the launch intent's extras).
fn tap(req: &PushReq) -> serde_json::Value {
    serde_json::json!({ "tty": req.tty, "herd": req.herd })
}

fn title(req: &PushReq) -> &str {
    if req.title.is_empty() {
        TITLE
    } else {
        &req.title
    }
}

// ------------------------------------------------------------------------ FCM

struct Fcm {
    project: String,
    client_email: String,
    key: signature::RsaKeyPair,
    /// The OAuth access token and its expiry, cached for the hour Google gives.
    token: tokio::sync::Mutex<(String, u64)>,
    agent: ureq::Agent,
}

impl Fcm {
    fn load(args: &Args) -> Option<Self> {
        let raw = std::fs::read_to_string(args.fcm_service_account.as_ref()?).ok()?;
        let j: serde_json::Value = serde_json::from_str(&raw).ok()?;
        let der = pem_der(j.get("private_key")?.as_str()?)?;
        Some(Self {
            project: j.get("project_id")?.as_str()?.to_string(),
            client_email: j.get("client_email")?.as_str()?.to_string(),
            key: signature::RsaKeyPair::from_pkcs8(&der).ok()?,
            token: tokio::sync::Mutex::new((String::new(), 0)),
            agent: ureq::AgentBuilder::new()
                .tls_config(aih_swarm::tls::config())
                .timeout(Duration::from_secs(10))
                .build(),
        })
    }

    async fn access_token(&self) -> Result<String, String> {
        let now = now_secs();
        let mut held = self.token.lock().await;
        if !held.0.is_empty() && now < held.1 {
            return Ok(held.0.clone());
        }
        let rng = ring::rand::SystemRandom::new();
        let assertion = jwt(
            r#"{"alg":"RS256","typ":"JWT"}"#,
            &format!(
                r#"{{"iss":"{}","scope":"https://www.googleapis.com/auth/firebase.messaging","aud":"https://oauth2.googleapis.com/token","iat":{now},"exp":{}}}"#,
                self.client_email,
                now + 3600
            ),
            |msg| {
                let mut sig = vec![0u8; self.key.public().modulus_len()];
                self.key
                    .sign(&signature::RSA_PKCS1_SHA256, &rng, msg, &mut sig)
                    .ok()?;
                Some(sig)
            },
        )
        .ok_or("cannot sign the assertion")?;
        let agent = self.agent.clone();
        let answer = tokio::task::spawn_blocking(move || {
            agent
                .post("https://oauth2.googleapis.com/token")
                .send_form(&[
                    ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                    ("assertion", &assertion),
                ])
                .map_err(|e| format!("oauth: {e}"))?
                .into_json::<serde_json::Value>()
                .map_err(|e| format!("oauth body: {e}"))
        })
        .await
        .map_err(|e| e.to_string())??;
        let token = answer
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or("oauth answer has no access_token")?
            .to_string();
        let ttl = answer
            .get("expires_in")
            .and_then(|v| v.as_u64())
            .unwrap_or(3600);
        *held = (token.clone(), now + ttl.saturating_sub(60));
        Ok(token)
    }

    async fn send(&self, req: &PushReq) -> Result<Verdict, String> {
        let token = self.access_token().await?;
        // `channel_id` is the app's own high-importance channel and
        // `default_sound` the switch that uses it: without them the message
        // lands in the FCM SDK's fallback channel and arrives silent, which is
        // how the first real notification reached the phone without a beep.
        // `collapse_key` is ignored for notification messages; the tray-side
        // tag is the knob that still replaces instead of stacking.
        // The channel *is* the loudness on Android: the app creates
        // `questions` at IMPORTANCE_HIGH and `done` at IMPORTANCE_LOW, which is
        // the only thing that lets the OS tell them apart — mute one, keep the
        // other. High priority either way, so Doze does not sit on it.
        let android = serde_json::json!({
            "priority": "high",
            "ttl": "3600s",
            "notification": {
                // The two channels the app creates. `questions.v2` is
                // IMPORTANCE_HIGH and `done` IMPORTANCE_LOW, and a channel is
                // where Android keeps loudness — the user can take it further
                // in the OS settings, which is the only place importance can
                // be changed once a channel exists. The `.v2` is the app
                // turning vibration on, which a channel can only be *created*
                // with; an app too old to have it falls back to FCM's own
                // channel rather than dropping the banner.
                "channel_id": if level(req) == "alert" { "questions.v2" } else { "done" },
                "default_sound": level(req) == "alert",
                "default_vibrate_timings": level(req) == "alert",
                "tag": req.collapse,
                "notification_count": req.badge,
            },
        });
        // `fid`, not `token`: the FCM v1 reference documents the registration
        // field as `fid` now and marks `token` deprecated (docs/push.md).
        let mut notification = serde_json::json!({"title": title(req)});
        if !req.body.is_empty() {
            notification["body"] = req.body.clone().into();
        }
        let body = serde_json::json!({"message":{
            "fid": req.token,
            "notification": notification,
            "android": android,
            // A notification message's data arrives as the launch intent's
            // extras when the banner is tapped, which is how the app knows
            // which pane to open.
            "data": tap(req),
        }});
        let url = format!(
            "https://fcm.googleapis.com/v1/projects/{}/messages:send",
            self.project
        );
        let agent = self.agent.clone();
        tokio::task::spawn_blocking(move || {
            match agent
                .post(&url)
                .set("authorization", &format!("Bearer {token}"))
                .send_json(body)
            {
                Ok(_) => Ok(Verdict {
                    status: 200,
                    reason: String::new(),
                }),
                Err(ureq::Error::Status(code, resp)) => {
                    let reason = resp
                        .into_json::<serde_json::Value>()
                        .ok()
                        .and_then(|v| v.get("error")?.get("status")?.as_str().map(str::to_string))
                        .unwrap_or_default();
                    Ok(Verdict {
                        status: code,
                        reason,
                    })
                }
                Err(e) => Err(format!("fcm: {e}")),
            }
        })
        .await
        .map_err(|e| e.to_string())?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn voucher_round_trips() {
        let key = hmac_key("s3cret");
        let now = 1_700_000_000;
        let v = mint(&key, now + WINDOW, &random_hex(16));
        assert!(verify(&key, &v, now).is_some());
        assert!(verify(&key, &v, now + WINDOW + 1).is_none(), "expired");
        assert!(verify(&hmac_key("other"), &v, now).is_none(), "wrong key");

        let mut flipped: Vec<char> = v.chars().collect();
        let last = flipped.len() - 1;
        flipped[last] = if flipped[last] == 'a' { 'b' } else { 'a' };
        let flipped: String = flipped.into_iter().collect();
        assert!(verify(&key, &flipped, now).is_none(), "forged mac");
        assert!(verify(&key, "garbage", now).is_none());
    }

    /// Asking twice inside the window is answered with the same ticket; a
    /// voucher too near its end is replaced rather than handed out.
    #[test]
    fn one_voucher_per_tunnel_per_window() {
        let key = hmac_key("s3cret");
        let mut held = HashMap::new();
        let now = 1_700_000_000;
        let (a, exp) = issue(&mut held, &key, [1u8; 32], now);
        assert_eq!(issue(&mut held, &key, [1u8; 32], now + 5).0, a);
        assert_ne!(
            issue(&mut held, &key, [2u8; 32], now).0,
            a,
            "another tunnel"
        );
        let (b, _) = issue(&mut held, &key, [1u8; 32], exp - FRESH);
        assert_ne!(b, a, "nearly spent");
        assert!(verify(&key, &b, exp - FRESH).is_some());
    }

    fn no_credentials() -> PushState {
        PushState {
            key: Arc::new(hmac_key("test-voucher-key")),
            apns: None,
            fcm: None,
            spent: Default::default(),
            rate: Arc::new(Mutex::new((0, 0))),
        }
    }

    fn a_push(voucher: &str, from: Option<std::net::SocketAddr>) -> axum::http::Request<Body> {
        let mut req = axum::http::Request::post("/v1/push")
            .header(VOUCHER_HEADER, voucher)
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"platform":"android","token":"e2eFID0000000000000abc","badge":1}"#,
            ))
            .unwrap();
        if let Some(addr) = from {
            req.extensions_mut()
                .insert(axum::extract::ConnectInfo(addr));
        }
        req
    }

    /// A relay answers `/v1/push` only when it was asked to (`--push-also`),
    /// and when it does, the route is *inside* the address guard: a push must
    /// not be a way around the blocklist.
    #[tokio::test]
    async fn the_push_route_is_opt_in_and_still_guarded() {
        let v = mint(
            &hmac_key("test-voucher-key"),
            crate::now_secs() + WINDOW,
            &random_hex(16),
        );
        async fn send(
            router: crate::Router,
            voucher: String,
            addr: Option<std::net::SocketAddr>,
        ) -> StatusCode {
            use tower::util::ServiceExt;
            router
                .oneshot(a_push(&voucher, addr))
                .await
                .unwrap()
                .status()
        }

        // Off: nobody owns the path, so it falls through to the forwarder,
        // which wants a tunnel secret it was not given.
        let plain = crate::app(crate::tests::mesh_state("http://a.test"), None);
        assert_eq!(send(plain, v.clone(), None).await, StatusCode::UNAUTHORIZED);

        // On: the push route answers. Neither provider is configured here, so
        // it gets as far as having nothing to send with.
        let with = crate::app(
            crate::tests::mesh_state("http://a.test"),
            Some(route(no_credentials())),
        );
        assert_eq!(send(with, v.clone(), None).await, StatusCode::BAD_GATEWAY);

        let state = crate::tests::mesh_state("http://a.test");
        state
            .blocked
            .lock()
            .unwrap()
            .push(("203.0.113.9".parse().unwrap(), 32));
        let guarded = crate::app(state, Some(route(no_credentials())));
        assert_eq!(
            send(guarded, v, Some("203.0.113.9:443".parse().unwrap())).await,
            StatusCode::FORBIDDEN,
            "a blocked address must not be able to push either"
        );
    }

    /// The relay lends membership and nothing else, so a caller with no live
    /// tunnel gets the same answer a forwarded request with nobody home does.
    #[tokio::test]
    async fn a_voucher_needs_a_live_tunnel() {
        use tower::util::ServiceExt;
        let ask = |headers: Vec<(&'static str, &'static str)>| async move {
            let mut req = axum::http::Request::get("/v1/push/voucher");
            for (k, v) in headers {
                req = req.header(k, v);
            }
            crate::app(crate::tests::mesh_state("http://a.test"), None)
                .oneshot(req.body(Body::empty()).unwrap())
                .await
                .unwrap()
                .status()
        };
        assert_eq!(ask(vec![]).await, StatusCode::UNAUTHORIZED);
        assert_eq!(
            ask(vec![(crate::SECRET_HEADER, "nobody-is-home")]).await,
            StatusCode::BAD_GATEWAY
        );
    }

    /// The provider token is the credential Apple checks before anything else,
    /// so its shape is worth pinning without a round trip: ES256 over
    /// `header.claims`, `kid` in the header, `iss` and `iat` and nothing else in
    /// the claims.
    #[test]
    fn apns_jwt_is_what_apple_asks() {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = signature::EcdsaKeyPair::generate_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &rng,
        )
        .unwrap();
        let key = signature::EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8.as_ref(),
            &rng,
        )
        .unwrap();
        let t = jwt(
            r#"{"alg":"ES256","kid":"ABCDE12345"}"#,
            r#"{"iss":"TEAM123456","iat":1700000000}"#,
            |msg| key.sign(&rng, msg).ok().map(|s| s.as_ref().to_vec()),
        )
        .unwrap();

        let parts: Vec<&str> = t.split('.').collect();
        assert_eq!(parts.len(), 3);
        let dec = |p: &str| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(p)
                .unwrap()
        };
        let header: serde_json::Value = serde_json::from_slice(&dec(parts[0])).unwrap();
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["kid"], "ABCDE12345");
        let claims: serde_json::Value = serde_json::from_slice(&dec(parts[1])).unwrap();
        assert_eq!(
            claims.as_object().unwrap().len(),
            2,
            "iss and iat, nothing else"
        );
        assert_eq!(claims["iss"], "TEAM123456");

        let public = signature::UnparsedPublicKey::new(
            &signature::ECDSA_P256_SHA256_FIXED,
            ring::signature::KeyPair::public_key(&key).as_ref(),
        );
        let signed = format!("{}.{}", parts[0], parts[1]);
        assert!(public.verify(signed.as_bytes(), &dec(parts[2])).is_ok());
    }

    fn req(platform: &str, token: &str) -> PushReq {
        PushReq {
            platform: platform.into(),
            token: token.into(),
            env: "sandbox".into(),
            title: "Check the herd".into(),
            kind: String::new(),
            subtitle: "eleibovich · macOS 26".into(),
            level: String::new(),
            tty: "ttys003".into(),
            herd: "a".repeat(32),
            body: "Do you want to make this edit?".into(),
            badge: 3,
            collapse: "herd-1".into(),
        }
    }

    #[test]
    fn only_a_real_address_gets_through() {
        let bad = |r: &PushReq| valid(r).unwrap_err();
        assert!(valid(&req("ios", &"a".repeat(64))).is_ok());
        assert!(
            valid(&req("ios", &"a".repeat(160))).is_ok(),
            "a simulator's token"
        );
        assert!(bad(&req("ios", &"a".repeat(63))).starts_with("token:"));
        assert!(bad(&req("ios", &"a".repeat(161))).starts_with("token:"));
        assert!(bad(&req("ios", &"a".repeat(402))).starts_with("token:"));
        assert!(
            bad(&req("ios", &"z".repeat(64))).starts_with("token:"),
            "not hex"
        );
        assert!(valid(&req("android", "cJ8xEjVF1w0123456789ab")).is_ok());
        assert!(bad(&req("android", "short")).starts_with("token:"));
        assert!(bad(&req("web", &"a".repeat(64))).starts_with("platform:"));

        let mut r = req("ios", &"a".repeat(64));
        r.env = "staging".into();
        assert!(
            bad(&r).starts_with("env:"),
            "it picks the host, it cannot be invented"
        );
        let mut r = req("ios", &"a".repeat(64));
        r.badge = 1000;
        assert!(bad(&r).starts_with("badge:"));
        let mut r = req("ios", &"a".repeat(64));
        r.collapse = "x".repeat(33);
        assert!(bad(&r).starts_with("collapse:"));

        // The title is the caller's, within reason: no control characters, and
        // short enough that the 4 KB APNs payload is never in question.
        let mut r = req("ios", &"a".repeat(64));
        r.title = String::new();
        assert!(valid(&r).is_ok() && title(&r) == TITLE, "empty falls back");
        r.title = "3 panes waiting on work-laptop".into();
        assert!(valid(&r).is_ok() && title(&r) == r.title);
        r.title = "x".repeat(101);
        assert!(bad(&r).starts_with("title:"));
        // A newline is a line break, which a body full of detail needs and a
        // title is welcome to; a tab or an escape is not. It used to be
        // refused, which cost a hand-written test script an afternoon.
        r.title = "hoho!\nbobo".into();
        assert!(valid(&r).is_ok());
        r.title = "hoho!\u{1b}[2Jbobo".into();
        assert!(bad(&r).starts_with("title:"));

        // The body carries the summarizer's paragraph under the question, so
        // it gets a thousand characters and its blank line.
        let mut r = req("ios", &"a".repeat(64));
        r.body = "Overwrite notify.ts?\n\nIt has local edits.".into();
        assert!(valid(&r).is_ok());
        r.body = "x".repeat(1000);
        assert!(valid(&r).is_ok());
        r.body = "x".repeat(1001);
        assert!(bad(&r).starts_with("body:"));
        r.body = "one\ttwo".into();
        assert!(bad(&r).starts_with("body:"));

        // An older herd sends neither kind nor level, and each kind has its
        // own default; a device that chose one wins over both.
        let mut r = req("ios", &"a".repeat(64));
        assert_eq!(level(&r), "alert");
        r.kind = "done".into();
        assert!(valid(&r).is_ok() && level(&r) == "quiet");
        r.level = "alert".into();
        assert_eq!(level(&r), "alert", "the device's answer wins");
        r.level = "shout".into();
        assert!(bad(&r).starts_with("level:"));
        r.level = String::new();
        r.kind = "shout".into();
        assert!(bad(&r).starts_with("kind:"));

        // The tap target is two opaque names, and it is optional.
        let mut r = req("ios", &"a".repeat(64));
        assert_eq!(tap(&r)["tty"], "ttys003");
        r.tty = "../etc".into();
        assert!(bad(&r).starts_with("tty:"));
        r.tty = String::new();
        r.herd = "x".repeat(65);
        assert!(bad(&r).starts_with("herd:"));
    }
}
