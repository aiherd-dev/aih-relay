use aih_auth::{
    crypto::{self, ProofKey, SigningKey},
    provider,
    store::{GrantError, Store},
    web::{self, App},
};
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

#[test]
fn sign_in_audit_records_outcomes_without_credentials_or_url_queries() {
    #[derive(Clone)]
    struct Log(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Log {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let log = Log(Default::default());
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    // A process-wide subscriber keeps callsite interest stable while the other
    // integration tests execute concurrently on their own runtime threads.
    tracing::subscriber::set_global_default(subscriber).unwrap();
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let (_dir, app, key) = fixture();
        let (code, verifier) = native_request(app.clone(), &key, "aih-android").await;
        approve(&app, &code);
        Store::save_identity_emails(&app.store.0.lock().unwrap(), "github", "123", &[provider::Email { email:"private-email@example.com".into(),verified:true }]).unwrap();
        let redirect = aih_auth::native::finish(&app, &code, true).unwrap().unwrap();
        let redirect = url::Url::parse(&redirect).unwrap();
        let authorization_code = redirect.query_pairs().find(|(k, _)| k == "code").unwrap().1.into_owned();
        let form = format!("client_id=aih-android&grant_type=authorization_code&code={authorization_code}&code_verifier={verifier}&redirect_uri=https://aiherd.dev/oauth/android");
        let (status, tokens) = post(app.clone(), &key, "/oauth/token", &form).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(post(app.clone(), &key, "/oauth/token", &form).await.1["error"], "invalid_grant");
        let response = web::router(app).oneshot(Request::get("/callback/github?state=private-state&code=private-provider-code")
            .body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        for expected in ["sign-in request started", "sign-in request completed", "sign-in attempt", "sign-in result", "attempt=", "request_id=", "elapsed_ms=", "outcome=\"success\"", "invalid_grant", "missing_cookie", "/callback/{provider}"] {
            assert!(text.contains(expected), "missing audit field: {expected}: {text}");
        }
        for secret in [&code, &verifier, &authorization_code, "private-state", "private-provider-code", "private-email@example.com", tokens["refresh_token"].as_str().unwrap(), tokens["device_credential"].as_str().unwrap()] {
            assert!(!text.contains(secret), "audit log disclosed a credential or URL query value");
        }
    });
}

#[test]
fn provider_id_tokens_require_signature_issuer_audience_nonce_and_time() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use rsa::{pkcs8::EncodePrivateKey, traits::PublicKeyParts};
    let private = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap();
    let pem = private.to_pkcs8_pem(rsa::pkcs8::LineEnding::LF).unwrap();
    let encoding = EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap();
    let jwks = json!({"keys":[{"kty":"RSA","kid":"provider-key","alg":"RS256","n":B64.encode(private.n().to_bytes_be()),"e":B64.encode(private.e().to_bytes_be())}]});
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("provider-key".into());
    for (provider, issuer) in [
        ("google", "https://accounts.google.com"),
        ("apple", "https://appleid.apple.com"),
    ] {
        let good = json!({"iss":issuer,"aud":"client","sub":"subject","nonce":"nonce","iat":crypto::now(),"exp":crypto::now()+600});
        let signed = encode(&header, &good, &encoding).unwrap();
        assert!(
            provider::verify_identity_token(&signed, &jwks, provider, "client", "nonce").is_ok()
        );
        for verified in [json!(true), json!(false), json!("true")] {
            let mut claims = good.clone();
            claims["email"] = json!("alice@example.com");
            claims["email_verified"] = verified.clone();
            let signed = encode(&header, &claims, &encoding).unwrap();
            let identity =
                provider::verify_identity_token(&signed, &jwks, provider, "client", "nonce")
                    .unwrap();
            assert_eq!(identity.subject, "subject");
            assert_eq!(identity.emails[0].email, "alice@example.com");
            assert_eq!(
                identity.emails[0].verified,
                verified == json!(true) || (provider == "apple" && verified == json!("true"))
            );
        }
        for (field, value) in [
            ("iss", json!("https://evil.example")),
            ("aud", json!("other-client")),
            ("nonce", json!("other-nonce")),
            ("exp", json!(crypto::now() - 120)),
            ("iat", json!(crypto::now() + 120)),
            ("sub", json!("")),
            ("azp", json!("other-client")),
        ] {
            let mut claims = good.clone();
            claims[field] = value;
            let signed = encode(&header, &claims, &encoding).unwrap();
            assert!(
                provider::verify_identity_token(&signed, &jwks, provider, "client", "nonce")
                    .is_err(),
                "accepted bad {provider} {field}"
            );
        }
        let mut unknown = header.clone();
        unknown.kid = Some("unknown".into());
        assert!(provider::verify_identity_token(
            &encode(&unknown, &good, &encoding).unwrap(),
            &jwks,
            provider,
            "client",
            "nonce"
        )
        .is_err());
        let forged = encode(
            &Header::new(Algorithm::HS256),
            &good,
            &EncodingKey::from_secret(b"attacker"),
        )
        .unwrap();
        assert!(
            provider::verify_identity_token(&forged, &jwks, provider, "client", "nonce").is_err()
        );
    }
}

fn fixture() -> (tempfile::TempDir, Arc<App>, ProofKey) {
    let dir = tempfile::tempdir().unwrap();
    let app = App::new(
        "https://auth.example".into(),
        Store::open(&dir.path().join("db")).unwrap(),
        SigningKey::load(&dir.path().join("sign.der")).unwrap(),
        serde_json::from_value(json!({"github":{"client_id":"test","client_secret":"test"}}))
            .unwrap(),
    )
    .unwrap();
    let key = ProofKey::load(&dir.path().join("client.der")).unwrap();
    (dir, app, key)
}
async fn post(app: Arc<App>, key: &ProofKey, path: &str, body: &str) -> (StatusCode, Value) {
    let proof = key
        .proof("POST", &format!("https://auth.example{path}"), None)
        .unwrap();
    let r = web::router(app)
        .oneshot(
            Request::post(path)
                .header("content-type", "application/x-www-form-urlencoded")
                .header("dpop", proof)
                .body(Body::from(body.to_owned()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = r.status();
    let bytes = r.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}
fn approve(app: &App, code: &str) -> String {
    let (state, _, _) = app.store.flow("github", code, "browser").unwrap();
    let flow = app
        .store
        .take_flow(&state, "github", "browser")
        .unwrap()
        .unwrap();
    let consent = app.store.consent(&flow, "123", "alice").unwrap();
    let account = app
        .store
        .get_consent(&consent, "browser")
        .unwrap()
        .unwrap()
        .account;
    assert!(app.store.decide(&consent, "browser", true).unwrap());
    account
}

#[tokio::test]
async fn account_lookup_requires_live_enrollment_and_bound_single_use_proof() {
    let (dir, app, key) = fixture();
    let proof = key
        .proof("GET", "https://auth.example/v1/account", None)
        .unwrap();
    let (jkt, _) =
        crypto::verify_dpop(&proof, "GET", "https://auth.example/v1/account", None).unwrap();
    let (secret, code) = app.store.device(&jkt).unwrap();
    let account = approve(&app, &code);
    Store::save_identity_emails(
        &app.store.0.lock().unwrap(),
        "github",
        "123",
        &[provider::Email {
            email: "alice@example.com".into(),
            verified: true,
        }],
    )
    .unwrap();

    let (_, refresh) = app.store.poll(&secret, &jkt).unwrap().unwrap();
    let (id, issued, renewal) = app.store.enrollment(&refresh).unwrap();
    let credential = app
        .signer
        .device(&app.issuer, &account, &jkt, &id, issued, renewal)
        .unwrap();
    let uri = format!("{}/v1/account", app.issuer);
    let proof = key.proof("GET", &uri, Some(&credential)).unwrap();
    let lookup = |token: String, proof: String| {
        let router = web::router(app.clone());
        async move {
            router
                .oneshot(
                    Request::get("/v1/account")
                        .header("authorization", format!("DPoP {token}"))
                        .header("dpop", proof)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
        }
    };
    let response = lookup(credential.clone(), proof.clone()).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let value: Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        value,
        json!({"id":account,"provider":"github","display":"alice","emails":[{"provider":"github","email":"alice@example.com","verified":true}]})
    );
    assert_eq!(
        lookup(credential.clone(), proof).await.status(),
        StatusCode::BAD_REQUEST
    );
    let other = ProofKey::load(&dir.path().join("other.der")).unwrap();
    for proof in [
        other.proof("GET", &uri, Some(&credential)).unwrap(),
        key.proof("POST", &uri, Some(&credential)).unwrap(),
        key.proof("GET", &uri, None).unwrap(),
        key.proof("GET", "https://evil.example/v1/account", Some(&credential))
            .unwrap(),
    ] {
        assert_eq!(
            lookup(credential.clone(), proof).await.status(),
            StatusCode::BAD_REQUEST
        );
    }
    let access = app.signer.access(&app.issuer, &account, &jkt).unwrap();
    assert_eq!(
        lookup(
            access.clone(),
            key.proof("GET", &uri, Some(&access)).unwrap()
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    app.store.revoke(&refresh, &jkt).unwrap();
    assert_eq!(
        lookup(
            credential.clone(),
            key.proof("GET", &uri, Some(&credential)).unwrap()
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let response = web::router(app)
        .oneshot(Request::get("/v1/account").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}
#[tokio::test]
async fn token_grants_snapshot_policy_and_only_explicit_reissue_picks_up_changes() {
    let (_dir, app, key) = fixture();
    let (_, device) = post(
        app.clone(),
        &key,
        "/oauth/device_authorization",
        "client_id=aih-herd&scope=relay%3Aconnect",
    )
    .await;
    let account = approve(&app, device["user_code"].as_str().unwrap());
    let policy = app
        .store
        .set_bandwidth_policy(&account, crypto::BandwidthMode::Limited, 1024, 64)
        .unwrap();
    let form = format!(
        "client_id=aih-herd&grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code={}",
        device["device_code"].as_str().unwrap()
    );
    let (status, tokens) = post(app.clone(), &key, "/oauth/token", &form).await;
    assert_eq!(status, StatusCode::OK);
    let jwks = json!({"keys":[app.signer.jwk]});
    for field in ["device_credential", "access_token"] {
        let claims =
            crypto::verify_access(tokens[field].as_str().unwrap(), &app.issuer, &jwks).unwrap();
        assert_eq!(claims.bandwidth, Some(policy.clone()));
    }
    let changed = app
        .store
        .set_bandwidth_policy(&account, crypto::BandwidthMode::Blocked, 0, 0)
        .unwrap();
    // An already issued credential stays usable offline and retains its policy.
    let old = crypto::verify_access(
        tokens["device_credential"].as_str().unwrap(),
        &app.issuer,
        &jwks,
    )
    .unwrap();
    assert_eq!(old.bandwidth, Some(policy));
    let form = format!(
        "client_id=aih-herd&grant_type=refresh_token&refresh_token={}",
        tokens["refresh_token"].as_str().unwrap()
    );
    let (status, refreshed) = post(app.clone(), &key, "/oauth/token", &form).await;
    assert_eq!(status, StatusCode::OK);
    for field in ["device_credential", "access_token"] {
        let claims =
            crypto::verify_access(refreshed[field].as_str().unwrap(), &app.issuer, &jwks).unwrap();
        assert_eq!(claims.bandwidth, Some(changed.clone()));
    }
}

#[tokio::test]
async fn device_grant_requires_consent_and_issues_verifiable_bound_tokens() {
    let (_dir, app, key) = fixture();
    let (status, d) = post(
        app.clone(),
        &key,
        "/oauth/device_authorization",
        "client_id=aih-herd&scope=relay%3Aconnect",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let body = format!(
        "client_id=aih-herd&grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code={}",
        d["device_code"].as_str().unwrap()
    );
    let (_, pending) = post(app.clone(), &key, "/oauth/token", &body).await;
    assert_eq!(pending["error"], "authorization_pending");
    let account = approve(&app, d["user_code"].as_str().unwrap());
    app.store
        .0
        .lock()
        .unwrap()
        .execute("UPDATE devices SET last_poll=0", [])
        .unwrap();
    let (status, t) = post(app.clone(), &key, "/oauth/token", &body).await;
    assert_eq!(status, StatusCode::OK);
    let access = t["access_token"].as_str().unwrap();
    let claims =
        crypto::verify_access(access, &app.issuer, &json!({"keys":[app.signer.jwk]})).unwrap();
    assert_eq!(claims.sub, account);
    assert_eq!(claims.scope, "relay:connect");
    assert_eq!(claims.bandwidth, Some(crypto::BandwidthPolicy::default()));
    assert_eq!(
        t["account"],
        json!({"id":account,"provider":"github","display":"alice","emails":[]})
    );
    let (jkt, _) = crypto::verify_dpop(
        &key.proof(
            "POST",
            "https://relay.example/v1/tunnel-sessions",
            Some(access),
        )
        .unwrap(),
        "POST",
        "https://relay.example/v1/tunnel-sessions",
        Some(access),
    )
    .unwrap();
    assert_eq!(claims.cnf.jkt, jkt);
    let (_, repeat) = post(app.clone(), &key, "/oauth/token", &body).await;
    assert_eq!(repeat["error"], "invalid_grant");
    assert!(crypto::verify_access(
        access,
        "https://evil.example",
        &json!({"keys":[app.signer.jwk]})
    )
    .is_err());
    let durable = crypto::verify_access(
        t["device_credential"].as_str().unwrap(),
        &app.issuer,
        &json!({"keys":[app.signer.jwk]}),
    )
    .unwrap();
    assert_eq!(durable.deadline(), u64::MAX);
    assert_eq!(durable.bandwidth, claims.bandwidth);
    assert_eq!(durable.cnf.jkt, jkt);
    assert_eq!(durable.iat, t["issued_at"].as_u64().unwrap());
    let refresh = t["refresh_token"].as_str().unwrap();
    let form = format!("client_id=aih-herd&grant_type=refresh_token&refresh_token={refresh}");
    let (status, next) = post(app.clone(), &key, "/oauth/token", &form).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(next["device_credential"], t["device_credential"]);
    assert_eq!(next["issued_at"], t["issued_at"]);
    let (_, reuse) = post(app.clone(), &key, "/oauth/token", &form).await;
    assert_eq!(reuse["error"], "invalid_grant");
    let (_, revoked) = post(
        app.clone(),
        &key,
        "/oauth/token",
        &format!(
            "client_id=aih-herd&grant_type=refresh_token&refresh_token={}",
            next["refresh_token"].as_str().unwrap()
        ),
    )
    .await;
    assert_eq!(revoked["error"], "invalid_grant");
    assert!(app
        .store
        .revoked()
        .unwrap()
        .contains(durable.credential_id.as_ref().unwrap()));
}
#[test]
fn proof_rejects_wrong_target_method_token_and_key() {
    let (_d, app, key) = fixture();
    let proof = key
        .proof("POST", "https://relay.example/a", Some("token"))
        .unwrap();
    for (method, url, token) in [
        ("GET", "https://relay.example/a", Some("token")),
        ("POST", "https://evil.example/a", Some("token")),
        ("POST", "https://relay.example/a", Some("other")),
        ("POST", "https://relay.example/a", None),
    ] {
        assert!(crypto::verify_dpop(&proof, method, url, token).is_err());
    }
    let (jkt, p) =
        crypto::verify_dpop(&proof, "POST", "https://relay.example/a", Some("token")).unwrap();
    assert!(app.store.proof(&jkt, &p.jti).unwrap());
    assert!(!app.store.proof(&jkt, &p.jti).unwrap());
    let mutated = format!("{}x", &proof[..proof.len() - 1]);
    assert!(
        crypto::verify_dpop(&mutated, "POST", "https://relay.example/a", Some("token")).is_err()
    );
}
#[test]
fn oauth_state_is_single_use_provider_and_browser_bound() {
    let (_d, app, _) = fixture();
    let (state, _, _) = app.store.flow("github", "12345-ABCDE", "browser").unwrap();
    assert!(app
        .store
        .take_flow(&state, "google", "browser")
        .unwrap()
        .is_none());
    assert!(app
        .store
        .take_flow(&state, "github", "attacker")
        .unwrap()
        .is_none());
    assert!(app
        .store
        .take_flow(&state, "github", "browser")
        .unwrap()
        .is_some());
    assert!(app
        .store
        .take_flow(&state, "github", "browser")
        .unwrap()
        .is_none());
}
#[test]
fn polling_expiry_denial_and_key_binding() {
    let (_d, app, _) = fixture();
    let (secret, code) = app.store.device("key").unwrap();
    assert_eq!(
        app.store.poll(&secret, "wrong").unwrap(),
        Err(GrantError::Invalid)
    );
    assert_eq!(
        app.store.poll(&secret, "key").unwrap(),
        Err(GrantError::Pending)
    );
    assert_eq!(
        app.store.poll(&secret, "key").unwrap(),
        Err(GrantError::SlowDown)
    );
    let (s, _, _) = app.store.flow("github", &code, "b").unwrap();
    let f = app.store.take_flow(&s, "github", "b").unwrap().unwrap();
    let c = app.store.consent(&f, "123", "alice").unwrap();
    assert!(!app.store.decide(&c, "attacker", true).unwrap());
    assert!(app.store.decide(&c, "b", false).unwrap());
    app.store
        .0
        .lock()
        .unwrap()
        .execute("UPDATE devices SET last_poll=0", [])
        .unwrap();
    assert_eq!(
        app.store.poll(&secret, "key").unwrap(),
        Err(GrantError::Denied)
    );
    let (secret, _) = app.store.device("key").unwrap();
    app.store
        .0
        .lock()
        .unwrap()
        .execute("UPDATE devices SET expires=0", [])
        .unwrap();
    assert_eq!(
        app.store.poll(&secret, "key").unwrap(),
        Err(GrantError::Expired)
    );
}
#[test]
fn signing_keys_and_revocations_survive_restart() {
    let (dir, app, _) = fixture();
    let (secret, code) = app.store.device("key").unwrap();
    approve(&app, &code);
    let (_, refresh) = app.store.poll(&secret, "key").unwrap().unwrap();
    app.store.revoke(&refresh, "key").unwrap();
    let token = app.signer.access(&app.issuer, "account", "key").unwrap();
    drop(app);
    let db = Store::open(&dir.path().join("db")).unwrap();
    assert!(db.rotate(&refresh, "key").unwrap().is_none());
    let signer = SigningKey::load(&dir.path().join("sign.der")).unwrap();
    assert!(crypto::verify_access(
        &token,
        "https://auth.example",
        &json!({"keys":[signer.jwk]})
    )
    .is_ok());
}
#[tokio::test]
async fn csrf_and_missing_proofs_are_rejected_and_pages_are_private() {
    let (_d, app, _) = fixture();
    let router = web::router(app);
    for path in ["/oauth/device_authorization", "/login/github", "/consent"] {
        let body = if path == "/oauth/device_authorization" {
            "client_id=aih-herd&scope=relay%3Aconnect"
        } else if path == "/login/github" {
            "user_code=12345&csrf=x"
        } else {
            "id=x&csrf=x&decision=allow"
        };
        let r = router
            .clone()
            .oneshot(
                Request::post(path)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    }
    let r = router
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.headers()["cache-control"], "no-store");
    assert_eq!(r.headers()["x-frame-options"], "DENY");
    assert_eq!(r.headers()["referrer-policy"], "strict-origin");
    assert!(r.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .contains("form-action 'self' https://github.com https://accounts.google.com https://appleid.apple.com;"));
    let c = r.headers()["set-cookie"].to_str().unwrap();
    assert!(c.contains("Secure; HttpOnly; SameSite=None"));
}
#[tokio::test]
async fn apple_callback_recovery_preserves_browser_binding_expiry_and_single_use() {
    let (_d, app, _) = fixture();
    let browser = crypto::random();
    let (state, _, _) = app.store.flow("apple", "12345-ABCDE", &browser).unwrap();
    let router = web::router(app.clone());
    // A cookie-less POST (including an expired browser session), another
    // browser, and an unknown state all get recovery instructions, not access.
    for (cookie, incoming_state) in [
        (None, state.as_str()),
        (Some(crypto::random()), state.as_str()),
        (Some(browser.clone()), "unknown-state"),
    ] {
        let mut req = Request::post("/callback/apple")
            .header("content-type", "application/x-www-form-urlencoded");
        if let Some(cookie) = cookie {
            req = req.header("cookie", format!("__Host-aih-login={cookie}"));
        }
        let r = router
            .clone()
            .oneshot(
                req.body(Body::from(format!(
                    "state={incoming_state}&error=access_denied"
                )))
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        assert!(r.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html"));
        assert!(r.headers().get("set-cookie").is_none());
        let body =
            String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert!(body.contains("aih login"));
        assert!(!body.contains(&state));
    }
    // Invalid requests did not consume the real owner's flow. Use a provider
    // cancellation response so the real callback path needs no network mock.
    for expected in [StatusCode::OK, StatusCode::BAD_REQUEST] {
        let r = router
            .clone()
            .oneshot(
                Request::post("/callback/apple")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .header("cookie", format!("__Host-aih-login={browser}"))
                    .body(Body::from(format!("state={state}&error=access_denied")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), expected);
    }
    let (expired, _, _) = app.store.flow("apple", "12345-ABCDE", &browser).unwrap();
    app.store
        .0
        .lock()
        .unwrap()
        .execute("UPDATE flows SET expires=0", [])
        .unwrap();
    let r = router
        .oneshot(
            Request::post("/callback/apple")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("cookie", format!("__Host-aih-login={browser}"))
                .body(Body::from(format!("state={expired}&error=access_denied")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        app.store
            .0
            .lock()
            .unwrap()
            .query_row("SELECT count(*) FROM identities", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn provider_configuration_and_pkce() {
    let (_d, app, _) = fixture();
    let p = &app.providers["github"];
    for name in ["github", "google", "apple"] {
        let url = p
            .authorize(name, &app.issuer, "state", "verifier", "nonce")
            .unwrap();
        let q = url
            .query_pairs()
            .collect::<std::collections::HashMap<_, _>>();
        assert_eq!(q["state"], "state");
        assert_eq!(
            q["scope"],
            match name {
                "google" => "openid profile email",
                "apple" => "email",
                _ => "user:email",
            }
        );
        assert_eq!(
            q["redirect_uri"],
            format!("https://auth.example/callback/{name}")
        );
        if name != "apple" {
            assert_eq!(q["code_challenge"], crypto::hash("verifier"));
            assert_eq!(q["code_challenge_method"], "S256");
        } else {
            assert_eq!(q["response_mode"], "form_post");
        }
    }
    assert!(provider::load(None).unwrap().is_empty());
    assert_eq!(web::escape("<script>'&"), "&lt;script&gt;&#39;&amp;");
}

#[test]
fn durable_credentials_keep_original_time_and_enforce_optional_renewal() {
    let (_d, app, _) = fixture();
    let issued = crypto::now() - 10 * 365 * 86400;
    let keys = json!({"keys":[app.signer.jwk]});
    let forever = app
        .signer
        .device(&app.issuer, "account", "key", "enrollment", issued, None)
        .unwrap();
    let c = crypto::verify_access(&forever, &app.issuer, &keys).unwrap();
    assert_eq!(c.iat, issued);
    assert_eq!(c.deadline(), u64::MAX);
    for (renewal, valid) in [(crypto::now() - 1, false), (crypto::now() + 3600, true)] {
        let token = app
            .signer
            .device(
                &app.issuer,
                "account",
                "key",
                "enrollment",
                issued,
                Some(renewal),
            )
            .unwrap();
        assert_eq!(
            crypto::verify_access(&token, &app.issuer, &keys).is_ok(),
            valid
        );
    }
    assert!(crypto::verify_access(&forever, "https://wrong.example", &keys).is_err());
    let future = app
        .signer
        .device(
            &app.issuer,
            "account",
            "key",
            "enrollment",
            crypto::now() + 120,
            None,
        )
        .unwrap();
    assert!(crypto::verify_access(&future, &app.issuer, &keys).is_err());
}

#[test]
fn renewal_policy_is_persistent_and_cannot_be_extended_by_refresh() {
    let (dir, app, _) = fixture();
    let (device, code) = app.store.device("key").unwrap();
    approve(&app, &code);
    let (_, refresh) = app
        .store
        .poll_with_renewal(&device, "key", Some(7))
        .unwrap()
        .unwrap();
    let original = app.store.enrollment(&refresh).unwrap();
    assert_eq!(original.2, Some(original.1 + 7 * 86400));
    let (_, next) = app.store.rotate(&refresh, "key").unwrap().unwrap();
    assert_eq!(app.store.enrollment(&next).unwrap(), original);
    let reopened = Store::open(&dir.path().join("db")).unwrap();
    assert_eq!(reopened.enrollment(&next).unwrap(), original);
    app.store.revoke(&next, "key").unwrap();
    assert!(app.store.revoked().unwrap().contains(&original.0));
}

#[test]
fn cleanup_prunes_herd_entries_not_refreshed_for_thirty_days() {
    let dir = tempfile::tempdir().unwrap();
    let db = Store::open(&dir.path().join("db")).unwrap();
    db.put_entry("fresh", "account", b"a").unwrap();
    db.put_entry("stale", "account", b"b").unwrap();
    db.0.lock()
        .unwrap()
        .execute(
            "UPDATE herd_entries SET updated=? WHERE enrollment='stale'",
            [crypto::now() as i64 - 31 * 86400],
        )
        .unwrap();
    db.cleanup().unwrap();
    let left: Vec<String> =
        db.0.lock()
            .unwrap()
            .prepare("SELECT enrollment FROM herd_entries")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
    assert_eq!(left, vec!["fresh".to_string()]);
}

#[test]
fn migration_preserves_live_old_logins_but_never_resurrects_expired_ones() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let db = Store::open(&path).unwrap();
    let issued = crypto::now() - 86400;
    db.0.lock()
        .unwrap()
        .execute(
            "INSERT INTO refresh(secret,family,account,jkt,expires) VALUES (?,?,?,?,?)",
            rusqlite::params![
                crypto::hash("live"),
                "live-family",
                "account",
                "key",
                (issued + 30 * 86400) as i64
            ],
        )
        .unwrap();
    db.0.lock()
        .unwrap()
        .execute(
            "INSERT INTO refresh(secret,family,account,jkt,expires) VALUES (?,?,?,?,?)",
            rusqlite::params![
                crypto::hash("expired"),
                "expired-family",
                "account",
                "key",
                crypto::now() as i64 - 1
            ],
        )
        .unwrap();
    drop(db);
    let db = Store::open(&path).unwrap();
    assert_eq!(
        db.enrollment("live").unwrap(),
        ("live-family".into(), issued, None)
    );
    assert!(db.rotate("expired", "key").unwrap().is_none());
    let (_, next) = db.rotate("live", "key").unwrap().unwrap();
    drop(db);
    let db = Store::open(&path).unwrap();
    assert_eq!(
        db.enrollment(&next).unwrap(),
        ("live-family".into(), issued, None)
    );
}

#[test]
fn an_identity_keeps_its_canonical_account_and_origin_across_sign_ins() {
    let (_dir, app, _) = fixture();
    let sign_in = |display: &str| {
        let (_, code) = app.store.device("jkt").unwrap();
        let (state, _, _) = app.store.flow("github", &code, "browser").unwrap();
        let flow = app
            .store
            .take_flow(&state, "github", "browser")
            .unwrap()
            .unwrap();
        let consent = app.store.consent(&flow, "123", display).unwrap();
        let account = app
            .store
            .get_consent(&consent, "browser")
            .unwrap()
            .unwrap()
            .account;
        account
    };
    let first = sign_in("alice");
    let second = sign_in("alice-renamed");
    assert_eq!(first, second);
    assert_eq!(first.len(), crypto::random().len());
    let a = app.store.account(&first).unwrap();
    assert_eq!(
        (a.provider.as_str(), a.display.as_str()),
        ("github", "alice-renamed")
    );
    let created: i64 = app
        .store
        .0
        .lock()
        .unwrap()
        .query_row(
            "SELECT created_at FROM accounts WHERE id=?",
            [&first],
            |r| r.get(0),
        )
        .unwrap();
    assert!(created > 0);
}

async fn native_request(app: Arc<App>, key: &ProofKey, client: &str) -> (String, String) {
    let verifier = crypto::random();
    let proof = key
        .proof("POST", "https://auth.example/oauth/token", None)
        .unwrap();
    let (jkt, _) =
        crypto::verify_dpop(&proof, "POST", "https://auth.example/oauth/token", None).unwrap();
    let mut uri = url::Url::parse("https://auth.example/oauth/authorize").unwrap();
    uri.query_pairs_mut().extend_pairs([
        ("client_id", client),
        ("redirect_uri", aih_auth::native::redirect(client).unwrap()),
        ("response_type", "code"),
        ("scope", "herd:connect"),
        ("state", "01234567890123456789"),
        ("code_challenge", &crypto::hash(&verifier)),
        ("code_challenge_method", "S256"),
        ("dpop_jkt", &jkt),
    ]);
    let response = web::router(app)
        .oneshot(
            Request::get(format!("/oauth/authorize?{}", uri.query().unwrap()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = response.headers()["location"].to_str().unwrap();
    (
        location
            .strip_prefix("/activate?user_code=")
            .unwrap()
            .to_string(),
        verifier,
    )
}
#[tokio::test]
async fn mobile_consent_document_allows_its_callback_redirect() {
    for client in ["aih-ios", "aih-android"] {
        let (_dir, app, key) = fixture();
        let (code, _) = native_request(app.clone(), &key, client).await;
        let browser = crypto::random();
        let (state, _, _) = app.store.flow("github", &code, &browser).unwrap();
        let flow = app
            .store
            .take_flow(&state, "github", &browser)
            .unwrap()
            .unwrap();
        let id = app.store.consent(&flow, "123", "Alice").unwrap();
        let router = web::router(app);
        let document = router
            .clone()
            .oneshot(
                Request::get(format!("/consent?id={id}"))
                    .header("cookie", format!("__Host-aih-login={browser}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(document.status(), StatusCode::OK);
        let policy = document.headers()["content-security-policy"]
            .to_str()
            .unwrap();
        assert!(policy.contains("form-action 'self' https://aiherd.dev;"));
        assert!(policy.contains("style-src 'unsafe-inline'"));
        let redirect = router
            .oneshot(
                Request::post("/consent")
                    .header("cookie", format!("__Host-aih-login={browser}"))
                    .header("origin", "https://auth.example")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "id={id}&csrf={}&decision=allow",
                        crypto::hash(&browser)
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(redirect.status(), StatusCode::SEE_OTHER);
        assert!(redirect.headers()["location"]
            .to_str()
            .unwrap()
            .starts_with(aih_auth::native::redirect(client).unwrap()));
    }
}
#[tokio::test]
async fn native_pkce_is_single_use_key_bound_and_cannot_authorize_a_relay() {
    for client in ["aih-ios", "aih-android"] {
        let (dir, app, key) = fixture();
        let (code, verifier) = native_request(app.clone(), &key, client).await;
        let account = approve(&app, &code);
        let url = aih_auth::native::finish(&app, &code, true)
            .unwrap()
            .unwrap();
        let url = url::Url::parse(&url).unwrap();
        let query = url
            .query_pairs()
            .collect::<std::collections::HashMap<_, _>>();
        assert_eq!(query["state"], "01234567890123456789");
        assert_eq!(query["iss"], app.issuer);
        let authorization_code = &query["code"];
        let body=format!("client_id={client}&grant_type=authorization_code&code={authorization_code}&code_verifier={verifier}&redirect_uri={}",aih_auth::native::redirect(client).unwrap());
        let wrong = ProofKey::load(&dir.path().join("wrong.der")).unwrap();
        assert_eq!(
            post(app.clone(), &wrong, "/oauth/token", &body).await.1["error"],
            "invalid_grant"
        );
        assert_eq!(
            post(
                app.clone(),
                &key,
                "/oauth/token",
                &body.replace(&verifier, &crypto::random())
            )
            .await
            .1["error"],
            "invalid_grant"
        );
        assert_eq!(
            post(
                app.clone(),
                &key,
                "/oauth/token",
                &body.replace(
                    aih_auth::native::redirect(client).unwrap(),
                    "https://evil.example"
                )
            )
            .await
            .1["error"],
            "invalid_grant"
        );
        let (status, tokens) = post(app.clone(), &key, "/oauth/token", &body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(tokens["scope"], "herd:connect");
        assert_eq!(tokens["account"]["id"], account);
        let credential = tokens["device_credential"].as_str().unwrap();
        let keys = json!({"keys":[app.signer.jwk]});
        assert!(crypto::verify_access(credential, &app.issuer, &keys).is_err());
        let claims = crypto::verify_mobile(credential, &app.issuer, &keys).unwrap();
        assert_eq!(claims.client_id, client);
        assert_eq!(
            post(app.clone(), &key, "/oauth/token", &body).await.1["error"],
            "invalid_grant"
        );
        let refresh = tokens["refresh_token"].as_str().unwrap();
        assert_eq!(
            post(
                app.clone(),
                &key,
                "/oauth/token",
                &format!("client_id=aih-herd&grant_type=refresh_token&refresh_token={refresh}")
            )
            .await
            .1["error"],
            "invalid_grant"
        );
        let renewal = post(
            app.clone(),
            &key,
            "/oauth/token",
            &format!("client_id={client}&grant_type=refresh_token&refresh_token={refresh}"),
        )
        .await;
        assert_eq!(renewal.0, StatusCode::OK);
        assert_eq!(renewal.1["issued_at"], tokens["issued_at"]);
        let refresh = renewal.1["refresh_token"].as_str().unwrap();
        assert_eq!(
            post(
                app.clone(),
                &key,
                "/oauth/revoke",
                &format!("client_id={client}&token={refresh}")
            )
            .await
            .0,
            StatusCode::OK
        );
        assert!(app
            .store
            .revoked()
            .unwrap()
            .contains(&claims.credential_id.unwrap()));
    }
}
#[tokio::test]
async fn account_site_requires_csrf_and_linking_never_merges_existing_accounts() {
    let (_dir, app, key) = fixture();
    let (_, code) = app.store.device("management").unwrap();
    let account = approve(&app, &code);
    let browser = crypto::random();
    aih_auth::native::remember(&app, &browser, &account).unwrap();
    let id = aih_auth::native::link_pending_with_emails(
        &app,
        &browser,
        &account,
        "google",
        "second-subject",
        "Alice",
        &[provider::Email {
            email: "linked@example.com".into(),
            verified: true,
        }],
    )
    .unwrap();
    let call = |path: &str, body: String, origin: bool| {
        let router = web::router(app.clone());
        let mut request = Request::post(path)
            .header("cookie", format!("__Host-aih-login={browser}"))
            .header("content-type", "application/x-www-form-urlencoded");
        if origin {
            request = request.header("origin", "https://auth.example");
        }
        async move {
            router
                .oneshot(request.body(Body::from(body)).unwrap())
                .await
                .unwrap()
        }
    };
    let form = format!("csrf={}&id={id}", crypto::hash(&browser));
    assert_eq!(
        call("/account/link", form.clone(), false).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call("/account/link", form.clone(), true).await.status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        call("/account/link", form, true).await.status(),
        StatusCode::BAD_REQUEST
    );
    let linked: String = app
        .store
        .0
        .lock()
        .unwrap()
        .query_row(
            "SELECT account FROM identities WHERE provider='google' AND subject='second-subject'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(linked, account);
    let who = app.store.account(&account).unwrap();
    assert_eq!(who.provider, "github");
    assert_eq!(who.emails[0].email, "linked@example.com");
    app.store
        .0
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO identities VALUES ('apple','already-owned','other-account')",
            [],
        )
        .unwrap();
    let id =
        aih_auth::native::link_pending(&app, &browser, &account, "apple", "already-owned", "Alice")
            .unwrap();
    assert_eq!(
        call(
            "/account/link",
            format!("csrf={}&id={id}", crypto::hash(&browser)),
            true
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
    let request = Request::get("/account")
        .header("cookie", format!("__Host-aih-login={browser}"))
        .body(Body::empty())
        .unwrap();
    let response = web::router(app.clone()).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("Linked sign-ins"));
    let (_, code) = app.store.device("another").unwrap();
    approve(&app, &code);
    let proof = key
        .proof("POST", "https://auth.example/oauth/token", None)
        .unwrap();
    let (jkt, _) =
        crypto::verify_dpop(&proof, "POST", "https://auth.example/oauth/token", None).unwrap();
    let (secret, code) = app.store.device(&jkt).unwrap();
    approve(&app, &code);
    let (_, refresh) = app.store.poll(&secret, &jkt).unwrap().unwrap();
    let (enrollment, _, _) = app.store.enrollment(&refresh).unwrap();
    assert_eq!(
        call(
            "/account/revoke",
            format!("csrf={}&id={enrollment}", crypto::hash(&browser)),
            true
        )
        .await
        .status(),
        StatusCode::SEE_OTHER
    );
    assert!(app.store.revoked().unwrap().contains(&enrollment));
    assert_eq!(
        call(
            "/account/logout",
            format!("csrf={}", crypto::hash(&browser)),
            true
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert!(aih_auth::native::browser_account(&app, &browser)
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn a_herd_entry_is_listed_only_to_its_account_and_only_while_the_herd_is_enrolled() {
    let (dir, app, key) = fixture();
    let (jkt, _) = crypto::verify_dpop(
        &key.proof("POST", "https://x", None).unwrap(),
        "POST",
        "https://x",
        None,
    )
    .unwrap();
    let (secret, code) = app.store.device(&jkt).unwrap();
    let account = approve(&app, &code);
    let (_, refresh) = app.store.poll(&secret, &jkt).unwrap().unwrap();
    let (id, issued, renewal) = app.store.enrollment(&refresh).unwrap();
    let herd = app
        .signer
        .device(&app.issuer, &account, &jkt, &id, issued, renewal)
        .unwrap();
    let send =
        |method: &'static str, path: &'static str, token: String, k: &ProofKey, body: Vec<u8>| {
            let uri = format!("{}{path}", app.issuer);
            let proof = k.proof(method, &uri, Some(&token)).unwrap();
            let router = web::router(app.clone());
            async move {
                router
                    .oneshot(
                        Request::builder()
                            .method(method)
                            .uri(path)
                            .header("authorization", format!("DPoP {token}"))
                            .header("dpop", proof)
                            .body(Body::from(body))
                            .unwrap(),
                    )
                    .await
                    .unwrap()
            }
        };
    assert_eq!(
        send(
            "PUT",
            "/v1/herd-entry",
            herd.clone(),
            &key,
            b"entry-v1".to_vec()
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        send(
            "PUT",
            "/v1/herd-entry",
            herd.clone(),
            &key,
            b"entry-v2".to_vec()
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        send("PUT", "/v1/herd-entry", herd.clone(), &key, vec![0; 1025])
            .await
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );

    let fetched = send("GET", "/v1/herd-entry", herd.clone(), &key, vec![]).await;
    assert_eq!(fetched.status(), StatusCode::OK);
    assert_eq!(
        fetched
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        b"entry-v2"
    );
    assert_eq!(
        send(
            "GET",
            "/v1/herd-entry",
            herd.clone(),
            &ProofKey::load(&dir.path().join("wrong-key.der")).unwrap(),
            vec![]
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    app.store
        .0
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO enrollments(id,account,jkt,issued_at) VALUES ('another-herd',?,?,?)",
            rusqlite::params![account, jkt, issued as i64],
        )
        .unwrap();
    let another = app
        .signer
        .device(&app.issuer, &account, &jkt, "another-herd", issued, None)
        .unwrap();
    assert_eq!(
        send("GET", "/v1/herd-entry", another, &key, vec![])
            .await
            .status(),
        StatusCode::NOT_FOUND,
        "same-account enrollment cannot read another herd entry"
    );
    let phone_key = ProofKey::load(&dir.path().join("phone.der")).unwrap();
    let (phone_jkt, _) = crypto::verify_dpop(
        &phone_key.proof("POST", "https://x", None).unwrap(),
        "POST",
        "https://x",
        None,
    )
    .unwrap();
    let phone = app
        .signer
        .device_for_client(
            &app.issuer,
            &account,
            &phone_jkt,
            "phone-enrollment",
            issued,
            None,
            "aih-ios",
        )
        .unwrap();
    app.store.0.lock().unwrap().execute(
        "INSERT INTO enrollments(id,account,jkt,issued_at,client_id) VALUES ('phone-enrollment',?,?,?,'aih-ios')",
        rusqlite::params![account, phone_jkt, issued as i64]).unwrap();
    assert_eq!(
        send("GET", "/v1/herd-entry", phone.clone(), &phone_key, vec![])
            .await
            .status(),
        StatusCode::UNAUTHORIZED,
        "phone cannot read herd-owned entry"
    );
    let listed = send("GET", "/v1/herds", phone.clone(), &phone_key, vec![]).await;
    assert_eq!(listed.status(), StatusCode::OK);
    let value: Value =
        serde_json::from_slice(&listed.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(value, json!({"herds":["656e7472792d7632"]}));

    assert_eq!(
        send("GET", "/v1/herds", herd.clone(), &key, vec![])
            .await
            .status(),
        StatusCode::UNAUTHORIZED,
        "a herd credential cannot list"
    );
    assert_eq!(
        send(
            "PUT",
            "/v1/herd-entry",
            phone.clone(),
            &phone_key,
            b"x".to_vec()
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED,
        "a phone cannot publish"
    );

    let other = app
        .signer
        .device_for_client(
            &app.issuer,
            "someone-else",
            &phone_jkt,
            "phone-enrollment",
            issued,
            None,
            "aih-ios",
        )
        .unwrap();
    assert_eq!(
        send("GET", "/v1/herds", other, &phone_key, vec![])
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );

    app.store.revoke(&refresh, &jkt).unwrap();
    let after = send("GET", "/v1/herds", phone.clone(), &phone_key, vec![]).await;
    let value: Value =
        serde_json::from_slice(&after.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(value, json!({"herds":[]}), "a revoked herd is never listed");
}

#[test]
fn email_metadata_joins_identities_without_merging_accounts() {
    let (dir, app, _) = fixture();
    let sign_in = |subject: &str, emails: &[provider::Email]| {
        let (_, code) = app.store.device("jkt").unwrap();
        let (state, _, _) = app.store.flow("google", &code, "browser").unwrap();
        let flow = app
            .store
            .take_flow(&state, "google", "browser")
            .unwrap()
            .unwrap();
        let consent = app
            .store
            .consent_with_emails(&flow, subject, "Alice", emails)
            .unwrap();
        app.store
            .get_consent(&consent, "browser")
            .unwrap()
            .unwrap()
            .account
    };
    let emails = vec![provider::Email {
        email: "alice@example.com".into(),
        verified: true,
    }];
    let first = sign_in("first", &emails);
    let second = sign_in("second", &emails);
    assert_ne!(first, second);
    assert_eq!(sign_in("first", &[]), first);
    let account = app.store.account(&first).unwrap();
    assert_eq!(account.emails[0].email, "alice@example.com");
    assert!(account.emails[0].verified);
    let changed = vec![provider::Email {
        email: "changed@example.com".into(),
        verified: false,
    }];
    assert_eq!(sign_in("first", &changed), first);
    assert_eq!(
        app.store.account(&first).unwrap().emails[0].email,
        "changed@example.com"
    );
    // An explicitly linked identity contributes its own emails to the account.
    let db = app.store.0.lock().unwrap();
    db.execute(
        "INSERT INTO identities VALUES ('apple','linked',?)",
        [&first],
    )
    .unwrap();
    Store::save_identity_emails(&db, "apple", "linked", &emails).unwrap();
    drop(db);
    assert_eq!(app.store.account(&first).unwrap().emails.len(), 2);
    // Migrations and reopen preserve old credentials and joined metadata.
    let reopened = Store::open(&dir.path().join("db")).unwrap();
    assert_eq!(
        reopened.account(&first).unwrap(),
        app.store.account(&first).unwrap()
    );
}

#[tokio::test]
async fn account_deletion_removes_personal_data_and_revokes_all_enrollments() {
    let (dir, app, key) = fixture();
    let uri = format!("{}/v1/account", app.issuer);
    let proof = key.proof("GET", &uri, None).unwrap();
    let (jkt, _) = crypto::verify_dpop(&proof, "GET", &uri, None).unwrap();
    let (secret, code) = app.store.device(&jkt).unwrap();
    let account = approve(&app, &code);
    let (_, refresh) = app.store.poll(&secret, &jkt).unwrap().unwrap();
    let (id, issued, renewal) = app.store.enrollment(&refresh).unwrap();
    let token = app
        .signer
        .device_for_client(&app.issuer, &account, &jkt, &id, issued, renewal, "aih-ios")
        .unwrap();
    let second = "another-enrollment";
    {
        let db = app.store.0.lock().unwrap();
        Store::save_identity_emails(
            &db,
            "github",
            "123",
            &[provider::Email {
                email: "alice@example.com".into(),
                verified: true,
            }],
        )
        .unwrap();
        db.execute(
            "INSERT INTO enrollments(id,account,jkt,issued_at) VALUES (?,?,?,?)",
            rusqlite::params![second, account, jkt, issued as i64],
        )
        .unwrap();
        db.execute(
            "INSERT INTO accounts VALUES ('other','google','other-subject','Other',0)",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO identities VALUES ('google','other-subject','other')",
            [],
        )
        .unwrap();
    }
    app.store.put_entry(&id, &account, b"secret-entry").unwrap();
    aih_auth::native::remember(&app, "session", &account).unwrap();
    aih_auth::native::link_pending(&app, "session", &account, "google", "pending", "Pending")
        .unwrap();
    let (pending, code) = app.store.device(&jkt).unwrap();
    approve(&app, &code);
    let call = |proof: Option<String>| {
        let router = web::router(app.clone());
        let mut r = Request::delete("/v1/account").header("authorization", format!("DPoP {token}"));
        if let Some(proof) = proof {
            r = r.header("dpop", proof);
        }
        async move {
            router
                .oneshot(r.body(Body::empty()).unwrap())
                .await
                .unwrap()
        }
    };
    assert!(!call(None).await.status().is_success());
    let wrong = ProofKey::load(&dir.path().join("wrong.der")).unwrap();
    assert!(
        !call(Some(wrong.proof("DELETE", &uri, Some(&token)).unwrap()))
            .await
            .status()
            .is_success()
    );
    assert!(!call(Some(key.proof("GET", &uri, Some(&token)).unwrap()))
        .await
        .status()
        .is_success());
    assert!(app.store.account(&account).is_ok());
    assert_eq!(
        call(Some(key.proof("DELETE", &uri, Some(&token)).unwrap()))
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert!(app.store.account(&account).is_err());
    assert!(app.store.account("other").is_ok());
    assert!(app.store.entries(&account).unwrap().is_empty());
    assert_eq!(app.store.rotate(&refresh, &jkt).unwrap(), None);
    assert_eq!(
        app.store.poll(&pending, &jkt).unwrap(),
        Err(GrantError::Invalid)
    );
    assert!(aih_auth::native::browser_account(&app, "session")
        .unwrap()
        .is_none());
    for table in [
        "identity_emails",
        "consents",
        "devices",
        "refresh",
        "herd_entries",
        "enrollments",
        "identity_links",
        "browser_accounts",
    ] {
        assert_eq!(
            app.store
                .0
                .lock()
                .unwrap()
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0,
            "{table}"
        );
    }
    let reopened = Store::open(&dir.path().join("db")).unwrap();
    assert!(reopened.revoked().unwrap().contains(&id));
    assert!(reopened.revoked().unwrap().contains(&second.into()));
    assert!(!reopened.active_enrollment(&id, &account, &jkt).unwrap());
    assert_eq!(
        call(Some(key.proof("DELETE", &uri, Some(&token)).unwrap()))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn browser_account_deletion_requires_session_origin_and_confirmation() {
    let (_dir, app, _) = fixture();
    let (_, code) = app.store.device("management").unwrap();
    let account = approve(&app, &code);
    let browser = crypto::random();
    aih_auth::native::remember(&app, &browser, &account).unwrap();
    let call = |origin: bool, confirm: &str| {
        let router = web::router(app.clone());
        let mut r = Request::post("/account/delete")
            .header("cookie", format!("__Host-aih-login={browser}"))
            .header("content-type", "application/x-www-form-urlencoded");
        if origin {
            r = r.header("origin", &app.issuer);
        }
        let body = format!("csrf={}&confirm={confirm}", crypto::hash(&browser));
        async move {
            router
                .oneshot(r.body(Body::from(body)).unwrap())
                .await
                .unwrap()
        }
    };
    assert_eq!(
        call(false, "delete").await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(call(true, "no").await.status(), StatusCode::BAD_REQUEST);
    assert!(app.store.account(&account).is_ok());
    assert_eq!(call(true, "delete").await.status(), StatusCode::OK);
    assert!(app.store.account(&account).is_err());
}

#[test]
fn apple_revocation_tokens_are_encrypted_and_bound_to_the_signing_key() {
    let (dir, app, _) = fixture();
    let stored = app
        .signer
        .seal_private("apple-secret-refresh-token")
        .unwrap();
    assert!(!stored.contains("apple-secret-refresh-token"));
    assert_eq!(
        app.signer.open_private(&stored).unwrap(),
        "apple-secret-refresh-token"
    );
    let other = SigningKey::load(&dir.path().join("other-issuer.der")).unwrap();
    assert!(other.open_private(&stored).is_err());
    assert!(app.signer.open_private("invalid").is_err());
}

// Exercise real enrollment issuance for two different provider identities.
fn deletion_identity(app: &App, key: &ProofKey, subject: &str) -> (String, String, String, String) {
    let uri = format!("{}/v1/account", app.issuer);
    let (jkt, _) =
        crypto::verify_dpop(&key.proof("GET", &uri, None).unwrap(), "GET", &uri, None).unwrap();
    let (secret, code) = app.store.device(&jkt).unwrap();
    let (state, _, _) = app.store.flow("github", &code, subject).unwrap();
    let flow = app
        .store
        .take_flow(&state, "github", subject)
        .unwrap()
        .unwrap();
    let consent = app
        .store
        .consent_with_emails(
            &flow,
            subject,
            subject,
            &[provider::Email {
                email: format!("{subject}@example.com"),
                verified: true,
            }],
        )
        .unwrap();
    let account = app
        .store
        .get_consent(&consent, subject)
        .unwrap()
        .unwrap()
        .account;
    assert!(app.store.decide(&consent, subject, true).unwrap());
    let (_, refresh) = app.store.poll(&secret, &jkt).unwrap().unwrap();
    let (id, issued, renewal) = app.store.enrollment(&refresh).unwrap();
    let token = app
        .signer
        .device_for_client(&app.issuer, &account, &jkt, &id, issued, renewal, "aih-ios")
        .unwrap();
    (account, id, jkt, token)
}

#[tokio::test]
async fn deletion_cannot_target_another_account_or_mix_token_and_enrollment_owners() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
    let (dir, app, alice_key) = fixture();
    let bob_key = ProofKey::load(&dir.path().join("bob.der")).unwrap();
    let (alice, alice_id, alice_jkt, alice_token) = deletion_identity(&app, &alice_key, "alice");
    let (bob, bob_id, bob_jkt, bob_token) = deletion_identity(&app, &bob_key, "bob");
    app.store
        .put_entry(&bob_id, &bob, b"bob-private-entry")
        .unwrap();
    let bob_before = app.store.account(&bob).unwrap();
    let uri = format!("{}/v1/account", app.issuer);
    let call = |token: String, proof: String, target: String| {
        let router = web::router(app.clone());
        async move {
            router
                .oneshot(
                    Request::delete(format!("/v1/account?account={target}&id={target}"))
                        .header("authorization", format!("DPoP {token}"))
                        .header("dpop", proof)
                        .header("content-type", "application/json")
                        .header("x-account-id", &target)
                        .body(Body::from(
                            json!({"account":target,"sub":target,"id":target}).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        }
    };
    // A stolen victim token without the victim's device key is insufficient.
    let mut attacks = vec![(
        bob_token.clone(),
        alice_key.proof("DELETE", &uri, Some(&bob_token)).unwrap(),
    )];
    // Even issuer-signed inconsistent claims cannot override enrollment ownership.
    for (account, enrollment, jkt) in [
        (&bob, &alice_id, &alice_jkt),
        (&bob, &bob_id, &alice_jkt),
        (&alice, &bob_id, &alice_jkt),
    ] {
        let token = app
            .signer
            .device_for_client(
                &app.issuer,
                account,
                jkt,
                enrollment,
                crypto::now(),
                None,
                "aih-ios",
            )
            .unwrap();
        let proof = alice_key.proof("DELETE", &uri, Some(&token)).unwrap();
        attacks.push((token, proof));
    }
    // Changing sub in a real token invalidates the issuer signature.
    let parts: Vec<_> = alice_token.split('.').collect();
    let mut payload: Value = serde_json::from_slice(&B64.decode(parts[1]).unwrap()).unwrap();
    payload["sub"] = json!(bob);
    let forged = format!(
        "{}.{}.{}",
        parts[0],
        B64.encode(serde_json::to_vec(&payload).unwrap()),
        parts[2]
    );
    attacks.push((
        forged.clone(),
        alice_key.proof("DELETE", &uri, Some(&forged)).unwrap(),
    ));
    for proof in [
        alice_key.proof("DELETE", &uri, None).unwrap(),
        alice_key.proof("DELETE", &uri, Some(&bob_token)).unwrap(),
        alice_key
            .proof(
                "DELETE",
                &format!("{}/v1/herds", app.issuer),
                Some(&alice_token),
            )
            .unwrap(),
        alice_key.proof("POST", &uri, Some(&alice_token)).unwrap(),
    ] {
        attacks.push((alice_token.clone(), proof));
    }
    let replay = alice_key.proof("DELETE", &uri, Some(&alice_token)).unwrap();
    let (_, claims) = crypto::verify_dpop(&replay, "DELETE", &uri, Some(&alice_token)).unwrap();
    assert!(app.store.proof(&alice_jkt, &claims.jti).unwrap());
    attacks.push((alice_token.clone(), replay));
    let expired = app
        .signer
        .device_for_client(
            &app.issuer,
            &alice,
            &alice_jkt,
            &alice_id,
            crypto::now(),
            Some(crypto::now() - 1),
            "aih-ios",
        )
        .unwrap();
    attacks.push((
        expired.clone(),
        alice_key.proof("DELETE", &uri, Some(&expired)).unwrap(),
    ));
    for (token, proof) in attacks {
        assert!(!call(token, proof, bob.clone()).await.is_success());
        assert!(app.store.account(&alice).is_ok());
        assert_eq!(app.store.account(&bob).unwrap(), bob_before);
    }
    app.store
        .0
        .lock()
        .unwrap()
        .execute("UPDATE enrollments SET revoked=1 WHERE id=?", [&alice_id])
        .unwrap();
    assert!(!call(
        alice_token.clone(),
        alice_key.proof("DELETE", &uri, Some(&alice_token)).unwrap(),
        bob.clone()
    )
    .await
    .is_success());
    assert!(app.store.account(&alice).is_ok());
    app.store
        .0
        .lock()
        .unwrap()
        .execute("UPDATE enrollments SET revoked=0 WHERE id=?", [&alice_id])
        .unwrap();
    // Caller-controlled query, JSON and header IDs cannot select the victim.
    assert_eq!(
        call(
            alice_token.clone(),
            alice_key.proof("DELETE", &uri, Some(&alice_token)).unwrap(),
            bob.clone()
        )
        .await,
        StatusCode::NO_CONTENT
    );
    assert!(app.store.account(&alice).is_err());
    assert_eq!(app.store.account(&bob).unwrap(), bob_before);
    assert!(app
        .store
        .active_enrollment(&bob_id, &bob, &bob_jkt)
        .unwrap());
    assert_eq!(
        app.store.entry(&bob_id).unwrap(),
        Some(b"bob-private-entry".to_vec())
    );
    assert!(!app.store.revoked().unwrap().contains(&bob_id));
}

#[tokio::test]
async fn browser_deletion_cannot_target_another_account_or_use_its_csrf_token() {
    let (dir, app, alice_key) = fixture();
    let bob_key = ProofKey::load(&dir.path().join("bob.der")).unwrap();
    let (alice, _, _, _) = deletion_identity(&app, &alice_key, "alice");
    let (bob, bob_id, bob_jkt, _) = deletion_identity(&app, &bob_key, "bob");
    let alice_browser = crypto::random();
    let bob_browser = crypto::random();
    aih_auth::native::remember(&app, &alice_browser, &alice).unwrap();
    aih_auth::native::remember(&app, &bob_browser, &bob).unwrap();
    let bob_before = app.store.account(&bob).unwrap();
    let call = |browser: String, csrf: String, origin: String| {
        let router = web::router(app.clone());
        let body = format!("csrf={csrf}&confirm=delete&account={bob}&id={bob}");
        async move {
            router
                .oneshot(
                    Request::post("/account/delete")
                        .header("cookie", format!("__Host-aih-login={browser}"))
                        .header("origin", origin)
                        .header("content-type", "application/x-www-form-urlencoded")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        }
    };
    for (browser, csrf, origin) in [
        (
            alice_browser.clone(),
            crypto::hash(&bob_browser),
            app.issuer.clone(),
        ),
        (
            alice_browser.clone(),
            crypto::hash(&alice_browser),
            "https://attacker.example".into(),
        ),
        (
            crypto::hash(&bob_browser),
            crypto::hash(&crypto::hash(&bob_browser)),
            app.issuer.clone(),
        ),
    ] {
        assert!(!call(browser, csrf, origin).await.is_success());
        assert!(app.store.account(&alice).is_ok());
        assert_eq!(app.store.account(&bob).unwrap(), bob_before);
    }
    let response = web::router(app.clone())
        .oneshot(
            Request::get(format!("/account/delete?confirm=delete&account={bob}"))
                .header("cookie", format!("__Host-aih-login={alice_browser}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(app.store.account(&alice).is_ok());
    assert_eq!(
        call(
            alice_browser.clone(),
            crypto::hash(&alice_browser),
            app.issuer.clone()
        )
        .await,
        StatusCode::OK
    );
    assert!(app.store.account(&alice).is_err());
    assert_eq!(app.store.account(&bob).unwrap(), bob_before);
    assert!(app
        .store
        .active_enrollment(&bob_id, &bob, &bob_jkt)
        .unwrap());
    assert_eq!(
        aih_auth::native::browser_account(&app, &bob_browser).unwrap(),
        Some(bob)
    );
}

#[tokio::test]
async fn deleting_pending_apple_links_preserves_tokens_owned_by_other_accounts() {
    let (dir, app, alice_key) = fixture();
    let bob_key = ProofKey::load(&dir.path().join("bob.der")).unwrap();
    let (alice, _, _, token) = deletion_identity(&app, &alice_key, "alice");
    let (bob, _, _, _) = deletion_identity(&app, &bob_key, "bob");
    app.store
        .0
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO identities VALUES ('apple','bob-apple',?)",
            [&bob],
        )
        .unwrap();
    let private_token = app.signer.seal_private("bob-refresh-token").unwrap();
    app.store
        .save_apple_token("bob-apple", &private_token)
        .unwrap();
    app.store
        .save_apple_token("unlinked-apple", "orphan-token")
        .unwrap();
    let browser = crypto::random();
    aih_auth::native::remember(&app, &browser, &alice).unwrap();
    // Link confirmation rejects an identity owned elsewhere, but a pending link
    // can exist before that check. Deletion must not treat it as account ownership.
    for subject in ["bob-apple", "unlinked-apple"] {
        aih_auth::native::link_pending(&app, &browser, &alice, "apple", subject, "Pending")
            .unwrap();
    }
    let response = web::router(app.clone())
        .oneshot(
            Request::delete("/v1/account")
                .header("authorization", format!("DPoP {token}"))
                .header(
                    "dpop",
                    alice_key
                        .proof(
                            "DELETE",
                            &format!("{}/v1/account", app.issuer),
                            Some(&token),
                        )
                        .unwrap(),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(app.store.account(&alice).is_err());
    assert!(app.store.account(&bob).is_ok());
    assert_eq!(
        app.store.apple_tokens(&bob).unwrap(),
        vec![Some(private_token)]
    );
    let token_count: i64 = app
        .store
        .0
        .lock()
        .unwrap()
        .query_row("SELECT count(*) FROM apple_tokens", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        token_count, 1,
        "Only the other account's token should remain"
    );
}

#[tokio::test]
async fn deletion_of_a_legacy_apple_account_requires_reauthentication() {
    let (_dir, app, key) = fixture();
    let uri = format!("{}/v1/account", app.issuer);
    let proof = key.proof("GET", &uri, None).unwrap();
    let (jkt, _) = crypto::verify_dpop(&proof, "GET", &uri, None).unwrap();
    let (secret, code) = app.store.device(&jkt).unwrap();
    let account = approve(&app, &code);
    app.store
        .0
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO identities VALUES ('apple','legacy-apple',?)",
            [&account],
        )
        .unwrap();
    let (_, refresh) = app.store.poll(&secret, &jkt).unwrap().unwrap();
    let (id, issued, renewal) = app.store.enrollment(&refresh).unwrap();
    let token = app
        .signer
        .device_for_client(&app.issuer, &account, &jkt, &id, issued, renewal, "aih-ios")
        .unwrap();
    let r = web::router(app.clone())
        .oneshot(
            Request::delete("/v1/account")
                .header("authorization", format!("DPoP {token}"))
                .header("dpop", key.proof("DELETE", &uri, Some(&token)).unwrap())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let body: Value =
        serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["error"], "reauthenticate_apple");
    assert!(app.store.account(&account).is_ok());
    assert!(app.store.active_enrollment(&id, &account, &jkt).unwrap());
}
