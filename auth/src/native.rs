//! Public native clients use S256 PKCE, fixed HTTPS app links and DPoP keys.
use crate::{
    crypto::{hash, random},
    store::normalize,
    web::{bad, cookie, csrf, escape, page, App, Error},
};
use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Form,
};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;

use std::sync::Arc;

fn now() -> i64 {
    crate::crypto::now() as i64
}

type Result<T> = std::result::Result<T, Error>;
pub fn redirect(client: &str) -> Option<&'static str> {
    match client {
        "aih-ios" => Some("https://aiherd.dev/oauth/ios"),
        "aih-android" => Some("https://aiherd.dev/oauth/android"),
        _ => None,
    }
}
#[derive(Deserialize)]
pub struct Authorization {
    client_id: String,
    redirect_uri: String,
    response_type: String,
    scope: String,
    state: String,
    code_challenge: String,
    code_challenge_method: String,
    dpop_jkt: String,
}
pub async fn authorize(
    State(app): State<Arc<App>>,
    Query(f): Query<Authorization>,
) -> Result<Response> {
    // Never redirect errors to an unvalidated URI.
    if redirect(&f.client_id) != Some(f.redirect_uri.as_str()) {
        return Err(bad("invalid_redirect_uri"));
    }
    if f.response_type != "code"
        || f.scope != "herd:connect"
        || f.code_challenge_method != "S256"
        || !digest(&f.code_challenge)
        || !digest(&f.dpop_jkt)
        || f.state.len() < 16
        || f.state.len() > 256
    {
        return Err(bad("invalid_request"));
    }
    let (_, code) = app.store.device(&f.dpop_jkt)?;
    app.store.0.lock().unwrap().execute("INSERT INTO native_requests(code,client_id,redirect,state,challenge,jkt,expires) VALUES (?,?,?,?,?,?,?)",
        params![normalize(&code),f.client_id,f.redirect_uri,f.state,f.code_challenge,f.dpop_jkt,now()+600])
        .map_err(anyhow::Error::from)?;
    tracing::info!(attempt = %crate::web::attempt(&code), client = %f.client_id, stage = "authorization", outcome = "started", "sign-in attempt");
    Ok(Redirect::to(&format!("/activate?user_code={code}")).into_response())
}
fn digest(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// Called only after browser-bound, explicit consent was consumed.
pub fn finish(app: &App, code: &str, allow: bool) -> Result<Option<String>> {
    let db = app.store.0.lock().unwrap();
    let row: Option<(String,String)> = db.query_row("SELECT redirect,state FROM native_requests WHERE code=? AND expires>? AND authorization_code IS NULL",
        params![normalize(code),now()], |r| Ok((r.get(0)?,r.get(1)?))).optional().map_err(anyhow::Error::from)?;
    let Some((redirect, state)) = row else {
        return Ok(None);
    };
    let token = random();
    if allow {
        db.execute(
            "UPDATE native_requests SET authorization_code=?,expires=? WHERE code=?",
            params![hash(&token), now() + 120, normalize(code)],
        )
        .map_err(anyhow::Error::from)?;
    } else {
        db.execute(
            "DELETE FROM native_requests WHERE code=?",
            [normalize(code)],
        )
        .map_err(anyhow::Error::from)?;
    }
    let mut url = url::Url::parse(&redirect).map_err(anyhow::Error::from)?;
    url.query_pairs_mut()
        .append_pair("state", &state)
        .append_pair("iss", &app.issuer)
        .append_pair(
            if allow { "code" } else { "error" },
            if allow { &token } else { "access_denied" },
        );
    Ok(Some(url.to_string()))
}
#[derive(Deserialize)]
pub struct Exchange {
    pub code: Option<String>,
    pub code_verifier: Option<String>,
    pub redirect_uri: Option<String>,
}
pub fn exchange(
    app: &App,
    client: &str,
    jkt: &str,
    code: &str,
    verifier: &str,
    redirect_uri: &str,
) -> Result<(String, String)> {
    if redirect(client) != Some(redirect_uri)
        || !(43..=128).contains(&verifier.len())
        || !verifier
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-._~".contains(&c))
    {
        return Err(bad("invalid_grant"));
    }
    let mut db = app.store.0.lock().unwrap();
    let tx = db.transaction().map_err(anyhow::Error::from)?;
    let row: Option<(String,String)> = tx.query_row("SELECT n.code,d.account FROM native_requests n JOIN devices d ON d.code=n.code WHERE n.authorization_code=? AND n.client_id=? AND n.redirect=? AND n.challenge=? AND n.jkt=? AND n.expires>? AND d.account IS NOT NULL AND d.denied=0",
        params![hash(code),client,redirect_uri,hash(verifier),jkt,now()], |r| Ok((r.get(0)?,r.get(1)?))).optional().map_err(anyhow::Error::from)?;
    let Some((request, account)) = row else {
        return Err(bad("invalid_grant"));
    };
    tx.execute("DELETE FROM native_requests WHERE code=?", [&request])
        .map_err(anyhow::Error::from)?;
    tx.execute("DELETE FROM devices WHERE code=?", [&request])
        .map_err(anyhow::Error::from)?;
    let enrollment = random();
    let refresh = random();
    let renewal = app.renewal_after_days.map(|d| now() + d as i64 * 86400);
    tx.execute("INSERT INTO enrollments(id,account,jkt,issued_at,renewal_required_at,client_id) VALUES (?,?,?,?,?,?)",params![enrollment,account,jkt,now(),renewal,client]).map_err(anyhow::Error::from)?;
    tx.execute(
        "INSERT INTO refresh(secret,family,account,jkt,expires) VALUES (?,?,?,?,?)",
        params![
            hash(&refresh),
            enrollment,
            account,
            jkt,
            renewal.unwrap_or(i64::MAX)
        ],
    )
    .map_err(anyhow::Error::from)?;
    tx.commit().map_err(anyhow::Error::from)?;
    tracing::info!(attempt = %crate::web::attempt(&request), client, stage = "exchange", outcome = "success", "sign-in result");
    Ok((account, refresh))
}

pub fn enrollment_client(app: &App, refresh: &str) -> Result<Option<String>> {
    app.store.0.lock().unwrap().query_row("SELECT e.client_id FROM enrollments e JOIN refresh r ON r.family=e.id WHERE r.secret=?",[hash(refresh)],|r|r.get(0))
        .optional().map_err(anyhow::Error::from).map_err(Error::from)
}
pub fn browser_account(app: &App, browser: &str) -> Result<Option<String>> {
    app.store
        .0
        .lock()
        .unwrap()
        .query_row(
            "SELECT account FROM browser_accounts WHERE browser=? AND expires>?",
            params![hash(browser), now()],
            |r| r.get(0),
        )
        .optional()
        .map_err(anyhow::Error::from)
        .map_err(Error::from)
}
pub fn remember(app: &App, browser: &str, account: &str) -> Result<()> {
    app.store.0.lock().unwrap().execute("INSERT INTO browser_accounts VALUES (?,?,?) ON CONFLICT(browser) DO UPDATE SET account=excluded.account,expires=excluded.expires",params![hash(browser),account,now()+900]).map_err(anyhow::Error::from)?;
    Ok(())
}
pub async fn management_login(State(app): State<Arc<App>>) -> Result<Response> {
    let (_, code) = app.store.device("account-management")?;
    Ok(Redirect::to(&format!("/activate?user_code={code}")).into_response())
}
pub async fn management(State(app): State<Arc<App>>, headers: HeaderMap) -> Result<Response> {
    let Some(browser) = cookie(&headers) else {
        return Ok(Redirect::to("/account/login").into_response());
    };
    let Some(account) = browser_account(&app, browser)? else {
        return Ok(Redirect::to("/account/login").into_response());
    };
    let who = app.store.account(&account)?;
    let db = app.store.0.lock().unwrap();
    let mut html = format!(
        "<h1>Your account</h1><p>{} via {}</p><p class='fine'>Account {}</p><h2>Enrollments</h2>",
        escape(&who.display),
        escape(&who.provider),
        escape(&who.id)
    );
    for e in &who.emails {
        html.push_str(&format!(
            "<p>{} via {}{}</p>",
            escape(&e.email),
            escape(&e.provider),
            if e.verified { "" } else { " (unverified)" }
        ));
    }
    let mut stmt = db.prepare("SELECT id,client_id,issued_at,revoked FROM enrollments WHERE account=? ORDER BY issued_at DESC").map_err(anyhow::Error::from)?;
    let rows = stmt
        .query_map([&account], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, bool>(3)?,
            ))
        })
        .map_err(anyhow::Error::from)?;
    for row in rows {
        let (id, client, issued, revoked) = row.map_err(anyhow::Error::from)?;
        html.push_str(&format!("<p><strong>{}</strong><br>{}<br><small>{}</small> {}</p>",escape(&client),crate::client::timestamp(issued as u64),escape(&id),if revoked { "Revoked".to_string() } else { format!("<form method='post' action='/account/revoke'><input type='hidden' name='csrf' value='{}'><input type='hidden' name='id' value='{}'><button>Revoke enrollment</button></form>",hash(browser),escape(&id)) }));
    }
    html.push_str("<h2>Linked sign-ins</h2>");
    let mut stmt = db
        .prepare("SELECT provider FROM identities WHERE account=? ORDER BY provider")
        .map_err(anyhow::Error::from)?;
    for provider in stmt
        .query_map([&account], |r| r.get::<_, String>(0))
        .map_err(anyhow::Error::from)?
    {
        html.push_str(&format!(
            "<p>{}</p>",
            escape(&provider.map_err(anyhow::Error::from)?)
        ));
    }
    for provider in ["github", "google", "apple"] {
        if app.providers.contains_key(provider) {
            html.push_str(&format!("<form method='post' action='/login/{provider}'><input type='hidden' name='user_code' value='link'><input type='hidden' name='csrf' value='{}'><button>Link {provider}</button></form>",hash(browser)));
        }
    }
    html.push_str("<h2>Delete account</h2><p>Sign-in is optional. Delete your account to remove its email, account ID, profile and linked sign-ins, and revoke all account enrollments.</p><a href='/account/delete'>Delete account…</a>");
    html.push_str(&format!("<form method='post' action='/account/logout'><input type='hidden' name='csrf' value='{}'><button class='secondary'>Sign out of this browser</button></form>",hash(browser)));
    Ok(page(&html).into_response())
}
#[derive(Deserialize)]
pub struct ManagementAction {
    csrf: String,
    id: Option<String>,
}
pub async fn management_revoke(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(f): Form<ManagementAction>,
) -> Result<Response> {
    let browser = csrf(&app, &headers, &f.csrf)?;
    let account = browser_account(&app, &browser)?.ok_or(bad("invalid_session"))?;
    revoke_enrollment(
        &app,
        &account,
        f.id.as_deref().ok_or(bad("invalid_request"))?,
    )?;
    Ok(Redirect::to("/account").into_response())
}
pub async fn management_logout(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(f): Form<ManagementAction>,
) -> Result<Response> {
    let browser = csrf(&app, &headers, &f.csrf)?;
    app.store
        .0
        .lock()
        .unwrap()
        .execute(
            "DELETE FROM browser_accounts WHERE browser=?",
            [hash(&browser)],
        )
        .map_err(anyhow::Error::from)?;
    Ok((
        [(
            "set-cookie",
            "__Host-aih-login=; Path=/; Secure; HttpOnly; SameSite=None; Max-Age=0",
        )],
        page("<h1>Signed out</h1><a href='/account'>Sign in again</a>"),
    )
        .into_response())
}
pub async fn delete_confirm(State(app): State<Arc<App>>, headers: HeaderMap) -> Result<Response> {
    let Some(browser) = cookie(&headers) else {
        return Ok(Redirect::to("/account/login").into_response());
    };
    if browser_account(&app, browser)?.is_none() {
        return Ok(Redirect::to("/account/login").into_response());
    }
    Ok(page(&format!("<h1>Delete your AIHerd account?</h1><p>This permanently removes your email, account ID, profile, linked sign-ins and saved account herd entries. All account enrollments will be revoked. Files on your own computers and existing paired-device credentials are not deleted. You can still use AIHerd without signing in.</p><form method='post' action='/account/delete'><input type='hidden' name='csrf' value='{}'><input type='hidden' name='confirm' value='delete'><button>Delete account permanently</button></form><a href='/account'>Cancel</a>", hash(browser))).into_response())
}
#[derive(Deserialize)]
pub struct DeleteAction {
    csrf: String,
    confirm: String,
}
pub async fn delete_apply(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(f): Form<DeleteAction>,
) -> Result<Response> {
    let browser = csrf(&app, &headers, &f.csrf)?;
    let account = browser_account(&app, &browser)?.ok_or(bad("invalid_session"))?;
    if f.confirm != "delete" {
        return Err(bad("confirmation_required"));
    }
    if let Err(error) = crate::web::erase_account(&app, &account).await {
        if error.1 == "reauthenticate_apple" {
            return Ok((axum::http::StatusCode::CONFLICT, page("<h1>Sign in with Apple again</h1><p>This account used Apple before account deletion was supported. Return to account management, choose Link apple and authenticate the same Apple identity, then retry deletion.</p><a href='/account'>Account management</a>")).into_response());
        }
        return Err(error);
    }
    Ok(([ ("set-cookie", "__Host-aih-login=; Path=/; Secure; HttpOnly; SameSite=None; Max-Age=0") ], page("<h1>Account deleted</h1><p>Your email, account ID and associated account records have been deleted. You can continue using AIHerd without signing in.</p>")).into_response())
}

fn revoke_enrollment(app: &App, account: &str, id: &str) -> Result<()> {
    let mut db = app.store.0.lock().unwrap();
    let tx = db.transaction().map_err(anyhow::Error::from)?;
    tx.execute(
        "UPDATE enrollments SET revoked=1 WHERE id=? AND account=?",
        params![id, account],
    )
    .map_err(anyhow::Error::from)?;
    tx.execute("UPDATE refresh SET revoked=1 WHERE family IN (SELECT id FROM enrollments WHERE id=? AND account=?)",params![id,account]).map_err(anyhow::Error::from)?;
    tx.commit().map_err(anyhow::Error::from)?;
    Ok(())
}

/// Link only after authenticating both the current account and the second identity.
pub fn link_pending(
    app: &App,
    browser: &str,
    account: &str,
    provider: &str,
    subject: &str,
    display: &str,
) -> Result<String> {
    link_pending_with_emails(app, browser, account, provider, subject, display, &[])
}
pub fn link_pending_with_emails(
    app: &App,
    browser: &str,
    account: &str,
    provider: &str,
    subject: &str,
    display: &str,
    emails: &[crate::provider::Email],
) -> Result<String> {
    if browser_account(app, browser)?.as_deref() != Some(account) {
        return Err(bad("invalid_session"));
    }
    let id = random();
    app.store
        .0
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO identity_links(id,browser,account,provider,subject,display,expires,emails) VALUES (?,?,?,?,?,?,?,?)",
            params![
                hash(&id),
                hash(browser),
                account,
                provider,
                subject,
                display,
                now() + 300,
                serde_json::to_string(emails).map_err(anyhow::Error::from)?
            ],
        )
        .map_err(anyhow::Error::from)?;
    Ok(id)
}
#[derive(Deserialize)]
pub struct LinkQuery {
    id: String,
}
pub async fn link_confirm(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(f): Query<LinkQuery>,
) -> Result<Response> {
    let browser = cookie(&headers).ok_or(bad("invalid_session"))?;
    let account = browser_account(&app, browser)?.ok_or(bad("invalid_session"))?;
    let row: Option<(String,String)> = app.store.0.lock().unwrap().query_row("SELECT provider,display FROM identity_links WHERE id=? AND browser=? AND account=? AND expires>?",params![hash(&f.id),hash(browser),account,now()],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(anyhow::Error::from)?;
    let (provider, display) = row.ok_or(bad("invalid_request"))?;
    Ok(page(&format!("<h1>Link this sign-in?</h1><p>{} via {} will sign in to your current AIHerd account.</p><form method='post' action='/account/link'><input type='hidden' name='csrf' value='{}'><input type='hidden' name='id' value='{}'><button>Confirm link</button></form><a href='/account'>Cancel</a>",escape(&display),escape(&provider),hash(browser),escape(&f.id))).into_response())
}
pub async fn link_apply(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(f): Form<ManagementAction>,
) -> Result<Response> {
    let browser = csrf(&app, &headers, &f.csrf)?;
    let account = browser_account(&app, &browser)?.ok_or(bad("invalid_session"))?;
    let id = f.id.ok_or(bad("invalid_request"))?;
    let mut db = app.store.0.lock().unwrap();
    let tx = db.transaction().map_err(anyhow::Error::from)?;
    let row:Option<(String,String,String)>=tx.query_row("DELETE FROM identity_links WHERE id=? AND browser=? AND account=? AND expires>? RETURNING provider,subject,emails",params![hash(&id),hash(&browser),account,now()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(anyhow::Error::from)?;
    let (provider, subject, emails) = row.ok_or(bad("invalid_request"))?;
    let existing: Option<String> = tx
        .query_row(
            "SELECT account FROM identities WHERE provider=? AND subject=?",
            params![provider, subject],
            |r| r.get(0),
        )
        .optional()
        .map_err(anyhow::Error::from)?;
    if existing.as_ref().is_some_and(|id| id != &account) {
        return Err(Error(StatusCode::CONFLICT, "identity_already_linked"));
    }
    tx.execute(
        "INSERT OR IGNORE INTO identities VALUES (?,?,?)",
        params![provider, subject, account],
    )
    .map_err(anyhow::Error::from)?;
    crate::store::Store::save_identity_emails(
        &tx,
        &provider,
        &subject,
        &serde_json::from_str::<Vec<crate::provider::Email>>(&emails)
            .map_err(anyhow::Error::from)?,
    )
    .map_err(anyhow::Error::from)?;
    tx.commit().map_err(anyhow::Error::from)?;
    Ok(Redirect::to("/account").into_response())
}
