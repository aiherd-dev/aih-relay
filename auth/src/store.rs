use crate::crypto::{hash, random, BandwidthMode, BandwidthPolicy};
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use std::{path::Path, sync::Mutex};

fn now() -> i64 {
    crate::crypto::now() as i64
}

pub struct Store(pub Mutex<Connection>);
#[derive(Debug)]
pub struct Flow {
    pub provider: String,
    pub code: String,
    pub browser: String,
    pub verifier: String,
    pub nonce: String,
}
#[derive(Debug)]
pub struct Consent {
    pub code: String,
    pub account: String,
    pub display: String,
}
#[derive(Debug, PartialEq)]
pub struct Account {
    pub id: String,
    pub provider: String,
    pub display: String,
    pub emails: Vec<AccountEmail>,
}
pub use crate::AccountEmail;
#[derive(Debug, PartialEq)]
pub enum GrantError {
    Pending,
    SlowDown,
    Expired,
    Denied,
    Invalid,
}
impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let db = Connection::open(path)?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA secure_delete=ON;
          CREATE TABLE IF NOT EXISTS devices (secret TEXT PRIMARY KEY, code TEXT UNIQUE NOT NULL, expires INTEGER NOT NULL, last_poll INTEGER NOT NULL DEFAULT 0, interval INTEGER NOT NULL DEFAULT 5, jkt TEXT NOT NULL, account TEXT, denied INTEGER NOT NULL DEFAULT 0);
          CREATE TABLE IF NOT EXISTS flows (state TEXT PRIMARY KEY, provider TEXT NOT NULL, code TEXT NOT NULL, browser TEXT NOT NULL, verifier TEXT NOT NULL, nonce TEXT NOT NULL, expires INTEGER NOT NULL);
          CREATE TABLE IF NOT EXISTS identities (provider TEXT NOT NULL, subject TEXT NOT NULL, account TEXT NOT NULL, PRIMARY KEY(provider,subject));
          CREATE TABLE IF NOT EXISTS consents (id TEXT PRIMARY KEY, browser TEXT NOT NULL, code TEXT NOT NULL, account TEXT NOT NULL, display TEXT NOT NULL, expires INTEGER NOT NULL);
          CREATE TABLE IF NOT EXISTS refresh (secret TEXT PRIMARY KEY, family TEXT NOT NULL, account TEXT NOT NULL, jkt TEXT NOT NULL, expires INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0, revoked INTEGER NOT NULL DEFAULT 0);
          CREATE INDEX IF NOT EXISTS refresh_family ON refresh(family);
          CREATE TABLE IF NOT EXISTS proofs (id TEXT PRIMARY KEY, expires INTEGER NOT NULL);")?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS enrollments (
          id TEXT PRIMARY KEY, account TEXT NOT NULL, jkt TEXT NOT NULL,
          issued_at INTEGER NOT NULL, renewal_required_at INTEGER, revoked INTEGER NOT NULL DEFAULT 0);
          CREATE TABLE IF NOT EXISTS accounts (
          id TEXT PRIMARY KEY, provider TEXT NOT NULL, subject TEXT NOT NULL,
          display TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
          INSERT OR IGNORE INTO accounts(id,provider,subject,created_at)
          SELECT account,provider,subject,0 FROM identities;")?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS account_bandwidth_policy (
          account TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
          version INTEGER NOT NULL CHECK(version >= 1),
          mode TEXT NOT NULL CHECK(mode IN ('limited','unlimited','blocked')),
          bytes_per_second INTEGER NOT NULL CHECK(bytes_per_second BETWEEN 0 AND 1099511627776),
          burst_bytes INTEGER NOT NULL CHECK(burst_bytes BETWEEN 0 AND 1099511627776),
          updated_at INTEGER NOT NULL,
          CHECK((mode='limited' AND bytes_per_second>0 AND burst_bytes>0)
             OR (mode<>'limited' AND bytes_per_second=0 AND burst_bytes=0)));
          INSERT OR IGNORE INTO account_bandwidth_policy
          SELECT id,1,'unlimited',0,0,created_at FROM accounts;
          CREATE TRIGGER IF NOT EXISTS account_bandwidth_default AFTER INSERT ON accounts
          BEGIN
            INSERT INTO account_bandwidth_policy VALUES (NEW.id,1,'unlimited',0,0,NEW.created_at);
          END;",
        )?;
        let has_client = db
            .prepare("PRAGMA table_info(enrollments)")?
            .query_map([], |r| r.get::<_, String>(1))?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .iter()
            .any(|c| c == "client_id");
        if !has_client {
            db.execute_batch(
                "ALTER TABLE enrollments ADD COLUMN client_id TEXT NOT NULL DEFAULT 'aih-herd';",
            )?;
        }
        db.execute_batch("CREATE TABLE IF NOT EXISTS native_requests (code TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect TEXT NOT NULL, state TEXT NOT NULL, challenge TEXT NOT NULL, jkt TEXT NOT NULL, authorization_code TEXT UNIQUE, expires INTEGER NOT NULL);
          CREATE TABLE IF NOT EXISTS browser_accounts (browser TEXT PRIMARY KEY, account TEXT NOT NULL, expires INTEGER NOT NULL);
          CREATE TABLE IF NOT EXISTS identity_links (id TEXT PRIMARY KEY, browser TEXT NOT NULL, account TEXT NOT NULL, provider TEXT NOT NULL, subject TEXT NOT NULL, display TEXT NOT NULL, expires INTEGER NOT NULL);")?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS herd_entries (
          enrollment TEXT PRIMARY KEY, account TEXT NOT NULL, blob BLOB NOT NULL, updated INTEGER NOT NULL);")?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS identity_emails (
          provider TEXT NOT NULL, subject TEXT NOT NULL, email TEXT NOT NULL, verified INTEGER NOT NULL,
          PRIMARY KEY(provider,subject,email));")?;
        let has_emails = db
            .prepare("PRAGMA table_info(identity_links)")?
            .query_map([], |r| r.get::<_, String>(1))?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .iter()
            .any(|c| c == "emails");
        if !has_emails {
            db.execute_batch(
                "ALTER TABLE identity_links ADD COLUMN emails TEXT NOT NULL DEFAULT '[]';",
            )?;
        }
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS deleted_credentials (id TEXT PRIMARY KEY);
          CREATE TABLE IF NOT EXISTS apple_tokens (subject TEXT PRIMARY KEY, token TEXT NOT NULL);",
        )?;
        // Upgrade live old logins once. Preserve their original issuance time,
        // and never resurrect an expired or revoked login.
        db.execute(
            "INSERT OR IGNORE INTO enrollments(id,account,jkt,issued_at)
          SELECT family,account,jkt,MIN(expires)-2592000 FROM refresh
          WHERE expires>? AND revoked=0 GROUP BY family",
            [now()],
        )?;
        db.execute("UPDATE refresh SET expires=9223372036854775807
          WHERE expires>? AND revoked=0 AND family IN (SELECT id FROM enrollments WHERE renewal_required_at IS NULL)", [now()])?;
        Ok(Self(Mutex::new(db)))
    }
    fn read_bandwidth_policy(db: &Connection, account: &str) -> Result<BandwidthPolicy> {
        let (version, mode, bytes_per_second, burst_bytes): (i64, String, i64, i64) = db
            .query_row(
                "SELECT version,mode,bytes_per_second,burst_bytes FROM account_bandwidth_policy WHERE account=?",
                [account],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?
            .context("unknown account bandwidth policy")?;
        let policy = BandwidthPolicy {
            version: version.try_into()?,
            mode: mode.parse().map_err(anyhow::Error::msg)?,
            bytes_per_second: bytes_per_second.try_into()?,
            burst_bytes: burst_bytes.try_into()?,
        };
        policy.validate()?;
        Ok(policy)
    }
    pub fn bandwidth_policy(&self, account: &str) -> Result<BandwidthPolicy> {
        Self::read_bandwidth_policy(&self.0.lock().unwrap(), account)
    }
    /// Changes are durable but only propagate when a new signed policy is
    /// explicitly delivered, or a subsequent login issues a new credential.
    pub fn set_bandwidth_policy(
        &self,
        account: &str,
        mode: BandwidthMode,
        bytes_per_second: u64,
        burst_bytes: u64,
    ) -> Result<BandwidthPolicy> {
        let mut policy = BandwidthPolicy {
            version: 1,
            mode,
            bytes_per_second,
            burst_bytes,
        };
        policy.validate()?;
        let mut db = self.0.lock().unwrap();
        // Multiple operator processes must not issue different policies at the
        // same version. Acquire the write reservation before reading it.
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        policy.version = Self::read_bandwidth_policy(&tx, account)?.version + 1;
        policy.validate()?;
        tx.execute(
            "UPDATE account_bandwidth_policy SET version=?,mode=?,bytes_per_second=?,burst_bytes=?,updated_at=? WHERE account=?",
            params![policy.version as i64, policy.mode.as_str(), policy.bytes_per_second as i64, policy.burst_bytes as i64, now(), account],
        )?;
        tx.commit()?;
        Ok(policy)
    }
    pub fn cleanup(&self) -> Result<()> {
        let db = self.0.lock().unwrap();
        for table in [
            "devices",
            "flows",
            "consents",
            "refresh",
            "proofs",
            "native_requests",
            "browser_accounts",
            "identity_links",
        ] {
            db.execute(&format!("DELETE FROM {table} WHERE expires < ?"), [now()])?;
        }
        db.execute("DELETE FROM herd_entries WHERE enrollment IN (SELECT id FROM enrollments WHERE revoked=1)", [])?;
        db.execute(
            "DELETE FROM herd_entries WHERE updated < ?",
            [now() - 30 * 86400],
        )?;
        Ok(())
    }
    pub fn proof(&self, jkt: &str, jti: &str) -> Result<bool> {
        let db = self.0.lock().unwrap();
        Ok(db.execute(
            "INSERT OR IGNORE INTO proofs VALUES (?,?)",
            params![hash(&format!("{jkt}:{jti}")), now() + 120],
        )? == 1)
    }
    pub fn device(&self, jkt: &str) -> Result<(String, String)> {
        let secret = random();
        // 40 random bits, human-friendly hexadecimal grouped for transcription.
        // Use OS bytes, rather than characters of an encoding, for uniform codes.
        use ring::rand::SecureRandom;
        let mut b = [0u8; 5];
        ring::rand::SystemRandom::new()
            .fill(&mut b)
            .map_err(|_| anyhow::anyhow!("randomness"))?;
        let code = b.iter().map(|v| format!("{v:02X}")).collect::<String>();
        let db = self.0.lock().unwrap();
        let count: i64 = db.query_row("SELECT COUNT(*) FROM devices", [], |r| r.get(0))?;
        anyhow::ensure!(count < 10000, "too many pending logins");
        db.execute(
            "INSERT INTO devices(secret,code,expires,jkt) VALUES (?,?,?,?)",
            params![hash(&secret), code, now() + 600, jkt],
        )?;
        Ok((secret, format!("{}-{}", &code[..5], &code[5..])))
    }
    pub fn code_valid(&self, code: &str) -> Result<bool> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .query_row(
                "SELECT 1 FROM devices WHERE code=? AND expires>? AND account IS NULL AND denied=0",
                params![normalize(code), now()],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }
    pub fn flow(
        &self,
        provider: &str,
        code: &str,
        browser: &str,
    ) -> Result<(String, String, String)> {
        let state = random();
        let verifier = random();
        let nonce = random();
        self.0.lock().unwrap().execute(
            "INSERT INTO flows VALUES (?,?,?,?,?,?,?)",
            params![
                hash(&state),
                provider,
                if code.starts_with("link:") {
                    code.to_string()
                } else {
                    normalize(code)
                },
                hash(browser),
                verifier,
                nonce,
                now() + 600
            ],
        )?;
        Ok((state, verifier, nonce))
    }
    pub fn take_flow(&self, state: &str, provider: &str, browser: &str) -> Result<Option<Flow>> {
        Ok(self.0.lock().unwrap().query_row("DELETE FROM flows WHERE state=? AND provider=? AND browser=? AND expires>? RETURNING provider,code,browser,verifier,nonce",params![hash(state),provider,hash(browser),now()],|r|Ok(Flow{provider:r.get(0)?,code:r.get(1)?,browser:r.get(2)?,verifier:r.get(3)?,nonce:r.get(4)?})).optional()?)
    }
    pub fn consent(&self, flow: &Flow, subject: &str, display: &str) -> Result<String> {
        self.consent_with_emails(flow, subject, display, &[])
    }
    pub fn consent_with_emails(
        &self,
        flow: &Flow,
        subject: &str,
        display: &str,
        emails: &[crate::provider::Email],
    ) -> Result<String> {
        let mut db = self.0.lock().unwrap();
        let tx = db.transaction()?;
        let fresh = random();
        if tx.execute(
            "INSERT OR IGNORE INTO identities VALUES (?,?,?)",
            params![flow.provider, subject, fresh],
        )? == 1
        {
            tx.execute(
                "INSERT INTO accounts(id,provider,subject,created_at) VALUES (?,?,?,?)",
                params![fresh, flow.provider, subject, now()],
            )?;
        }
        let account: String = tx.query_row(
            "SELECT account FROM identities WHERE provider=? AND subject=?",
            params![flow.provider, subject],
            |r| r.get(0),
        )?;
        tx.execute(
            "UPDATE accounts SET display=?,created_at=CASE WHEN created_at=0 THEN ? ELSE created_at END WHERE id=? AND provider=? AND subject=?",
            params![display, now(), account, flow.provider, subject],
        )?;
        Self::save_identity_emails(&tx, &flow.provider, subject, emails)?;
        let id = random();
        tx.execute(
            "INSERT INTO consents VALUES (?,?,?,?,?,?)",
            params![
                hash(&id),
                flow.browser,
                flow.code,
                account,
                display,
                now() + 600
            ],
        )?;
        tx.commit()?;
        Ok(id)
    }
    pub fn save_identity_emails(
        db: &Connection,
        provider: &str,
        subject: &str,
        emails: &[crate::provider::Email],
    ) -> Result<()> {
        // Providers may omit email on a later login. Retain previously supplied
        // metadata then; a new list replaces that identity's previous list.
        if !emails.is_empty() {
            db.execute(
                "DELETE FROM identity_emails WHERE provider=? AND subject=?",
                params![provider, subject],
            )?;
            for e in emails {
                db.execute(
                    "INSERT OR REPLACE INTO identity_emails VALUES (?,?,?,?)",
                    params![provider, subject, e.email, e.verified],
                )?;
            }
        }
        Ok(())
    }
    pub fn get_consent(&self, id: &str, browser: &str) -> Result<Option<Consent>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .query_row(
                "SELECT code,account,display FROM consents WHERE id=? AND browser=? AND expires>?",
                params![hash(id), hash(browser), now()],
                |r| {
                    Ok(Consent {
                        code: r.get(0)?,
                        account: r.get(1)?,
                        display: r.get(2)?,
                    })
                },
            )
            .optional()?)
    }
    pub fn decide(&self, id: &str, browser: &str, allow: bool) -> Result<bool> {
        let mut db = self.0.lock().unwrap();
        let tx = db.transaction()?;
        let c=tx.query_row("DELETE FROM consents WHERE id=? AND browser=? AND expires>? RETURNING code,account",params![hash(id),hash(browser),now()],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).optional()?;
        let Some((code, account)) = c else {
            return Ok(false);
        };
        let changed=tx.execute("UPDATE devices SET account=?,denied=? WHERE code=? AND expires>? AND account IS NULL AND denied=0",params![if allow{Some(account)}else{None},!allow,code,now()])?;
        tx.commit()?;
        Ok(changed == 1)
    }
    pub fn poll(
        &self,
        secret: &str,
        jkt: &str,
    ) -> Result<std::result::Result<(String, String), GrantError>> {
        self.poll_with_renewal(secret, jkt, None)
    }
    pub fn poll_with_renewal(
        &self,
        secret: &str,
        jkt: &str,
        renewal_after_days: Option<u64>,
    ) -> Result<std::result::Result<(String, String), GrantError>> {
        let mut db = self.0.lock().unwrap();
        let tx = db.transaction()?;
        type Row = (i64, i64, i64, String, Option<String>, bool);
        let row: Option<Row> = tx
            .query_row(
                "SELECT expires,last_poll,interval,jkt,account,denied FROM devices WHERE secret=?",
                [hash(secret)],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((expires, last, interval, key, account, denied)) = row else {
            return Ok(Err(GrantError::Invalid));
        };
        if key != jkt {
            return Ok(Err(GrantError::Invalid));
        }
        if expires <= now() {
            return Ok(Err(GrantError::Expired));
        }
        let slow = last + interval > now();
        tx.execute(
            "UPDATE devices SET last_poll=?,interval=? WHERE secret=?",
            params![
                now(),
                if slow { interval + 5 } else { interval },
                hash(secret)
            ],
        )?;
        if slow {
            tx.commit()?;
            return Ok(Err(GrantError::SlowDown));
        }
        if denied {
            tx.execute("DELETE FROM devices WHERE secret=?", [hash(secret)])?;
            tx.commit()?;
            return Ok(Err(GrantError::Denied));
        }
        let Some(account) = account else {
            tx.commit()?;
            return Ok(Err(GrantError::Pending));
        };
        tx.execute("DELETE FROM devices WHERE secret=?", [hash(secret)])?;
        let refresh = random();
        let family = random();
        let issued_at = now();
        let renewal = renewal_after_days.map(|d| issued_at + (d * 86400) as i64);
        tx.execute("INSERT INTO enrollments(id,account,jkt,issued_at,renewal_required_at) VALUES (?,?,?,?,?)",
            params![family, account, jkt, issued_at, renewal])?;
        tx.execute(
            "INSERT INTO refresh(secret,family,account,jkt,expires) VALUES (?,?,?,?,?)",
            params![
                hash(&refresh),
                family,
                account,
                jkt,
                renewal.unwrap_or(i64::MAX)
            ],
        )?;
        tx.commit()?;
        Ok(Ok((account, refresh)))
    }
    pub fn rotate(&self, secret: &str, jkt: &str) -> Result<Option<(String, String)>> {
        let mut db = self.0.lock().unwrap();
        let tx = db.transaction()?;
        type Row = (String, String, String, i64, bool, bool);
        let r: Option<Row> = tx
            .query_row(
                "SELECT family,account,jkt,expires,used,revoked FROM refresh WHERE secret=?",
                [hash(secret)],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((family, account, key, expires, used, revoked)) = r else {
            return Ok(None);
        };
        if key != jkt || expires <= now() || revoked {
            return Ok(None);
        }
        if used {
            tx.execute("UPDATE refresh SET revoked=1 WHERE family=?", [&family])?;
            tx.execute("UPDATE enrollments SET revoked=1 WHERE id=?", [&family])?;
            tx.commit()?;
            return Ok(None);
        }
        tx.execute("UPDATE refresh SET used=1 WHERE secret=?", [hash(secret)])?;
        let next = random();
        tx.execute(
            "INSERT INTO refresh(secret,family,account,jkt,expires) VALUES (?,?,?,?,?)",
            params![hash(&next), family, account, key, expires],
        )?;
        tx.commit()?;
        Ok(Some((account, next)))
    }
    pub fn enrollment(&self, refresh: &str) -> Result<(String, u64, Option<u64>)> {
        Ok(self.0.lock().unwrap().query_row("SELECT e.id,e.issued_at,e.renewal_required_at FROM enrollments e JOIN refresh r ON r.family=e.id WHERE r.secret=? AND e.revoked=0",
            [hash(refresh)], |r| Ok((r.get(0)?,r.get::<_,i64>(1)? as u64,r.get::<_,Option<i64>>(2)?.map(|v| v as u64))))?)
    }
    /// The canonical account and the identity that created it.
    pub fn account(&self, id: &str) -> Result<Account> {
        let db = self.0.lock().unwrap();
        let emails = db.prepare("SELECT e.provider,e.email,e.verified FROM identity_emails e JOIN identities i ON i.provider=e.provider AND i.subject=e.subject WHERE i.account=? ORDER BY e.provider,e.email")?
            .query_map([id], |r| Ok(AccountEmail { provider:r.get(0)?,email:r.get(1)?,verified:r.get(2)? }))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(db.query_row(
            "SELECT id,provider,display FROM accounts WHERE id=?",
            [id],
            |r| {
                Ok(Account {
                    id: r.get(0)?,
                    provider: r.get(1)?,
                    display: r.get(2)?,
                    emails: emails.clone(),
                })
            },
        )?)
    }
    pub fn active_enrollment(&self, id: &str, account: &str, jkt: &str) -> Result<bool> {
        Ok(self.0.lock().unwrap().query_row(
            "SELECT EXISTS(SELECT 1 FROM enrollments WHERE id=? AND account=? AND jkt=? AND revoked=0 AND (renewal_required_at IS NULL OR renewal_required_at>?))",
            params![id, account, jkt, now()], |r| r.get(0),
        )?)
    }
    pub fn put_entry(&self, enrollment: &str, account: &str, blob: &[u8]) -> Result<()> {
        self.0.lock().unwrap().execute(
            "INSERT INTO herd_entries VALUES (?,?,?,?) ON CONFLICT(enrollment) DO UPDATE SET blob=excluded.blob, updated=excluded.updated",
            params![enrollment, account, blob, now()],
        )?;
        Ok(())
    }
    pub fn entry(&self, enrollment: &str) -> Result<Option<Vec<u8>>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .query_row(
                "SELECT blob FROM herd_entries WHERE enrollment=?",
                [enrollment],
                |r| r.get(0),
            )
            .optional()?)
    }
    pub fn delete_entry(&self, enrollment: &str) -> Result<()> {
        self.0.lock().unwrap().execute(
            "DELETE FROM herd_entries WHERE enrollment=?",
            params![enrollment],
        )?;
        Ok(())
    }
    pub fn entries(&self, account: &str) -> Result<Vec<Vec<u8>>> {
        let db = self.0.lock().unwrap();
        let mut stmt = db.prepare(
            "SELECT h.blob FROM herd_entries h JOIN enrollments e ON e.id=h.enrollment
             WHERE h.account=? AND e.revoked=0 AND (e.renewal_required_at IS NULL OR e.renewal_required_at>?) ORDER BY h.updated DESC",
        )?;
        let rows = stmt
            .query_map(params![account, now()], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }
    /// Remove all account data atomically. Only unlinked revocation IDs survive.
    pub fn delete_account(&self, account: &str) -> Result<()> {
        let mut db = self.0.lock().unwrap();
        let tx = db.transaction()?;
        tx.execute(
            "INSERT OR IGNORE INTO deleted_credentials SELECT id FROM enrollments WHERE account=?",
            [account],
        )?;
        tx.execute("DELETE FROM identity_emails WHERE (provider,subject) IN (SELECT provider,subject FROM identities WHERE account=?)", [account])?;
        // An unconfirmed link may name an identity already owned by a different
        // account. Removing this account must preserve that owner's token.
        tx.execute("DELETE FROM apple_tokens WHERE subject IN (SELECT subject FROM identities WHERE account=? AND provider='apple' UNION SELECT l.subject FROM identity_links l WHERE l.account=? AND l.provider='apple' AND NOT EXISTS (SELECT 1 FROM identities i WHERE i.provider='apple' AND i.subject=l.subject AND i.account<>?))", params![account, account, account])?;
        tx.execute("DELETE FROM flows WHERE code IN (SELECT code FROM devices WHERE account=?) OR code=? OR browser IN (SELECT browser FROM browser_accounts WHERE account=?)", params![account, format!("link:{account}"), account])?;
        tx.execute(
            "DELETE FROM native_requests WHERE code IN (SELECT code FROM devices WHERE account=?)",
            [account],
        )?;
        for table in [
            "consents",
            "devices",
            "refresh",
            "herd_entries",
            "enrollments",
            "identity_links",
            "browser_accounts",
            "identities",
            "account_bandwidth_policy",
        ] {
            tx.execute(&format!("DELETE FROM {table} WHERE account=?"), [account])?;
        }
        tx.execute("DELETE FROM accounts WHERE id=?", [account])?;
        tx.commit()?;
        Ok(())
    }
    pub fn save_apple_token(&self, subject: &str, token: &str) -> Result<()> {
        self.0.lock().unwrap().execute("INSERT INTO apple_tokens VALUES (?,?) ON CONFLICT(subject) DO UPDATE SET token=excluded.token", params![subject, token])?;
        Ok(())
    }
    pub fn apple_tokens(&self, account: &str) -> Result<Vec<Option<String>>> {
        let db = self.0.lock().unwrap();
        let mut stmt = db.prepare("SELECT t.token FROM identities i LEFT JOIN apple_tokens t ON t.subject=i.subject WHERE i.account=? AND i.provider='apple'")?;
        let result = stmt
            .query_map([account], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(result)
    }
    pub fn revoked(&self) -> Result<Vec<String>> {
        let db = self.0.lock().unwrap();
        let mut stmt = db.prepare("SELECT id FROM enrollments WHERE revoked=1 UNION SELECT id FROM deleted_credentials ORDER BY id")?;
        let rows = stmt
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }
    pub fn revoke(&self, secret: &str, jkt: &str) -> Result<()> {
        let mut db = self.0.lock().unwrap();
        let tx = db.transaction()?;
        tx.execute("UPDATE enrollments SET revoked=1 WHERE id IN (SELECT family FROM refresh WHERE secret=? AND jkt=?)",params![hash(secret),jkt])?;
        tx.execute("UPDATE refresh SET revoked=1 WHERE family IN (SELECT family FROM refresh WHERE secret=? AND jkt=?)",params![hash(secret),jkt])?;
        tx.commit()?;
        Ok(())
    }
}
pub fn normalize(code: &str) -> String {
    code.chars()
        .filter(|c| *c != '-' && !c.is_ascii_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}
