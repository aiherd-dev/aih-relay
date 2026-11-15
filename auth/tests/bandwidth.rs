use aih_auth::{
    crypto::{self, BandwidthMode, BandwidthPolicy, SigningKey, MAX_BANDWIDTH_BYTES},
    store::Store,
};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde_json::{json, Value};

fn account(store: &Store, id: &str) {
    store
        .0
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO accounts(id,provider,subject,created_at) VALUES (?,'github',?,1)",
            [id, id],
        )
        .unwrap();
}

fn limited(version: u64) -> BandwidthPolicy {
    BandwidthPolicy {
        version,
        mode: BandwidthMode::Limited,
        bytes_per_second: 1024 * 1024,
        burst_bytes: 64 * 1024,
    }
}

#[test]
fn policy_migration_defaults_persistence_and_account_deletion() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("auth.sqlite3");
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("CREATE TABLE accounts (id TEXT PRIMARY KEY, provider TEXT NOT NULL, subject TEXT NOT NULL, display TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
        INSERT INTO accounts(id,provider,subject,created_at) VALUES ('old','github','old',1);").unwrap();
    drop(db);
    let store = Store::open(&path).unwrap();
    assert_eq!(
        store.bandwidth_policy("old").unwrap(),
        BandwidthPolicy::default()
    );
    account(&store, "new");
    assert_eq!(
        store.bandwidth_policy("new").unwrap(),
        BandwidthPolicy::default()
    );
    assert!(store.bandwidth_policy("missing").is_err());
    let policy = limited(2);
    assert_eq!(
        store
            .set_bandwidth_policy(
                "old",
                policy.mode,
                policy.bytes_per_second,
                policy.burst_bytes
            )
            .unwrap(),
        policy
    );
    drop(store);
    let store = Store::open(&path).unwrap();
    assert_eq!(store.bandwidth_policy("old").unwrap(), policy);
    let blocked = store
        .set_bandwidth_policy("old", BandwidthMode::Blocked, 0, 0)
        .unwrap();
    assert_eq!(blocked.version, 3);
    store.delete_account("old").unwrap();
    assert!(store.bandwidth_policy("old").is_err());
    assert!(store
        .set_bandwidth_policy("old", BandwidthMode::Unlimited, 0, 0)
        .is_err());
    assert_eq!(
        store.bandwidth_policy("new").unwrap(),
        BandwidthPolicy::default()
    );
}

#[test]
fn policy_versions_serialize_across_operator_connections_and_never_wrap() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("auth.sqlite3");
    let store = Store::open(&path).unwrap();
    account(&store, "account");
    let writers: Vec<_> = (0..4).map(|_| Store::open(&path).unwrap()).collect();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(writers.len()));
    let handles: Vec<_> = writers
        .into_iter()
        .map(|writer| {
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                (0..4)
                    .map(|_| {
                        writer
                            .set_bandwidth_policy("account", BandwidthMode::Limited, 1, 1)
                            .unwrap()
                            .version
                    })
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let mut versions: Vec<_> = handles
        .into_iter()
        .flat_map(|h| h.join().unwrap())
        .collect();
    versions.sort_unstable();
    assert_eq!(versions, (2..=17).collect::<Vec<_>>());
    let before = store.bandwidth_policy("account").unwrap();
    for (mode, rate, burst) in [
        (BandwidthMode::Limited, 0, 1),
        (BandwidthMode::Limited, 1, 0),
        (BandwidthMode::Limited, MAX_BANDWIDTH_BYTES + 1, 1),
        (BandwidthMode::Unlimited, 1, 0),
        (BandwidthMode::Blocked, 0, 1),
    ] {
        assert!(store
            .set_bandwidth_policy("account", mode, rate, burst)
            .is_err());
        assert_eq!(store.bandwidth_policy("account").unwrap(), before);
    }
    store
        .0
        .lock()
        .unwrap()
        .execute(
            "UPDATE account_bandwidth_policy SET version=? WHERE account='account'",
            [i64::MAX],
        )
        .unwrap();
    assert!(store
        .set_bandwidth_policy("account", BandwidthMode::Unlimited, 0, 0)
        .is_err());
    assert_eq!(
        store.bandwidth_policy("account").unwrap().version,
        i64::MAX as u64
    );
}

#[test]
fn credentials_and_exported_entitlements_verify_offline_and_have_distinct_roles() {
    let dir = tempfile::tempdir().unwrap();
    let signer = SigningKey::load(&dir.path().join("signing-key.der")).unwrap();
    let issuer = "https://auth.example";
    let jwks = json!({"keys":[signer.jwk]});
    let policy = limited(7);
    let device = signer
        .device_for_client_with_bandwidth(
            issuer,
            "account",
            "key",
            "enrollment",
            crypto::now(),
            None,
            "aih-herd",
            Some(&policy),
        )
        .unwrap();
    let access = signer
        .access_with_bandwidth(issuer, "account", "key", Some(&policy))
        .unwrap();
    for token in [&device, &access] {
        let claims = crypto::verify_access(token, issuer, &jwks).unwrap();
        assert_eq!(claims.bandwidth, Some(policy.clone()));
        assert!(crypto::verify_bandwidth_entitlement(token, issuer, &jwks).is_err());
    }
    let old = signer
        .device(issuer, "account", "key", "old", crypto::now(), None)
        .unwrap();
    assert_eq!(
        crypto::verify_access(&old, issuer, &jwks)
            .unwrap()
            .bandwidth,
        None
    );
    let old_access = signer.access(issuer, "account", "key").unwrap();
    assert_eq!(
        crypto::verify_access(&old_access, issuer, &jwks)
            .unwrap()
            .bandwidth,
        None
    );
    let mobile = signer
        .device_for_client_with_bandwidth(
            issuer,
            "account",
            "key",
            "phone",
            crypto::now(),
            None,
            "aih-ios",
            Some(&policy),
        )
        .unwrap();
    assert_eq!(
        crypto::verify_mobile(&mobile, issuer, &jwks)
            .unwrap()
            .bandwidth,
        Some(policy.clone())
    );
    assert!(crypto::verify_access(&mobile, issuer, &jwks).is_err());
    for policy in [
        policy,
        BandwidthPolicy::default(),
        BandwidthPolicy {
            version: 8,
            mode: BandwidthMode::Blocked,
            bytes_per_second: 0,
            burst_bytes: 0,
        },
    ] {
        let token = signer
            .bandwidth_entitlement(issuer, "account", &policy)
            .unwrap();
        let entitlement = crypto::verify_bandwidth_entitlement(&token, issuer, &jwks).unwrap();
        assert_eq!(entitlement.sub, "account");
        assert_eq!(entitlement.bandwidth, policy);
        assert!(crypto::verify_access(&token, issuer, &jwks).is_err());
        assert!(crypto::verify_mobile(&token, issuer, &jwks).is_err());
        assert!(
            crypto::verify_bandwidth_entitlement(&token, "https://other.example", &jwks).is_err()
        );
    }
}

#[test]
fn signed_but_invalid_policy_claims_and_untrusted_signatures_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("signing-key.der");
    let signer = SigningKey::load(&path).unwrap();
    let key = EncodingKey::from_ed_der(&std::fs::read(&path).unwrap());
    let issuer = "https://auth.example";
    let jwks = json!({"keys":[signer.jwk]});
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some(signer.kid.clone());
    header.typ = Some("aih-bandwidth+jwt".into());
    let valid = json!({"iss":issuer,"sub":"account","aud":crypto::AUDIENCE,"iat":crypto::now(),"bandwidth":limited(1)});
    let sign = |value: &Value| encode(&header, value, &key).unwrap();
    assert!(crypto::verify_bandwidth_entitlement(&sign(&valid), issuer, &jwks).is_ok());
    for (pointer, value) in [
        ("/sub", json!("")),
        ("/iat", json!(crypto::now() + 3600)),
        ("/aud", json!("urn:aiherd:herd")),
        ("/bandwidth/version", json!(0)),
        ("/bandwidth/version", json!(u64::MAX)),
        ("/bandwidth/mode", json!("surprise")),
        ("/bandwidth/mode", json!("unlimited")),
        ("/bandwidth/bytes_per_second", json!(0)),
        ("/bandwidth/burst_bytes", json!(MAX_BANDWIDTH_BYTES + 1)),
    ] {
        let mut invalid = valid.clone();
        *invalid.pointer_mut(pointer).unwrap() = value;
        assert!(
            crypto::verify_bandwidth_entitlement(&sign(&invalid), issuer, &jwks).is_err(),
            "accepted {invalid}"
        );
    }
    let attacker_path = dir.path().join("attacker.der");
    SigningKey::load(&attacker_path).unwrap();
    let attacker = EncodingKey::from_ed_der(&std::fs::read(attacker_path).unwrap());
    let forged = encode(&header, &valid, &attacker).unwrap();
    assert!(crypto::verify_bandwidth_entitlement(&forged, issuer, &jwks).is_err());
    let token = signer.access(issuer, "account", "key").unwrap();
    let mut claims =
        serde_json::to_value(crypto::verify_access(&token, issuer, &jwks).unwrap()).unwrap();
    claims["bandwidth"] =
        json!({"version":1,"mode":"limited","bytes_per_second":0,"burst_bytes":1});
    header.typ = Some("at+jwt".into());
    let malformed_access = encode(&header, &claims, &key).unwrap();
    assert!(crypto::verify_access(&malformed_access, issuer, &jwks).is_err());
    let mut invalid = limited(0);
    assert!(signer
        .bandwidth_entitlement(issuer, "account", &invalid)
        .is_err());
    invalid.version = 1;
    invalid.burst_bytes = 0;
    assert!(signer
        .access_with_bandwidth(issuer, "account", "key", Some(&invalid))
        .is_err());
}

#[test]
fn operator_cli_get_set_export_and_missing_key_safety() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("auth.sqlite3")).unwrap();
    account(&store, "account");
    let run = |verb: &str, extra: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_aih-auth"))
            .args(["bandwidth", verb, "--state-dir"])
            .arg(dir.path())
            .args(["--account", "account"])
            .args(extra)
            .output()
            .unwrap()
    };
    let get = run("get", &[]);
    assert!(get.status.success(), "{:?}", get);
    assert_eq!(
        serde_json::from_slice::<Value>(&get.stdout).unwrap()["bandwidth"],
        json!(BandwidthPolicy::default())
    );
    let set = run(
        "set",
        &[
            "--mode",
            "limited",
            "--bytes-per-second",
            "1048576",
            "--burst-bytes",
            "65536",
        ],
    );
    assert!(set.status.success(), "{:?}", set);
    assert_eq!(
        serde_json::from_slice::<Value>(&set.stdout).unwrap()["bandwidth"],
        json!(limited(2))
    );
    let missing = run("export", &["--issuer", "https://auth.example"]);
    assert!(!missing.status.success());
    assert!(!dir.path().join("signing-key.der").exists());
    let signer = SigningKey::load(&dir.path().join("signing-key.der")).unwrap();
    let exported = run("export", &["--issuer", "https://auth.example"]);
    assert!(exported.status.success(), "{:?}", exported);
    let token = String::from_utf8(exported.stdout).unwrap();
    let entitlement = crypto::verify_bandwidth_entitlement(
        token.trim(),
        "https://auth.example",
        &json!({"keys":[signer.jwk]}),
    )
    .unwrap();
    assert_eq!(entitlement.bandwidth, limited(2));
    assert_eq!(entitlement.sub, "account");
}
