//! The offline signer for both static documents that ride the seed key: the
//! seed list (docs/remote-protocol.md §12) and the advisory notice
//! (docs/notice.md).
//!
//!     seedsign gen  <keyfile>              mint the keypair; prints the pubkey
//!     seedsign sign <keyfile> <seq> <relays.json>    prints seed.json
//!     seedsign verify <seed.json>          against the baked-in SEED_PUBKEY
//!     seedsign sign-notice <keyfile> <seq> <notice.json>   prints notice.json
//!     seedsign verify-notice <notice.json>

use aih_ohttp::seed::{sign_notice, sign_seed, verify_notice, verify_seed, SEED_PUBKEY};
use aih_ohttp::{hex, unhex};
use ed25519_dalek::SigningKey;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("gen") => gen(&args[2]),
        Some("sign") => sign(&args[2], &args[3], &args[4]),
        Some("verify") => verify(&args[2]),
        Some("sign-notice") => sign_doc(&args[2], &args[3], &args[4], Doc::Notice),
        Some("verify-notice") => verify_doc(&args[2], Doc::Notice),
        _ => {
            eprintln!("usage: seedsign gen <keyfile> | sign[-notice] <keyfile> <seq> <body.json> | verify[-notice] <doc.json>");
            std::process::exit(2);
        }
    }
}

fn gen(path: &str) {
    assert!(
        !std::path::Path::new(path).exists(),
        "{path} already exists; refusing to overwrite a signing key"
    );
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("os rng");
    let sk = SigningKey::from_bytes(&seed);
    std::fs::write(path, hex(&seed)).expect("write keyfile");
    println!("pubkey (SEED_PUBKEY in ohttpcore/src/seed.rs):");
    println!("{}", hex(&sk.verifying_key().to_bytes()));
}

/// The two documents differ only in which field carries the signed bytes and
/// which context signs them; everything else — compact-then-sign, seq, hex
/// sig — is shared, and sharing it is what keeps them from drifting apart.
#[derive(Copy, Clone, PartialEq)]
enum Doc {
    Seed,
    Notice,
}

impl Doc {
    fn field(self) -> &'static str {
        match self {
            Doc::Seed => "relays",
            Doc::Notice => "notice",
        }
    }
}

fn sign(keyfile: &str, seq: &str, relays_path: &str) {
    sign_doc(keyfile, seq, relays_path, Doc::Seed)
}

fn verify(path: &str) {
    verify_doc(path, Doc::Seed)
}

fn sign_doc(keyfile: &str, seq: &str, body_path: &str, doc: Doc) {
    let seed = unhex(
        std::fs::read_to_string(keyfile)
            .expect("read keyfile")
            .trim(),
    )
    .expect("keyfile is hex");
    let sk = SigningKey::from_bytes(&seed.try_into().expect("32 bytes"));
    let seq: u64 = seq.parse().expect("seq is a number");
    // Signed byte-for-byte as embedded, so the payload travels as one JSON
    // string — compacted first, or an editor's reflow would break the sig.
    let body: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(body_path).expect("read body"))
            .expect("body is JSON");
    let body = serde_json::to_string(&body).expect("compact");
    let sig = match doc {
        Doc::Seed => sign_seed(&sk, seq, body.as_bytes()),
        Doc::Notice => sign_notice(&sk, seq, body.as_bytes()),
    };
    let out = serde_json::json!({ "seq": seq, (doc.field()): body, "sig": hex(&sig) });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}

fn verify_doc(path: &str, doc: Doc) {
    let parsed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("read document"))
            .expect("document is JSON");
    let seq = parsed["seq"].as_u64().expect("seq");
    let body = parsed[doc.field()]
        .as_str()
        .unwrap_or_else(|| panic!("{} is a string", doc.field()));
    let sig = unhex(parsed["sig"].as_str().expect("sig")).expect("sig is hex");
    match doc {
        Doc::Seed => verify_seed(seq, body.as_bytes(), &sig),
        Doc::Notice => verify_notice(seq, body.as_bytes(), &sig),
    }
    .expect("signature");
    println!("ok: seq={seq}, pubkey={}", hex(&SEED_PUBKEY));
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::from_str::<serde_json::Value>(body).unwrap())
            .unwrap()
    );
}
