//! OHTTP per docs/remote-protocol.md §11: RFC 9458 encapsulation with HPKE in
//! mode_psk instead of mode_base — both ends hold a key from the QR scan, so
//! decryptability doubles as mutual authentication. Payloads in and out are
//! opaque BHTTP bytes; this crate never parses HTTP.

pub mod client;
pub mod seed;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use hpke::aead::AeadCtxR;
use hpke::aead::AesGcm256 as HpkeAead;
use hpke::kdf::HkdfSha256;
use hpke::kdf::Kdf as KdfTrait;
use hpke::kem::SharedSecret;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as KemTrait, OpModeR, OpModeS, PskBundle, Serializable};
use sha2::{Digest, Sha256};

type Kem = X25519HkdfSha256;
pub type PublicKey = <Kem as KemTrait>::PublicKey;
pub type PrivateKey = <Kem as KemTrait>::PrivateKey;

pub const KEM_ID: u16 = 0x0020; // X25519-HKDF-SHA256
pub const KDF_ID: u16 = 0x0001; // HKDF-SHA256
pub const AEAD_ID: u16 = 0x0002; // AES-256-GCM (hardware on every client that matters)
const NENC: usize = 32;
const NK: usize = 32;
const NN: usize = 12;
const HDR_LEN: usize = 7;

const REC_SIG_CONTEXT: &[u8] = b"aiherd/rec/v1";
/// Verbatim RFC 9458: the label, a zero byte, then the 7-byte header.
const REQ_INFO_LABEL: &[u8] = b"message/bhttp request";
const RESP_EXPORT_LABEL: &[u8] = b"message/bhttp response";
/// draft-ietf-ohai-chunked-ohttp: a distinct export so a unary response and a
/// chunked one for the same request can never share AEAD keys.
const CHUNKED_EXPORT_LABEL: &[u8] = b"message/bhttp chunked response";

#[derive(Debug, PartialEq)]
pub enum Error {
    Crypto,
    Format,
    BadSignature,
    Expired,
    StaleSeq,
    WrongId,
    UnknownKeyId,
    Replay,
    /// A chunked stream ended before its final chunk — a proxy cut it, or a
    /// tail was dropped. Distinct so callers can say so.
    Truncated,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

/// Everything both ends derive from the QR's 32-byte pairing key K (§11.1).
pub struct Keys {
    pub sig: SigningKey,
    pub psk: [u8; 32],
    pub psk_id: [u8; 12],
    /// The mailbox key (docs/mailbox.md). Here rather than derived where it is
    /// used, so nothing has to hold a raw secret to open a box — and on the
    /// herd side the per-device `Keys` are already derived and cached.
    pub mbox: [u8; 32],
}

impl Keys {
    pub fn derive(k: &[u8]) -> Keys {
        let hk = Hkdf::<Sha256>::new(Some(b"aiherd/v1"), k);
        let mut seed = [0u8; 32];
        hk.expand(b"aiherd/sig", &mut seed).expect("hkdf len");
        let mut psk = [0u8; 32];
        hk.expand(b"aiherd/hpke-psk", &mut psk).expect("hkdf len");
        let mut psk_id = [0u8; 12];
        hk.expand(b"aiherd/hpke-psk-id", &mut psk_id)
            .expect("hkdf len");
        let mut mbox = [0u8; 32];
        hk.expand(b"aiherd/box", &mut mbox).expect("hkdf len");
        Keys {
            sig: SigningKey::from_bytes(&seed),
            psk,
            psk_id,
            mbox,
        }
    }

    /// The routing id: SHA-256 of the signing pubkey, first 16 bytes, hex.
    pub fn id(&self) -> String {
        let d = Sha256::digest(self.sig.verifying_key().as_bytes());
        hex(&d[..16])
    }
}

pub fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("os rng");
    b
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
        .collect()
}

// ---- key config and the signed record (§11.2) ----

pub fn gen_kem_keypair() -> (PrivateKey, PublicKey) {
    Kem::gen_keypair()
}

pub fn key_config(key_id: u8, pk: &PublicKey) -> Vec<u8> {
    let mut out = vec![key_id];
    out.extend_from_slice(&KEM_ID.to_be_bytes());
    out.extend_from_slice(&pk.to_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&KDF_ID.to_be_bytes());
    out.extend_from_slice(&AEAD_ID.to_be_bytes());
    out
}

pub fn parse_key_config(cfg: &[u8]) -> Result<(u8, PublicKey), Error> {
    if cfg.len() != 1 + 2 + NENC + 2 + 4 {
        return Err(Error::Format);
    }
    if cfg[1..3] != KEM_ID.to_be_bytes() || cfg[3 + NENC + 2..] != [0x00, 0x01, 0x00, 0x02] {
        return Err(Error::Format);
    }
    let pk = PublicKey::from_bytes(&cfg[3..3 + NENC]).map_err(|_| Error::Crypto)?;
    Ok((cfg[0], pk))
}

#[derive(Debug)]
pub struct Record {
    pub seq: u64,
    pub expiry: u64,
    pub key_config: Vec<u8>,
}

fn record_bytes(rec: &Record) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + rec.key_config.len());
    out.extend_from_slice(&rec.seq.to_be_bytes());
    out.extend_from_slice(&rec.expiry.to_be_bytes());
    out.extend_from_slice(&rec.key_config);
    out
}

/// blob = pk_sig(32) || sig(64) || seq(8) || expiry(8) || key_config
pub fn sign_record(keys: &Keys, rec: &Record) -> Vec<u8> {
    let body = record_bytes(rec);
    let mut msg = REC_SIG_CONTEXT.to_vec();
    msg.extend_from_slice(&body);
    let sig = keys.sig.sign(&msg);
    let mut out = keys.sig.verifying_key().as_bytes().to_vec();
    out.extend_from_slice(&sig.to_bytes());
    out.extend_from_slice(&body);
    out
}

/// Self-contained verification (§11.2): the id pins the signing key, the
/// signing key authenticates the record — no pinning state needed.
pub fn verify_record(id_hex: &str, blob: &[u8], now: u64) -> Result<Record, Error> {
    if blob.len() < 32 + 64 + 16 {
        return Err(Error::Format);
    }
    let (pk, rest) = blob.split_at(32);
    let (sig, body) = rest.split_at(64);
    if hex(&Sha256::digest(pk)[..16]) != id_hex {
        return Err(Error::WrongId);
    }
    let pk = VerifyingKey::from_bytes(pk.try_into().unwrap()).map_err(|_| Error::Crypto)?;
    let sig = Signature::from_bytes(sig.try_into().unwrap());
    let mut msg = REC_SIG_CONTEXT.to_vec();
    msg.extend_from_slice(body);
    pk.verify(&msg, &sig).map_err(|_| Error::BadSignature)?;
    let rec = Record {
        seq: u64::from_be_bytes(body[..8].try_into().unwrap()),
        expiry: u64::from_be_bytes(body[8..16].try_into().unwrap()),
        key_config: body[16..].to_vec(),
    };
    if rec.expiry <= now {
        return Err(Error::Expired);
    }
    // A signed record nobody can encapsulate to is still garbage; refuse it
    // here so relays never store or serve one.
    parse_key_config(&rec.key_config)?;
    Ok(rec)
}

// ---- attach proof (§11.3, proof-of-key variant) ----

const ATT_SIG_CONTEXT: &[u8] = b"aiherd/att/v1";

/// Binds an OHTTP id claim to the tunnel bearer presenting it: signing the
/// bearer secret requires the pairing key, so a stranger's tunnel can't claim
/// someone else's id and blackhole their traffic. Replaying the proof needs
/// the bearer secret itself, whose holder owns the tunnel anyway.
pub fn attach_proof(keys: &Keys, bearer: &[u8]) -> Vec<u8> {
    let mut msg = ATT_SIG_CONTEXT.to_vec();
    msg.extend_from_slice(bearer);
    let sig = keys.sig.sign(&msg);
    let mut out = keys.sig.verifying_key().as_bytes().to_vec();
    out.extend_from_slice(&sig.to_bytes());
    out
}

const ATT_REQ_CONTEXT: &[u8] = b"aiherd/att-req/v1";

/// How far ahead a claim may be dated. Bounds how long a captured proof stays
/// replayable, so the relay's seen-set can be small and short-lived.
pub const ATTACH_REQ_MAX_AGE: u64 = 300;

/// The message an attach *request* signs. Length-prefixed rather than
/// concatenated: without it `("PUT", "/v1/attach/ab")` and `("PUT/v1",
/// "/attach/ab")` sign identically, and the whole point of this proof is that
/// it means one request and no other.
fn attach_req_msg(method: &str, path: &str, audience: &str, exp: u64, nonce: &[u8; 16]) -> Vec<u8> {
    let mut msg = ATT_REQ_CONTEXT.to_vec();
    for field in [method.as_bytes(), path.as_bytes(), audience.as_bytes()] {
        msg.extend_from_slice(&(field.len() as u16).to_be_bytes());
        msg.extend_from_slice(field);
    }
    msg.extend_from_slice(&exp.to_be_bytes());
    msg.extend_from_slice(nonce);
    msg
}

/// Proof for claiming or releasing an id on a tunnel that is already up.
///
/// [`attach_proof`] signs only the bearer, which is enough at dial time: the
/// upgrade either succeeds or it does not, and the proof never travels again.
/// A route that mutates routing state later needs more, because whoever sees
/// one of these must not be able to replay it as a *different* request, at a
/// different node, forever. So it binds the method, the path (which carries
/// the id), the node it is addressed to, and an expiry — DPoP's shape
/// (RFC 9449), for DPoP's reason.
pub fn attach_request_proof(
    keys: &Keys,
    method: &str,
    path: &str,
    audience: &str,
    exp: u64,
) -> Result<Vec<u8>, Error> {
    // Ed25519 is deterministic, so without this a herd that claims the same id
    // twice inside one second signs the same bytes twice and its own second
    // claim looks exactly like a replay. DPoP calls this `jti` and needs it for
    // the same reason.
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| Error::Crypto)?;
    let sig = keys
        .sig
        .sign(&attach_req_msg(method, path, audience, exp, &nonce));
    let mut out = keys.sig.verifying_key().as_bytes().to_vec();
    out.extend_from_slice(&sig.to_bytes());
    out.extend_from_slice(&exp.to_be_bytes());
    out.extend_from_slice(&nonce);
    Ok(out)
}

/// `Some(exp)` when the proof is good for exactly this request, now. The
/// caller still has to refuse a signature it has already seen: an expiry alone
/// leaves a window in which a captured release can be replayed against a claim
/// the herd has since remade.
pub fn verify_attach_request(
    id_hex: &str,
    method: &str,
    path: &str,
    audience: &str,
    now: u64,
    proof: &[u8],
) -> Option<u64> {
    if proof.len() != 120 {
        return None;
    }
    let (pk, rest) = proof.split_at(32);
    let (sig, rest) = rest.split_at(64);
    let (exp, nonce) = rest.split_at(8);
    let exp = u64::from_be_bytes(exp.try_into().ok()?);
    let nonce: &[u8; 16] = nonce.try_into().ok()?;
    if exp <= now || exp > now + ATTACH_REQ_MAX_AGE {
        return None;
    }
    if hex(&Sha256::digest(pk)[..16]) != id_hex {
        return None;
    }
    let pk = VerifyingKey::from_bytes(pk.try_into().ok()?).ok()?;
    let sig = Signature::from_bytes(sig.try_into().ok()?);
    pk.verify(&attach_req_msg(method, path, audience, exp, nonce), &sig)
        .ok()?;
    Some(exp)
}

pub fn verify_attach(id_hex: &str, bearer: &[u8], proof: &[u8]) -> bool {
    if proof.len() != 96 {
        return false;
    }
    let (pk, sig) = proof.split_at(32);
    if hex(&Sha256::digest(pk)[..16]) != id_hex {
        return false;
    }
    let Ok(pk) = VerifyingKey::from_bytes(pk.try_into().unwrap()) else {
        return false;
    };
    let sig = Signature::from_bytes(sig.try_into().unwrap());
    let mut msg = ATT_SIG_CONTEXT.to_vec();
    msg.extend_from_slice(bearer);
    pk.verify(&msg, &sig).is_ok()
}

// ---- request encapsulation (§11.4) ----

fn hdr(key_id: u8) -> [u8; HDR_LEN] {
    [key_id, 0x00, 0x20, 0x00, 0x01, 0x00, 0x02]
}

fn req_info(h: &[u8]) -> Vec<u8> {
    let mut info = REQ_INFO_LABEL.to_vec();
    info.push(0);
    info.extend_from_slice(h);
    info
}

/// What the client keeps to open the response.
#[derive(Debug)]
pub struct ClientCtx {
    secret: Vec<u8>,
    chunked_secret: Vec<u8>,
    enc: Vec<u8>,
}

/// What the server derives while opening the request, to seal the response.
#[derive(Debug)]
pub struct ServerCtx {
    secret: Vec<u8>,
    chunked_secret: Vec<u8>,
    enc: Vec<u8>,
}

pub fn encapsulate_request(
    keys: &Keys,
    key_cfg: &[u8],
    bhttp_req: &[u8],
) -> Result<(Vec<u8>, ClientCtx), Error> {
    let (key_id, pk) = parse_key_config(key_cfg)?;
    let h = hdr(key_id);
    let bundle = PskBundle::new(&keys.psk, &keys.psk_id).map_err(|_| Error::Crypto)?;
    let (enc, mut ctx) =
        hpke::setup_sender::<HpkeAead, HkdfSha256, Kem>(&OpModeS::Psk(bundle), &pk, &req_info(&h))
            .map_err(|_| Error::Crypto)?;
    let ct = ctx.seal(bhttp_req, b"").map_err(|_| Error::Crypto)?;
    let mut secret = vec![0u8; NK];
    ctx.export(RESP_EXPORT_LABEL, &mut secret)
        .map_err(|_| Error::Crypto)?;
    let mut chunked_secret = vec![0u8; NK];
    ctx.export(CHUNKED_EXPORT_LABEL, &mut chunked_secret)
        .map_err(|_| Error::Crypto)?;
    let enc = enc.to_bytes().to_vec();
    let mut body = h.to_vec();
    body.extend_from_slice(&enc);
    body.extend_from_slice(&ct);
    Ok((
        body,
        ClientCtx {
            secret,
            chunked_secret,
            enc,
        },
    ))
}

/// The KEM half of decapsulation, which is where the X25519 is and which does
/// *not* depend on the PSK. Split out because one routing id now stands for a
/// whole device table (§5): trying `n` candidate keys must cost one decap and
/// `n` cheap key schedules, never `n` decaps.
struct Decapped<'a> {
    h: &'a [u8],
    enc: &'a [u8],
    ct: &'a [u8],
    shared: SharedSecret<Kem>,
}

fn decap<'a>(sks: &[(u8, &PrivateKey)], blob: &'a [u8]) -> Result<Decapped<'a>, Error> {
    if blob.len() < HDR_LEN + NENC {
        return Err(Error::Format);
    }
    let h = &blob[..HDR_LEN];
    if h[1..] != hdr(0)[1..] {
        return Err(Error::Format);
    }
    let sk = sks
        .iter()
        .find(|(id, _)| *id == h[0])
        .map(|(_, sk)| *sk)
        .ok_or(Error::UnknownKeyId)?;
    let enc = &blob[HDR_LEN..HDR_LEN + NENC];
    let encapped = <Kem as KemTrait>::EncappedKey::from_bytes(enc).map_err(|_| Error::Crypto)?;
    let shared = <Kem as KemTrait>::decap(sk, None, &encapped).map_err(|_| Error::Crypto)?;
    Ok(Decapped {
        h,
        enc,
        ct: &blob[HDR_LEN + NENC..],
        shared,
    })
}

/// The PSK half: the key schedule plus the AEAD open, which is the access
/// check. Cheap enough to run once per candidate device.
fn open_with(keys: &Keys, d: &Decapped) -> Result<(Vec<u8>, ServerCtx), Error> {
    let bundle = PskBundle::new(&keys.psk, &keys.psk_id).map_err(|_| Error::Crypto)?;
    let mode = OpModeR::<Kem>::Psk(bundle);
    // Cloned rather than moved: one decap feeds every candidate.
    let shared = SharedSecret::<Kem>(d.shared.0.clone());
    let mut ctx: AeadCtxR<HpkeAead, HkdfSha256, Kem> =
        HkdfSha256::combine_secrets::<HpkeAead, Kem, _>(&mode, shared, &req_info(d.h)).into();
    let pt = ctx.open(d.ct, b"").map_err(|_| Error::Crypto)?;
    let mut secret = vec![0u8; NK];
    ctx.export(RESP_EXPORT_LABEL, &mut secret)
        .map_err(|_| Error::Crypto)?;
    let mut chunked_secret = vec![0u8; NK];
    ctx.export(CHUNKED_EXPORT_LABEL, &mut chunked_secret)
        .map_err(|_| Error::Crypto)?;
    Ok((
        pt,
        ServerCtx {
            secret,
            chunked_secret,
            enc: d.enc.to_vec(),
        },
    ))
}

/// `sks` maps live key_ids to their private keys — current plus the previous
/// one inside the rotation grace window (§11.7).
pub fn decapsulate_request(
    keys: &Keys,
    sks: &[(u8, &PrivateKey)],
    blob: &[u8],
) -> Result<(Vec<u8>, ServerCtx), Error> {
    open_with(keys, &decap(sks, blob)?)
}

/// Which of `candidates` this request was sealed to, if any: the index, the
/// plaintext and the response context. One id serves a whole device table
/// (§5), and the credential that opens a request is what decides which routes
/// it may reach — so the caller needs the *identity*, not just the bytes.
pub fn decapsulate_any(
    candidates: &[&Keys],
    sks: &[(u8, &PrivateKey)],
    blob: &[u8],
) -> Result<(usize, Vec<u8>, ServerCtx), Error> {
    let d = decap(sks, blob)?;
    for (i, keys) in candidates.iter().enumerate() {
        if let Ok((pt, sctx)) = open_with(keys, &d) {
            return Ok((i, pt, sctx));
        }
    }
    Err(Error::Crypto)
}

// ---- response encapsulation (RFC 9458 §4.4) ----

fn response_key_nonce(secret: &[u8], enc: &[u8], response_nonce: &[u8]) -> ([u8; NK], [u8; NN]) {
    let mut salt = enc.to_vec();
    salt.extend_from_slice(response_nonce);
    let hk = Hkdf::<Sha256>::new(Some(&salt), secret);
    let mut key = [0u8; NK];
    hk.expand(b"key", &mut key).expect("hkdf len");
    let mut nonce = [0u8; NN];
    hk.expand(b"nonce", &mut nonce).expect("hkdf len");
    (key, nonce)
}

pub fn encapsulate_response(sctx: &ServerCtx, bhttp_resp: &[u8]) -> Result<Vec<u8>, Error> {
    use aes_gcm::aead::{Aead, KeyInit};
    let mut response_nonce = [0u8; NK]; // max(Nn, Nk)
    getrandom::fill(&mut response_nonce).map_err(|_| Error::Crypto)?;
    let (key, nonce) = response_key_nonce(&sctx.secret, &sctx.enc, &response_nonce);
    let cipher = aes_gcm::Aes256Gcm::new((&key).into());
    let ct = cipher
        .encrypt((&nonce).into(), bhttp_resp)
        .map_err(|_| Error::Crypto)?;
    let mut out = response_nonce.to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn decapsulate_response(cctx: &ClientCtx, blob: &[u8]) -> Result<Vec<u8>, Error> {
    use aes_gcm::aead::{Aead, KeyInit};
    if blob.len() < NK + 16 {
        return Err(Error::Format);
    }
    let (response_nonce, ct) = blob.split_at(NK);
    let (key, nonce) = response_key_nonce(&cctx.secret, &cctx.enc, response_nonce);
    let cipher = aes_gcm::Aes256Gcm::new((&key).into());
    cipher
        .decrypt((&nonce).into(), ct)
        .map_err(|_| Error::Crypto)
}

// ---- chunked responses (draft-ietf-ohai-chunked-ohttp, §11.5) ----
//
// Wire: response_nonce(32) ‖ ( varint(len) ‖ sealed chunk )* ‖ varint(0) ‖
// sealed final chunk (the rest of the stream). Chunk i seals with
// nonce = base_nonce XOR be(i); the final chunk alone carries aad "final",
// so a cut stream is detected, never silently accepted as complete.

fn varint_encode(v: u64, out: &mut Vec<u8>) {
    // QUIC RFC 9000 variable-length integers.
    match v {
        0..=0x3f => out.push(v as u8),
        0x40..=0x3fff => out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes()),
        0x4000..=0x3fff_ffff => out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// None = need more bytes; Some((value, consumed)).
fn varint_decode(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut v = u64::from(first & 0x3f);
    for b in &buf[1..len] {
        v = (v << 8) | u64::from(*b);
    }
    Some((v, len))
}

fn chunk_nonce(base: &[u8; NN], counter: u64) -> [u8; NN] {
    let mut n = *base;
    for (i, b) in counter.to_be_bytes().iter().enumerate() {
        n[NN - 8 + i] ^= b;
    }
    n
}

fn chunked_key_nonce(
    chunked_secret: &[u8],
    enc: &[u8],
    response_nonce: &[u8],
) -> ([u8; NK], [u8; NN]) {
    response_key_nonce(chunked_secret, enc, response_nonce)
}

/// Server side: seals a stream of response chunks.
pub struct ResponseChunker {
    cipher: aes_gcm::Aes256Gcm,
    base_nonce: [u8; NN],
    counter: u64,
}

impl ResponseChunker {
    /// Returns the chunker and the stream prefix (the response nonce).
    pub fn new(sctx: &ServerCtx) -> Result<(ResponseChunker, Vec<u8>), Error> {
        use aes_gcm::aead::KeyInit;
        let mut response_nonce = [0u8; NK];
        getrandom::fill(&mut response_nonce).map_err(|_| Error::Crypto)?;
        let (key, base_nonce) = chunked_key_nonce(&sctx.chunked_secret, &sctx.enc, &response_nonce);
        Ok((
            ResponseChunker {
                cipher: aes_gcm::Aes256Gcm::new((&key).into()),
                base_nonce,
                counter: 0,
            },
            response_nonce.to_vec(),
        ))
    }

    fn seal(&mut self, data: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        use aes_gcm::aead::Aead;
        let nonce = chunk_nonce(&self.base_nonce, self.counter);
        self.counter += 1;
        self.cipher
            .encrypt((&nonce).into(), aes_gcm::aead::Payload { msg: data, aad })
            .map_err(|_| Error::Crypto)
    }

    /// varint(len) ‖ sealed chunk.
    pub fn seal_chunk(&mut self, data: &[u8]) -> Result<Vec<u8>, Error> {
        let ct = self.seal(data, b"")?;
        let mut out = Vec::with_capacity(ct.len() + 4);
        varint_encode(ct.len() as u64, &mut out);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// varint(0) ‖ sealed final chunk — the stream's authenticated close.
    pub fn seal_final(&mut self, data: &[u8]) -> Result<Vec<u8>, Error> {
        let ct = self.seal(data, b"final")?;
        let mut out = Vec::with_capacity(ct.len() + 1);
        varint_encode(0, &mut out);
        out.extend_from_slice(&ct);
        Ok(out)
    }
}

/// Client side: feed bytes as they arrive, take plaintext chunks out.
pub struct ResponseDechunker {
    chunked_secret: Vec<u8>,
    enc: Vec<u8>,
    cipher: Option<(aes_gcm::Aes256Gcm, [u8; NN])>,
    counter: u64,
    buf: Vec<u8>,
    final_marker_seen: bool,
}

impl ResponseDechunker {
    pub fn new(cctx: &ClientCtx) -> ResponseDechunker {
        ResponseDechunker {
            chunked_secret: cctx.chunked_secret.clone(),
            enc: cctx.enc.clone(),
            cipher: None,
            counter: 0,
            buf: Vec::new(),
            final_marker_seen: false,
        }
    }

    /// Append stream bytes; returns every complete non-final chunk they close.
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
        use aes_gcm::aead::{Aead, KeyInit};
        self.buf.extend_from_slice(data);
        if self.cipher.is_none() {
            if self.buf.len() < NK {
                return Ok(vec![]);
            }
            let response_nonce: Vec<u8> = self.buf.drain(..NK).collect();
            let (key, base) = chunked_key_nonce(&self.chunked_secret, &self.enc, &response_nonce);
            self.cipher = Some((aes_gcm::Aes256Gcm::new((&key).into()), base));
        }
        let mut out = Vec::new();
        while !self.final_marker_seen {
            let Some((len, consumed)) = varint_decode(&self.buf) else {
                break;
            };
            if len == 0 {
                // Everything after the marker is the final chunk; it can only
                // be opened once the stream ends (finish()).
                self.buf.drain(..consumed);
                self.final_marker_seen = true;
                break;
            }
            let len = len as usize;
            if self.buf.len() < consumed + len {
                break;
            }
            self.buf.drain(..consumed);
            let ct: Vec<u8> = self.buf.drain(..len).collect();
            let (cipher, base) = self.cipher.as_ref().unwrap();
            let nonce = chunk_nonce(base, self.counter);
            self.counter += 1;
            let pt = cipher
                .decrypt((&nonce).into(), ct.as_slice())
                .map_err(|_| Error::Crypto)?;
            out.push(pt);
        }
        Ok(out)
    }

    /// Call at end of stream: opens the final chunk, or proves truncation.
    pub fn finish(mut self) -> Result<Vec<u8>, Error> {
        use aes_gcm::aead::Aead;
        if !self.final_marker_seen {
            return Err(Error::Truncated);
        }
        let (cipher, base) = self.cipher.as_ref().ok_or(Error::Truncated)?;
        let nonce = chunk_nonce(base, self.counter);
        let ct: Vec<u8> = std::mem::take(&mut self.buf);
        cipher
            .decrypt(
                (&nonce).into(),
                aes_gcm::aead::Payload {
                    msg: &ct,
                    aad: b"final",
                },
            )
            .map_err(|_| Error::Crypto)
    }
}

// ---- replay guard (§11.6) ----

pub const MAX_SKEW_SECS: u64 = 120;
const REPLAY_WINDOW_SECS: u64 = 300;

/// Server-side only: the proxy can't see inside the envelope, so it can't do
/// this for us. Memory is bounded by request rate × the 300s window.
#[derive(Default)]
pub struct ReplayGuard {
    seen: std::collections::HashMap<[u8; 32], u64>,
}

impl ReplayGuard {
    /// Keyed on the credential as well as the nonce: one id now stands for a
    /// whole device table (§5), and two devices that happen to draw the same
    /// 16 bytes are not each other's replay.
    pub fn check(
        &mut self,
        secret_id: &str,
        ts: u64,
        nonce: [u8; 16],
        now: u64,
    ) -> Result<(), Error> {
        if now.abs_diff(ts) > MAX_SKEW_SECS {
            return Err(Error::Replay);
        }
        let mut h = Sha256::new();
        h.update(secret_id.as_bytes());
        h.update(nonce);
        let key: [u8; 32] = h.finalize().into();
        self.seen
            .retain(|_, t| now.saturating_sub(*t) < REPLAY_WINDOW_SECS);
        if self.seen.insert(key, now).is_some() {
            return Err(Error::Replay);
        }
        Ok(())
    }
}

// ---- the mailbox (docs/mailbox.md) ----
//
// A herd about to go away leaves one short message at the relay, sealed once
// per paired device. Signed like the record, so the relay's check is the one it
// already runs; encrypted per device, because the relay is not trusted.
//
//     entry = nonce(12) || AES-256-GCM(k_dev, nonce, "", ts(8) || reason)
//     body  = seq(8) || expiry(8) || entry_len(2) || entry*
//     blob  = pk_sig(32) || Ed25519(sk_sig, "aiherd/box/v1" || body)(64) || body
//
// Entries carry no device tag: the message is the same for everyone, so they
// are all one length, and whichever one opens is this client's. A stable
// per-device tag would be linkable across publishes, and trial decryption over
// a handful of entries is §11.4's identity rule already.

const BOX_SIG_CONTEXT: &[u8] = b"aiherd/box/v1";
const BOX_HDR: usize = 8 + 8 + 2;

fn box_plaintext(at: u64, reason: &str) -> Vec<u8> {
    let mut pt = at.to_be_bytes().to_vec();
    pt.extend_from_slice(reason.as_bytes());
    pt
}

/// Seal `reason` for every device in `devices`. An empty `devices` is the
/// clear: a signed box with no entries, which supersedes whatever was there.
pub fn seal_box(
    keys: &Keys,
    seq: u64,
    expiry: u64,
    at: u64,
    reason: &str,
    devices: &[&Keys],
) -> Result<Vec<u8>, Error> {
    use aes_gcm::aead::{Aead, KeyInit};
    let pt = box_plaintext(at, reason);
    let entry_len = NN + pt.len() + 16;
    let mut body = seq.to_be_bytes().to_vec();
    body.extend_from_slice(&expiry.to_be_bytes());
    body.extend_from_slice(&(entry_len as u16).to_be_bytes());
    for dev in devices {
        let nonce: [u8; NN] = rand_bytes();
        let cipher = aes_gcm::Aes256Gcm::new((&dev.mbox).into());
        let ct = cipher
            .encrypt((&nonce).into(), pt.as_slice())
            .map_err(|_| Error::Crypto)?;
        body.extend_from_slice(&nonce);
        body.extend_from_slice(&ct);
    }
    let mut msg = BOX_SIG_CONTEXT.to_vec();
    msg.extend_from_slice(&body);
    let sig = keys.sig.sign(&msg);
    let mut out = keys.sig.verifying_key().as_bytes().to_vec();
    out.extend_from_slice(&sig.to_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// What the relay can check: the id pins the key, the key signs the box, and
/// seq orders publishes. It never sees inside an entry.
pub fn verify_box(id_hex: &str, blob: &[u8], now: u64) -> Result<(u64, u64), Error> {
    if blob.len() < 32 + 64 + BOX_HDR {
        return Err(Error::Format);
    }
    let (pk, rest) = blob.split_at(32);
    let (sig, body) = rest.split_at(64);
    if hex(&Sha256::digest(pk)[..16]) != id_hex {
        return Err(Error::WrongId);
    }
    let pk = VerifyingKey::from_bytes(pk.try_into().unwrap()).map_err(|_| Error::Crypto)?;
    let sig = Signature::from_bytes(sig.try_into().unwrap());
    let mut msg = BOX_SIG_CONTEXT.to_vec();
    msg.extend_from_slice(body);
    pk.verify(&msg, &sig).map_err(|_| Error::BadSignature)?;
    let seq = u64::from_be_bytes(body[..8].try_into().unwrap());
    let expiry = u64::from_be_bytes(body[8..16].try_into().unwrap());
    let entry_len = u16::from_be_bytes(body[16..18].try_into().unwrap()) as usize;
    let entries = &body[BOX_HDR..];
    // A cleared box has no entries, and therefore no length to divide by.
    if !entries.is_empty() && (entry_len <= NN + 16 || entries.len() % entry_len != 0) {
        return Err(Error::Format);
    }
    if expiry <= now {
        return Err(Error::Expired);
    }
    Ok((seq, expiry))
}

/// The client's half: verify, then try this device's key against every entry.
/// `None` — from a cleared box, or one sealed for other devices only — is not
/// an error; it means this client has nothing waiting.
pub fn open_box(
    keys: &Keys,
    id_hex: &str,
    blob: &[u8],
    now: u64,
) -> Result<Option<(u64, String)>, Error> {
    use aes_gcm::aead::{Aead, KeyInit};
    verify_box(id_hex, blob, now)?;
    let body = &blob[32 + 64..];
    let entry_len = u16::from_be_bytes(body[16..18].try_into().unwrap()) as usize;
    let entries = &body[BOX_HDR..];
    if entries.is_empty() {
        return Ok(None);
    }
    let cipher = aes_gcm::Aes256Gcm::new((&keys.mbox).into());
    for e in entries.chunks(entry_len) {
        let (nonce, ct) = e.split_at(NN);
        let Ok(pt) = cipher.decrypt(nonce.into(), ct) else {
            continue;
        };
        if pt.len() < 8 {
            return Err(Error::Format);
        }
        let at = u64::from_be_bytes(pt[..8].try_into().unwrap());
        let reason = String::from_utf8_lossy(&pt[8..]).into_owned();
        return Ok(Some((at, reason)));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> Keys {
        Keys::derive(&[7u8; 32])
    }

    #[test]
    fn same_k_same_derivation() {
        let a = keys();
        let b = keys();
        assert_eq!(a.id(), b.id());
        assert_eq!(a.psk, b.psk);
        assert_eq!(a.id().len(), 32);
    }

    #[test]
    fn request_response_roundtrip() {
        let k = keys();
        let (sk, pk) = gen_kem_keypair();
        let cfg = key_config(3, &pk);
        let (blob, cctx) = encapsulate_request(&k, &cfg, b"GET /ping").unwrap();
        let (pt, sctx) = decapsulate_request(&k, &[(3, &sk)], &blob).unwrap();
        assert_eq!(pt, b"GET /ping");
        let resp = encapsulate_response(&sctx, b"pong").unwrap();
        assert_eq!(decapsulate_response(&cctx, &resp).unwrap(), b"pong");
    }

    #[test]
    fn wrong_psk_fails_decapsulation() {
        let k = keys();
        let (sk, pk) = gen_kem_keypair();
        let cfg = key_config(0, &pk);
        let (blob, _) = encapsulate_request(&k, &cfg, b"x").unwrap();
        let other = Keys::derive(&[8u8; 32]);
        assert_eq!(
            decapsulate_request(&other, &[(0, &sk)], &blob).unwrap_err(),
            Error::Crypto
        );
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let k = keys();
        let (sk, pk) = gen_kem_keypair();
        let cfg = key_config(0, &pk);
        let (mut blob, _) = encapsulate_request(&k, &cfg, b"x").unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 1;
        assert_eq!(
            decapsulate_request(&k, &[(0, &sk)], &blob).unwrap_err(),
            Error::Crypto
        );
    }

    #[test]
    fn unknown_key_id_is_named() {
        let k = keys();
        let (sk, pk) = gen_kem_keypair();
        let (blob, _) = encapsulate_request(&k, &key_config(5, &pk), b"x").unwrap();
        assert_eq!(
            decapsulate_request(&k, &[(4, &sk)], &blob).unwrap_err(),
            Error::UnknownKeyId
        );
    }

    #[test]
    fn record_roundtrip_and_rejections() {
        let k = keys();
        let (_, pk) = gen_kem_keypair();
        let rec = Record {
            seq: 4,
            expiry: 1000,
            key_config: key_config(1, &pk),
        };
        let blob = sign_record(&k, &rec);
        let got = verify_record(&k.id(), &blob, 999).unwrap();
        assert_eq!(got.seq, 4);
        parse_key_config(&got.key_config).unwrap();

        assert_eq!(
            verify_record(&k.id(), &blob, 1000).unwrap_err(),
            Error::Expired
        );
        let other = Keys::derive(&[9u8; 32]);
        assert_eq!(
            verify_record(&other.id(), &blob, 999).unwrap_err(),
            Error::WrongId
        );
        // Offset 100 is inside `seq`, which is what makes the record a
        // last-seen (docs/last-seen.md): a relay can serve an older record,
        // but moving the clock forward breaks the signature.
        let mut forged = blob.clone();
        forged[100] ^= 1;
        assert_eq!(
            verify_record(&k.id(), &forged, 999).unwrap_err(),
            Error::BadSignature
        );
    }

    #[test]
    fn replay_guard() {
        let mut g = ReplayGuard::default();
        assert!(g.check("dev-a", 1000, [1; 16], 1000).is_ok());
        assert_eq!(
            g.check("dev-a", 1000, [1; 16], 1001).unwrap_err(),
            Error::Replay
        );
        assert!(g.check("dev-a", 1000, [2; 16], 1000).is_ok());
        // The same nonce from a different credential is not a replay: one id
        // now stands for a whole device table (§5).
        assert!(g.check("dev-b", 1000, [1; 16], 1000).is_ok());
        assert_eq!(
            g.check("dev-a", 500, [3; 16], 1000).unwrap_err(),
            Error::Replay
        );
        // Beyond the window the nonce may be forgotten — but its timestamp is
        // then stale, so the skew check still refuses it.
        assert_eq!(
            g.check("dev-a", 1000, [1; 16], 1400).unwrap_err(),
            Error::Replay
        );
    }

    #[test]
    fn trial_decryption_picks_the_credential_that_opens() {
        let (sk, pk) = gen_kem_keypair();
        let cfg = key_config(1, &pk);
        let a = Keys::derive(&[1u8; 32]);
        let b = Keys::derive(&[2u8; 32]);
        let c = Keys::derive(&[3u8; 32]);
        let (blob, _) = encapsulate_request(&b, &cfg, b"GET /ping").unwrap();
        let (i, pt, _) = decapsulate_any(&[&a, &b, &c], &[(1, &sk)], &blob).unwrap();
        assert_eq!(i, 1);
        assert_eq!(pt, b"GET /ping");
        // A credential nobody sealed to opens nothing, rather than opening the
        // first row in the table.
        assert_eq!(
            decapsulate_any(&[&a, &c], &[(1, &sk)], &blob).unwrap_err(),
            Error::Crypto
        );
    }

    #[test]
    fn attach_proof_binds_id_and_bearer() {
        let k = keys();
        let proof = attach_proof(&k, b"bearer-1");
        assert!(verify_attach(&k.id(), b"bearer-1", &proof));
        // A different bearer, a different id, or a stranger's key all fail.
        assert!(!verify_attach(&k.id(), b"bearer-2", &proof));
        let other = Keys::derive(&[8u8; 32]);
        assert!(!verify_attach(&other.id(), b"bearer-1", &proof));
        assert!(!verify_attach(
            &k.id(),
            b"bearer-1",
            &attach_proof(&other, b"bearer-1")
        ));
        assert!(!verify_attach(&k.id(), b"bearer-1", &proof[..95]));
    }

    /// The dial-time proof is replayable by anyone who sees it, which is
    /// harmless there and not harmless on a route that moves routing state. So
    /// this one has to mean one request: change any bound field and it dies.
    #[test]
    fn attach_request_proof_means_one_request_and_no_other() {
        let k = keys();
        let now = 1_000_000u64;
        let proof =
            attach_request_proof(&k, "PUT", "/v1/attach/x", "https://a.test", now + 60).unwrap();
        let ok = |m, p, a, t| verify_attach_request(&k.id(), m, p, a, t, &proof);

        assert_eq!(
            ok("PUT", "/v1/attach/x", "https://a.test", now),
            Some(now + 60)
        );
        assert!(ok("DELETE", "/v1/attach/x", "https://a.test", now).is_none());
        assert!(ok("PUT", "/v1/attach/y", "https://a.test", now).is_none());
        assert!(ok("PUT", "/v1/attach/x", "https://b.test", now).is_none());
        assert!(ok("PUT", "/v1/attach/x", "https://a.test", now + 61).is_none());
        assert!(verify_attach_request(
            &k.id(),
            "PUT",
            "/v1/attach/x",
            "https://a.test",
            now,
            &proof[..119]
        )
        .is_none());

        // A stranger's key never answers for this id.
        let other = Keys::derive(&[8u8; 32]);
        assert!(verify_attach_request(
            &k.id(),
            "PUT",
            "/v1/attach/x",
            "https://a.test",
            now,
            &attach_request_proof(&other, "PUT", "/v1/attach/x", "https://a.test", now + 60)
                .unwrap()
        )
        .is_none());
    }

    /// A proof dated past the window is refused when it is presented, not left
    /// to expire — otherwise "good for five minutes" is whatever the signer
    /// decided to write.
    #[test]
    fn attach_request_proof_cannot_outlive_the_window() {
        let k = keys();
        let now = 1_000u64;
        let far = attach_request_proof(&k, "PUT", "/v1/attach/x", "", now + ATTACH_REQ_MAX_AGE + 1)
            .unwrap();
        assert!(verify_attach_request(&k.id(), "PUT", "/v1/attach/x", "", now, &far).is_none());
        let expired = attach_request_proof(&k, "PUT", "/v1/attach/x", "", now).unwrap();
        assert!(verify_attach_request(&k.id(), "PUT", "/v1/attach/x", "", now, &expired).is_none());
    }

    /// Concatenation would let the boundary between fields move; length
    /// prefixes do not.
    #[test]
    fn attach_request_fields_cannot_be_shuffled() {
        let k = keys();
        let now = 1_000u64;
        let proof = attach_request_proof(&k, "PUT", "/v1/attach/ab", "", now + 60).unwrap();
        assert!(verify_attach_request(&k.id(), "PUT/v1", "/attach/ab", "", now, &proof).is_none());
    }

    /// Two claims of the same thing in the same second must not be each
    /// other's replay — which they were, until the proof carried a nonce.
    #[test]
    fn two_honest_claims_never_collide() {
        let k = keys();
        let now = 1_000u64;
        let a = attach_request_proof(&k, "PUT", "/v1/attach/x", "", now + 60).unwrap();
        let b = attach_request_proof(&k, "PUT", "/v1/attach/x", "", now + 60).unwrap();
        assert_ne!(
            a, b,
            "identical bytes would be indistinguishable from replay"
        );
        assert!(verify_attach_request(&k.id(), "PUT", "/v1/attach/x", "", now, &a).is_some());
        assert!(verify_attach_request(&k.id(), "PUT", "/v1/attach/x", "", now, &b).is_some());
    }

    #[test]
    fn record_with_garbage_key_config_is_refused() {
        let k = keys();
        let rec = Record {
            seq: 1,
            expiry: 1000,
            key_config: vec![0; 10],
        };
        let blob = sign_record(&k, &rec);
        assert_eq!(verify_record(&k.id(), &blob, 1).unwrap_err(), Error::Format);
    }

    fn ctx_pair() -> (ServerCtx, ClientCtx) {
        let k = keys();
        let (sk, pk) = gen_kem_keypair();
        let cfg = key_config(0, &pk);
        let (blob, cctx) = encapsulate_request(&k, &cfg, b"req").unwrap();
        let (_, sctx) = decapsulate_request(&k, &[(0, &sk)], &blob).unwrap();
        (sctx, cctx)
    }

    #[test]
    fn chunked_stream_roundtrip_in_dribbles() {
        let (sctx, cctx) = ctx_pair();
        let (mut ch, prefix) = ResponseChunker::new(&sctx).unwrap();
        let mut wire = prefix;
        wire.extend(ch.seal_chunk(b"first").unwrap());
        wire.extend(ch.seal_chunk(b"second").unwrap());
        wire.extend(ch.seal_final(b"tail").unwrap());

        // Feed one byte at a time: the dechunker must handle any split.
        let mut de = ResponseDechunker::new(&cctx);
        let mut got = Vec::new();
        for b in &wire {
            got.extend(de.push(&[*b]).unwrap());
        }
        assert_eq!(got, vec![b"first".to_vec(), b"second".to_vec()]);
        assert_eq!(de.finish().unwrap(), b"tail");
    }

    #[test]
    fn chunked_empty_final_closes_a_stream() {
        let (sctx, cctx) = ctx_pair();
        let (mut ch, prefix) = ResponseChunker::new(&sctx).unwrap();
        let mut wire = prefix;
        wire.extend(ch.seal_chunk(b"only").unwrap());
        wire.extend(ch.seal_final(b"").unwrap());
        let mut de = ResponseDechunker::new(&cctx);
        assert_eq!(de.push(&wire).unwrap(), vec![b"only".to_vec()]);
        assert_eq!(de.finish().unwrap(), b"");
    }

    #[test]
    fn chunked_truncation_is_named_not_silent() {
        let (sctx, cctx) = ctx_pair();
        let (mut ch, prefix) = ResponseChunker::new(&sctx).unwrap();
        let mut wire = prefix;
        wire.extend(ch.seal_chunk(b"data").unwrap());
        // Stream cut before the final marker: chunks read fine, finish refuses.
        let mut de = ResponseDechunker::new(&cctx);
        assert_eq!(de.push(&wire).unwrap(), vec![b"data".to_vec()]);
        assert_eq!(de.finish().unwrap_err(), Error::Truncated);
    }

    #[test]
    fn chunked_reorder_and_nonfinal_as_final_fail() {
        let (sctx, cctx) = ctx_pair();
        let (mut ch, prefix) = ResponseChunker::new(&sctx).unwrap();
        let a = ch.seal_chunk(b"a").unwrap();
        let b = ch.seal_chunk(b"b").unwrap();
        let fin = ch.seal_final(b"z").unwrap();

        // Swapped chunks decrypt against the wrong counter.
        let mut wire = prefix.clone();
        wire.extend(b.clone());
        wire.extend(a.clone());
        wire.extend(fin.clone());
        let mut de = ResponseDechunker::new(&cctx);
        assert_eq!(de.push(&wire).unwrap_err(), Error::Crypto);

        // A non-final chunk re-framed as the final one fails on the aad.
        let mut wire = prefix;
        wire.extend(a.clone());
        wire.push(0); // final marker
        wire.extend(&b[1..]); // b's ciphertext without its length prefix
        let mut de = ResponseDechunker::new(&cctx);
        de.push(&wire).unwrap();
        assert_eq!(de.finish().unwrap_err(), Error::Crypto);
    }

    #[test]
    fn varint_roundtrips() {
        for v in [0u64, 1, 63, 64, 16383, 16384, 1 << 29, 1 << 35] {
            let mut buf = Vec::new();
            varint_encode(v, &mut buf);
            assert_eq!(varint_decode(&buf), Some((v, buf.len())), "v={v}");
            assert_eq!(varint_decode(&buf[..buf.len() - 1]), None, "partial v={v}");
        }
    }

    #[test]
    fn hex_roundtrip() {
        assert_eq!(
            unhex(&hex(&[0xde, 0xad, 0x01])).unwrap(),
            vec![0xde, 0xad, 0x01]
        );
        assert!(unhex("abc").is_none());
        assert!(unhex("zz").is_none());
    }

    // ---- the mailbox (docs/mailbox.md) ----

    #[test]
    fn a_box_opens_for_its_own_device_only() {
        let k = keys();
        let mine = Keys::derive(&[7u8; 32]);
        let theirs = Keys::derive(&[9u8; 32]);
        let blob = seal_box(&k, 5, 2000, 1234, "asleep, lid closed", &[&mine, &theirs]).unwrap();
        assert_eq!(verify_box(&k.id(), &blob, 1000).unwrap(), (5, 2000));
        assert_eq!(
            open_box(&mine, &k.id(), &blob, 1000).unwrap(),
            Some((1234, "asleep, lid closed".to_string()))
        );
        // A device that was not sealed for gets nothing, not an error.
        assert_eq!(
            open_box(&Keys::derive(&[1u8; 32]), &k.id(), &blob, 1000).unwrap(),
            None
        );
        // And every entry is the same length, so the count is all the relay sees.
        assert_eq!(blob.len(), 32 + 64 + 18 + 2 * (12 + 8 + 18 + 16));
        assert_eq!(
            open_box(&theirs, &k.id(), &blob, 1000).unwrap().unwrap().0,
            1234
        );
    }

    #[test]
    fn a_cleared_box_is_signed_and_empty() {
        let k = keys();
        let blob = seal_box(&k, 6, 2000, 1234, "", &[]).unwrap();
        assert_eq!(verify_box(&k.id(), &blob, 1000).unwrap(), (6, 2000));
        assert_eq!(
            open_box(&Keys::derive(&[7u8; 32]), &k.id(), &blob, 1000).unwrap(),
            None
        );
    }

    #[test]
    fn a_box_refuses_what_a_record_refuses() {
        let k = keys();
        let mine = Keys::derive(&[7u8; 32]);
        let blob = seal_box(&k, 5, 2000, 1234, "away", &[&mine]).unwrap();
        assert_eq!(verify_box(&k.id(), &blob, 3000), Err(Error::Expired));
        assert_eq!(
            verify_box(&Keys::derive(b"someone else").id(), &blob, 1000),
            Err(Error::WrongId)
        );
        let mut torn = blob.clone();
        *torn.last_mut().unwrap() ^= 1;
        // The signature covers the ciphertext, so tampering never reaches the AEAD.
        assert_eq!(verify_box(&k.id(), &torn, 1000), Err(Error::BadSignature));
        let mut short = blob.clone();
        short.truncate(32 + 64 + 18 + 3);
        assert!(verify_box(&k.id(), &short, 1000).is_err());
        // A box signed by another key for this id's blob is not this id's box.
        let other = seal_box(
            &Keys::derive(b"someone else"),
            5,
            2000,
            1234,
            "away",
            &[&mine],
        )
        .unwrap();
        assert_eq!(verify_box(&k.id(), &other, 1000), Err(Error::WrongId));
    }
}
