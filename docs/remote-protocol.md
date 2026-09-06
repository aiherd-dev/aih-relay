# aiherd rendezvous protocol

Client and server pair once via QR code, then find each other through a mesh of
cheap, content-blind proxies. Every piece is a lift from something that already
works: BitTorrent's BEP44 for the rendezvous records, Tor's introduction-point
pattern for NAT traversal, SWIM/memberlist for the proxy mesh (membership *and*
routing table, no DHT), and RFC 9458 OHTTP for blinding.

## 1. Keys — everything derives from the one QR scan

The QR carries a 32-byte PSK plus one proxy's host and IP (exact format and
why the key rides a URL fragment: §11.1).

From the PSK, both sides derive independently (HKDF-SHA256, distinct labels):

| Derived | Label | Used for |
|---|---|---|
| Ed25519 keypair | `"aiherd/sig"` | signing the rendezvous record (BEP44-style) |
| rendezvous ID | `ID = SHA-256(ed25519_pubkey)` | routing key the proxies see |
| HPKE PSK | `"aiherd/hpke-psk"` | OHTTP in `mode_psk` — mutual auth, proxy can't MITM |

The proxy only ever sees `ID` and the pubkey — both useless without the PSK.
The PSK itself never appears on the wire.

## 2. The proxy mesh — gossip, no DHT

Proxies are a small, fully-known cluster, not an open swarm — so skip Kademlia
routing entirely. The mesh carries two things over one gossip layer:
membership (who the proxies are) and the routing table (which proxy holds
which ID's attachment). The design is scuttlebutt-style anti-entropy — the
Cassandra/Serf/chitchat lineage — not hand-rolled.

### 2.1 State model — single-writer node documents

The cluster state is a set of *node documents*, one per proxy. A node is the
sole writer of its own document; nobody else ever writes it. This kills every
conflict-resolution problem at the root — no vector clocks, no CRDTs, no
consensus — versioning is just one monotonic counter per node:

    node_doc = {
      node_id        # random 128-bit, minted at first boot, stable
      incarnation    # bumps on restart and on refuting a false death (SWIM)
      addr           # public host:port (QUIC)
      cert_fp        # TLS cert fingerprint, so clients can pin
      heartbeat      # counter, bumped every gossip interval
      kv:            # versioned key-value pairs, each stamped (version)
        reg/<ID> = seq   # one per attachment this node currently holds
    }

The routing table is not a separate structure: an attachment is a KV entry in
the *holding* node's document. That gives orphan-free semantics for free — if
a proxy dies, its document dies, and every route through it vanishes
cluster-wide with it. Detach is a keyed tombstone (a delete entry with a
version), garbage-collected after an hour.

### 2.2 Convergence — digest, then delta

Every second, each node picks 2 random peers and exchanges:

1. **Digest**: `{node_id → (incarnation, max_version)}` for every document it
   knows — a few bytes per node.
2. **Delta**: each side replies with exactly the entries the other side's
   digest shows it lacks (higher incarnation wins outright; same incarnation,
   entries above the peer's max_version).

Bandwidth is O(what changed), not O(state). Epidemic spread converges the
whole mesh in O(log n) rounds — a new attachment is routable everywhere in
~3–5 s at n=50. Replay is harmless by construction: versions are monotonic,
old deltas are idempotently ignored.

### 2.3 Failure detection — phi accrual on the heartbeat

No separate ping subsystem: the `heartbeat` counter already flows through
gossip, so each node runs a phi-accrual detector (Cassandra-style) on how
stale every peer's heartbeat is. Crossing the threshold marks the peer
*suspect* — kept in the list, deprioritized for redirects; ~30 s more marks it
*down* — routes through it ignored, document garbage-collected after 24 h.

A node declared down while actually alive (partition healed, GC pause)
refutes SWIM-style: bump `incarnation`, re-gossip; higher incarnation
overrides the death verdict everywhere.

### 2.4 Join and leave

Join: dial any live node (the seed list is just the existing membership; the
first node ever boots with itself), do one full push-pull state sync over
QUIC, start gossiping — the joiner's document spreads epidemically, no
registration step. Graceful leave: write state `leaving`, gossip a round,
exit; peers drop it immediately instead of waiting out suspicion.

### 2.5 Transport and security

Gossip rounds ride UDP datagrams (digest + typical delta fit in ~1400 B; a
delta that doesn't falls back to a stream on the QUIC connections the proxies
hold anyway, which also carry a slow full anti-entropy sync every 60 s as a
backstop). Every gossip message is sealed with XChaCha20-Poly1305 under the
shared cluster key (a key-id byte allows rotation); anything that fails to
open is dropped. That AEAD is the entire join barrier — a stranger can't
inject, read, or join. This is memberlist's exact security model.

### 2.6 Parameters and scale

| Knob | Value | Why |
|---|---|---|
| gossip interval | 1 s | convergence vs. idle chatter |
| fan-out | 2 peers/round | epidemic spread needs no more |
| suspect → down | ~30 s | ride out GC pauses and blips |
| tombstone GC | 1 h (kv), 24 h (node) | must exceed any partition you'd tolerate |
| full sync | 60 s over QUIC | heals any UDP loss pattern |

At the design ceiling (~100 proxies, ~10⁴ pairings) the full state is a few
hundred KB and a gossip round is one datagram. Nothing here needs consensus:
the routing table is single-writer per key and misroutes are cheap (§7), so
eventual consistency is the *correct* consistency, not a compromise.

**Reuse**: in Rust, `chitchat` (Quickwit) is this section nearly verbatim —
node-keyed versioned KV, digest/delta sync, phi accrual, UDP transport; `foca`
if strict SWIM is ever wanted. Don't hand-roll the epidemic layer.

Any proxy answers `GET /v1/proxies` with the current membership. Client and
server bootstrap from the single QR proxy, then cache the list to disk and
refresh from *any* live proxy thereafter — losing the bootstrap node stops
mattering after the first fetch.

## 3. Placement — any proxy, gossiped routing

There is no placement function and nothing for client and server to agree on.
The server attaches to any 3 proxies it likes (lowest RTT, or random). Each
attachment is announced on the same gossip the mesh already runs, as a
`reg/<ID> = seq` entry in the holding node's document (§2.1) — one tiny record
per active pairing, mesh-wide in seconds. Every proxy can therefore route
every ID:

- proxy holds the attachment → serves the request
- proxy knows who does → `307` redirect to that node
- proxy is busy → `503`, client just tries another
- proxy has no entry (gossip lag, seconds after a fresh attach) → `404`,
  client tries another

Divergent membership views stop being a problem by construction: the client
needs no ranked list, only *some* live proxy — any one of them is a correct
entry point. Stale routing hints cost one redirect-then-404 round trip, never
correctness, because the payload auth never depends on which proxy carried it
(§1, §6).

## 4. Server side — attach like a Tor hidden service

> **QUIC-native profile; superseded for now by §9 and §10.** What is *built* is
> a WebSocket carrying HTTP/2 with the roles inverted — §9 explains why (Cloud
> Run receives no UDP, so WebTransport was unavailable at the time the choice
> was made). Read this section as the target, not as the wire.
>
> The distinction that matters is in the last paragraph: a stream **per client
> request**. That is where QUIC pays, and it is precisely what the built
> version does not do — one h2 byte stream inside one socket re-serialises
> everything, so a lost segment stalls every request alike. Wrapping today's
> tunnel in a WebTransport session would change nothing at all; the win needs
> the h2 inversion *removed*, which is a wire break rather than a transport
> swap. `docs/relay-protocol.md` costs it out.
>
> The premise has partly expired: oci01 is an ordinary VM, not Cloud Run, so
> UDP is available there and only the firewall rules are missing.

The server is behind NAT, so it dials out and stays connected — exactly Tor's
introduction points. To **each** of its 3 chosen proxies (active-active):

1. Open HTTP/3 directly (no Alt-Svc dance; it's our server, dial QUIC from the
   first packet). Open a WebTransport session `/v1/attach/{ID}`.
2. Publish its record — BEP44 mutable-item semantics verbatim:

       PUT /v1/reg/{ID}
       { pubkey, seq, sig = Ed25519(seq || value), value = HPKE KeyConfig (RFC 9458) }

The proxy verifies `SHA-256(pubkey) == ID` and the signature, pins the pubkey
first-come-first-served, and accepts updates only with higher `seq` signed by
the same key. A squatter can't register the ID without the PSK-derived key.
`value` carries a fresh HPKE keypair per attach — forward secrecy across
sessions.

Each incoming client request arrives as a new bidirectional stream inside the
WebTransport session; keepalives via QUIC PING.

## 5. What the proxy actually is

A blind matchmaker: a map `ID → live server session`, plus store-and-forward of
the signed record. It never decrypts anything. The whole thing is a few hundred
lines on top of an HTTP/3 library plus memberlist — that's what makes the nodes
cheap.

## 6. Client side

1. Pick any proxy from the cached list (nearest known-good first), HTTP/3 from
   the first packet. Follow a `307` if it isn't the attachment holder; on
   `503`/`404`/connect failure, try another.
2. `GET /v1/reg/{ID}` → verify the signature with the PSK-derived pubkey (the
   proxy can't forge it), get the HPKE key config.
3. Send OHTTP: `POST /v1/q/{ID}`, body `message/ohttp-req`, encapsulated with
   HPKE `mode_psk` using the derived PSK — mutual authentication through the
   blind proxy. The proxy copies the blob onto a stream to the attached server
   and copies the `message/ohttp-res` back.
4. For live dashboard streams, chunked OHTTP (draft-ietf-ohai-chunked-ohttp):
   same encapsulation, incremental response chunks down the same stream.

Failure = try any other proxy; every proxy is a correct entry point (§3).

## 7. Failure and staleness

- **Correctness is anchored in the crypto, not the routing.** The record is
  signed by the PSK-derived key and the payload is OHTTP `mode_psk`. Stale
  gossip can misroute a request; it can never make the client accept the
  wrong server or leak anything to a proxy.
- **All failures are fast and unambiguous** — connect failure, `503` busy,
  `404` no entry, `307` to a dead node — and the answer to each is the same:
  try another proxy. No timeouts on the happy path.
- **The server dual-homes through transitions.** When it moves an attachment
  it attaches to the new proxy *before* detaching from the old, and holds the
  old one for a grace window (10 min) while the routing gossip propagates —
  same idea as DNS TTL overlap. `seq` resolves conflicting entries.
- **Client membership caches can be arbitrarily stale**: any one live proxy in
  the cache is enough, and `GET /v1/proxies` against it refreshes the rest.

## 8. Honest threat-model note

RFC 9458 splits relay and gateway so no single party sees both client IP and
plaintext. Here the payload is blind but one proxy sees client IP, server IP,
ID, timing, and sizes. Right trade for a personal dashboard; if
IP-unlinkability ever matters, the client bounces through one random non-home
proxy first (two-hop, Tor-lite) — the protocol already permits it since any
proxy can forward to any other.

## 9. Deployment note: Google Cloud Run (researched 2026-08)

Cloud Run containers receive only HTTP/1.1 or h2c over TCP — no UDP ingress,
QUIC never reaches the process. HTTP/3 exists only as a frontend feature of the
global external ALB (not bare run.app); once enabled the LB listens on UDP 443,
so a custom client can dial QUIC first-packet (publish a DNS `HTTPS` record
with `alpn=h3` too), but the LB translates to h2c toward the container. That
kills WebTransport (→ use h2c bidi streams / WebSockets, 60-min cap, hourly
re-attach) and UDP gossip (→ static node list). Instance autoscaling breaks the
in-memory ID→connection map, so it needs min=max=1 instance per node — at that
point the price matches a small VM that does everything natively. Verdict:
workable fallback profile, but cheap VMs are the natural target.

## 10. Implementation status

The relay (originally a single-node relay) is the mesh's first incarnation:
`gossip.rs` holds the cluster state machine (§2.1–2.4) and `main.rs` wires it
up behind `--advertise/--advertise-ip/--peer/--cluster-key`. Departures from
the ideal, all Cloud-Run-driven (§9): gossip rides `POST /v1/gossip` over
HTTP(S) instead of UDP (a Cloud Run node can dial out but never receive a
datagram — pull-gossip converges the same); attach is the existing
WebSocket-carried-h2 tunnel instead of WebTransport; the routing key is
`sha256(secret)` and the record layer (BEP44 sig + OHTTP) is not built yet.
Node docs carry both `url` and `ip` because several hosts can share one IP —
clients may dial the IP with SNI/Host from the url. Without `--advertise` the
binary behaves exactly as the old single-node relay. Every relay-owned response
now carries `x-aih-relay-api`, and `GET /v1/version` reports it next to the
crate semver; the relay enforces nothing with it (docs/relay-protocol.md).

The §11 OHTTP layer's first slice is in: `ohttpcore/` (crate `aih-ohttp`,
shared by server and proxy) holds the key schedule, signed records, mode_psk
encapsulation per RFC 9458, and the replay guard; `src/ohttp.rs` mounts the
`/ohttp` gateway outside the tunnel guard (stamping the guard header itself
after decryption authenticates) and republishes the record every 10 min;
the proxy grew `PUT/GET /v1/reg/{id}` (verified, gossiped as `rec/<ID>`) and
the blind relay `POST /v1/q/{id}` (routed by the `x-aih-ohttp-id` attach
header, 307 to the owner via `att/<ID>`). K is the existing pairing secret's
bytes, so no storage change. The id claim on attach carries a proof — the
id's key signing the tunnel bearer — a round-trip-free variant of §11.3's
challenge: hijacking an id now needs the pairing key, and replaying the proof
needs the bearer, whose holder owns the tunnel anyway. Post-decryption
failures come back sealed (413/502 inside the envelope), request bodies are
capped at 4 MB on both proxy and gateway, and `GET /v1/reg` re-verifies
whatever gossip brought in before serving it. The AEAD is AES-256-GCM
(hardware on every client that matters, §11.1); SSE responses stream through
chunked OHTTP with truncation and reorder detection (§11.5), verified live
through a sibling relay. The browser is on the sealed path too: `ohttpwasm/` is the same
core compiled to wasm32 and the proxy answers CORS on exactly the three
routes the SPA uses. The hosting of §11.8 is live: the bundle is published
to `aiherd-dev/web` on GitHub Pages, `web.aiherd.dev` CNAMEs there (grey
cloud, or GitHub cannot issue the certificate), and CSP rides in a meta tag
because a static host sends no headers. oci01 runs a build that answers CORS,
so the path is open end to end: the SPA derives the id in wasm, asks the relay
for the record, and a herd it has no key for fails closed with §11.2's refusal
rather than a browser error. `/j/` is gone with it, and the cookie it minted
stopped being a credential: `forward` reads `X-Aih-Secret` and nothing else,
so a browser holding a month-old cookie is a leftover rather than a client.
§11.11 is in as well, which is what makes the QR safe to photograph: the
device table lives in `src/http_backend.rs` (stable `device_id`, `origin`,
`state`, provenance, and `AuthTokenJson` no longer carrying the credential),
`pair_request` mints the pending secret and hands it over as `aih-rekey` while
approval is one locked transaction that promotes it, spends the code and
revokes the siblings, and `src/ohttp.rs` trial-decrypts the candidate set and
classifies `(origin, state)` against a default-deny table before dispatch.
`join_url()` emits a per-pane code rather than the tunnel secret, `qr_id_loop`
claims and releases `ID(S)` on the live tunnel through §11.10's request-bound
proof and publishes a record there, and `/api/proxy/qr` therefore travels down
the tunnel — the pane works on every trusted device rather than only where the
socket is. The SPA pairs like any other client and swaps to the minted secret
inside the wasm session; the FFI carries the directive so the phone apps can do
the same.

Still missing from §11: key rotation of `(skR, pkR)` (one static key_id per
boot), zeroization of derived key material, and the two native apps' pairing
screens — the FFI is ready for them, the SwiftUI/Compose flows are not written.

### 10.1 Clients on the relay

The phone and mac apps reach a relayed herd through `aih+relay://<host>?s=<secret>#<token>`
(minted by `src/access_link.rs`, parsed by `ios/Sources/HerdUri.swift`,
`android/.../HerdUri.kt` and `mac/.../AccessLink.swift` — one grammar, three
mirrors, vectors in each side's tests). The secret rides every request as
`X-Aih-Secret`: the relay routes on it, then the herd's guard demands it back.

**All three clients now speak the blind path.** Rather than port HPKE and
BHTTP into Swift and Kotlin — three implementations of one wire format, three
chances to diverge — `ohttpcore` crosses to them as itself through UniFFI
(`ohttpffi/`), so a phone runs the same code the gateway does. `build-apple.sh`
and `build-android.sh` produce the artifacts; the Swift half lands in
`AiherdKit`, which both Apple apps already share.

The link is unchanged: `s=` was always the pairing key, so the clients derive
`ID`, the signing key and the PSK from it locally. Which means the tunnel
secret **stops travelling on the wire entirely** — `X-Aih-Secret` is gone from
the sealed path, because the gateway stamps it after decryption.

Fail closed, deliberately: a relay that will not produce a verifiable record
gets no requests, and there is no code path that quietly drops back to
plaintext. A relay could otherwise force that downgrade just by withholding
the record.

**The browser SPA speaks it as well**, through the same core again —
`ohttpwasm/`, wasm32, 103 kB over the wire — rather than hpke-js plus a
hand-written BHTTP codec and chunked dechunker. It picks its transport from
how the page was reached: served by a herd it is plain same-origin `fetch`
and `EventSource` exactly as before, and only a link carrying a pairing
secret turns the sealed path on. Same fail-closed rule as the apps.

The half that makes that worth anything is in place too: the bundle ships from
`web.aiherd.dev`, an origin no relay chooses (§11.8), so a QR scanned into a
browser lands on code the relay never touched. Opened without a link that
origin has no herd behind it at all, which it says rather than rendering a
dashboard whose every call would fail.

And the relay-served page is not merely unused, it is gone: `/j/` was deleted
rather than deprecated, the cookie with it. Leaving the route in place would
have left every browser one URL away from the arrangement the whole section
exists to prevent, and leaving the cookie readable would have left the last
month of them still inside it.

## 11. OHTTP in detail

The layer that makes the proxy blind to content, not just dumb about it.
Base: RFC 9458 (Oblivious HTTP) with one deliberate deviation — HPKE runs in
`mode_psk` instead of `mode_base`, because both endpoints share a key from the
QR scan and that turns encryption into *mutual authentication*: a request that
decrypts is authenticated, no cookie, no bearer, no trust in the relay.

### 11.1 The QR and the key schedule

The QR encodes `https://web.aiherd.dev/#s=<hex K>&p=<proxy-host>` — K in the
same hex the native `aih+relay://…?s=` links already carry, one grammar for
the secret rather than two encodings of it, and one QR for both clients: the
app claims the universal link, a bare browser lands in the SPA (§11.8).
Two properties are load-bearing. The key
rides the *fragment*, which never leaves the scanning device in an HTTP
request — not to web.aiherd.dev and not to any proxy. And the URL points at
the code origin, **never at a proxy**: a QR landing on proxy-served HTML would
hand the key to whatever page the proxy chose to serve, undoing the entire
layer. K is 32 random bytes minted by the server.

**What K is has changed, and it is the load-bearing change of §11.11.** It was
the tunnel credential — so a photograph of the pane was permanent full access.
It is now a **pairing code**: minted per pane, rotating off screen every 45 s,
and able to reach exactly one route. Everything after pairing runs on a key the
QR never carried. The grammar is untouched, which is the point — there is no
`i=` parameter, because the herd tells a freshly paired client which id to use.

Both ends derive, and neither K nor anything reversible to it ever goes on the
wire:

    prk      = HKDF-Extract(salt = "aiherd/v1", ikm = K)      (SHA-256)
    seed_sig = HKDF-Expand(prk, "aiherd/sig", 32)      → Ed25519 (pk_sig, sk_sig)
    ID       = SHA-256(pk_sig)[..16], hex               → the routing id
    psk      = HKDF-Expand(prk, "aiherd/hpke-psk", 32)
    psk_id   = HKDF-Expand(prk, "aiherd/hpke-psk-id", 12)

Fixed cipher suite, no negotiation — we own both endpoints: KEM =
X25519-HKDF-SHA256 (0x0020), KDF = HKDF-SHA256 (0x0001), AEAD =
**AES-256-GCM (0x0002)**. Every device that can run a client — every current
iPhone, Mac, Samsung A/M, Xiaomi — has hardware AES (AES-NI on x86, the ARMv8
Cryptography Extensions on phones), and RustCrypto's `aes-gcm` runtime-detects
it, so the hardware path is the only real path; the only phones without it are
32-bit ARMv7 feature phones, which have no app platform to run a client. AES
runs ~2–3× the throughput of ChaCha20-Poly1305 per byte and per unit of
battery on that hardware — negligible for the tiny control messages, but it
matters for the chunked screen stream (§11.5). The KeyConfig still carries the
IDs in RFC 9458 format, so a CE-less client could still be handed a ChaCha
suite per-record without a wire break.

### 11.2 The record — self-authenticating, no pinning needed

Per boot (and every 24 h) the server mints a fresh X25519 pair (skR, pkR) —
forward secrecy across sessions — and publishes:

    key_config = key_id(1) || 0x0020 || pkR(32) || 0x0004 || 0x0001 || 0x0002
    record     = seq(8 BE) || expiry(8 BE, unix s) || key_config
    blob       = pk_sig(32) || Ed25519(sk_sig, "aiherd/rec/v1" || record)(64) || record

Anyone may `PUT /v1/reg/{ID}` — verification is self-contained:
`SHA-256(pk_sig) == ID`, signature valid, `expiry` in the future, `seq` above
what's stored. That's BEP44 with the first-come pubkey pinning made
unnecessary: the ID *is* the key hash, so only the PSK holder can ever sign
for it. The proxy gossips the whole blob as `rec/<ID>` (~120 B), so **any**
node answers `GET /v1/reg/{ID}` with no redirect; the client re-verifies the
signature, so a stale or hostile node can serve at worst an old record, and
`seq` + expiry bound how old.

### 11.3 Attach — challenge, not credential

The tunnel dial stops presenting a reusable secret (a replayable credential
would let an attacher hijack the route and blackhole traffic — not read it,
but deny it). New handshake on `GET /tunnel`:

1. server → `x-aih-id: <ID>` on the upgrade request
2. proxy → first WS message: 32 random bytes
3. server → `blob || Ed25519(sk_sig, "aiherd/att/v1" || node_id || challenge)`
4. proxy verifies both signatures against the ID, then the h2-over-WS session
   proceeds as today; the proxy writes `att/<ID> = 1` and `rec/<ID> = blob`
   into its node document.

Binding `node_id` into the signature stops one proxy from replaying the
attach proof at another.

### 11.4 Request encapsulation (RFC 9458 §4.3, mode_psk)

The inner request/response is Binary HTTP (RFC 9292, the `bhttp` crate).

    hdr  = key_id(1) || 0x0020 || 0x0001 || 0x0002
    info = "message/bhttp request" || 0x00 || hdr          (verbatim RFC 9458)
    enc, ctx = SetupPSKS(pkR, info, psk, psk_id)
    body = hdr || enc || ctx.Seal(aad="", bhttp(request))

`POST /v1/q/{ID}`, `content-type: message/ohttp-req`, to any proxy: the
holder forwards it down the tunnel as `POST /ohttp` (streamed, unread);
non-holders 307 exactly like a forwarded request. No `X-Aih-Secret` on this
path — decryptability is the authentication, so the proxy's stamp is
meaningless and gets stripped. Overhead per request: 7 + 32 + 16 = 55 bytes
plus BHTTP framing; one X25519 + HKDF per request, microseconds.

The server decapsulates (`SetupPSKR` — a wrong or missing psk fails the AEAD,
which is the entire access check), parses the BHTTP request, and dispatches
it *in-process* into the same tower router the Unix socket serves, mounted
past the auth layer: decryption already proved possession of a key this herd
issued.

Decapsulation is split at the KEM boundary, because one id stands for a whole
device table (§11.11): `Kem::decap` depends only on `(skR, enc)` and runs once,
then the PSK half — key schedule plus AEAD open — runs per candidate. Which
candidate opens the request *is* the identity, and there is nothing on the wire
to hint at it.

### 11.5 Responses, including SSE

Unary (RFC 9458 §4.4): `secret = ctx.Export("message/bhttp response", 32)`,
`response_nonce = random(32)`, `prk = Extract(enc || response_nonce, secret)`,
key/nonce expanded with labels "key"/"nonce", body = `response_nonce ||
Seal(key, nonce, "", bhttp(response))`. 48 bytes overhead.

Streams (the dashboard's SSE) use chunked OHTTP
(draft-ietf-ohai-chunked-ohttp, `message/ohttp-chunked-res`): a *distinct*
exported secret (`"message/bhttp chunked response"`, so a unary and a chunked
response for one request can never share keys), each chunk QUIC-varint
length-prefixed and sealed with the chunk counter XORed into the AES-GCM
nonce, the final chunk marked by a zero-length prefix and aad `"final"` — so
truncation by a hostile proxy is *detectable* (the client's `finish()` returns
`Truncated`), never silently accepted as a clean end, and reordering fails the
counter-bound nonce. The gateway routes an inner response to this path when
its content-type is `text/event-stream`; the head (status + headers, as a
BHTTP message) is the first sealed chunk, each SSE frame a chunk after it. The
relay forwards the chunk stream byte-for-byte, blind as ever.

### 11.6 Replay

The proxy is untrusted, so a captured blob must not be re-playable (requests
carry keystrokes). Inside the encrypted BHTTP request: `aih-ts` (unix seconds)
and `aih-nonce` (16 random bytes). The server rejects |now − ts| > 120 s and
any nonce seen in the last 300 s (an LRU bounded by rate × window). This
lives server-side because only the server can see inside the envelope.

The seen-set is keyed on `(secret_id, nonce)`, not the nonce alone: one routing
id now stands for a whole device table (§11.11), and two devices that happen to
draw the same 16 bytes are not each other's replay.

**A replay is answered `409`, and it is the one refusal on this route that is
named.** Everything else the gateway refuses is a bare `400`, because
decapsulation failed and the caller has proved nothing — an unknown device and a
client one gateway generation behind have to look identical or the route becomes
an oracle. A replay is detected *after* the request opened, so the caller already
holds a credential and learns nothing by being told: it sent the blob twice and
knows it.

Naming it is what stops a **duplicate execution**, which is the sharp edge worth
writing down. A client reads the undifferentiated `400` as the other thing it
means — a stale gateway record — so it drops the record, refetches, **re-seals
with a fresh nonce** and posts again. The nonce is fresh, so the guard cannot
catch it a second time: an action the herd had already taken runs twice, and the
log blames the envelope. This is reachable through the ordinary §12 walk, which
carries the *same* blob to the next candidate after an ambiguous failure (a
timeout that may or may not have delivered) — the herd refuses the copy as a
replay, and the client turns that refusal into a second delivery.

`409` breaks the chain with no client change at all: all four compare against
`400` specifically, so none takes a `409` for a stale record, none re-seals, and
the request fails once and honestly. The walk keeps its failover, because a
relay that never forwarded the blob leaves nothing for the guard to catch.

### 11.7 Rotation and lifetimes

Rotation is a protocol primitive now, not a re-pair. A sealed response may
carry a directive:

    aih-rekey: <32 bytes, hex>[, <routing id>]     (inside the sealed response)

The client replaces its stored secret atomically and re-derives this section's
schedule from it. No new key types and no new HKDF labels: a rotated secret is
the same sort of thing as the one it replaced. The optional id is how a freshly
paired client is moved off the transient QR id onto the herd's canonical one.

Nothing is pushed, because there is no channel to push down: the directive
rides the answer to that device's *next* request. A response can be lost, so
the secret a device was rotated off keeps opening requests for its grace
window and every answer repeats the directive until the client has it.

| Thing | Lifetime | On expiry |
|---|---|---|
| QR secret | 45 s on the pane; **spent by a successful pairing** | pane shows a fresh one |
| pending secret | 120 s, or revoked when a sibling is approved | denied, revoked |
| a device's secret | background rotation every 30 days | `aih-rekey` on its next answer |
| the secret it rotated off | 10 min grace | refused; the answer repeats the directive meanwhile |
| (skR, pkR), key_id | 24 h or reboot | republish record, seq+1, key_id+1 mod 256 |
| old skR | 10 min grace | server accepts both key_ids so in-flight clients don't fail |
| record | expiry field, 25 h | clients refetch; proxies drop expired records |
| record for a live QR id | the pane's lifetime | released with the id |

What background rotation detects and what it does not: it catches a **copy that
is not being exercised concurrently** — whoever rotates first leaves the other
holding a spent secret, which alarms. It does nothing when the attacker is the
active one and the real device is idle: the attacker rotates, stays live, and
nothing surfaces. Rotating a bearer secret is not sender-constrained
possession; if that is the goal the answer is a signed challenge from hardware
(Secure Enclave, Android Keystore, WebAuthn), not a better schedule. Rotating
without prompting is right — prompting would teach the user to approve prompts
— but it is not theft prevention.

### 11.8 The browser path: web.aiherd.dev, code never from a proxy

OHTTP protects payloads, but the browser runs whatever JavaScript its origin
serves — so if the SPA comes from a proxy (the `/j/` cookie flow served the
dashboard *through* the tunnel, which is why it is gone), a malicious proxy
ships modified JS and reads everything from inside the page: keys,
keystrokes, screens. Encrypting the transport below attacker-supplied code
protects nothing.

Therefore the SPA is hosted on **web.aiherd.dev**, a static code-only origin:

- It serves *only* the dashboard bundle with the OHTTP client logic (hpke-js
  or the Rust client compiled to wasm). No user data, no state, no per-user
  anything server-side — same static hosting as the homepage
  (`aiherd-dev.github.io` infra fits as-is).
- The SPA reads K from the QR fragment (§11.1) and keeps it in localStorage
  — per-origin, and enough for one herd, which is what a browser tab is;
  `forgetHerd()` drops it. Storage failing (private mode) costs the page
  load, not the session. From then on it talks to proxies **only** in
  `message/ohttp-*` blobs:
  `GET /v1/reg/{ID}`, `POST /v1/q/{ID}`, `GET /v1/proxies`.
- Proxies grant CORS to exactly `https://web.aiherd.dev` on those three
  routes — not `*`; random websites shouldn't be able to probe the mesh from
  visitors' browsers. Cross-node 307s work because every node sends the same
  CORS headers and fetch re-sends a 307 POST body.
- The proxy serves **no HTML and no JS** in v2, and holds none to serve:
  `/j/` is deleted and `forward` no longer reads the cookie it minted, so
  there is no route by which a browser obtains code from a relay. It was
  removed rather than kept as a fallback — a fallback to the MITM hole is
  the MITM hole.
- Browser caveat: a browser can't dial an IP with a chosen SNI, so the
  gossiped `ip` field is for native clients; the browser path needs real DNS
  names and valid certs on proxies.

Honest trust floor: the browser path trusts web.aiherd.dev's static host and
the CA/DNS infrastructure for that one name — the web model's minimum, same
shape as trusting the app store for the native app. CSP on the SPA
(`script-src 'self'`) keeps third-party code out of the page, but a
compromised origin is a compromised client; users who won't accept that floor
use the native app, where code ships signed through the store and the proxy
was never in the code path at all.

### 11.9 Scope and reuse

Applies to app, CLI, and (via §11.8) browser clients — all on the same
`/ohttp` tunnel route. Crates: `hpke` (has mode_psk; the `ohttp` crate
doesn't, which is why encapsulation is ~150 lines here instead of a
dependency), `bhttp`, `ed25519-dalek`, `hkdf` — all pure Rust, static-binary
friendly.

What the proxy still sees: ID, client IP, sizes, timing. What it can no
longer do: read a keystroke, forge a response, replay a request, serve a
forged record — or, with code hosting moved off-proxy, choose what runs in
the browser.

Since a relay has to be paid for on metered egress, it now *records* those
sizes rather than merely observing them in passing: per herd (keyed by the
hashed secret), split by class, a week of hourly buckets, served at
`GET /v1/stats`. That turns transient metadata into durable metadata, so the
endpoint requires the cluster key and returns nothing on a node without one —
an operator can read it, a client cannot. The stream/unary split it reports
comes from the response content-type, not from anything inside the envelope.

Tests that must exist before this ships: round-trip against RFC 9458 base-mode
test vectors (primitive check), wrong-psk and tampered-ciphertext rejection,
replay window (dup nonce, stale ts), record forgery and stale-seq rejection,
attach challenge replay across nodes, rotation grace (old key_id accepted
inside 10 min, refused after), chunked stream truncation detection, and a
proxy-serves-no-code check: every route on the proxy answers without
`text/html` or `application/javascript`, and CORS admits only the SPA origin.
For §11.11: a scanned code reaching nothing but the pairing request, asking
twice being free while one approval retires the code, a pending credential
pinned to its own `pair_id`, an expired pending row never promoted, the
sibling revoked by the same transaction that promotes its rival, the per-code
pending cap, revocation surviving a rotation, and the device list not
containing a single credential.

## Skipped (deliberately)

- **DHT/Kademlia** — full-view gossip covers it until there are hundreds of
  proxies.
- **HRW/consistent-hash placement** — considered and dropped: it only earns
  its keep when the routing table is too big to gossip. Cost of the gossiped
  table: every proxy learns every ID→node mapping (opaque IDs, and the mesh
  is trusted infra anyway) and O(active pairings) gossip state. Revisit both
  together at ~10⁵ pairings.
- **Signed membership lists** — a rogue list can only DoS, never read traffic;
  revisit if proxies become third-party-operated.
- **PSK rotation** — re-pair by scanning a new QR; it's one scan.

### 11.10 Claiming a routing id on a live tunnel

`PUT|DELETE /v1/attach/{id}`, so a herd can put a short-lived id on the mesh
for as long as a QR is on screen and take it off again. Two things are proved
separately and both are needed: `X-Aih-Secret` says which tunnel (the herd's
own credential, never a client's), and the proof says the caller holds the key
behind the id, which is what stops one herd claiming another's id and
blackholing it.

The dial-time proof of §11.3 will not do here. It signs only the tunnel bearer,
which is enough for a handshake that either succeeds or does not and never
travels again; a route that *mutates* routing state later must not let whoever
saw one proof replay it as a different request, at a different node, forever.
So the signature covers **method, path (which carries the id), node_id and an
expiry**, plus a random `jti` — DPoP's shape (RFC 9449) for DPoP's reason.

⚠️ `node_id` is the relay's `--advertise` string **verbatim**, not its host: the
herd derives it from the `wss://` it dials, so `--advertise` has to be the URL
clients actually reach the node at — which it must be anyway, since it is where
its own 307s send them. Get it wrong and every claim is a 403 the relay logs as
"attach claim without a valid proof" and nothing else notices. The
`jti` is not decoration: Ed25519 is deterministic, so without it a herd that
claims the same id twice inside one second signs identical bytes and its own
second claim looks exactly like a replay. The relay also keeps a short-lived
seen-set of proofs, because an expiry alone leaves a window in which a captured
release can be replayed against a claim the herd has since remade.

### 11.11 Many credentials behind one id

The QR used to carry the tunnel credential, so possession of a photograph *was*
authorization. It is now a **pairing code**, and one rule replaces that:

> A QR-sourced secret can only ever *ask*. The pairing request is the one route
> it may reach, and the first **approval** spends it — asking does not.

**The two kinds of secret.** `proxy.json`'s secret stays the *tunnel*
credential: how the herd claims its tunnel and its canonical id, never in a QR,
never handed to a client. Everything a client holds is a *device* secret, in a
herd-side table keyed on a stable `device_id` (which survives every rotation)
alongside `secret_id = sha256(secret)` (which does not). `origin` is internal —
nothing on the wire says where a secret came from and a client can neither see
nor influence it.

**Pairing, mandatory, exactly as for ssh/tailscale/kube.** The relay path was
the lone exception:

    1. scan → client derives ID(S)
    2. POST /api/pair/request   sealed under S
       ← 200 + aih-rekey: S', <canonical id>      S' pending, minted from S
                                                  S still live — spent by
                                                  approval, not by asking
    3. client persists (S', canonical id, pair_id), then shows a 3-digit PIN
    4. GET /api/pair/wait       sealed under S', for its own pair_id
    5. a human types that PIN on any already-trusted device → S' live, S spent,
       every other pending row minted from S revoked
    6. everything else, sealed under S'

The PIN is the proof of requester, and is why no PKCE-style verifier is needed:
it is generated per pending row, returned only to the asker, and approval means
a human typed the number on the device in front of them. Because the spend is
at approval, a lost response costs nothing — the client asks again under S and
gets a fresh everything.

**Approval is one compare-and-swap.** In one transaction: the row is still
pending and inside its TTL, its code is still spendable, promote S', spend S,
revoke S's other pending rows. The expiry check belongs *inside* it — a client
may already hold a pending S', and that is only harmless if an expired row can
never later be promoted — and so does the spend, or two approvals both
observing S spendable would promote two children from one code.

Two consequences worth stating rather than discovering. **One approval admits
one device**: two real devices scanning the same displayed code cannot both get
in, and a mistaken approval revokes the honest row (the alternative, where
approving the wrong row leaves the right one live, is worse). And the pane
rotates while a human is still reading a PIN, so a code that leaves the screen
goes **retired**: no new asks, but children it already minted stay approvable
for their own TTL.

**Default-deny route table**, keyed on `(origin, state)`, matched on method plus
path, checked once before dispatch — a block-list would rot the first time
somebody added a route:

| origin | state | may reach | everything else |
|---|---|---|---|
| `qr` | `live` | `POST /api/pair/request` | refused (sealed 401) |
| `qr` | `retired` | nothing — its pending children stay approvable | refused |
| `qr` | `spent` | nothing | refused; presenting one is a signal |
| pending | — | `GET /api/pair/wait`, **for its own `pair_id` only** | refused |
| `rotated` | `live` | the API | — |

A pending secret has to be pinned to *its own* pairing: `/api/pair/wait` is
keyed by a query id, so "may reach pair/wait" alone would let one pending
credential subscribe to another's result.

**Routing: one canonical id, plus a transient one per QR.** A client that has
just scanned holds S and derives ID(S), so the herd must be reachable there.
`ohttp_ids` is already `HashMap<id, secret>`, so many ids per tunnel is
structurally fine; §11.10's claim/release is what makes it dynamic, and the
herd publishes a record signed by S at ID(S) too, since only S can sign for it.
Claimed while the code is live, released when it is not. Paired devices all
share the canonical id, so the relay sees one long-lived id per herd exactly as
before, and the only thing the dynamic claim exposes is that a code was on
screen — which its traffic shape gives away anyway.

The cost of that choice: at the canonical id, selecting which device opens a
request is **trial decryption** over the table. Which is why §11.4's
decapsulation splits at the KEM boundary — the X25519 depends only on
`(skR, enc)`, so one decap feeds every candidate and each candidate costs an
HKDF and an AEAD open. A hard requirement, not an optimisation. The rejected
alternative is a per-device id or a client-sent hint, either of which hands the
relay stable per-device pseudonyms plus the timing of every pairing, approval,
revocation and rotation. Passive permanent metadata is worse than a bounded,
testable CPU cost.

**Who may admit a device: any device that is already trusted.** `api_pair_*`
are ordinary routes and the tunnel guard gates only the tunnel credential, so a
phone can display a fresh code and approve what scans it with the Mac shut —
the multi-admin model Matter and `authorized_keys` use. A deliberate trade, and
what it costs is that **revocation stops being containment**: an attacker
holding a live credential can admit a peer in seconds, and revoking the
credential you know about leaves the peer running. Lineage *enforcement* is
deliberately absent — no cascade, no ancestry-liveness rule. What is kept is
the **record**: `approved_by` (on the stable `device_id`), `approved_by_name`
snapshotted so a revoked admitter still shows, `approved_via`, the wait before
approval, failed PIN attempts, and which code admitted it — recorded at
approval, shown in settings grouped by admitter, and read by nobody in the auth
path. That is not the guarantee a cascade offered and should not be described as
one; it is the difference between a compromise you cannot find and one you can
see the shape of. The blunt answer remains available: revoke everything and
re-pair, which is one action on a herd with four devices.

**What a photographed code buys, in full.** Pairing prompts, until the code
rotates off the pane. No access. But that is a real cost of spending at
approval rather than at request, and it is availability: prompt fatigue, and
slot exhaustion, since a global pending cap would let five attacker rows deny
the legitimate device its slot. Hence a per-code cap of three beneath the
global five, and one action that denies everything from a given code and
retires it.

**Reuse detection.** RFC 9700 §4.14.2's shape: a spent secret presented later
is evidence. Moving the spend to approval removes the common innocent
explanation — a paired client holds S' and has no reason to send S again — but
not all of them. A request already in flight when the approval landed, a
browser tab duplicated before pairing finished, a client that crashed after
persisting S', a user pairing twice from stale UI. **Suspicious telemetry, not
proof of theft**: surface it, record it, do not act on it automatically.

Honest about the gate, because three digits now stand where nothing stood: the
PIN is **not remote authentication**. It bounds guessing by someone who can
already reach the approver UI and does nothing about "I'm setting up your
dashboard, type 123". Nor is PIN uniqueness an invariant — with five rows
outstanding two sharing three digits is around 1% — the binding is `pair_id`
plus the row the human clicked. The approver's evidence is weak by
construction: `name`, `platform` and the user-agent all come from the claimant,
so the pending row says relay or local, says the code was QR-sourced and when
it was displayed, and renders the claimant's self-description as self-reported.
The residual is social engineering and this layer cannot close it. Still open:
whether three digits plus a self-reported name is a proportionate gate for
remote access to a machine that runs agents — and if not, whether the answer is
a longer code, match-the-number confirmation, or hardware-backed keys.

**No migration.** There are no users, so there is none: the K-as-tunnel-secret
PSK is removed rather than deprecated and the flag day is the release. That
deletes the hardest part — no transitional credential class, no cutoff date, no
silent self-enrolment by which a leaked K could launder itself into a durable
device secret, and no window in which a photographed pre-release QR is still
full-power access. A breaking protocol change shipped as one, cheap only
because it is early.

### 11.12 The mailbox — why a herd is not answering

A herd about to go away leaves one short sentence at the relay,
`PUT /v1/box/{ID}`, sealed once per paired device and signed for the id the way
a record is. A client fetches it *alongside* the dial and reads it only when
the dial fails, which is what makes it free and what keeps a herd that is
answering from ever showing one.

    entry = nonce(12) || AES-256-GCM(k_dev, nonce, "", at(8 BE) || reason)
    body  = seq(8 BE, ms) || expiry(8 BE) || entry_len(2 BE) || entry*
    blob  = pk_sig(32) || Ed25519(sk_sig, "aiherd/box/v1" || body)(64) || body
    k_dev = HKDF-Expand(prk_dev, "aiherd/box", 32)      -- §11.1's schedule

No new key types and no new labels beyond that one: `k_dev` joins the PSK in
`Keys`, so a box is opened by the same derivation that opens a request, and
the relay's check is the check it already runs for `rec/`. Entries carry no
device tag — the sentence is the same for everyone, so they are all one length
and whichever one opens is the reader's, which is §11.4's identity rule again.

Three deliberate differences from a record. The expiry is **seven days**, not
25 hours: a herd away since Friday is the case it exists for. `seq` is
**milliseconds**, because a herd can leave a message and clear it seconds
later and the relay refuses an equal seq as a downgrade. And nothing
republishes it, so it is the one thing on a relay whose loss on restart is not
repaired by the next round — which is why it is published to every node from
`/v1/proxies` at once, under one 2-second budget, rather than to the tunnel's
own relay alone.

`docs/mailbox.md` is the design: who calls it, what the sleep budget is, and
the cases where nobody is left to speak.

## 12. Bootstrap — the seed list

Everything above assumes the client can name *some* live relay. Today that is
one host in the pairing link, so the mesh's whole availability story — any
node is a correct entry point (§3) — collapses to the availability of
whichever node happened to be on the QR. The seed list fixes exactly that and
nothing else: it is how a client finds the mesh, never how it trusts what it
finds. Payload trust stays where §1 put it, in the PSK.

### 12.1 One artifact, three channels

`seed.json` is a single signed document:

    { "seq": 7,
      "relays": "<the JSON array, as a string, signed byte-for-byte>",
      "sig": "<Ed25519 over "aiherd/seeds/v1" || u64(seq) || relays bytes>" }

The `relays` array travels as the exact bytes that were signed — a string the
client verifies first and parses second — because signing "canonical JSON" is
an implementation ambiguity wearing a spec's clothes.

Entries are the node-doc `{url, ip}` pair (§10 — several hosts share an IP,
clients may dial the IP with SNI/Host from the url), so the seed list and the
cached membership are one type, not two. The signing key is a single offline
key; its public half is compiled into every client next to the code that
checks it. `seq` is monotonic and a client never replaces a verified list with
a lower one — a stale mirror can lag, it cannot roll anyone back.

It lives in the `aiherd-dev/web` repo — the SPA's own Pages repo, so no new
domain, no new cert, no new deploy pipeline — and ships through three
channels, in the order a client tries them:

1. **Builtin** — compiled into the binary at build time. Needs no signature
   check (it is inside the signed binary) and no network. This is the floor:
   a fresh install with no cache and no reachable mirror still has it.
2. **`https://web.aiherd.dev/seed.json`** — the file next to the SPA on an
   origin that already exists and already answers
   `access-control-allow-origin: *`, which the browser SPA needs.
3. **`https://raw.githubusercontent.com/aiherd-dev/web/main/seed.json`** —
   the same repo through GitHub's raw host, also CORS `*`. The channel that
   survives losing the `aiherd.dev` domain itself — DNS compromise included,
   since nothing on this path resolves it — which is the one failure the
   first two share; the file is one commit in one place either way. (The
   Pages URL `aiherd-dev.github.io/web/…` is *not* a fourth channel: a repo
   with a custom domain answers it with a 301 back to `web.aiherd.dev`,
   which re-imports exactly the DNS dependency this channel exists to shed.)

No relay is involved in any of this — seed distribution is static hosting,
which is why it costs nothing to run and cannot be taken down by taking down
the mesh.

### 12.2 What a client does with it

Candidate order, best information first:

1. **Cached membership** from the last successful session, nearest-known-good
   first. On every successful connect the client refreshes it with
   `GET /v1/proxies` from the relay it is talking to (§2.4), so after the
   first session this is almost always the whole story.
2. **The link's relay** (`p=` / the `aih+relay://` host). Still in the
   grammar, demoted from the only entry to the strongest hint — at pairing
   time it provably knew the herd.
3. **The seed list**, builtin copy immediately; a background fetch of
   `web.aiherd.dev/seed.json` then the raw URL refreshes it (verify `sig`,
   keep the higher `seq`, ignore anything that fails — fall back, never open).

The client walks candidates with the §3 rules: the relay serves the request,
or `307`s to the holder — a 404 with a hint: the `Location` target goes next
in the walk, one hop, and the target either holds the attachment or the walk
continues as usual. All three clients already do exactly this (the web client
lets `fetch` follow, `frontend/src/ohttp.ts`; both apps turn auto-redirects
*off* and take the hop by hand with a bound, `ios/Sources/OhttpTransport.swift`,
`android/…/OhttpTransport.kt`). Or it answers `404`/`503`/refuses — next
candidate. That redirect is the second half of bootstrap: the seed list only
has to name *a* live node, not the right one, because any node routes every ID.

The seed fetch is never on the launch path. It runs in the background after
the UI is up; the foreground walk uses whatever is already on disk. A blocking
seed fetch at startup is the latency regression this repo measures in
milliseconds elsewhere, and rung 1 above makes it pointless anyway.

The herd reuses the same list and the same walk to pick its attach targets;
nothing else on the herd side changes.

### 12.3 What the channels are trusted with

A seed channel can do two things: **omit** relays (denial of service — the
builtin copy and the other channels bound it) and **add** relays (the
attacker's node sees client IP, ID, timing, sizes — §8's metadata, but now at
an address the attacker chose, and it can selectively refuse to carry). It can
never read or forge payloads (§1), serve the wrong herd (§11.2's record check),
or downgrade to plaintext (§10.1 fails closed). The signature exists for the
second power: compromising the gist account or the Pages repo gets an attacker
nothing without the offline signing key — and both network channels are the
same repo, so the compromise surface is that one repo either way. Rotation is
unexciting — a new
pubkey ships in an app update alongside the old, lists verify against either
for one release, then the old key is dropped.

### 12.4 Implementation status

The signature is `ohttpcore/src/seed.rs` (pubkey baked in; the private half
lives only in `~/.aiherd/seed_ed25519`, minted and used by the `seedsign` bin
— `cargo run -p aih-ohttp --features seedsign --bin seedsign`), surfaced as
`verify_seed`/`verifySeed` through ohttpwasm and ohttpffi. The canonical file
is `frontend/public/seed.json`, which Vite ships verbatim so channel 2
deploys with every web publish; each app's builtin is the same document as a
constant, and ohttpcore's `shipped_seed_verifies` test keeps the file honest.
The walk lives in each transport: `frontend/src/relays.ts` + the
`relayFetch` wrapper in `frontend/src/ohttp.ts`;
`AiherdKit/Sources/AiherdKit/RelayDirectory.swift` under both Apple
transports; `android/…/RelayDirectory.kt` under the Android one. All of them
walk only on connect failure, 404, 503 or exhausted redirects — never on
400/502, which routed — and collapse to the link alone on loopback, so the
e2e rigs never dial production.

The herd's own half is `src/relay_seed.rs` and the walk in `tunnel::run`.
Its builtin is `frontend/public/seed.json` itself, `include_str!`'d rather
than copied into a constant, so it cannot drift from the file the signature
test guards; the refresh (membership from `/v1/proxies`, then the two
channels) runs once per live relay, off the dial path, and the walk advances
only when a dial fails to last `HEALTHY` — a relay that carried is the one to
come back to. Its loopback collapse is load-bearing in a way the clients' is
not: the builtin list is compiled in, so `AIHERD_PROXY_CONFIG` cannot point a
test rig away from it. A debug session runs out of its own config —
`proxy-debug-<host>-<port>.json` beside `proxy.json`, with the identity lock
and the saved relay list (`seeds-debug-<host>-<port>.json`) keyed the same
way. `proxy.json` stays the settings-of-record: it holds the switch, and the
active config is chosen by reading it. The split is what makes the two
independent — otherwise both herds' `on_up` take turns writing the relay they
landed on into one `url`, so the real walk inherits a debug relay as its best
hint and the switch itself is clobbered by whichever published last — and it
lets a herd being debugged against a local relay run alongside the real one
instead of being refused by its lock. The credential is *copied* into the
debug config rather than minted, so a debug session is the same herd to every
paired client; only the relay it is reachable through changes. Two herds
pointed at the same debug relay still share a lock, which is what the
single-holder rule is actually for. ⚠ It is relaxed, not extended: point the
section at a relay that is *in* the mesh while the real herd is up and one id
is published from two herds. Off-mesh relays — what the section is for —
cannot collide, because no client walking the seed list reaches one. `aih serve --proxy <url>` and the API's `url` field
name a relay outright and get no walk at all, for the same reason.
`tunnel::resolve` is the one place that decides, and the operator's escape
hatch — a specific relay, on or off without retyping it — is the folded
debug section in both dashboards, stored in `proxy.json` beside the
credential.

Not built: §12.3's dual-key rotation window — today `verify_seed` checks the
one const, and the accept-either release ships if and when the key actually
rotates.
