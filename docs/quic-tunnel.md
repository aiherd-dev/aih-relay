# The tunnel over QUIC

`remote-protocol.md` §4 as it was designed — a stream **per client request** —
reached by replacing its "WebTransport session" with a second ALPN on the UDP
socket `src/h3.rs` already binds. The WebSocket carrying h2 stays, as the
path every UDP-hostile network still has, and is what a herd dials first.

This supersedes the costing in `relay-protocol.md` *Second, and much larger: the
tunnel*, which priced a replacement. Additive with fallback is a smaller thing.

## Why not WebTransport, in one paragraph

WebTransport exists because a **browser** cannot open a raw QUIC stream. The
herd is a Rust process, and QUIC lets either endpoint open a bidirectional
stream. So the relay can originate a stream per forwarded request with no
session layer at all: no RFC 9220 extended CONNECT, no RFC 9297 capsules, no
`h3-webtransport` (experimental, version-locked to `h3` 0.0.x). Riding the
*existing* h3 connection is the thing that cannot be done cheaply — in HTTP/3
only the client opens request streams, and here the relay is the party that must
ask.

What the built h3 work does buy is all of the operations: the `quinn::Endpoint`,
UDP 443 bound and through both firewalls, the shared rustls-acme resolver, 0-RTT
already off. Only a branch is new.

## The wire

    herd ──── QUIC to <relay>:443, ALPN "aih-tunnel" ────► relay
      stream 1 (herd-opened): one control frame each way, JSON
      stream N (relay-opened): one forwarded request, HTTP/1.1

HTTP/1.1 per stream, because QUIC already did the multiplexing. No h3 crate on
either side of this path, no QPACK; both ends already depend on `hyper` with
`http1`. Bodies stream in both directions natively, which is strictly better
than the client h3 path, where requests are collected to 4 MB.

The control frame is our own protocol on our own ALPN, so it does not pretend to
be HTTP: a `u32` length and a JSON object.

    herd  → { api, secret, ohttp_id?, proof? }
    relay → { api }            // or a close with a reason string

`api` carries what `x-aih-relay-api` carries on the WS handshake, so
`tunnel.rs`'s existing `relay_api()` compatibility check works unchanged.

**The checks are shared, not re-implemented** (`src/qtunnel.rs`):

    fn admit(&AppState, peer: SocketAddr, &Hello) -> Result<Admitted, StatusCode>

covering the blocklist, the bearer secret's length, `max_tunnels` with its
reconnect exemption, and the OHTTP id's proof. The error is the status the
WebSocket path would have answered, so the address log reads the same whichever
transport a herd dialled. The WS route is a `WebSocketUpgrade` handler and cannot
be reused as-is; the checks inside it can, and that is where the security lives.

No `--advertise` audience check here — that belongs to `/v1/attach`, and a
tunnel dial is not an attach.

## Phases

Each lands on its own and is releasable.

### 1. `wsio::Counted` — the byte metering, re-homed

`Tunnel.bytes` is what `/v1/stats` and the traffic numbers read, and `wsio`
leaves the tunnel path entirely in phase 3. A
`Counted<T: AsyncRead + AsyncWrite>` in `wsio`, sharing the same `Bytes`, keeps
one place bytes are counted — the warning `relay-protocol.md` already carries.
Wrap each QUIC stream in it. No behaviour change on the WS path.

### 2. Relay: the ALPN branch

`src/h3.rs`. `serve` takes `tunnel: Option<AppState>` — `None` when
`--disable-quic-tunnel`, and then the ALPN is **not offered at all**, so a herd
is refused at handshake instead of waiting out a timeout:

    tls.alpn_protocols = vec![b"h3".to_vec()];
    if tunnel.is_some() { tls.alpn_protocols.push(TUNNEL_ALPN.to_vec()); }

In the accept loop, after `incoming.await`, read what was negotiated:

    conn.handshake_data()
        .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|d| d.protocol)

`aih-tunnel` with a state → `qtunnel::accept`. **Everything else, including an
unreadable ALPN → `serve_conn`**, for the reason below.

⚠️ **The new branch needs its own peer-address guard.** `h3::dispatch` inserts
`ConnectInfo` by hand because `guard_and_count` finds no address otherwise and
passes the request straight to the route — unblocked and unrecorded. A QUIC
tunnel reaches no `Router` at all, so the blocklist check lives inside
`qtunnel::admit`, and `a_blocked_address_is_refused_over_quic_tunnel` drives
that same function. This is the same trap in a new place, and it is a security
regression rather than a nit. `admit` also calls `stats::see_ip` with the kind
`/tunnel` would have had, since nothing else on this path will and a refused
dial belongs in the address log as much as a served one.

**h3 is the default arm, deliberately.** The negotiated ALPN is read through a
downcast, and a downcast that stopped matching — a rustls major in one crate and
not the other — would turn "serve h3" into "close every connection", with no
test to notice because a handshake needs a real certificate. A herd misrouted to
the h3 server fails its dial and falls back to its WebSocket; the reverse takes
down the path every client has.

**The control frame is unauthenticated input on a public UDP port**, so its
length is capped (64 KB, absurd for one JSON object) and both reads are wrapped
in a timeout. Without the cap a dialer declares 4 GB and the relay allocates it;
without the timeout a dialer that says nothing holds the accept task.

Two things extracted rather than copied, because a check that differs by
transport is the bug this phase exists to avoid: `accept_ohttp_id_raw` (the
header version now delegates to it) and `at_capacity`, whose reconnect exemption
is the load-bearing half — drop it and a full relay refuses exactly the herds
dialling it during a restart.

Add `--disable-quic-tunnel`, separate from `--disable-h3`. A new wire path on a
deployed relay wants a rollback lever that does not also turn off client h3.

### 3. Relay: `Tunnel` grows a second variant

    enum Sender {
        H2(hyper::client::conn::http2::SendRequest<Body>),
        Quic(quinn::Connection, Arc<wsio::Bytes>),
    }

Named `Sender`, not `Send` — the marker trait appears in every bound nearby.
Two methods, because that is the shape both call sites already had:
`ready()` fails a tunnel that is already gone (a 502 now, rather than twenty
seconds waiting on a stream nobody will answer), and `send_request()` carries
one request. **There are two callers, not one:** `forward` and `ohttp_relay`.

For `Quic`: `open_bi()`, `tokio::io::join` (both quinn halves impl the tokio
traits unconditionally), `wsio::Counted`, then
`hyper::client::conn::http1::handshake` and one `send_request`. The driver is
spawned rather than awaited — it owns the stream for as long as the body flows,
and an SSE body nobody polls the connection for stops at its first frame. The
`inflight` semaphore is untouched.

⚠️ **`Host`.** HTTP/1.1 requires it and hyper's *low-level* http1 client adds
none — only `hyper-util`'s `Client` does, and this is not that. Without it the
herd's own hyper answers 400 to everything forwarded over QUIC, which reads as
the transport being broken rather than misframed. `ensure_host` is the rule and
`a_request_over_quic_carries_a_host` is the only part of the QUIC `Sender` a
unit test can reach at all.

Registration, `ohttp_ids`, the mesh `reg_key`/`att/` gossip and generation-based
eviction are not merely unchanged — they are **the same code**, extracted into
`hold_tunnel`, which takes the `Sender`, a transport name for the log line, and
a future that resolves when the connection is over. What differs between a
WebSocket and a QUIC connection is those two things and nothing else. quinn
reports every end as an error, a deliberate close included, so
`LocallyClosed`/`ApplicationClosed` are read as the clean close they are.

**The idle timeout is the relay's half of liveness, and it is set explicitly.**
quinn 0.11 already defaults `max_idle_timeout` to 30s and RFC 9000 §10.1 makes
the effective value the *minimum* of the two peers', so the relay caps it
whatever a herd asks — but it is the only thing standing between a vanished herd
and a `Sender::Quic` left in the map forever, where `close_reason()` stays
`None`, `ready()` passes and every request eats its twenty-second timeout. Said
out loud in `h3::transport_config` so a future quinn default cannot quietly
remove it.

**No `keep_alive_interval` on the relay, deliberately.** One `TransportConfig`
serves the whole endpoint, so pinging from here would also hold every idle
browser and phone h3 connection open — a packet each per interval, when timing
them out is precisely what should happen. A tunnel *is* idle almost all the
time and does need pinging; that belongs to the herd, which is the party that
wants it kept alive and the one that configures it (phase 4). A herd that never
pings is torn down every 30 quiet seconds, and its flapping says so.

Skipped: a test for `Sender::ready()` on a closed QUIC connection. Constructing
one needs an endpoint and a certificate; the logic is two lines reading
`close_reason()`, and phase 4's e2e exercises it for real.

`transport` rides the `tunnel up` / `tunnel closed` log lines. It is **not** on
`Tunnel` or in the herd row on `/stats` yet: nothing reads it there until a real
herd dials QUIC, and the `h3` counter in `stats::KindStat` answers "did QUIC
carry *this request*" and must never be inferred from the tunnel's transport, or
the one number that says where h3 helps starts describing the wrong leg. The
column belongs with phase 4, where there is a mixed population to show.

### 4. Herd: dial QUIC, serve per stream

`src/tunnel.rs`. New dep:

    quinn = { version = "0.11", default-features = false,
              features = ["runtime-tokio", "rustls-ring"] }

⚠️ `rustls-ring`, not the default. The herd pins `ring` (`Cargo.toml:74`);
`aws-lc-rs` in the same graph builds cleanly and then panics at runtime, which
is the trap `Cargo.toml` documents.

Client config: webpki roots (the same set `tokio-tungstenite` uses), ALPN
`["aih-tunnel"]`, `keep_alive_interval` 15s, `max_idle_timeout` 30s — the h2
builder's 30s/20s keepalive is what evicts a half-open tunnel today, and without
its replacement a dead tunnel lingers in `tunnels` and every request routed into
it hangs on `send_request` instead of failing. `max_concurrent_bidi_streams`
128, comfortably over the relay's `--max-inflight` default of 64.

Then: control frame, then `accept_bi()` in a loop, each stream joined, counted,
and handed to `hyper::server::conn::http1::Builder` with the same
`TowerToHyperService(router)` the h2 inversion uses — `auth_layer` and every
route above it are untouched, and cannot tell the two transports apart.

### 5. Herd: the fallback policy

The WebSocket path is not modified. Which one is dialled is a per-relay note,
**in memory and deliberately so**: the first dial of a process is a WebSocket
either way, which is where the offer is learned, so a file on disk would buy one
second per launch and cost a schema to migrate.

1. No note → **dial the WebSocket**. The relay stamps `x-aih-relay-quic: 1` on
   every answer it owns, the 101 upgrade included, once its UDP socket has
   actually bound — the same gate `Alt-Svc` rides, for the same reason. Seeing
   it records `Offered`. So a herd's first connection is always the path that
   works, at no wasted dial and no slow start.
2. `Offered` → try QUIC with a **1s budget**, then the WebSocket. A network that
   blackholes UDP goes quiet rather than refusing, which is the whole reason for
   a budget rather than a wait.
3. A failed dial records `Blocked` for 24h. "Blocked" is a fact about the
   network, not the relay, and a laptop moves.
4. **Only dial failures count.** A tunnel that came up and died young must not
   be read as evidence against QUIC: a herd on a laptop that suspends produces
   exactly that shape — the relay's logs for 2026-09-01 show 80s, 50s, 80s
   generations from one closing lid — and a detector keyed on it would demote a
   working transport for a day every time the lid shut. A middlebox that passes
   the handshake and then starves the connection is the rarer case, and missing
   it costs one reconnect over WebSockets.
5. A **withdrawn** offer forgets the relay outright, so `--disable-quic-tunnel`
   takes effect on every herd's next reconnect rather than only on new ones. An
   offer does *not* clear a block: the relay saying yes says nothing about the
   network in between, which is what blocked it.
6. `AIH_TUNNEL_QUIC=1` tries it whatever the relay said, `=0` never does.

`connlog` files the two transports separately (`quic dial`/`quic carry` against
`ws dial`/`ws carry`), so the connection view says why a herd is on WebSockets.
`wanted_from` and `offer_transition` are pure, which is what lets the whole
policy be tested without a static, a clock or an environment variable.

## Client h3 on the phones, and what the logs now say about it

Separate from the tunnel: this is the *client* leg, phone to relay. Both apps
already had the machinery — iOS sets `assumesHTTP3Capable`, Android builds a
Cronet factory with QUIC — and neither said which protocol it actually got.
Android logged only its failures, so a fallback that happened *inside* Cronet
was invisible: it races QUIC against TCP internally and keeps whichever answers,
so an h3 factory can serve h2 without raising anything.

Both now log one line per response, on all four paths that matter — the plain
one and, crucially, the **sealed OHTTP one**, which is the path a paired phone
through a relay actually uses and which bypasses the plain client entirely:

    reached the herd over h3      (iOS HerdApi.ViaSpy, Android H3.noteVia)
    sealed request over h3        (iOS OhttpTransport.RelayDelegate)

One line per request is deliberate: `ConnLog` on both platforms coalesces
identical consecutive lines into a count, so this costs one line per
*transition* — "over h3 ×147" while it holds, a fresh line the moment it falls
back — and needs no state of its own to spot the change. A `nil` protocol is
skipped rather than logged as `?`, or it would interleave and defeat exactly
that coalescing.

On iOS the metrics ride `RelayDelegate`, which the sealed path already passes on
both its call sites, so instrumenting it changed no behaviour — that delegate
also refuses redirects and pins the seeded-address dial, neither of which was
touched.

**The iOS sealed leg now asks for h3, and retreats by hand when it fails.** It
never set `assumesHTTP3Capable`, though the plain path has for a while, so a
paired phone's sealed traffic — the only leg that always goes through a relay,
and therefore the only one with h3 to gain — spent every first run on h2:
URLSession learns the relay's `Alt-Svc` from an h2 answer and acts on it in the
*next* process. `RelayDial.assumesH3` gates it on `https://`, so a loopback or
LAN relay (every e2e rig) is untouched — asking for h3 there is a wait for a
QUIC handshake nothing will answer.

On failure the same request is retried without insisting on h3 before the walk
moves to the next candidate, which is the retreat the Android transport makes by
hand and this one left entirely to URLSession. Without it a network that drops
UDP 443 costs a relay per attempt off a walk that had nothing wrong with it.

⚠️ **`withoutH3` stops us asking; it cannot forbid.** There is no public API to
disable HTTP/3 for a request or a session — `assumesHTTP3Capable` only governs
whether URLSession may skip the `Alt-Svc` dance. What actually moves the retry
to h2 is URLSession's own record of the route that just failed, so a second h3
attempt is possible. The point is that the request is retried at all rather than
costing the candidate.

⚠️ **The retry fires only on a connection that never opened**, and this is a
correctness boundary rather than a tuning knob. The sealed blob is **single
use**: `aih-nonce` rides inside it and the herd's `ReplayGuard` rejects a repeat
outright (§11.6, `check` returns `Error::Replay`). So re-sending it after an
error that *might* have delivered trades a transient failure for a replay
rejection, which is worse than the failure. `RelayDial.neverLeft` admits
`.cannotConnectToHost` and `.secureConnectionFailed` and deliberately refuses
`.timedOut` and `.networkConnectionLost`, however much those look like the h3
case — URLSession's own fallback still covers them, as it always has.

**Not covered by any automated test**, and worth being plain about: firing the
retreat needs a UDP-blackholed network. The unit tests pin the decision
(`neverLeft`, `withoutH3`, the `https://` gate) and the live h3 tests prove the
environment, but nothing exercises the retry path itself. The herd's equivalent
fallback *was* exercised, against a loopback relay with no QUIC listener — that
is a different transport and a different code path.

**The §12 walk had the same single-use-blob exposure, and it is now fixed on the
herd side** (`docs/remote-protocol.md` §11.6). A `.timedOut` from one relay moves
the walk to the next candidate carrying the *same* blob; the herd refuses the
copy as a replay — and the client used to read that bare `400` as a stale
gateway record, drop the record, **re-seal with a fresh nonce** and post again,
so an action the herd had already taken ran twice while the log blamed the
envelope. A replay is now answered `409`, which no client mistakes for a stale
record, so none re-seals. No client change and no version bump were needed: all
four compare against `400` specifically. The walk keeps its failover, because a
relay that never forwarded the blob leaves nothing for the guard to catch.

## Will the new ALPN be blocked?

Short answer: **the ALPN is a minor risk on top of the dominant one, and the
dominant one is UDP/443 itself** — which is why the WebSocket path is permanent
rather than transitional, and why an ALPN block degrades to exactly today's
behaviour.

The details, because "QUIC is encrypted so nobody can see it" is wrong:

- **The ALPN is visible on the wire.** A QUIC Initial packet is encrypted with
  keys derived from a *published* salt and the Destination Connection ID
  (RFC 9001 §5.2), so any on-path device can decrypt the ClientHello and read
  both SNI and ALPN. This is deliberate in the spec. Assume the string
  `aih-tunnel` is legible to every middlebox between the herd and the relay.
- **What is actually deployed is protocol-wide blocking, not ALPN filtering.**
  The standing recommendation from every enterprise DPI vendor is to block QUIC
  outright — they cannot MITM it, and blocking it forces browsers back to TCP
  where TLS inspection still works. That block does not read the ALPN, and it
  already applies to client h3.
- **The case that hurts is an allowlist**: a network that permits QUIC for the
  web and drops an unknown ALPN. It exists, it is rare, and it splits into a
  clean rejection (rustls sends `no_application_protocol`, the dial fails fast,
  fallback in milliseconds) and a silent drop (the 1s budget in step 2 above
  bounds it).
- **Carrier NAT and idle timeouts** are the more common practical problem, and
  are handled by the keepalive interval rather than by anything ALPN-related.
- **Classifiability is the other cost, and it is smaller than it looks.** A
  distinct ALPN does name this product to anyone reading the field. But the
  **SNI is `oci01.aiherd.dev` in the clear either way** — without ECH the
  hostname already says what the connection is — and a QUIC flow that lasts
  hours with a bidirectional trickle and periodic PINGs does not resemble page
  loads under any behavioural classifier. So `h3`-as-ALPN would defeat string
  matching on one field and nothing else. It is worth doing for reachability
  against an ALPN allowlist, and not worth doing for camouflage.

Net: no reason to hold the design for it. The fallback is the mitigation, and
the flap detector is what makes the fallback work on networks that fail late
rather than at handshake.

### Contingency, if ALPN filtering ever shows up in the field

Both options negotiate ALPN `h3`, which is the only thing an ALPN filter reads.

**WebTransport is the correct one, and this is where it finally earns its
keep.** It is ALPN `h3` plus an Extended CONNECT (RFC 9220) carrying
`:protocol = webtransport` — a QPACK-compressed HEADERS frame under 1-RTT keys,
so nothing on the wire distinguishes the session from ordinary h3 traffic to
this host. Its per-stream varint prefix (0x41 bidi, 0x54 uni in the current
draft) is what makes a **server-opened** stream legal, which plain h3 forbids
and which is precisely the inversion this tunnel needs. The cost is
`h3-webtransport`/`wtransport` maturity against a moving draft, and it buys
nothing whatsoever over a second ALPN on a network that is not filtering ALPN.

The hand-rolled alternative — auth as a real h3 `POST /v1/tunnel` through the
existing `dispatch`, then raw bidi streams on the same `quinn::Connection` —
looks cheaper and carries a hazard WebTransport does not: after the auth request
the herd must stop driving its h3 client connection, since an h3 client treats a
server-opened bidirectional stream as `H3_STREAM_CREATION_ERROR` (RFC 9114).
Dropping the driver while keeping the quinn connection alive is a property of
`h3` 0.0.8's internals rather than of the protocol. Reach for it only to avoid
the WebTransport dependency, knowingly.

Either is worth building only once measurement says the ALPN is the thing being
blocked — not for camouflage, which the SNI gives away regardless.

## Tests

- `a_blocked_address_is_refused_over_quic_tunnel` — the address guard on the new
  branch, driving the same function the accept loop does. Delete the check and
  the test fails. ✅
- `admit`'s own tests: short secret, `--max-tunnels`, and an OHTTP id claimed
  without a valid proof being *dropped* rather than refusing the tunnel — the
  half a reviewer will assume goes the other way. ✅
- `a_request_over_quic_carries_a_host` — the only part of the QUIC `Sender` a
  unit test can reach, and the one whose absence is invisible. ✅
- `the_quic_offer_waits_for_the_listener_to_bind`, `at_capacity`,
  `quic_dials_the_same_authority_as_the_websocket`,
  `quic_is_tried_only_where_it_has_been_offered`. ✅

### Verified against oci01, 2026-09-01

The e2e pass this plan asked for **cannot be written**: `h3::serve` is reached
only from `serve_tls`, which requires `--acme-domain`, so a relay on loopback has
no QUIC listener at all and every e2e script stands its relay up on loopback.
A `--tls-self-signed` for tests would need a skip-verify flag in the shipping
herd, which is a poor trade for a test. So this was proved against the real
relay instead, which the deploy had to happen for anyway:

| what | evidence |
| --- | --- |
| the offer | `x-aih-relay-quic: 1` on `GET /v1/version` |
| ALPN, control frame, the proof | `quic tunnel admitted peer=… ohttp_id=Some(…)` — the id verified, so the frame carried a valid proof |
| registration | `tunnel up generation=3 transport="quic"` |
| a forwarded request | `GET /api/herd` from the internet answered 200 in **71ms** |
| a streaming body | `GET /api/processes` (SSE) delivered 32 lines over 12s — the spawned driver outliving `send_request`, which is the part no unit test reaches |
| the `/stats` column | the QUIC herd `transport: "quic"`, three WebSocket herds `"ws"`, `(node)` null |
| offer-learning | with no `AIH_TUNNEL_QUIC`: first dial `tunnel up` (WebSocket), then `tunnel up over quic` after a bounce in the same process — no wasted dial, ever |
| eviction | killing the herd left the row `transport: null` — remembered, not attached, which is `hold_tunnel`'s `Connection::closed()` arm |
| the fallback | `AIH_TUNNEL_QUIC=1` at a loopback relay with no QUIC: `no answer from … within 1s`, `op=quic dial` in the connlog, `tunnel up` over the WebSocket **1ms later**. The whole cost of trying somewhere it cannot work is the budget, exactly |

Not exercised: an ALPN-filtering middlebox (nothing to test against), and
`Sender::ready()` on a closed connection.

### What the logs say, and the two things that surprised us

Both ends name the transport on every tunnel up and close, so `journalctl -u
aih-relay | grep transport=` and the herd's own log line up by wall clock.

    herd  tunnel up over quic peer=84.13.72.154:443 alpn=Some("aih-tunnel") rtt_ms=19 mtu=1326
    relay quic tunnel admitted peer=… ohttp_id=Some(…) rtt_ms=11 mtu=1200
    relay quic tunnel ending peer=… rtt_ms=11 sent=19 lost=0 congestion=0 black_holes=0
    relay tunnel closed e=timed out generation=5 transport="quic"

`alpn` is the load-bearing field: it is the only proof the relay agreed to this
transport rather than something else. The closing line's counters are the answer
to "was it the network" — losses and congestion against what was sent, plus
`black_holes`, which is what a middlebox eating UDP looks like from inside. All
zero on a clean close is a peer that went away.

**A hard-killed herd is evicted in ~20s**, measured: killed 14:00:46, relay
closed 14:01:06. Inside the 30s advertised, since the timer runs from the last
packet received rather than from the kill.

⚠️ **A herd sent SIGTERM is not**, and this cost an hour of confusion. `aih
serve` shuts down slowly — the ggml teardown, the same one that makes
`serve_ssh_e2e` look hung — and while it does, its 15s keepalive keeps pinging,
so the relay sees a live peer. Two observed SIGTERM closes took 120s and 198s.
A tunnel that will not die is this, not a leak. `kill -9` to measure the
timeout; `grep "quic tunnel ending"` on the herd for what it thought.


## Deploying

UDP 443 is already open on oci01 for client h3, so there is no new firewall
work — `iptables -I INPUT 5 -p udp --dport 443 -j ACCEPT` above Oracle's
catch-all REJECT is in place, and the OCI security list with it. Relay first,
herds after: an old herd never offers the ALPN, and a new herd against an old
relay is refused at handshake and falls back. No `MIN_RELAY_API` change.

The bump is avoided precisely because this is additive: ALPN negotiation *is*
the feature detection, and `relay-protocol.md`'s widen-then-bump dance was
priced for removing the WebSocket. Nothing here removes it.

## What this is worth, honestly

The leg it improves is a **herd** on a lossy or roaming network. The phone's leg
was the lossy one and client h3 already fixed it, so the value here is narrower
than it looks:

- one lost packet stalls one forwarded request instead of every request sharing
  the single h2 byte stream;
- connection migration lets a herd survive its own address changing —
  wifi to ethernet, tethering — without dropping the tunnel and re-pairing every
  stream on it.

That second one may be the larger prize, and it is not why §4 wanted QUIC.

Roughly 150 lines each side plus the dial policy. **Not** a fix for the
`tunnel closed e=http2 error` flap seen on 2026-09-01 (generations 0–5 inside
half an hour) — that is undiagnosed and deserves its own look first, since if it
is a keepalive or a proxy in front of the WS path, the same cause may well
survive a transport change.
