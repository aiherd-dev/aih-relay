# The relay protocol

`aih-relay` is the public half of a herd. The Mac dials *out* to it and holds a
WebSocket open; HTTP/2 runs inside that socket with the roles inverted, so a
box with a real address ends up holding an h2 *client* pointed back at a laptop
that has none.

It is deliberately dumb and forgetful — no database, nothing on disk but the
certificate cache, the blocklist and the stats snapshot (*Operating it*),
nothing across a restart except by clients reconnecting — and it is
**not trusted**. Everything below follows from that last part.
`docs/remote-protocol.md` is the design; this is what the relay itself speaks.

## The routes

| Route | Who calls it | What it proves |
|---|---|---|
| `GET /tunnel` | a herd | the tunnel bearer, plus an id claim (below) |
| `PUT`/`DELETE /v1/attach/{id}` | a herd | the bearer *and* a request-bound proof for that id |
| `POST /v1/q/{id}` | any client | nothing — the blob authenticates itself or it doesn't |
| `PUT`/`GET /v1/reg/{id}` | anyone | the record is self-verifying, so nothing |
| `PUT`/`GET /v1/box/{id}` | a herd / any client | the same: the mailbox is signed for that id |
| `GET /v1/proxies` | anyone | nothing; it is public membership |
| `GET /v1/version` | anyone | nothing; it is what this relay is |
| `POST /v1/gossip` | a peer node | the cluster key |
| `GET /v1/stats` | an operator | the stats token |
| `GET /stats` | an operator | the stats token |
| everything else | a herd's own clients | `X-Aih-Secret`, forwarded down the tunnel |

All of it is HTTP/2 or HTTP/1.1 over TCP, and the same routes over HTTP/3 on UDP
443 — the default wherever TLS terminates here, `--disable-h3` to turn it off.
There is no WebTransport; see *HTTP/3, and what WebTransport would actually
mean* for why that is a different and much larger ask than it sounds.

`/v1/box/{id}` is the mailbox (`docs/mailbox.md`): why a herd that is *not*
here went away, left before it went and sealed per paired device, so the relay
stores an explanation it cannot read. Verified exactly as a record is — the id
pins the signing key, `seq` orders publishes — and capped at 2 KB, which is
what stops a herd from using it as storage. Nobody republishes one: the herd
that wrote it is asleep, which is the entire point, so unlike a record it is
also the one thing here whose loss on restart is not repaired within ten
minutes. It is retired by the herd publishing an empty one, never by the relay
— a node can only unset its own gossip entry, and the node that sees the
tunnel come back is often not the node holding the box.

Four of those — `/v1/reg/{id}`, `/v1/box/{id}`, `/v1/q/{id}`, `/v1/proxies` —
answer CORS for
exactly `https://web.aiherd.dev` and no other origin. Not `*`: a random page
should not be able to probe the mesh from a visitor's browser. Everything else
is same-origin only, `/v1/attach` included — that is a herd route, and a
browser has no business there.

## The version, and who is allowed to care

Every response the relay answers itself carries `x-aih-relay-api: <n>` — the
`/tunnel` 101 included, which is the point: a herd learns the number from the
handshake it was making anyway and never spends a request asking. Forwarded
answers do not carry it; those belong to the herd, not to us. `GET /v1/version`
adds `{"version": "<crate semver>", "api": <n>}` for whoever is not mid-request
— curl, a monitor, a browser. Only `api` is ever compared; it moves when the
contract breaks, and the semver is there for a human reading a deploy.

**The relay refuses nobody.** It publishes the number and nothing else: no
range, no 426, no version check on any route. The client is the end that
decides, because a relay cannot be taught what a client released after it will
need, and it is the client that has a user to tell.

A herd's end is a *range* — `MIN_RELAY_API..=MAX_RELAY_API` in `src/tunnel.rs`,
`1..=1` today. Both ends refuse, because the number moves only when the
contract breaks: a relay below the range needs upgrading, and one above it
means this herd does. The refusal says which. A missing or unreadable header
is 0, which is outside every range there will ever be, and it is only ever
read off a completed handshake, so a captive portal cannot pose as an old
relay.

Widening then bumping is how a break ships without a flag day, and the order
matters:

1. A herd release accepts `1..=2` — it can hold a tunnel either side of the
   change, so nothing is stranded while the relays roll.
2. Every relay moves to 2.
3. The next herd release narrows to `2..=2`. Herds still on `1..=1` are told to
   upgrade, rather than connecting and then failing at whatever broke.

Skipping step 1 is the flag day: herds demanding 2 before any relay serves it
refuse every relay there is.

## Two identities, and why they are separate

**The tunnel secret** routes forwarded traffic and claims the tunnel. It is the
herd's credential, presented as `X-Aih-Secret`.

**The OHTTP id** routes sealed traffic: `SHA-256(pk_sig)[..16]`, where `pk_sig`
comes from the pairing key's schedule (§11.1). The relay maps id → tunnel
secret, so several ids can point at one tunnel, and the id is what a client
addresses.

The split matters because the sealed path carries no credential at all.
`POST /v1/q/{id}` has no cookie and no secret: decrypting *is* the
authentication, so the relay's stamp would mean nothing and is stripped. What
the relay contributes is routing, and routing is all it can get wrong.

### Claiming an id

At dial time, on the upgrade request:

    GET /tunnel
      x-aih-ohttp-id:    <32 hex>
      x-aih-ohttp-proof: pk(32) || Ed25519(sk, "aiherd/att/v1" || bearer)(64)

Signing the bearer requires the pairing key, so a stranger's tunnel cannot
claim someone else's id and blackhole it. Replaying the proof requires the
bearer, whose holder owns the tunnel anyway — which is why this shortcut is
safe *here*, where the proof travels once and the upgrade either succeeds or
does not.

On a **live** tunnel it is not safe, because a route that mutates routing state
can be replayed as a different request, at another node, for as long as anyone
keeps a copy. So `PUT`/`DELETE /v1/attach/{id}` uses a proof bound to the
request it is making:

    x-aih-ohttp-proof: pk(32) || sig(64) || exp(8 BE) || nonce(16)     120 bytes

    signed over  "aiherd/att-req/v1"
                 || u16(len) || method || u16(len) || path || u16(len) || audience
                 || exp || nonce

DPoP's shape (RFC 9449), for DPoP's reason. Four details are load-bearing:

- **Length prefixes.** Concatenation would let the boundary walk: `("PUT",
  "/v1/attach/ab")` and `("PUT/v1", "/attach/ab")` sign identically otherwise.
- **The audience** is the node's own `--advertise` URL, empty on a relay that
  has none — a proof captured at one node does not verify at another.
- **The expiry** is refused when it is already past *and* when it is dated more
  than `ATTACH_REQ_MAX_AGE` (300 s) ahead, so "good for five minutes" is not
  whatever the signer decided to write.
- **The nonce** is sixteen random bytes, and it is not decoration. Ed25519
  signs deterministically and the only other moving field is a one-second
  expiry, so without it a herd claiming the same id twice inside a second signs
  identical bytes — and its own second claim is indistinguishable from someone
  replaying its first. That is not a hypothetical; it is what the end-to-end
  test found on its first run.

The relay remembers spent proofs until they lapse. An expiry bounds replay
without stopping it, and the case that needs stopping is narrow and unpleasant:
a release captured off the wire, replayed against a claim the herd has since
remade, and the id goes dark with nothing to say why.

Both credentials are required and they do different jobs. `X-Aih-Secret` says
*which tunnel*; the proof says *the caller holds the key behind this id*.
Neither alone routes anything, and a release additionally has to name an id the
map already points at that same tunnel.

When a tunnel dies it takes **every** id it owned, not just the one claimed at
dial. An id left pointing at a corpse answers 502 rather than routing the
herd's reconnection.

## The browser gets its code from somewhere else

A browser runs whatever JavaScript its origin serves. A dashboard served
*through* the tunnel is therefore a dashboard the relay chose, and code chosen
by the middle reads keys, keystrokes and screens from inside the page — which
is everything the encryption underneath was protecting.

So the dashboard is hosted at **web.aiherd.dev**, a static code-only origin
(GitHub Pages, `aiherd-dev/web`, CNAME grey-clouded at Cloudflare so GitHub can
issue the certificate). CSP rides in a `<meta>` tag because a static host sends
no headers of its own; `script-src 'self' 'wasm-unsafe-eval'`, the second being
what instantiating the OHTTP wasm costs under any `script-src` at all.

Opened without a link, that origin says it has no herd rather than rendering a
dashboard whose every call would fail. A link's fragment carries the pairing
key, which no browser puts in a request — not to the code origin and not to the
relay.

### `/j/` is gone, and so is the cookie

`GET /j/<secret>` traded the secret in the URL for a cookie, and the browser
then loaded the dashboard down the tunnel. It was the one route that undid the
whole arrangement above, so it was deleted rather than deprecated — and with it
the cookie, because `forward` reading it would have left every browser that
ever scanned a QR authenticated for another month. `forward` takes
`X-Aih-Secret` and nothing else.

A leftover cookie is now a leftover, not a credential:

    GET /j/<anything>              401
    Cookie: aih=<a real secret>    401

## Operating it

TLS terminates in the relay, from Let's Encrypt over TLS-ALPN-01 — which runs
on the HTTPS port, so **443 is the only firewall rule** and port 80 is never
used. The certificate cache must persist: losing it re-issues, and duplicates
are rate-limited at five per week.

Build and ship:

    podman build --platform linux/arm64 -t aih-relay -f dist/Containerfile .
    # extract /aih-relay, scp it, install -m755, systemctl restart

Two things that will bite:

- **The context allowlist is not optional reading.** `.containerignore` names
  the crates the build needs, and cargo loads *every* workspace member's
  manifest before it resolves anything — so a new member that is never
  compiled still breaks the image build outright.
- **podman may not reach any registry on a developer Mac.** If
  `~/.docker/config.json` routes registries through a credential helper whose
  token has expired, even `podman create` on a local image fails; pass
  `--authfile` pointing at a file containing `{}`.

Rollback is one `mv`: each deploy leaves the previous binary as
`/usr/local/bin/aih-relay.prev`. Tunnels live only in memory, so a restart just
makes every herd reconnect, within about thirty seconds.

### What to check after a deploy

    PUT  /v1/attach/<bad id>                     400
    PUT  /v1/attach/<id>            (no secret)  401
    PUT  /v1/attach/<id>       (unknown secret)  502
    GET  /v1/attach/<id>                         405
    GET  /j/<secret>                             401
    Cookie: aih=<secret>  on /api/…              401
    GET  /v1/proxies   Origin: web.aiherd.dev    200 + access-control-allow-origin
    OPTIONS /v1/q/<id> Origin: web.aiherd.dev    204 + allow-methods/headers
    PUT  /v1/attach/<id> Origin: web.aiherd.dev  no CORS headers at all

The last line is the interesting one: it is how you tell a herd route from a
browser route without reading the source.

The full path — claim an id on a live tunnel and watch traffic reach the herd —
needs a herd, so it is exercised locally rather than in production: a relay on
loopback, a real `aih serve --socket … --proxy ws://…` against it with its own
`AIHERD_PROXY_CONFIG`, and a second id claimed from outside. `404` means the
relay does not know the id; `400` means the request reached the herd and *it*
rejected the body. That pair is the discriminator worth remembering.

### Reading the traffic numbers

`GET /stats` is the page — one self-contained HTML file with the snapshot
*rendered into it*, so there is no second request to authorise, no CORS entry
and no token in JavaScript. Chart.js comes from cdnjs, which is the only thing
the page fetches; an air-gapped relay draws the tables and no charts.
`GET /v1/stats` is the same numbers as JSON, for curl and monitors.

Both need the **stats token**, and neither exists without one configured — that
is a 404 rather than a 401, so a relay that was never meant to publish them does
not admit the routes are there. The key is `--stats-key` (or `AIH_STATS_KEY`,
preferred: an argument is visible in `ps`), falling back to `--cluster-key`, so a
mesh node needs nothing new and a standalone relay finally has a way in at all.
The token is derived, not the key:

    printf 'aih-stats-v1%s' "$KEY" | shasum -a 256

Domain separation is the whole reason to derive it: the token is what ends up
typed into a browser and kept in a password manager, and it must read counters
and buy nothing else — a leaked one can never join the mesh or read gossip.
Three equivalent ways to present it: HTTP Basic with an empty user (which is
what the browser's own credential prompt sends, and `curl -u :$TOKEN`), a bare
`Authorization: Bearer`, or the raw cluster key on `x-aih-cluster` for the mesh
scripts that already do that.

Both ends count bytes at the same point (`wsio`), so they agree.

| class | what |
|---|---|
| `ohttp_stream` | sealed streams: the live screens, and nearly all the egress |
| `ohttp_unary` | sealed request/response pairs |
| `legacy` | unsealed forwarding: `X-Aih-Secret` on the wire |
| `control` | records, gossip, membership |
| `tunnel` | wire totals, sampled once a minute, for reconciliation |

An open dashboard streams ~2 MB/minute against ~100 bytes for an ordinary API
call, and a three-node mesh spends ~1.8 kB/s per node on gossip alone with
nobody using it. Both numbers are why free-tier hosting is chosen on egress.

### Latency, from both sides at once

The relay is the only place the two halves of a round trip can be seen apart, so
it histograms both: the **herd leg** (request written into the tunnel until the
response head comes back) and the **client leg** (the whole request as the
client experienced it, first byte in to last byte out). Sealed streams are
excluded from the client leg — an SSE body ends when the dashboard closes, which
is not a latency and swamps everything real on the same graph.

The buckets are DDSketch's, and they are `wsio::sketch` — the same module the
herd's `src/latency.rs` uses, because the two ends histogram the same requests
and a bucket index only means something against one α. At α = 5% every
percentile is within 5% of the true one at any magnitude, and that survives
merging any number of hours, which is what lets the page read a percentile off
whatever range it was asked for instead of storing one.

Per herd the sketches are cumulative — "which herd is slow" needs no time axis.
Per hour they are node-wide, over the same 168-hour ring — "is the relay slow
right now" is the graph you actually watch. Per-herd hourly sketches would be
60 MB on a full relay for a question nobody asks.

### Clients, and how many there were

A relay has **no per-client identity**. A tunnel secret belongs to a herd, not a
device (`forward` looks it up straight in the tunnel map); a sealed request
authenticates itself and names nobody. So the only client unit that exists is
the address, and "clients per hour" is distinct addresses per hour, kept in the
same ring as everything else.

Addresses are recorded and **persisted** — `--stats-file`, mode 0600,
write-then-rename — because the two questions an operator is eventually made to
answer are which addresses were involved in a security event and which one to
block.

**There is no access log — a history at two resolutions.** A `tunnel` dial, an
`attach` and a `reg` publish happen rarely enough that each is kept *exactly*:
one row, its own instant, its own outcome and duration. A `q`, a `forward` or a
`gossip` is what a working relay *is* — one row each would be an access log by
another name, and `forward` carries the streams, which never stop — so those
fold into **fifteen-minute buckets** carrying the window they span.

One shape for both: a kept event is a bucket whose count is 1 and whose start
and end are the same instant, so there is one thing to store, serialise and
render. The page shows them together, newest first, as the events table.

Above that sits a per-kind lifetime summary that **never rolls** — count,
refused, first, last, mean and worst. The detail is a ring capped at 256 rows
per address, so an address busy for a month loses its oldest rows; its counts
survive. One read renders at most 2000 rows, newest addresses first, because a
page that has to lay out fifty thousand is not a page.

| kind | route | who that is |
|---|---|---|
| `reg` | `PUT`/`GET /v1/reg/{id}` | a client, publishing or fetching a record |
| `q` | `POST /v1/q/{id}` | a client's sealed request |
| `tunnel` | `GET /tunnel` | a herd dialling in |
| `attach` | `PUT`/`DELETE /v1/attach/{id}` | a herd claiming or releasing an id |
| `forward` | everything unrouted | a herd's own client |
| `gossip` | `POST /v1/gossip` | a peer node |
| `meta` | `/v1/version`, `/v1/proxies` | anyone; both are public |
| `stats` | `/stats`, `/v1/stats` | only when **refused** — see below |

The kind is read off method and path in the middleware, *before* routing, so a
request that is then refused still counts under the kind it attempted — a run of
`stats` on an address that never got a 200 is exactly the shape worth seeing.
`failed` is any 4xx or 5xx, so a refused request and a 404 both land in it.

**Reading the stats is not recorded; failing to read them is.** A successful
read leaves no event, no address row and no tick in the hourly client count — an
operator is not traffic, and a page that logs its own readers puts whoever is
looking into what they are looking at. A *refused* read is the opposite: that is
someone guessing the token, and it is kept like any other rare event, one exact
row per attempt. So a `stats` row in the table is always an attempt that failed.

A blocked address is the one thing never recorded: the 403 returns first.

Each row also counts how many of its requests arrived **over HTTP/3** — a count
rather than a flag, because one address moves between transports: a phone that
loses UDP mid-session falls back to h2 and keeps working, so a bucket can be
part one and part the other. The relay knows which only because `h3::dispatch`
stamps `Version::HTTP_3` on the request it bridges; hyper reports HTTP_2 or
HTTP_11 on the TCP listener, so the field is exactly "did QUIC carry this".
Remove the stamp and every h3 request is logged as h2 — which is worse than not
having the column, since it reads as an answer.
`a_request_over_h3_is_recorded_as_h3` and its TCP twin pin both directions.

Those timings are **mean and worst, not percentiles**, and they measure to the
response *head*. A DDSketch per address per kind would be 94 MB on a full relay;
the distribution proper is the node-wide sketch above, which is what percentiles
are for. A forwarded body streams on after the head, and that whole-request
measurement is the client leg — deliberately a different number.

The file is personal data, so it is bounded rather than open-ended:

- a row ages out `--ip-retention-days` (default 90) after its last request,
  enforced on every write *and* on load, so an old file cannot resurrect old
  addresses;
- eviction is age-first, LRU only as the overflow backstop. The other way round,
  a scan of ten thousand addresses silently discards the one row an incident
  needed;
- the hourly rings are *not* written. They are a seven-day graph, and losing
  them on restart is what the relay already does with everything else.

Behind a reverse proxy the socket peer is always loopback and the client is in
`x-forwarded-for`; in front of ACME the socket peer *is* the client and the
header is whatever it felt like sending. The discriminator needs no flag:
**`x-forwarded-for` is believed only when `--listen` is loopback**, which is
exactly when something is in front of us. Trusting it unconditionally would let
any client pick its own address and walk straight through the blocklist.

### Blocking an address

`--blocklist` is one CIDR or bare address per line, `#` for comments, re-read
every 30 seconds. A blocked address gets 403 before any route, the fallback
included — a block that covered only relay-owned routes would still let a herd
be reached.

The file is the source of truth and there is no API to change it. That is
lazier and better: it is editable under a legal notice without a running relay,
it survives a deploy, and the file itself is the audit record. The page shows
the currently-blocked set so an edit can be seen to have taken, and each address
row copies as a CIDR.

Two limits worth knowing. A block is **per node** — a herd on a three-node mesh
is still reachable through the other two, so copy the file (one `scp` each)
rather than gossiping a blocklist nobody needs to be consistent. And blocking an
address blocks it for *every* herd on that node: it is what a regulatory block
means, not a per-herd abuse tool.

## What the relay still cannot do

It routes; it does not vouch. It sees an id, a client IP, sizes and timing. It
cannot read a keystroke, forge a record, replay a request, or choose what runs
in a browser. It *can* refuse to carry something — that power it has over every
request, and no design here takes it away.

Since a relay has to be paid for on metered egress it now records those sizes
rather than merely observing them, and since it is the party a security notice
arrives at it records the addresses too, for ninety days. That turns transient
metadata into durable metadata, deliberately. Hence the stats token on `/stats`
and `/v1/stats`: an operator may read it, a client may not.

## HTTP/3, and what WebTransport would actually mean

Neither exists here. ALPN is `["h2","http/1.1"]`, nothing binds UDP, and the
host's iptables passes `tcp dpt:443` only. `remote-protocol.md` §4 describes the
QUIC-native target and §9 why it was not taken; this is what taking it would
cost, in the order the pieces are worth doing.

**WebTransport over HTTP/2 is not a thing that can be built.** The draft
(`draft-ietf-webtrans-http2`, rev 13/14, still an Internet-Draft) is implemented
by no browser — Chrome and Firefox ship WebTransport over HTTP/3 only — and by
no Rust crate: `wtransport`, `h3-webtransport` and `web-transport-quinn` are
QUIC-only by construction. Building a server half would mean RFC 8441 extended
CONNECT plus RFC 9297 capsules plus the session layer, thousands of lines
against a moving draft with no peer to interoperate with. So "works over h2 and
h3" cannot mean one protocol that does both. It means **two transports behind
one seam**, which is what `wsio::WsIo` already is: it presents a WebSocket as
`AsyncRead + AsyncWrite`, and a QUIC stream is one too. Everything above the
seam — the h2 inversion, `serve_tunnel`, the byte counters — cannot tell them
apart.

### First: HTTP/3 for client traffic — **built, on by default**

`src/h3.rs`. A `quinn` + `h3` listener on the same address over UDP,
sharing rustls-acme's resolver so there is one certificate, an accept loop
bridging each request into the same `Router`, and `Alt-Svc: h3=":443"; ma=86400`
stamped on relay-owned answers beside the version header. No wire change, no
version bump, and the TCP listener is untouched — the h3 task is spawned rather
than awaited, so if it dies the path every client can actually reach is
unaffected. `--disable-h3` turns it off; there is no QUIC without TLS, so it is
moot without `--acme-domain`.

**`Alt-Svc` is gated on the socket, not on the flag.** Being the default makes
this load-bearing: a bind that fails — port taken, no permission — would
otherwise have every deployment advertising a dead port, and a client that
believes it spends a dial finding out. The h3 task sets the flag *after* it
binds and a `Drop` guard clears it however the task ends, so the advertisement
tracks reality rather than intent. `alt_svc_waits_for_the_listener_to_bind`
pins all three states.

Because it is the same `Router`, every route, credential check and counter
behaves identically; only the bytes arrive over QUIC. Request bodies are
collected (capped at 4 MB, 413 beyond) since every route that takes one already
buffers it; **responses stream frame by frame**, which is the direction that
matters — a chunked OHTTP body or an SSE stream never ends, and collecting
either is the same as not sending it.

Be honest about who benefits: the browser SPA and iOS (`URLSession` upgrades
itself on `Alt-Svc`). **Android does not** — it dials with OkHttp 4.12, which
has never spoken h3 and would need Cronet — and neither does the mac app, on
AsyncHTTPClient. Two clients of four, for a leg that only pays on a lossy
access network.

Five things that bite, the first of which is a security regression rather than
a nit:

- **`guard_and_count` keys on `ConnectInfo<SocketAddr>`**, which only exists
  because `into_make_service_with_connect_info` puts it there. An h3 accept loop
  does not go through that, `peer_ip` returns `None`, and the middleware's first
  line hands the request straight to the route — so a blocked address would walk
  in over UDP and no h3 traffic would reach the address log at all. `h3::dispatch`
  inserts it by hand, and `a_blocked_address_is_refused_over_h3` drives that same
  function: delete the insert and the test fails, which was confirmed by deleting
  it. This is the one line in that file that must not be tidied away.
- **The crypto provider fails at runtime, not at compile time.** This crate pins
  `ring` (through rustls-acme's features); quinn defaults to `aws-lc-rs`. Two
  providers in one graph builds cleanly and then panics. Hence
  `quinn = { default-features = false, features = ["runtime-tokio",
  "rustls-ring"] }`; the lock holds one `rustls 0.23.43`, `ring`, and no
  `aws-lc-rs`, and it should stay that way.
- **Two firewalls again**, exactly as for TCP: the OCI security list *and*
  `iptables -I INPUT 5 -p udp --dport 443 -j ACCEPT` **above** Oracle's
  catch-all REJECT, then `netfilter-persistent save`. Miss either and h3
  deploys, never connects, and `Alt-Svc` makes every client waste a dial
  discovering it.
- **Count in `wsio` regardless.** A QUIC stream is already `AsyncRead/Write`, so
  the temptation is to skip the shim — but both ends agreeing depends on there
  being one place bytes are counted.
- **0-RTT stays off** — `max_early_data_size = 0`, explicitly. `/v1/q` has a
  replay guard and `reg_put` is seq-guarded, but the forwarded path is not
  replay-safe, and one round trip does not buy an audit.

Two smaller notes: connection migration moves the peer address mid-connection,
so the address recorded is the one from the handshake — a choice, not an
accident; and UDP is blocked on enough enterprise and carrier networks that the
TCP path is permanent, never a transition step.

Do not gate this on `/v1/stats`. The client leg is timed *from the relay*, first
byte in to last byte out, so it never sees the client's own access network —
which is the only place h3 helps. A phone on lossy mobile and one on fibre look
alike in those sketches, and reading them would produce a false negative.

### Second, and much larger: the tunnel

Wrapping today's tunnel in a WebTransport session **buys nothing**, and this is
the trap worth writing down. The payload is one h2 byte stream; putting it
inside one QUIC stream re-serialises it and the head-of-line-blocking win — the
only thing WebTransport has that a WebSocket does not — disappears entirely.

The version that pays is §4 as it was designed: a stream **per client request**,
which means the h2 inversion is *removed* rather than wrapped. That deletes
`wsio` from the tunnel path, re-homes the byte metering the traffic numbers are
built on, and breaks the wire — so it needs the widen-then-bump dance on
`MIN_RELAY_API`, with the WebSocket kept as the fallback for UDP-hostile
networks and for every herd that has not upgraded.

It is a project, not a transport swap, and the leg it improves is a Mac on
broadband. The lossy leg is the phone's, and that one is served by the section
above without any WebTransport at all.

## Designed, not built

`~/Library/Caches/aih-design/design-b-rotation.md` describes the herd-side
scheme this relay is now ready for: a QR that carries a short-lived secret
whose only permitted request is a pairing request, spent by the first
*approval* rather than by asking; a rekey directive that hands the client a
credential the QR never carried; per-device secrets with sliding expiry;
provenance recorded for every admission and shown in settings.

The relay's part of it — claiming and releasing an id for as long as a code is
on screen — is the section above and is deployed. The rest is a breaking change
across the herd, the frontend and both apps, and none of it exists yet.
