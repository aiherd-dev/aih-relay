# The relay protocol

`aih-relay` is the public half of a herd. The Mac dials *out* to it and holds a
WebSocket open; HTTP/2 runs inside that socket with the roles inverted, so a
box with a real address ends up holding an h2 *client* pointed back at a laptop
that has none.

The relay cannot decrypt application traffic and is **not trusted** with it.
It persists certificates, blocklists, statistics, admission state, and account
bandwidth policy floors; client connections are rebuilt after a restart.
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
| `GET /v1/bandwidth` | an operator | the stats token |
| `PUT /v1/bandwidth/policy` | an operator | the stats token and an auth-signed account policy |
| `GET /stats` | an operator | the stats token |
| everything else | unsupported | refused with 401, including `X-Aih-Secret` |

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

The public discovery and encrypted-request routes, including `/v1/version`,
`/v1/reg/{id}`, `/v1/box/{id}`, `/v1/q/{id}` and `/v1/proxies`, answer CORS for
exactly `https://web.aiherd.dev` and `https://share.aiherd.dev`. They return
`Vary: Origin` and do not allow cookies. `/v1/attach` remains a herd-only route
with no browser CORS permission.

File sharing is advertised by the additive `file-share-v1` entry in
`GET /v1/version`'s `features` array. Forwarding `/v1/q/{id}` sets
`x-aih-ohttp-route` to the URL's ID on the downstream `/ohttp` request; a
client-supplied copy is not forwarded. The herd treats this as an untrusted
key selector and still requires successful decryption. Each share has its
own receiver key, PSK and read-only dispatcher, outside the device credential
table. Share IDs attach to the existing authenticated herd tunnel and do not
create separate herd statistics rows.

## Account bandwidth

`account-bandwidth-v1` in `/v1/version` advertises soft account-wide transfer
rate limits. Auth issues a signed `bandwidth` policy with the herd credential:
`version`, `mode` (`limited`, `unlimited`, or `blocked`), `bytes_per_second`, and
`burst_bytes`. Auth owns the policy, but never approves individual transfers or
renews bandwidth leases. Existing credentials without this claim use an
unlimited version-zero baseline until a verified policy arrives. New accounts
are unlimited by default. Source, herd, and node protective limits still apply.

The budget key is SHA-256 of `issuer + NUL + account_id`, from verified tunnel
authentication. Every routing alias, connection, and herd owned by that account
shares its local bucket. Both upload and download encrypted body bytes consume
the same allowance; TLS, framing, retransmissions, and control endpoints do not.
HTTP/1, HTTP/2, and HTTP/3 use the same admission and pacing code. Dispatch checks
that the resolved tunnel still matches the identity charged before upload.
Blocked policies reject new data requests with `403 bandwidth_blocked` and pause
existing bodies; they do not trigger another login.

Every five seconds each relay publishes a `bw/<account-key>` KV entry through
its authenticated gossip mesh. It contains the effective policy, participation,
and cumulative directional usage. A relay observing the account on N active
relays uses rate R/N and burst B/N (at least one byte locally). There is no
coordinator or synchronous request for credits. Participation expires after
30 seconds without a newer account KV version; replayed deltas and unrelated
node heartbeats cannot renew it. Graceful disconnect propagates an inactive
entry; a failed relay disappears after expiry. The bucket starts empty and is
never refilled by reconnect, policy replacement, or a change in participation.
Queued frames admitted before a share reduction can temporarily borrow up to
their previous 16-KiB quantum; subsequent transfers repay that debt. Upload deadlines exclude deliberate
limiter waits while retaining their budget for client/handler stalls. Transport
idle timeouts remain; extremely small fractional shares that cannot send one
byte within the 300-second connection idle window need a larger allowance.

This is eventual consistency, not a hard global ceiling: joins and failovers
can briefly overshoot until gossip converges. A prolonged network partition
can extend overshoot for the duration of the partition. There is deliberately
no partition coordinator or static-share fallback. All participating relays
must support this feature and share an authenticated mesh; independent relays
or older binaries cannot enforce a combined allowance.

`--bandwidth-file` selects durable policy/usage state. By default it is
`<stats-file with .bandwidth extension>/state.json`, in a private directory.
An explicit path must also have a private (0700), user-owned parent. Invalid or
incompatible state refuses startup rather than resetting policy floors. The
adjacent `state.auth-cache.json` retains issuer keys and credential revocations,
so restart and reconnect do not depend on contacting auth. The existing
asynchronous key/revocation refresh remains; an outage delays new revocations.

The highest accepted policy version persists and propagates through gossip.
An older credential can prove identity but cannot roll policy back. Equal
versions with different contents are refused. To change a running account,
use the auth operator commands documented in [auth/README.md](../auth/README.md#account-bandwidth-policies)
and deliver its exported signed policy with an authenticated
`PUT /v1/bandwidth/policy`, JSON `{"token":"<signed policy JWT>"}`. Database
changes alone do not update existing offline credentials. The endpoint requires
the same operator authentication as `/v1/stats`; no browser CORS is exposed.

`GET /v1/bandwidth` returns effective policy, observed participant count, local
rate/burst, and local/aggregate uploaded/downloaded bytes. Counters merge by
maximum per relay and durable counter epoch, so duplicate gossip cannot add
usage twice. State is sampled every five seconds and flushed on graceful
termination. An abrupt crash can lose unsampled bytes; these are observational
counters, not a monthly quota or billing ledger. Policy state is bounded to
1024 accounts and 256 usage origins per account; capacity exhaustion refuses
new identities instead of evicting a policy floor. Exhausted usage-origin
capacity sets `usage_truncated`; participation still counts for rate sharing.

Validation: `cargo test --locked -p aih-auth -p aih-relay`, then
`uv run tests/relay_bandwidth_e2e.py --relay-binary target/debug/aih-relay`.
The acceptance rig also supports `--cloud <owned-cloud.json>` for two disposable
OCI nodes, measuring full/split rates, killing and restarting a relay, gossip
usage convergence, signed policy changes, and reconnects while auth is offline.
Its synthetic marked scratch herds use real credential/DPoP/routing admission
and WS/h2 forwarding with opaque echo payloads; it does not test application
OHTTP decryption. Retain the secret-free results and scratch manifests, and
remove the isolated processes/configuration after the run.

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

**The tunnel secret** identifies the herd connection and authorizes relay control
operations such as attachment claims. The relay receives it in the WebSocket
handshake or QUIC hello. It cannot authorize application API calls. The herd's
tunnel router exposes only `POST /ohttp`, and the relay refuses legacy plaintext
forwarding even when the caller presents the correct `X-Aih-Secret`.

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
the cookie. Plaintext forwarding using `X-Aih-Secret` has also been removed:
the relay knows that credential, so accepting it as API authorization defeats
the paired-device boundary. All application calls through a relay require OHTTP.
See [the endpoint boundary audit](security-boundaries.md) for the current routing rules.

A leftover cookie is now a leftover, not a credential:

    GET /j/<anything>              401
    Cookie: aih=<a real secret>    401
    X-Aih-Secret: <real secret>    401

## Operating it

TLS terminates in the relay, from Let's Encrypt over TLS-ALPN-01 — which runs
on the HTTPS port, so **443 is the only firewall rule** and port 80 is never
used. The certificate cache must persist: losing it re-issues, and duplicates
are rate-limited at five per week.

Build and ship:

    podman build --platform linux/arm64 -t aih-relay -f dist/proxy/Containerfile .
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

### Forwarding fairness

`POST /v1/q/{id}` shares forwarding budgets across HTTP/1, HTTP/2 and HTTP/3.
The observable client is its resolved IPv4 address or IPv6 /64 prefix, not a
paired device hidden inside OHTTP. IPv4-mapped IPv6 addresses use the IPv4
bucket. Behind a trusted loopback proxy, the same forwarded-address policy as
the blocklist applies; the proxy must replace untrusted forwarded headers.
Devices behind one NAT share their allowance. Multiple addresses or accounts
can represent the same actor, so this is not an authenticated device quota.

Defaults count request and response body bytes together:

| Scope | Body bytes/second | Requests/second |
|---|---:|---:|
| Source address/prefix | 8 MiB | 1000 |
| Herd, across all its routing aliases | 32 MiB | 2000 |
| Relay | 64 MiB | — |

Source and herd byte buckets allow a 64 KiB burst. The aggregate relay bucket
retains 256 KiB by default, so a brief scheduler delay does not discard most
of its refill credit: 256 KiB stores about 3.9 ms at the default 64 MiB/s rate,
while 64 KiB stores less than 1 ms. The average byte rates above are unchanged;
the larger relay burst explicitly allows more aggregate traffic over a short
window. Signed account bursts are still controlled by the account policy.

`--relay-burst-bytes` configures that aggregate burst between 16 KiB and 16 MiB.
The lower bound accommodates one forwarding quantum; `65536` restores the
previous aggregate burst for comparisons or rollback. Request buckets allow
64 per source and 128 per herd. Operators can set `--client-bytes-per-second`,
`--herd-bytes-per-second`, `--relay-bytes-per-second`,
`--client-requests-per-second` and `--herd-requests-per-second`. Startup requires
client byte rate ≤ half the herd rate and herd rate ≤ half the relay rate.
These are operator resource budgets, not measured network link capacity.

A source can hold at most 64 forwarding requests across herds, and at most
`min(16, max(1, max_inflight / 4))` on one herd. Each lease lasts from before
upload collection until its response body completes or is cancelled. The
normal 64-inflight herd limit and a 4096-request node limit still apply.
Custom herd limits below four cannot reserve space for several simultaneous
clients; a one-slot herd can be occupied by one long stream. HTTP/3 performs
this admission before collecting its upload, with a 120-second upload deadline.
Admission refusal is 429 with `Retry-After: 1`; established bodies are paced.
Unknown routing IDs share a bounded destination bucket instead of creating
attacker-selected entries. Missing peer information shares one source bucket.

Waiting byte grants rotate by source in chunks of at most 16 KiB, rather than
by socket or number of outstanding requests. A blocked destination does not
block that source's other eligible destinations. Cancelling or reconnecting
does not replenish credits. Registries are bounded, retain live entries, and
expire idle entries only after their buckets naturally refill. Full registries
refuse new entries instead of evicting active limits. Health, authentication
and other control routes have their own policies and do not consume forwarding
budgets.

WebSocket/h2 tunnels reserve connection receive credit for every admitted
stream and two presence/control requests. Per-stream credit defaults to 1 MiB;
`--tunnel-stream-window-bytes` accepts 16 KiB–2 MiB and is clamped if needed to
fit HTTP/2's connection-window limit. Adaptive windows remain disabled so one
unread response cannot grow past this reservation. Presence is the only sender
outside forwarding admission; adding another control sender requires reviewing
the two-stream reserve. Flow credit is not allocated eagerly, but slow peers can
fill it. At 4096 active responses, 1 MiB per stream permits about 4 GiB of
response-window buffering across tunnels, in addition to uploads, TLS/HTTP
buffers and other state. Size memory for active streams, not just idle tunnels.
Small stream windows also constrain single-stream throughput over high-RTT
links; the chosen default reached the measured WAN throughput plateau while
halving the original 2-MiB per-stream credit.

The byte budgets cover application forwarding bodies, not TLS handshakes,
HTTP headers or unsolicited ingress packets. Provider/edge network defenses
are still required for transport floods. These controls prevent one observable
forwarding source from occupying a whole default herd or consuming the node's
forwarding budget; they do not establish isolation between devices sharing a
source address, or guarantee a latency SLO under arbitrary distributed load.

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

The herd table and activity chart distinguish lifecycle types from byte classes:

- `real`: the default. Herds need not send a type marker, regardless of age.
- `scratch`: explicitly opted out with `x-aih-herd-type: scratch` during
  WebSocket admission, or `herd_type: "scratch"` in the QUIC hello.
All public herd tunnels require authentication. There is no legacy login
exemption or legacy herd category. The `legacy` byte class separately describes
historical unsealed forwarding; current relays refuse it. Old snapshot lifecycle labels load as real while keeping
their counters; they confer no admission privileges.

Current clients send a type marker only for scratch instances. Non-default
sockets and `AIHERD_PROXY_CONFIG` overrides detect isolated development/test
instances; `AIHERD_HERD_TYPE=scratch` explicitly opts out even in a fully
isolated environment. `AIHERD_HERD_TYPE=real` suppresses automatic scratch
detection locally and sends no marker. Invalid override values fail startup.

After successful admission the relay stores the scratch marker on the hashed
herd identity and persists it in the existing v5 stats snapshot. Scratch stays
marked across reconnects that omit the header, including older clients; a
`real` header cannot erase that opt-out. These labels affect stats only, not
authentication, routing, or billing. Old snapshots load without requiring any
new report from existing installations.

Historical unmarked short runs appear separately as `scratch_candidate: true`:
24 hours inactive, observed span and sampled uptime each at most 600 seconds,
and total counted traffic between 1 byte and 128 KiB. The `scratch_candidates`
summary and candidate column identify these guesses; they never change a
herd's type or remove it from the real/legacy counts. Hourly charts use current
classification, not a historical record of type changes.

`herds_retained` counts distinct retained tunnel-secret hashes, excluding
`(node)`. `herds_by_type` splits those identities by type. `herds_live` counts
connections currently installed on this relay. `herds_seen` remains a
historical upper bound: eviction/expiry followed by return can count an
identity again. Rows for admitted live tunnels stay pinned, preserving counters
and explicit scratch classification even above 256 connections. Inactive
history is bounded by 256 rows and the configured retention window; total row
memory is bounded by admitted live tunnels plus that history. On restart every
old tunnel is disconnected, so only 256 historical rows are restored, with
their retained type evidence. Reconnecting tunnels report and pin their type
again. These counters are not an all-time global installation count.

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

### Operator connection reports

From a checkout, with Python 3 and SSH access to the relay and auth host:

```sh
scripts/aih-herds online
scripts/aih-herds history --since '7 days ago' --limit 50
scripts/aih-herds history --since '2026-10-01' --json
scripts/aih-herds accounts
scripts/aih-herds accounts --json
```

`accounts` reads only the auth host and lists every retained account, oldest
first, without a date cutoff or a requirement for an active enrollment or herd.
It includes full account IDs, creation times, display names, all stored emails,
and linked OAuth providers. Multiple identities produce multiple table rows;
the heading counts distinct accounts. Migrated accounts with no recorded creation
time show `unknown`. `--json` returns one profile per account with its identities.
Use `--auth-host`, `--auth-key`, and `--auth-db` to select another auth database. Deleted account
records cannot be recovered; emails and providers reflect current stored data.

The reports show email, OAuth identity provider, herd hash, transport, connection
start/end, duration, and status. All displayed times are UTC. Multiple email
addresses on one account produce multiple rows for that connection; the heading
counts connections. Unverified emails are labeled. Missing account records,
missing emails, and unattributed connections are shown explicitly. Accounts are
joined by ID, never merged by display name or email.

Defaults are `ubuntu@oci01.aiherd.dev` with `~/.ssh/aih-relay`, relay origin
`https://oci01.aiherd.dev`, and auth host `ubuntu@oci01.aiherd.dev` with
`~/.ssh/aih-relay` and `/var/lib/aih-auth/auth.sqlite3`. The old Asus database
is an inactive pre-migration copy and must not be used for current reports.
Override these with `--relay`, `--relay-key`, `--relay-url`, `--auth-host`,
`--auth-key`, and `--auth-db` after the subcommand. Both hosts need
noninteractive sudo: the relay for its service configuration and journal, and
auth for its protected database. Use `--no-auth-sudo` when querying a database
owned by the SSH user. Auth queries open SQLite read-only. Stats credentials are derived on
the relay and never printed or sent to the caller. No deployment is needed to
use the command against older relay logs.

Online membership comes from live tunnel `transport` values in `/v1/stats`.
Current relay builds also expose `account`, `connected_at`, and `generation`
on live rows, and log the account and start time with each tunnel's open/close
events. The account is taken from the authenticated connection lease. Older
logs can be joined to an unambiguous nearby admission in the same service
invocation. Emails and OAuth sources use current auth identity records, rather
than a historical email snapshot. The historical credential does not identify
which linked provider was used for every individual sign-in.

History covers retained journal events (30 days by default; `--since` accepts
journalctl time expressions). Generations are scoped to the service invocation
so restarts cannot join unrelated periods. A close event without its start can
supply the start via its recorded timestamp or duration. Missing close events,
including crashes, remain `end unknown`; missing starts remain `unknown`.
Cumulative activity/uptime counters are never treated as connection periods.
Operator cleanup cutoffs in `/var/lib/aih-relay/history-exclusions.json`
(`{"v":1,"herds":{"<full herd hash>":<Unix cutoff seconds>}}`) suppress journal
events through the cutoff in these reports. Later authenticated connections of
the same herd remain visible. This filters operator history; it does not erase
individual records from the shared system journal.
The JSON report preserves full herd IDs, account IDs, numeric period endpoints,
and attribution evidence. It contains no auth tokens or tunnel secrets.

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

`proxy/src/h3.rs`. A `quinn` + `h3` listener on the same address over UDP,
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
