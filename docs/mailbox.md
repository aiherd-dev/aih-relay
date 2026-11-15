# The mailbox — why the herd is offline

A herd that has gone away can say so. Before it goes — the app quit, the Mac
asleep, the server stopped — it leaves one short message at the relay, sealed
once per paired device. A client that cannot dial reads it and shows *why*,
instead of the spinner it shows today.

The relay is not trusted (`docs/relay-protocol.md`), so the message is
encrypted, and the only thing the relay learns is that a herd left one and
roughly how many devices it has.

    ┌───────┐  PUT /v1/box/{id}   ┌───────┐   GET /v1/box/{id}   ┌────────┐
    │ herd  │ ───────────────────▶│ relay │◀──────────────────── │ client │
    └───────┘   sealed per device └───────┘   after /v1/q fails  └────────┘

## The blob

Signed exactly like the rendezvous record (§11.2), so the relay's check is the
one it already runs and only the herd can write the box:

    entry  = nonce(12) || AES-256-GCM(k_dev, nonce, "", plaintext)
    body   = seq(8 BE) || expiry(8 BE) || count(2 BE) || entry*
    blob   = pk_sig(32) || Ed25519(sk_sig, "aiherd/box/v1" || body)(64) || body

    k_dev  = HKDF-SHA256(secret_dev, info="aiherd/box", 32)

`seq` is the clock, as in the record, so every publish supersedes. `expiry` is
**7 days**, not the record's 25 h: the whole point is a herd that has been away
since Friday. Cap the blob at 2048 bytes (the record route caps at 1024 for a
120 B blob); ~8 devices at ~90 B fits with room, and past the cap the oldest
rows are dropped.

Entries are **not** tagged with `secret_id`. A stable public per-device tag is
linkable across publishes, and a client has exactly one key to try: whichever
entry opens is its own, which is §11.4's identity rule reused rather than a new
one. Trial decryption over ≤8 entries costs nothing.

Only `rotated`/`live` rows get an entry — a `qr` or pending credential has
nothing to be told. A device inside its 10-minute rekey grace holds the old
secret and cannot open an entry sealed under the new one; it falls back to the
generic offline text, and that is fine.

## The plaintext

    ts(8 BE unix) || utf8 reason

No JSON. Four clients would need four parsers for two fields, and the client
wants to render the time its own way — the date and the hour, and on a phone
the humanised age beside it ("14:32 today · 2 hours ago") — rather than a
string the herd formatted. The reason is arbitrary text — v1 only ever writes
an automatic one ("asleep, lid closed"; "server stopped"), but a user-authored
"back Monday" costs nothing to add later.

## The relay route

| Route | Who calls it | What it proves |
|---|---|---|
| `PUT`/`GET /v1/box/{id}` | a herd / any client | the blob is self-verifying, so nothing |

Same handler shape as `/v1/reg/{id}`: verify, compare `seq`, store in memory,
gossip as `box/<id>`, serve the freshest verified copy local-then-gossip.
It joins `/v1/reg`, `/v1/q` and `/v1/proxies` in the CORS allowlist for exactly
`https://web.aiherd.dev`, or the browser client cannot read it.

**No relay api bump.** A new route breaks no contract; a relay that predates it
answers 404 and the herd's publish loop already treats a 404 streak as config
rather than weather. Deploy the relay first, ship clients whenever.

Two things it does not survive. A relay restart forgets the box, and the herd
is asleep and cannot republish it — so the sleep-time publish goes to **every
node in `/v1/proxies`**, not just the tunnel's own. A full-cluster redeploy
still loses every mailbox; that is accepted, and relay disk persistence (the
blocklist and the stats snapshot already have it) is the upgrade if it bites.

## When it is written, and when it is cleared

One entry point on the herd, `POST /api/away` with the sentence as its body,
which **publishes and only answers once the box is on the relay** (bounded,
~2 s; `204` when it landed, `202` when there was nothing paired or no relay to
leave it on, which is not the caller's problem and not worth failing a quit
over). No stashed reason,
no background task racing a signal: whoever is about to disappear calls it and
waits. Three callers:

- **the mac app quitting.** `applicationWillTerminate` already calls
  `ServerSupervisor.stop()`, and the comment there is the whole reason this
  case exists: it kills *a server we spawned*, which takes its serve with it.
  So closing the app is a herd going offline, and it can say so by name —
  "AIHerd was quit on <mac>". POST first, `stop()` after. A server the app
  merely attached to keeps serving, `stop()` no-ops, and nothing is published,
  which is already the right answer.
- **the mac app on `NSWorkspace.willSleepNotification`** — the server stays
  alive here, so the publish is all that happens.
- **`aih serve` on SIGTERM/Ctrl-C**, calling the same path inline before it
  exits. This covers a headless herd with no app, and it is also the backstop
  for the two above: `stop()` is a SIGTERM and the server outlives the app that
  sent it, so a quit that somehow skipped the POST still leaves the generic
  "the herd was stopped".

### The budget, and how to stay inside it

`/api/away` is an ordinary API route, so a paired device can reach it down the
tunnel and plant a message the herd's other devices will read. Every paired
device is one of the user's own — that is what pairing means — so this is left
open rather than guarded; it is worth knowing rather than fixing.

Blocking either app handler on a bounded local request is the cost, and sleep
is the one with a deadline. Three things make it fit:

- **The window is a sleep ack, not a race.** `willSleep` is AppKit's face on
  `kIOMessageSystemWillSleep`, and the kernel waits for the acknowledgement it
  implies — tens of seconds, not milliseconds, and an app that overruns is
  named in `pmset -g log` rather than silently skipped. A lid close is a
  user-initiated sleep, so it skips the *veto* phase (`CanSystemSleep`) but
  still gets that window, which matters because the lid is the case this is
  for. Returning from the observer is the ack, so **do the work on the main
  thread and return when it is done** — dispatching it async and returning
  immediately is what would actually lose the race.
- **The network is still up.** Interfaces are torn down after the ack, not
  before, and the PUT is an ordinary HTTPS request to the relay — it needs
  neither the tunnel nor anything the sleep is about to take away. DNS is
  warm and the connection to the tunnel's own relay is already established;
  budget 300–600 ms, not seconds.
- **Publish concurrently, best first, one deadline.** Every node from
  `/v1/proxies` gets a PUT, but *in parallel* with the tunnel's own relay
  first and a single ~2 s deadline over the lot — N sequential legs is the
  one shape that could genuinely run out of time. Partial success is success:
  one node holding the box is enough for a client that dials there, and the
  point of the fan-out is only to survive that node restarting.

None of this is worth arguing about, because it is measurable: the sleep leg of
the e2e stamps a time either side of the POST, and `pmset -g log` says what the
system thought of the delay. If it ever does not fit, the fallback is already
built — the record's `seq` dates the absence, and the box was only ever the
sentence that explains it.

Of the three, **quit fires whatever else is true; sleep depends on the
assertion**. While the herd is served to the outside world the server holds
`awake.rs`'s `caffeinate -i -s`, so on AC the lid does not sleep and
`willSleep` never fires. Turn that off — the user clicks "stop preventing
sleep" (`set_suppressed`), or it is on battery, where the lid wins regardless —
and the Mac really does sleep, `willSleep` really does fire, and the message
says so by name. The sleep caller is not weakened by caffeinate being on; it is
made *rare* by it, and exact when it is off.

Clearing matters as much as writing: a box with **no entries at all** — signed,
so it supersedes — is published at gateway start and on tunnel reconnect, off
the back of the same `publish_record_loop` pass that keeps the record fresh.
Without it, an outage next month shows "asleep since last Tuesday".

Why the herd and not the relay, which is right there watching the tunnel come
up: a relay can only drop *its own* copy, and `box/<id>` is gossiped through
the node document of whoever stored it, so the node that sees the attach is
often not the node holding the box. Only the herd can supersede a signed blob
everywhere at once. The client covers the rest of the gap by ignoring a box
whenever its dial succeeded (below), so a stale one is never *shown* even in
the moment before the clear lands.

## When it cannot say

The observer lives in the app, so the answer differs by who is running:

| going away | box left? | what the client shows |
|---|---|---|
| app quit (spawned server) | yes | "AIHerd was quit, 20 minutes ago" |
| sleep, app running, caffeinate off | yes | "asleep since 14:32" |
| sleep, app running, caffeinate on | n/a — it does not sleep | still online |
| sleep, headless `aih serve`, no app | **no** | offline, last seen ~10 min ago |
| `aih serve` SIGTERM/Ctrl-C | yes | "the herd was stopped" |
| power loss, panic, `kill -9` | **no** | offline, last seen ~10 min ago |

The two gaps have the same shape — nobody was left to speak — and the same
floor, which costs nothing because the client is already on that path: the
record at `/v1/reg/{id}` carries `seq`, and `publish_record_loop` republishes
every 10 minutes, so a client that fetched a record and then failed to dial can
always date the absence to within ten minutes even with no box at all. It just
cannot say why. Past the record's 25 h expiry the relay drops it and even that
is gone, which is the other half of why the box gets 7 days.

A headless sleeping herd is the *only* case the IOKit upgrade buys, and it buys
the reason, not the fact. Power loss buys nothing, ever, and no design fixes
that from this side.

## The client side

**In parallel with the dial, not after it.** The box fetch is one GET to the
same relay the sealed request is going to, fired alongside it — so it costs no
latency at all on the path that matters, and the answer is already in hand the
moment a dial fails.

On *any* failure, and 404 most of all. The relay drops a herd's `ohttp_ids`
entry when its tunnel goes, so **404 is the everyday answer for a herd that is
away** — 502 is only the narrow window where the id is still claimed and the
tunnel entry has just gone. A real Android log settled which is which: two
minutes of `/v1/q` answering 404 while the record verified fine, because a
Mac's tunnel was down. Then:

- dial **succeeded**: throw the box away unread. A herd that is answering is
  not away, whatever it left behind, and this is what makes the moment between
  waking and clearing invisible.
- dial **failed** and the box opened: show the reason with the date and the
  hour it was left — the phones add the humanised age beside it, which is the
  whole reason the wire carries a timestamp rather than a formatted string.
- dial **failed** and there is no box, or it opens to nothing: fall
  back to the `seq` of the record it already fetched — "offline, last seen 10
  minutes ago". Every client needs this branch anyway (§*When it cannot say*),
  so build it first and the box becomes the sentence that replaces it.

`aih_ohttp::open_box(&keys, id, blob, now) -> Option<(at, reason)>` is one
function in `ohttpcore`, reached by the mac and phones as
`OhttpSession.openMailbox` through `ohttpffi`'s uniffi export and by the web
through an `ohttpwasm` export. `None` covers every ordinary miss — a herd that
left nothing, a box sealed for other devices, a cleared one — so only a forged
or expired blob is an error. The web needs no TypeScript twin: unlike
`links.ts`, this only exists on the relay path, where `ohttp.ts` has already
initialised the wasm for the transport itself.

## Status

Built and green: `ohttpcore`'s seal/open with its unit tests, the relay route
with its own, the herd's `/api/away` and its clear-on-reconnect, the SIGTERM
caller, the mac app's quit and sleep observers, and the box read in all four
clients — the web's banner, the phones' offline banner with the humanised age,
the mac's `connectionError`. `tests/mailbox_e2e.sh` walks the whole thing on
real sockets and passes against both a native relay and the aarch64 binary
`dist/proxy/build-arm64.sh` produces, run under podman.

Not built: a user-authored message ("back Monday"). The route already takes
arbitrary text, so it is a UI, not a protocol change. And IOKit power
notifications inside the server, which would only buy the *reason* for a
headless sleeping herd.

## Phases

1. `ohttpcore`: seal/open + the signed blob. Unit test: round trip, wrong
   secret fails, tampered ciphertext fails, expired blob refused.
2. Relay: the route, gossip, CORS, tests beside `reg_put`/`reg_get`'s.
3. Herd: `POST /api/away` (publish to all nodes, answer when done), clear on
   start and on reconnect, the `aih serve` signal handler, and the mac app's
   two callers — `applicationWillTerminate` before `stop()`, and the sleep
   observer.
4. Clients, in order of who wants it most: iOS/Android (the phone asking "why
   is it down?" is the whole case), then the mac, then the web.
5. `tests/mailbox_e2e.sh`, in the shape of `ohttp_mesh_e2e.sh`: relay, herd,
   paired client, leave a message, kill the tunnel, fetch as the client,
   assert the text — and assert a second client's key does *not* open the
   first's entry. The quit path gets a real one too: `mac_relay_e2e.sh`'s
   headless app, quit rather than killed, then the box read back — and the same
   run stamps a time either side of the `/api/away` call, which is the only
   honest answer to "does it fit before sleep".

Staleness, per CLAUDE.md: step 1 touches `ohttpcore/`, so `./build.sh apple`,
`./build.sh android` and `./build.sh web` are all required before any client
sees it, plus `cargo build -p aih-ohttp-ffi --release` for the JVM tests.

Docs to update when it lands: a §11.x in `docs/remote-protocol.md` (this file
is the design; that one is the protocol of record) and the route table plus a
verification note in `docs/relay-protocol.md`.
