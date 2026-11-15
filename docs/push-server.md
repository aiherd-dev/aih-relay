# push.aiherd.dev — the box that holds the keys

The herd posts to it directly. The relay is not in the send path and never sees
a device token; its whole job is one route that hands out a ticket, because a
box on the open internet cannot otherwise tell a herd from a spam cannon.

This is push.md's third shape — "the relay vouches, the herd posts" — with the
issuance protocol it worried about turned out to be one HMAC.

## Why the relay is involved at all

Membership, and nothing else. push.md kills the earlier draft's
`push.aiherd.dev` on exactly one ground: a standalone box "has no tunnel table,
no membership, and no registry to check a signature against", so anyone could
burn the APNs and FCM quota and get the app reported. Every other objection to
a second box — the deploy, the address — is bookkeeping.

And there is no other place to get membership from. "A real herd" is not a
population anyone gated: it is `brew install` and a binary. The one fact that
distinguishes a caller worth serving is that it holds a **live tunnel on the
mesh right now**, which is a thing the relay knows for free (`state.tunnels`,
keyed by `x-aih-secret`) and nobody else can learn. A key the herd mints itself
proves nothing — a spammer mints keys too.

So the relay lends that fact and stays out of the way:

    GET /v1/push/voucher
      x-aih-secret: <tunnel bearer>
    → { "voucher": "<exp>.<nonce>.<mac>", "exp": <unix s> }

Ten minutes. The bearer must name a live tunnel or 502, the same answer
`/v1/attach` gives for the same reason, and one voucher per tunnel per window
is the throttle — a herd that asks again inside the window gets the one it
already has.

**The voucher names no herd.** It is `exp` and 16 random bytes under
HMAC-SHA256 with a secret every relay node and the push box share, so the push
box verifies it with no callback, no key distribution and no round trip to the
mesh. Symmetric is fine here: the only party holding the other copy is the box
the vouchers are *for*, and it can already send.

What that buys, which is the whole point of the shape: **the relay learns that
some herd asked for a ticket at time T** — not the token, not the badge, not
whether a push followed at all — and the push box learns a token without
learning whose. Neither holds both halves. Compare the alternative where the
relay proxies the send: identical code volume, and the relay ends up with the
device token in its logs' reach for no gain.

## The herd's call

Ordinary HTTPS, direct, the voucher cached until it expires:

    POST https://push.aiherd.dev/v1/push
      x-aih-push-voucher: <exp>.<nonce>.<mac>

      { "platform": "ios"|"android",
        "token":    "<device token>",
        "env":      "sandbox"|"production",     // ios; picks the APNs host
        "kind":     "question"|"done",
        "level":    "alert"|"quiet"|"silent",  // the device's own answer
        "tty":      "ttys003",                 // where a tap lands
        "herd":     "<canonical routing id>",
        "title":    "❓ ttys003",
        "body":     "Do you want to make this edit to notify.ts?",
        "badge":    3,
        "collapse": "<herd id>" }

    200 { "ok": true }
    200 { "ok": false, "status": 410, "reason": "Unregistered" }
    401                                        // voucher expired or forged

The herd owns the token table, so it reads that verdict itself and drops a row
on `410 Unregistered` / `404 UNREGISTERED` — no verdict to relay back, which is
code the forwarding shape had and this one does not. A `401` means refetch the
voucher once and retry once; anything else is dropped. **No queue and no
retry beyond that**: the next absent→present flip re-triggers within seconds,
and an hour-late "check the herd" is a lie anyway (`apns-expiration` = now +
3600 exists for the same reason). A queue here would be a durable store of
device tokens, which is precisely what this box is built not to have.

**Both halves of the bell push.** A question and a finish are the same two
absent→present flips the mac watches, and `kind` is which — `done` arrives
*quiet*, because a finish is news rather than something waiting on you: on
Android the app's `done` channel at IMPORTANCE_LOW (the channel is the only
thing that lets the OS tell them apart), on iOS `interruption-level: passive`
and no sound, plus `kind` beside `aps` so the app's foreground delegate reads
it back the way it already does for a local banner. The badge stays the number
of panes *waiting*, so a finish never inflates it.

**How loud is the device's answer, per kind, and `off` is one of the answers.**
That is what retired the old three-answer "notify me when" picker on all three
clients: a kind nobody wants is a kind set to off, and what is left is one
switch per screen — this Mac, this phone, and (on the mac, since the herd is
what pushes) *my phones*, which is `GET`/`POST /api/push/settings` and a
`push.json` beside the token table. `level` — `alert`, `quiet`, `silent` or
`off` — travels with the address for the same reason `done` does, and the
box maps it: APNs gets `time-sensitive`/`active`/`passive` and a sound only for
`alert`; FCM picks the channel, `questions` (IMPORTANCE_HIGH) for `alert` and
`done` (IMPORTANCE_LOW) otherwise. Android keeps the last word either way,
because importance lives on the channel and cannot be changed once one exists —
so the app's Settings offers the three answers *and* a row that opens Android's
own screen for that channel. Empty falls back to the kind's default, which is
what an older app leaves: a question alerts, a finish is quiet.

**A tap lands on the pane.** `tty` and `herd` ride the payload as the two keys
both apps already read off a local banner — `userInfo` on iOS, the launch
intent's extras on Android, where a notification message's `data` is delivered
when the tray's banner is tapped. `herd` is the canonical routing id, which is
what a phone keys a saved herd on (`/api/herd`'s `id`), so the banner opens the
right herd's pane and not merely the app.

**A push is the phone's only notification.** The apps used to post their own
banner off the stream as well, which is two notifications for one question —
and the field saw exactly that. The stream-driven banners are gone from both
phones, so the push carries what they used to say: `❓ work-laptop · ttys003`
over the question, with the herd's own name (a phone watches several) and its
`user · OS · model` line as an iOS subtitle. Nothing gates the push on presence
any more, because a push withheld is now a notification nobody gets; whether it
is *shown* while the app is open is the phone's own `notifyInApp`.

The mac still posts its own, from the same stream, and needs no name in the
title because it watches one herd.

**The tag is derivable, because the app has to cancel a banner it did not
draw.** `collapse` is sixteen characters of the canonical routing id and the
pane's short name (`collapse_id`), which both apps compute from the herd they
already key on — APNs uses it as the notification's identifier, Android as the
tag, so reading a pane pulls the banner the *system* drew.

**A finish is per-device opt-in**, and it has to be: a tray banner is past
refusing by the time app code could look at it. So `POST /api/push/register`
carries the phone's own "…and when a pane finishes" answer, which the row keeps
beside the address, and the herd skips a device that said no. Absent on an
older app, where true is right — that is what both phones default to.

**The floor is per pane and per kind**, not per device: a question on one pane
must not silence a finish on another, and the mac has no floor at all. What it
still stops is the same pane flapping 0→1→0→1.

**The body carries the detail when there is one.** The first line is the mac's:
the extracted question, else the pane's topic, else the kind's fallback. Under a
blank line goes the summarizer's 2–4 sentence description — a lock screen is
where those sentences are worth most, because it is the one place the herd
cannot be asked a follow-up. `body_for` composes it, drops a detail that only
repeats the line above, and truncates at the 1000 the box allows rather than
earning a 400. Android needs `BigTextStyle` to show any of it past the first
line, which is why the app sets it.

**Newlines are allowed** in the title and the body — only a newline, so nothing
can put a terminal escape on a lock screen — because a body with a paragraph in
it needs the break. Everything else about the floor is unchanged: 100 characters
of title, 1000 of body, 100 of single-line subtitle.

**The banner is the mac's banner**, word for word — `❓ ttys003` over the
extracted question — from `banner()` in `src/push.rs` and the same fallback
chain the mac's `ask()` uses: the question the verifier pulled off the screen,
else the pane's topic, else "waiting for input". **This is the deliberate end of
push.md's "no question text" floor**: a phone beside a Mac was being told
strictly less than the Mac, and the answer to that was to send the sentence
rather than to keep the phone vague. What carries it is the push box and the
provider; the relay still sees none of it, since the herd posts the push
itself. One phone and
one Mac watching the same herd should not be told two different things, and the
pane is the whole title on both because a Mac watches one herd. (The phones'
*local* banners add the herd's name, since they can watch several.) The collapse
id follows it — `<herd hash>-<short tty>`, so two panes waiting are two
banners, the same way the mac keys its notification on the tty.

**The title is the herd's**, and the floor on it is length and control
characters — 64 chars, nothing that could forge a second line or blow APNs' 4 KB
payload — not what it may say. Empty falls back to "Check the herd", which is
what a herd too old to send one gets. That is a deliberate loosening of the
earlier fixed title: a voucher names no herd, so a caller with a token it
learned can put its own words on that lock screen, and the answer to that is
the voucher's own scarcity rather than a hardcoded string. Badge and collapse
id are a small integer and an opaque string. Phase 2's per-herd naming
(push.md, "Ceilings") can now be the title itself, or stay in a Notification
Service Extension keyed on `collapse` if the name should not cross the wire.

**It has to beep.** On Android that is not the message's business but the
*channel's*: the app creates `questions.v2` at `IMPORTANCE_HIGH` (`Notify.kt`),
and a message naming no `channel_id` lands in the FCM SDK's fallback channel and
arrives silent — which is exactly how the first real notification reached the
phone without a sound. So the box sends `channel_id: "questions.v2"` and
`default_sound: true`; APNs has always carried `"sound":"default"`.

The `.v2` is a channel's one immovable fact: sound and vibration are fixed when
it is created and no later call changes them, and `NotificationChannel`'s
constructor starts with a sound but with **vibration off**
(`mVibrationEnabled`). So `questions` could never buzz, whatever its importance
said, and turning it on meant a new id. The old `questions` is left standing on
purpose: a push box still sending it would otherwise name a channel that no
longer exists, which is the silent fallback again — delete it once every relay
is on `.v2`. The skew runs the other way too, and harmlessly: an app too old to
have `questions.v2` gets FCM's own channel rather than no banner at all.

## The server

One route, one credential file per provider, no disk state.

**It is the relay binary with a different role**, `aih-relay --push-only`, not a
new crate: it wants the same rustls-acme listener, the same systemd unit and
the same deploy in `dist/proxy/`, and keeping the voucher's two halves in one
module (`proxy/src/push.rs`) is what keeps them agreeing. `--push-only` builds a
Router with `POST /v1/push` and nothing else — no tunnels, no mesh, no stats, no
gossip. **It runs on its own host.** On the relay's host the key-custody
argument evaporates and this document is pointless.

Which is why one box doing both is **opt-in**: `--push-also` merges that same
route into a relay's own, which is the right answer for a single-box
deployment and the wrong one for a mesh. It is merged *inside*
`guard_and_count`, so a push is not a way around the blocklist or the address
log — `the_push_route_is_opt_in_and_still_guarded` pins both halves of that.
Either provider alone is enough to start, since an Android-only deployment
needs no `.p8`: a platform with no credentials answers 502, and only having
neither is a refusal to boot.

Config, all of it:

    --push-only | --push-also
    --push-voucher-key                 # shared with the mesh, env AIH_PUSH_VOUCHER_KEY
    --apns-key /etc/aih/apns.p8        # mode 0600, the whole point of the box
    --apns-key-id  <10 chars>          # `kid`
    --apns-team-id <10 chars>          # `iss`
    --apns-topic dev.aiherd.AIHerd     # bundle id, verbatim
    --fcm-service-account /etc/aih/fcm.json   # carries project_id

**Two caches, both in memory, both rebuildable**, which is the whole of its
state:

- The APNs provider JWT, minted at **45 minutes**. Both ends of Apple's range
  are enforced — `403 ExpiredProviderToken` past an hour,
  `429 TooManyProviderTokenUpdates` under twenty minutes — and 45 is quiet at
  both.
- The FCM OAuth access token, cached for `expires_in - 60`.

Plus one h2 connection per APNs environment, redialled on any error. Not a
pool: Apple "allows only one stream until you post a request with a valid
authentication token", and redial-on-error is also how a GOAWAY is handled.

**Sending.** APNs is `POST /3/device/<token>` with `apns-push-type: alert`,
`apns-priority: 10`, `apns-expiration: now+3600`, `apns-topic: <bundle id>`,
`apns-collapse-id: <collapse>`, body
`{"aps":{"alert":{"title":"Check the herd"},"sound":"default","badge":N}}`.
FCM is one POST to `projects/<project>/messages:send` with **`fid`, not
`token`** — the field push.md proved by hand, and the one its own "FCM, in
Google's words" body example predates — `notification.title` the same string,
`android.priority: "high"`, `android.ttl: "3600s"`, and the tray-side
`android.notification.tag` = collapse (`collapse_key` is ignored for
notification messages, push.md's one outright error).

**A 400 says which field and why.** An anonymous caller's own request is not a
secret, and an empty 400 is what turned a `"title":"hoho!\nbobo"` — JSON's
`\n` is a control character — into a script that printed nothing at all.

**Validation, because this is the trust boundary.** A voucher is bearer-shaped
and the caller is anonymous by construction, so nothing arrives trusted:
`platform` and `env` are enums, `token` is 64 hex for iOS and 22–200 of
`[A-Za-z0-9_:-]` for Android, `badge` is `0..=999`, `collapse` is ≤32 chars of
the same alphabet (32, not APNs' 64: Web Push's `Topic` limit is the smaller
one and a herd id is a hash prefix anyway), and the body is capped at 1 KB.

**Rate limiting is per nonce**, which is the only handle there is and enough:
a counter keyed on the voucher's 16 bytes, ≤30 sends before it must be
refetched, expiring with the voucher itself — so a stolen voucher is worth at
most thirty banners and ten minutes, and the tunnel it came from is the thing
the relay throttles. A global cap of ~20/s sits underneath as the backstop.

**Dependencies, none new to the lock.** `ring` (already in the graph under
rustls-acme) signs both provider JWTs — `ECDSA_P256_SHA256_FIXED_SIGNING` emits
exactly the `r||s` ES256 wants, `RSA_PKCS1_SHA256` covers Google's assertion,
and both keys are PKCS#8 once the PEM armour comes off with the `base64` the
crate already has. `hmac` (in the lock under `hkdf`) does the voucher, `sha2`
is already direct. `tokio-rustls` (rustls-acme again) makes the ALPN-`h2` dial
to Apple, which `hyper`'s http2 client feature — already on for the tunnel
inversion — then speaks. FCM and the OAuth exchange are ordinary HTTP/1.1 over
the `ureq` that is already there.

## What each party learns

- **The relay:** a herd asked for a voucher at time T. Not the token, not the
  badge, not whether anything was sent. Strictly less than it already knows
  about that herd from holding its tunnel.
- **The push box:** a device token, a badge, a timing, a nonce that ties one
  herd's sends together for ten minutes — and **the herd's IP**, which is the
  residual push.md names: correlation with the relay's own address log is not
  impossible, merely work, and it takes both operators to do it. Today that is
  one person, which is the honest caveat on the whole shape.
- **Nobody:** the question text, the pane, the hostname. The payload does not
  carry them.

## The check

Five, and none of them needs a provider (`cargo test -p aih-relay push`,
`cargo test --lib push`):

- `voucher_round_trips` — mint on the relay half, verify on the push half, and
  an expired one, a flipped byte and the wrong key are each refused.
- `one_voucher_per_tunnel_per_window` — asking twice inside the window is the
  same ticket; one near its end is replaced rather than handed out.
- `a_voucher_needs_a_live_tunnel` — through the real router: 401 with no
  secret, 502 for a secret nothing is tunnelled on.
- `only_a_real_address_gets_through` — the boundary: token shape per platform,
  the env enum, the badge and collapse limits.
- `apns_jwt_is_what_apple_asks` — mint from a generated P-256 key, verify the
  ES256 signature with ring's own verifier, and assert the header carries
  `kid` and the claims carry `iss`/`iat` and nothing else.
- `only_a_dead_address_costs_the_row` (herd side) — `410`/`404` drop the token,
  a `429` or a `503` leave it alone.
- `a_phone_in_your_hand_is_not_pushed_to` (herd side) — the presence and floor
  filter, in the unit both fields are actually in: **milliseconds**. Comparing
  `last_seen` against a seconds clock made every device look permanently
  foreground and nothing ever pushed, which is exactly what the first e2e run
  found.

And the wiring, on real sockets: `bash tests/push_e2e.sh` stands up a relay
holding the voucher key, a herd tunnelled to it with its own pane, and an
endpoint that verifies the voucher the way the box does. It pairs a device,
registers an address down the sealed path, asserts **no voucher is fetched
while nothing is due**, then drives `aih mock question` and checks the one push
that arrives: its fields, that it carries no title, and that it cost exactly
one voucher. Then it starts the real `--push-only` binary on generated
credentials and checks the four answers that need no provider — a relay-minted
voucher accepted (and dying at the provider, 502), a forged one 401, a
malformed address 400, no voucher 401.

Two things that rig cannot do. The provider leg needs the APNs auth key push.md
is still waiting on. And the floor and the dead-address drop both need a
*second* question flip on the same pane, which the classifier will not give
inside a minute of the first being cleared — so those two live in the unit
tests above.

## Built

Everything above except the provider round trips, which need an APNs auth key
that does not exist yet (push.md, "Prove it before building anything").

- `proxy/src/push.rs` — both halves. `voucher()` is the relay route,
  `serve_push_only()` is the box; `Apns` and `Fcm` hold the caches and the
  senders.
- `src/push.rs` — the herd's `Notifier`, spawned in `web.rs` off
  `question_status_tx`. The voucher is fetched inside `send`, so a herd with no
  paired phone — or one whose phones are all in the foreground — never asks the
  relay for anything at all.
- `Ctl::push_targets` carries `last_seen`, which is the presence check.
- `tunnel::relay_now()` is the relay's https base and this herd's bearer, and
  `None` whenever nothing is connected.

Not done: the iOS Notification Service Extension for phase 2's per-herd naming,
and `dist/proxy`'s unit for the second host.

---

skipped: a send queue, per-herd accounting on the push box, an asymmetric
voucher. The first two never — the providers already store and forward, and
naming the herd here is the one thing the shape exists to avoid. The third the
day a mesh node is less trusted than the push box.
