# notice.json — advice and update news

A design for the one thing the clients cannot do
today: say something. There is no channel from us to an installed app, so a
release nobody notices is a release nobody has, and "0.4.28 corrupts X, stop
using it" has nowhere to appear at all. Homebrew tells `brew upgrade`, and
nothing tells the person looking at the app.

So: one signed static document, fetched occasionally, that carries a version
and a line of text. Not an updater — no download, no install, no restart. Text
and a URL the user opens themselves. There is nothing to compromise into
running code, which is the only reason this is cheap.

## The document

Shape and rules are `seed.json`'s (`docs/remote-protocol.md` §12), because
copying an artifact that already works costs one context string:

    { "seq": 3,
      "notice": "<the JSON object, as a string, signed byte-for-byte>",
      "sig": "<Ed25519 over "aiherd/notice/v1" || u64(seq) || notice bytes>" }

    notice = { "latest": "0.4.29",
               "url": "https://aiherd.dev",
               "text": "0.4.29 fixes the pairing link a relay restart used to void.",
               "ios": 840, "android": 840 }

Verified first, parsed second, for §12.1's reason. `seq` monotonic, a client
never accepts a lower one — a stale mirror can lag, it cannot roll anyone back.
A frozen mirror can *hide* a notice, which is why this channel is advice and
never the only place a security fix is announced.

`latest` is **the cask's version** — the mac install, the one thing this repo
releases on a schedule. The phones ship through TestFlight/the stores on their
own cadence and the web bundle has no version to upgrade *to* (it is whatever
Pages last served), so one `latest` means one platform. A per-platform map is
the upgrade if the phones ever need it.

`ios` and `android` are the newest build numbers uploaded to TestFlight and to
Play. The herd passes them through untouched — this is the one comparison it
cannot make, since only the phone knows which build it is. They are absent
until a release fills them in, which reads as "nothing to say".

No `min` field. Nothing would enforce it, and a dead field invites someone to
believe it works; forced-upgrade UX is the trigger to add it.

### The numbers nobody has to remember

Both apps take their build from `git rev-list --count HEAD` at build time, and
nothing recorded what was last shipped — so the fields are filled where the
numbers are actually known: the release scripts sign a new notice after the
release succeeds (`ios` and `android` after both mobile uploads;
`latest` after the mac/cask release), bump `seq`, and publish the source and
website copies together. A field someone has to remember to fill is a field
that is wrong.

It needs the offline key on the machine and a built `seedsign`; without either
it says so and names the build, rather than failing a release that already
succeeded.

### What a phone does with it

One pure function per platform (`ios/Sources/BuildState.swift`,
`android/…/BuildState.kt`), same three cases, same tests on both sides:

| | |
|---|---|
| ours `<` latest | **asks**: a banner with no dismiss, "Build N is out — update this app", tapping it opens TestFlight / Play |
| ours `>` latest | **states**: `test build N`, small, top-left, nothing to dismiss |
| equal, or no number | silent — unless the notice carries a line of its own, which lands in the same banner |

Asynchronous by construction: the numbers ride `/api/herd`, which both apps
already fetch in a detached task once the stream is live, so no launch and no
render ever waits on this. A phone that reaches no herd is told nothing, which
is the same trade the whole channel makes.

iOS has one extra rule: `project.yml` ships `CURRENT_PROJECT_VERSION "1"` and
only `publish.sh` sets a real one, so build `1` is a locally built app — it
counts as a test build and is never told it is behind. Android needs no such
rule, its `versionCode` is the commit count in every build, but it did need
`buildFeatures { buildConfig = true }`: AGP 8 stops generating the class that
carries `VERSION_CODE`.

## Where it lives

The browser is the constraint: the SPA can only read a cross-origin file that
answers `access-control-allow-origin: *`. That leaves the same two hosts
`seed.json` already uses, and the recommendation is the lazy one — **the same
repo, `aiherd-dev/web` (`dist/web/` here), served as both
`https://web.aiherd.dev/notice.json` and
`https://raw.githubusercontent.com/aiherd-dev/web/main/notice.json`.** One
commit publishes both; the raw host is the channel that survives losing
`aiherd.dev` DNS, and clients walk them in that order.

The file itself is authored here, in `frontend/public/` beside `seed.json` —
that is the tracked source of truth, and Vite copies `public/` into `dist/`
unchanged, so the existing publish recipe (`docs/web-aiherd-dev.md`) carries it
to the web checkout. `dist/web/` in this tree is an untracked clone of that
repo, not a place to edit.

That is free only when a release republishes the bundle anyway. A cask-only
release — the common case for "0.4.29 fixes X" — needs its own commit to the
web repo carrying nothing but the new notice. Small, but it is a step, and it
is the one thing publishing a notice costs.

| Considered | Why not |
|---|---|
| Inside `seed.json` | The tempting one, and wrong. It welds a chatty per-release field onto the artifact that decides which relays exist, shares its `seq`, and puts a text blurb behind the signature that must be minted least often. The builtin compiled-in channel — §12.1 rung 1, the floor — is also meaningless for news: a binary's builtin notice is always about itself. |
| `aiherd-dev.github.io` / `homebrew-aiherd/docs` | Same class of host, but the homepage's own drift rule (CLAUDE.md: the two repos serve the same page and must not drift) already costs a copy step per change. No reason to add a third copy of anything. |
| GitHub Releases API (`/releases/latest`) | Free, no key, no artifact — and genuinely enough for the *version* half. Rejected because it is unsigned, so an unauthenticated number would be driving UI, and because it cannot carry a sentence. Worth naming: if the text half is ever dropped, this file should be too. |
| A relay | No. §11.8 is that a relay serves no content a client trusts, and this would give it uptime responsibility for a feature that must not need any. |
| A herd | Unreachable before pairing, which is exactly when a stale client most needs telling. |

## Who signs it

The **existing offline seed key** — `~/.aiherd/seed_ed25519`, public half
`SEED_PUBKEY` in `ohttpcore/src/seed.rs`, already compiled into all three
clients next to the code that checks it. No second key to mint, ship, and not
lose. Signed under a *different* context string, `aiherd/notice/v1`, so a
notice signature can never be presented as a seed list or the reverse.

That domain separation is not free the way `message()` is written: it hard-codes
`SEED_SIG_CONTEXT`. It needs a `NOTICE_SIG_CONTEXT`, a `verify_notice`/
`sign_notice` pair beside the seed ones, a `seedsign sign-notice` /
`verify-notice`, and the wasm + uniffi exports. Call it thirty lines.

The cadence objection is thinner than it looks. The key already sits
permanently on the operator's disk, so signing once per release instead of
almost never changes how often it is *used*, not where it *lives* — the
exposure is that machine either way, and a leak rewrites the relay list
whether or not notices exist. **The trigger to split it is automation** — the day CI wants to publish a notice, the key would have to live
on a machine, and that is when a second constant beside `SEED_PUBKEY` is worth
its key-rotation release. Not before, and not for tidiness.

## Who fetches it, and when

**The herd, not the clients.** It is the only party that knows both its own
version and the newest one — `latest` is the cask's version, and a phone
comparing that against its own TestFlight build learns nothing — so the fetch,
the signature check and the comparison happen once, in `src/notice.rs`, and
every client renders a conclusion it cannot get wrong.

⚠️ With one exception per app, and it is the *fetch* that is centralised, not
every comparison: `outdated` is the herd's verdict on the **herd's** binary, so
an app talking to a herd of another version learns nothing about itself. The
phones always were another version — hence `ios`/`android` and `buildState`.
The mac was assumed to be the same one, which is true only when it spawned the
herd it is talking to; against a remote herd, or a locally rebuilt `aih serve`
the app attached to, an app three releases behind was told **nothing at all**.
So `AppModel.appBehind` compares `latest` against the bundle's own
`CFBundleShortVersionString` — a twin of `newer` here, held to its cases by
`NoticeVersionTests`, and never firing on bundle.sh's `0.0.0` default the way
the phones never fire on a build of 1. That verdict, not the herd's, is what
raises the loud filled banner, because `brew update && brew upgrade --cask aiherd-dev/aiherd/aiherd` is a thing
you do to *this* machine. That also costs no
`ohttpffi`/wasm export, which is what would have staled the xcframework and
`jniLibs`.

Nothing about it is on a request path, and nothing about it is on the launch
path. `notice::start()` is called past `"listening"` and spawns a **thread**,
not a task: `ureq` is blocking, and a mirror that accepts a connection and then
says nothing must not occupy a runtime worker. It reads its cache first (so an
offline herd goes on saying whatever it was last told), then fetches, then
sleeps 3h. Readers take whatever is latched in a `watch`, which is `None`
until the first fetch lands — correct for advice.

⚠️ **The walk is not `refreshSeeds`'s walk.** Both seed-list walkers
(`frontend/src/relays.ts`, `AiherdKit/…/RelayDirectory.swift`) stop the whole
walk on a verified document that is not newer — `if (doc.seq <= c.seq) return`
— so they never reach the raw host. For a relay list that is fine: the cached
list still works. For a notice it is the failure that matters, because a
`web.aiherd.dev` that is merely *frozen* (a lagging edge, or someone holding the
DNS and replaying an old **validly signed** copy with a 200) would then suppress
every future notice while the raw host has the newer one. So `best()` fetches
**both** channels every round, verifies each, and keeps the higher `seq`. Two
requests a round, sixteen a day.

The cache (`~/Library/Application Support/aiherd/notice.json`) holds the signed
document, not the parsed one, and is **re-verified on the way in** — it is a
file on disk like any other, and a document that verified once yesterday proves
nothing today. Its `seq` is the floor a mirror cannot push below, which is what
makes the monotonicity claim survive a restart.

Where it comes out:

| | |
|---|---|
| `/api/herd` | `notice`, next to `api` — both phones already call it |
| the event stream | a latched `notice` event, like `cmux_outdated`, for the dashboard and the mac app, which do not |

Each client formats one line (`noticeLine`, four lines in each of TypeScript,
Swift and Kotlin) — the mac's says `brew update && brew upgrade --cask aiherd-dev/aiherd/aiherd`, because the
mac is what the cask installs. A `text` with no newer `latest` still shows:
advice is not always about a version. On the phones it is not a bar of its own:
it is the same `UpdateBanner` the build comparison raises, below it in
precedence, so there is one yellow line and it always goes to the store. The
dismiss went with that — a notice you closed once is a notice you never read.
The web and the mac keep theirs.

This moves the daily outbound request from four clients to `aih serve`, which
already fetches model weights and dials relays. No identifiers, no query
string, nothing that distinguishes one install from another.

## The wire contract, and refusing a herd

The same `/api/herd` now carries `api`: the id of the wire contract the herd
speaks: a number set by hand in `./generate-types.sh`, which writes it into all
four languages — `src/wire.rs`, `generated.ts`, `Generated.swift`,
`Generated.kt` — so they cannot drift. It started as a hash of the generated
files, which moved on every additive change and so refused herds a client could
read perfectly well; now it moves only for a change an installed client cannot
decode (a field removed, renamed or retyped, or a new one with no default), and
new fields stay optional or defaulted. A mismatch is a **refusal**: both phones stop the
session and show a dead end with the notice's own advice on it, rather than a
grid that looks healthy while silently missing whatever fields moved. An absent
`api` (a herd too old to send one) is as unequal as any other value.

Two consequences to accept deliberately. `/api/herd` is a paired-only route, so
the gate fires on the first authenticated call — *after* pairing, not before;
an unpaired app cannot be told anything, and exposing the contract id
unauthenticated would hand a version fingerprint to anyone holding a link. And
the refusal is sticky: the health loop's redial and `start()` both check it, so
only an explicit disconnect clears it. The first gated release is therefore a
flag day in both directions — a new app refuses every 0.4.28 herd (no `api`
field), and an old app on a new herd keeps its old half-working behaviour until
it is updated. Ship the herd first.

The mac app reads the same number off the `version` event (`{describe}+{contract}`)
and compares it with AiherdKit's copy, as `wireMismatch`.

## Testing it occasionally

Three levels, none of them a new harness:

- `publish-notice.py` signs and publishes the notice after a release;
  `seedsign verify-notice frontend/public/notice.json` remains the manual
  verification command. Signing is `seedsign sign-notice <keyfile> <seq> <body.json>`.
- A unit test in `ohttpcore/src/seed.rs` mirroring `shipped_seed_verifies`:
  the shipped `frontend/public/notice.json` must verify under the baked-in key. That is the drift guard
  between the document and `SEED_PUBKEY`, and it fails the build, not the
  release.
- `tests/notice_origin.sh` — the check "tested occasionally" asks for: both
  channels answer 200, the two copies are byte-identical, the signature
  verifies, and the published `seq` is not behind the one this checkout ships.
  The same four assertions `seed.json` deserves and does not have either. It
  fails today, correctly: nothing is published yet.

`verify_notice` lands in `ohttpcore/` only — no `ohttpffi` export, no wasm
export, so none of the three client artifacts go stale. That was the reason to
put the fetch in the herd.
