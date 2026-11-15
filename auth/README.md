# AIHerd authentication

`aih-auth` is an independent Rust package in this workspace. It brokers GitHub,
Google and Apple sign-in, serves the browser login/consent UI, and issues
permanent, Ed25519-signed, key-bound herd credentials (plus ten-minute access
tokens for older authenticated clients). Build it without the herd's
LLM or frontend dependencies:

```sh
cargo test --locked -p aih-auth -p aih-relay
cargo build --locked --release -p aih-auth
```

## Production operator access

The active auth service runs on `oci01.aiherd.dev`; its database is
`/var/lib/aih-auth/auth.sqlite3`. The stopped Asus service and its retained
`~/.local/state/aih-auth/auth.sqlite3` are an inactive pre-migration copy.
Use `scripts/aih-herds accounts` from the repository root for current accounts;
it connects as `ubuntu` with `~/.ssh/aih-relay` and opens the production database
read-only through noninteractive sudo. `online` and `history` use the same auth
database to resolve relay account IDs.

## Local service

```sh
./auth/install-service.sh
python3 auth/configure-cloudflare.py --apply
systemctl --user status aih-auth cloudflared-auth
curl https://auth.aiherd.dev/healthz
```

The installer creates an empty provider configuration if none exists. The
homepage and health/JWKS/metadata endpoints then work, but new device grants
return `503 providers_not_configured`. There is no mock identity or login bypass.

`aih-auth.service` listens only on `127.0.0.1:8101`. The dedicated, remotely
managed `aiherd-auth` Cloudflare tunnel (ID
`3dbc5026-d4b8-4b39-94e6-b23216db54f6`) exposes `auth.aiherd.dev`.
The connector is the existing local `cloudflared-auth.service`.
`configure-cloudflare.py` reads `~/.cloudflare.env`, checks tunnel/DNS identity,
and changes only this hostname's maintenance route. It never prints credentials.
Since October 15, 2026, this connector also serves the signup origin on oci01
at `127.0.0.1:8099`; its route is managed by `infra/oci01/cloudflare.json`.
The bug/demo tunnel on Asus remains independent.

The binary lives at `~/.local/libexec/aih-auth`; private configuration is
`~/.config/aiherd-auth/providers.json`, and runtime data is
`~/.local/state/aih-auth/{auth.sqlite3,signing-key.der}`. Keep configuration,
the database (including WAL), and private keys out of Git. Back up the database
with SQLite's backup facility and preserve the signing key. Losing it changes
the public verification key. The user service needs lingering enabled to run
after logout/reboot (`loginctl enable-linger`).

Edit provider configuration, then restart `aih-auth.service`. Each configured
provider must be complete; invalid configuration fails startup rather than
silently downgrading. Use [providers.example.json](providers.example.json) as a
template, remove unconfigured provider entries, and keep the real file mode 0600.

| Provider | App setup | Registered callback |
|---|---|---|
| GitHub | GitHub App user authorization or OAuth app; client ID and secret | `https://auth.aiherd.dev/callback/github` |
| Google | Web OAuth client; consent screen; client ID and secret | `https://auth.aiherd.dev/callback/google` |
| Apple | Sign in with Apple Services ID, associated primary App ID, team/key IDs and private `.p8` file | `https://auth.aiherd.dev/callback/apple` |

To register GitHub on the deployed local server without copying secrets:

```sh
python3 auth/register-github.py --owner YOUR_GITHUB_LOGIN
```

Open the printed one-hour URL and confirm **Create GitHub App** while signed in
as that owner. The helper uses GitHub's manifest registration flow, requests no
repository permissions or webhook events, and checks the returned owner. It
saves the one-time app response to `~/.config/aiherd-auth/github-app.json` and
merges the client credentials into `providers.json`, both mode 0600, then
restarts the auth service. It refuses to overwrite an existing GitHub provider.
The helper temporarily routes a random setup path through the existing auth
tunnel to loopback port 8102 and removes that route when finished or stopped.
It requires this server's Cloudflare credentials and an active user systemd
session. Keep it running until the browser returns from GitHub.

The deployed Google client belongs to project
[`aiherd-510610`](https://console.cloud.google.com/auth/overview?project=aiherd-510610),
named `aiherd`. Its private client configuration is stored at
`~/.config/aiherd-auth/google-client.json`; the service reads the merged
`providers.json`. The app is in production with external users enabled.
Branding uses AIHerd's app icon and the hosted `/privacy` and `/terms` pages.
Domain ownership for `aiherd.dev` is verified in Google Search Console using
a Cloudflare TXT record; preserve that record. Google branding verification is
separate from publishing status. The AIHerd name and icon have been verified
and published; Google confirms that the branding is being shown to users.

Apple is registered under development team `QNHETPLPPW`: Services ID
`dev.aiherd.auth`, primary app `dev.aiherd.AIHerd`, domain `auth.aiherd.dev`, and
the exact HTTPS callback above. Sign in with Apple key `N2TFUNJ2YZ` is stored
privately at `~/.config/aiherd-auth/apple-keys/AuthKey_N2TFUNJ2YZ.p8`.
Back up this key securely; Apple only permits one download. App Store Connect
upload keys are not Sign in with Apple keys. Enabling the primary app's sign-in
capability requires regenerating its provisioning profiles for future builds.

Apple uses `form_post`; the browser correlation cookie is Secure, HttpOnly,
SameSite=None, host-only. The callback validates both state and that cookie.
Apple client-secret JWTs are generated with ES256 for each exchange. Google
and Apple ID tokens require provider signatures, issuer, audience, nonce and
time validation. GitHub's numeric `/user` ID identifies its users. Profiles
and tokens do not go to relays. No email-based account merging is performed.

## Herd login

```sh
aih login                       # signs in, or shows the current account if signed in
aih login --status              # only show the account and how it signed in
aih logout
# Or the standalone client:
~/.local/libexec/aih-auth login
~/.local/libexec/aih-auth status
~/.local/libexec/aih-auth logout
```

A new herd refused by a public relay with `login_required` automatically starts
one device sign-in and opens the verification page in the default browser.
Choose a provider, then confirm the code and consent; the running herd reconnects
using the saved credential. Every public herd tunnel requires login. Reconnect
retries share one sign-in attempt; after cancellation/expiry, run `aih login` to
retry. Explicit `aih login` also opens the browser. Headless Linux prints the URL
for opening on another device. Browser URLs must belong to the configured HTTPS
issuer; an insecure relay response cannot initiate automatic sign-in. Credentials and a separate ES256 DPoP key stay in
`$XDG_CONFIG_HOME/aiherd/auth` (default `~/.config/aiherd/auth`), mode 0700;
credential/key files are 0600. `AIH_AUTH_CLIENT_DIR` overrides the directory for
isolated tests. Concurrent refreshes use a file lock. Refresh credentials rotate
on every use, and reuse revokes the family. New clients save a permanent device
credential and no longer need periodic token refreshes. Its signed `iat` is the
immutable original issuance time; `credential_id` identifies the enrollment.
`renewal_required_at` is optional: absent means unlimited. Configure new login
policy with `aih-auth serve --renewal-after-days N` (or
`AIH_AUTH_RENEWAL_AFTER_DAYS`). This sets a fixed deadline for new enrollments;
refreshing cannot extend it. At the deadline, sign out and sign in again.
Existing unexpired, unrevoked 30-day logins migrate to unlimited enrollment on
service upgrade, preserving issuance time. Expired logins are not resurrected.
Revocation survives process restarts. Signing in authorizes relay use; existing
encrypted device pairing still authorizes terminal access.

Each provider identity maps to a random canonical account ID, the credential
`sub` that relays admit. The `accounts` table records that ID with the provider
identity that created it and its latest display name. Token responses include
`account: {id, provider, display}`. The herd saves it, and the web and Mac
herd-cloud panels show either the account and provider, or that sign-in is
required, with the sign-in page and code (`POST /api/relay/login` starts one).
On Mac, clicking the account badge again reopens a pending sign-in page, or
retries a failed attempt. Browser-launch failures appear alongside a selectable
URL; completing that URL manually still enables the relay. Saved credentials
without account metadata show an explicit diagnostic, and clicking sign-in
retries the profile lookup without discarding working credentials.
Previously signed-in herds fetch missing account details from `GET /v1/account`
using their permanent credential and a token-bound DPoP proof. The issuer checks
the current enrollment, key binding and revocation before returning the account.
The herd saves a successful response once; temporary lookup failures preserve
relay connectivity and retry on the next connection. `aih login --status` also
attempts this migration. The service installer backs up SQLite before startup
migrations, including any live WAL.

Connection codes expire after ten minutes. If creating a provider account or
completing its security checks takes longer, finish that process and start
`aih login` again for a new code. Keep the new sign-in in one browser. Browser
callbacks with an expired/missing session, an invalid state, or an already-used
request show restart instructions; they never create a replacement identity or
bypass the browser binding. API token errors remain OAuth JSON responses.

## HTTP contract

The server implements device authorization and native authorization-code grants,
and acts as an upstream OIDC/OAuth client. It does not issue downstream ID tokens
or advertise a downstream OpenID Connect provider.

| Endpoint | Contract |
|---|---|
| `GET /.well-known/oauth-authorization-server` | RFC 8414 discovery |
| `GET /jwks.json` | Public relay-token verification key |
| `GET /v1/account` | Current `{id, provider, display}`; permanent device credential and token-bound DPoP required |
| `POST /oauth/device_authorization` | Form: `client_id=aih-herd`, `scope=relay:connect`; DPoP proof required |
| `GET /oauth/authorize` | Native authorization code: fixed HTTPS redirect, `S256` PKCE, `state`, `dpop_jkt`, `herd:connect` |
| `POST /oauth/token` | Device, authorization-code or client-bound refresh grant; DPoP proof required |
| `POST /oauth/revoke` | Form: platform `client_id`, `token=<refresh token>`; matching DPoP key required |
| `GET /account` | Browser account management: enrollments, timestamps, revocation, linked identities |
| `GET /account/login` | Browser sign-in to account management |
| `POST /account/revoke` | Revoke one enrollment belonging to the signed-in account; CSRF required |
| `GET/POST /account/link` | Provider authentication followed by explicit browser-bound linking confirmation |
| `POST /account/logout` | End the fifteen-minute browser account session; CSRF required |
| `GET /activate` | Code entry and provider selection |
| `POST /login/{provider}` | Browser/CSRF-bound upstream authorization start |
| `GET/POST /callback/{provider}` | Single-use, provider/browser-bound callback |
| `GET/POST /consent` | Explicit connection confirmation or denial |
| `GET /healthz` | Service health and configured provider names |

DPoP proofs use ES256, exact configured HTTPS endpoint URIs, a unique `jti`,
and a timestamp within 60 seconds. Replay records are durable at the issuer.
Binding the initial device request to its DPoP key is an AIHerd extension to
RFC 8628. Token requests also prove possession of that key. Public clients have
no embedded client secret. Refresh credentials and device codes are hashed at
rest. Browser pages and token responses use `no-store`; forms enforce CSRF and
Origin checks, and the site forbids scripts/frames. Responses
use `Referrer-Policy: strict-origin` so browser form POSTs preserve Origin
without leaking login-code paths or queries. The CSP permits form redirects
only to this service and the three fixed provider origins. Requests are size-limited
and rate-limited globally and per Cloudflare client IP. Bind only loopback:
the rate limiter trusts Cloudflare's overwritten `CF-Connecting-IP` header.

## Relay integration

Relays require authentication for new identities. Tunnel framing remains API 1
so existing herds continue to understand the handshake:

```sh
aih-relay --advertise https://relay.example --auth-issuer https://auth.aiherd.dev ...
# Explicit development exception, permitted only on a loopback HTTP listener:
aih-relay --listen 127.0.0.1:8787 --allow-anonymous-loopback
```

The issuer's JWKS and `/v1/credential-revocations` must be reachable at relay
startup; subsequent refreshes happen every minute, retaining cached keys and
revocations during outages. There is no network
call to the issuer per tunnel. Only trusted configured issuer keys are accepted;
JWT-provided key URLs are ignored. Key rotation needs overlapping published keys
and retaining verification keys for all still-valid permanent credentials;
automated multi-key rotation is not implemented in this release.

1. The herd uses `Authorization: DPoP <device credential or access token>` and a DPoP proof containing
   `ath` to `POST /v1/tunnel-sessions`. JSON names `tunnel_secret_sha256`,
   `ohttp_id`, and `ohttp_proof`.
2. The relay verifies signature, issuer, audience `urn:aiherd:relay`, token type
   `aih-device+jwt` (permanent) or `at+jwt` (legacy ten-minute access),
   optional renewal deadline / access-token expiry, `relay:connect`, DPoP key binding and replay protection. It
   returns a node-local, single-use, 30-second `ticket`, `session_id`, and
   `issued_at` and `authorization_expires_at` (null for unlimited). Tickets are an AIHerd transport extension.
3. WebSocket `/tunnel` carries `X-Aih-Tunnel-Ticket`; QUIC `Hello` carries
   `ticket`. Both atomically consume the ticket and verify its bindings and the
   existing routing-key ownership proof before registering a tunnel.
4. `PUT /v1/tunnel-sessions/{id}/authorization` with a fresh token and DPoP proof
   renews the connection lease for the same account/key for legacy access tokens.
   Permanent credentials need no periodic renewal. A configured deadline evicts
   the route and closes the transport, including QUIC streams. Logout/revocation
   of device credentials is applied on the next successful revocation refresh,
   normally within 90 seconds including the connection expiry check. During an
   issuer outage, cached authorization continues; revocation propagation waits
   for recovery. Legacy access tokens remain bounded to ten minutes.

When a relay rejects a saved sign-in with an HTTPS `401 login_required`,
the herd records a private, credential-bound rejection marker. Its status API
sets `sign_in_required`, supplies an actionable `sign_in_error`, and omits the
cached signed-in profile. The Mac and React cloud controls show **Sign in again**;
the herd also logs the rejection once per credential. The marker survives a
restart. A confirmed refresh-token rejection and a locally expired authorization
also appear as requiring sign-in. Timeouts, relay outages, and malformed errors
do not discard credentials or change the account's sign-in status.

Pressing **Sign in again** forgets only the rejected/expired saved credential and
starts fresh browser consent, allowing recovery after account deletion creates
a new account ID. The proof key and paired-device credentials remain intact.
CLI recovery is `aih logout` followed by `aih login`. A successful authenticated
retry clears the rejection; responses for an older credential cannot reject or
clear the status of a newer login. These client changes require updated herd
and app binaries; deploying the relay alone does not update installed clients.

Once a herd signs in, its durable `require-auth` marker continues to require
authenticated admission after logout; it never downgrades to anonymous access.
All public herd tunnels require a valid, single-use ticket bound to the herd's
secret and OHTTP proof. Legacy hash allowlists and login exemptions are no
longer supported. Before upgrading a relay, remove `--legacy-herds` arguments
and `AIH_LEGACY_HERDS` from its service configuration. Previously exempt herds
must sign in; a scratch marker never bypasses authentication. A relay may still
forward encrypted client traffic without account login; paired-device
authorization remains end-to-end at the herd.

Deployment here installs **the auth service only**. Existing remote relay nodes
and desktop/mobile releases must be upgraded separately. Older integration rigs
that intentionally use anonymous loopback relays need
`--allow-anonymous-loopback` and an isolated `AIH_AUTH_CLIENT_DIR`.

## Account bandwidth policies

Auth stores an account's bandwidth policy in SQLite and includes its signed
snapshot in newly issued herd credentials and legacy access tokens. Existing
credentials without this claim remain compatible and mean unlimited unless a
relay has already accepted a newer policy for the account. New and existing
accounts initially have unlimited policy version 1. Bandwidth concerns the
combined forwarded request and response body bytes; it is a transfer rate,
not a monthly quota.

Operators use the local issuer database, without starting the service or
contacting a relay:

```sh
aih-auth bandwidth get --state-dir /var/lib/aih-auth --account ACCOUNT_ID
aih-auth bandwidth set --state-dir /var/lib/aih-auth --account ACCOUNT_ID \
  --mode limited --bytes-per-second 10485760 --burst-bytes 65536
aih-auth bandwidth export --state-dir /var/lib/aih-auth --account ACCOUNT_ID \
  --issuer https://auth.aiherd.dev > policy.jwt
```

`set` prints JSON and increments the policy version atomically. Limited rates
and bursts must each be 1 byte through 1 TiB; `unlimited` and `blocked` require
zero values (the CLI defaults). Policy versions never wrap. An account deletion
removes its stored policy along with its other account records.

Changing the database does **not** update an already issued credential.
Explicitly deliver the exported policy to participating relays to update a live
account without re-login, or explicitly reissue a credential. The exported
`aih-bandwidth+jwt` token is bound to issuer, account and relay audience and
cannot authenticate a tunnel. It has no expiry and requires no recurring auth
approval. Relays must retain the highest verified policy version across
restarts, reject rollback or conflicting equal-version policies, and preserve
the same account bucket through reconnects and reissues. Existing credential
revocation remains a separate mechanism.

`get`, `set`, and `export` require an existing database. Export also requires
the existing issuer signing key; it never creates a replacement key. Account
policy updates are private operator actions through local filesystem access,
not a new public administration endpoint.

## Validation and limits

The Rust tests exercise device consent, polling/backoff, expiration/denial,
single-use state/codes/tickets, CSRF, token/key binding, replay rejection,
refresh rotation/reuse/revocation, persistence, and QUIC admission/renewal.
Provider authorization URLs are tested; real provider login requires registered
credentials and human interaction and is not simulated in the deployed service.
The Mac/web herd-cloud panels support sign-out and account management. Android
also exposes herd-cloud sign-in fields. Both phones have their own account screen.
Provider login and OS app-link delivery still require real browser/device checks;
unit tests do not substitute for those checks.

Standards: [device authorization (RFC 8628)](https://www.rfc-editor.org/rfc/rfc8628),
[JWT access tokens (RFC 9068)](https://www.rfc-editor.org/rfc/rfc9068),
[DPoP (RFC 9449)](https://www.rfc-editor.org/rfc/rfc9449),
[OAuth security BCP (RFC 9700)](https://www.rfc-editor.org/rfc/rfc9700).

## Native accounts and admission at the herd

The public clients are `aih-ios` and `aih-android`. Their exact redirects are
`https://aiherd.dev/oauth/ios` and `https://aiherd.dev/oauth/android`. Authorization
requests expire in ten minutes; authorization codes expire two minutes after
explicit consent and are single-use. Redemption requires the original S256
verifier and the DPoP key whose thumbprint was bound at authorization start.
Phone credentials have audience `urn:aiherd:herd` and scope `herd:connect`; they
cannot authorize a relay tunnel. iOS uses `ASWebAuthenticationSession` with a
fixed `aih-auth://oauth/ios` session callback. The registered OAuth redirect and
token exchange stay HTTPS: the first-party callback page returns the single-use
code to the session, retaining state, issuer, PKCE and device-key validation.
This avoids dependence on Safari link preferences and cached Apple associations.
The app also handles HTTPS universal links with either callback slash variant.
Android opens the system browser. Both platforms
validate callback state, issuer and exact link. iOS uses Secure Enclave signing
(on hardware; simulator keys live in Keychain). Android uses StrongBox when
available, otherwise Android Keystore. Phone credentials are stored in Keychain
or encrypted using a Keystore AES key.

The GitHub Pages repository `aiherd-dev/aiherd-dev.github.io` serves the two
`.well-known` associations and callback fallback pages. iOS's association names
`QNHETPLPPW.dev.aiherd.AIHerd`; Android's names `dev.aiherd.app`, including the
Google Play signing certificate and the upload certificate. Run
`python3 auth/configure-app-links.py` to review Cloudflare configuration and
`--apply` to enable its apex proxy and set the Apple association response MIME
type to `application/json`, preserving GitHub Pages origins and unrelated rules.

Phone DPoP credentials are sent **inside** encrypted OHTTP pairing requests.
The herd independently verifies the issuer signature, account, role, target
routing ID, DPoP key and replay protection. Matching accounts enable discovery;
pairing still requires approval of the six-digit PIN shown on the phone. The
approved device gets a separate ordinary paired-device secret. Its persisted
OAuth enrollment fields record admission provenance. Admission checks refresh
issuer keys/revocations every thirty seconds and fail closed when the cache is
more than ninety seconds old or refresh fails. Subsequent paired-device access
uses the local credential; revoke that device on the herd to remove it.
Signing the herd out removes its account entry and stops relay connectivity,
but preserves approved devices for when the herd connects again.

Linking requires a signed-in browser, authentication with the second provider,
and a separate explicit confirmation. Provider identities already belonging to
another account are rejected; email is never used to merge accounts. The
account's creator provider/subject remains unchanged.

## OCI01 operations

OCI01 runs `/usr/local/bin/aih-relay` as system `aih-relay.service` and advertises
`https://oci01.aiherd.dev`. Its trusted issuer is `https://auth.aiherd.dev`, served
by `aih-auth.service` on Asus via the dedicated Cloudflare auth tunnel.
The Asus herd runs as enabled user `aih-oauth-herd.service`, with executable
`~/.local/lib/aiherd/oauth-rollout/aih`; user lingering keeps it running after
logout and starts it at boot.
Every public tunnel requires authenticated admission. Admission logs identify
the herd hash, account, enrollment, and `admission=oauth`. Old allowlist files
are not read and no longer grant login exemptions.

Use `journalctl -u aih-relay` on OCI01 for admission history. Operator `/v1/stats`
requires the configured cluster key: keep it out of command output. Count only
entries whose `transport` is set to identify connected tunnels; `herds_live`
counts current connections, while `herds_retained` includes disconnected identities. TLS EOF/reset
and HTTP/2 keep-alive failures in earlier logs were transport reconnects, not
proof of OAuth admission failure.

## Sign-in diagnostics and real-account testing

The auth service logs sign-in HTTP requests at info level with a request ID,
matched route, method, status, elapsed time, and a fixed error code where
available. Lifecycle events record authorization start, provider start and
verification/cancellation, consent approval/denial, and successful token
issuance. A hashed `attempt` value correlates browser stages. Missing cookies
and expired browser flows/consents identify why a restart is required. URL
queries, cookies, OAuth codes, PKCE verifiers, tokens, passwords, and provider
identity details are not logged. A started request without a completion helps
locate a stalled request. Device-flow polling reports `authorization_pending`
until the user authenticates and grants consent.

On Asus, inspect attempts with:

```bash
journalctl --user -u aih-auth --since '10 minutes ago' --no-pager
```

`tests/account_signin_e2e.py` records the real-account Android test workflow.
Its docstring lists prerequisites and commands. It creates a draft herd with
its own socket, auth directory and `AIHERD_ROOT_DIR`, selects an existing
`auth.aiherd.dev` tab through `agent-browser --auto-connect`, and prints the
fresh herd verification URL for human authentication. The phone starts its own
OAuth request on a dedicated emulator and requires human authentication on
that screen; cookies and credentials are not transferred from desktop Chrome.
The release-signed APK exercises normal Android app-link verification.
Pairing checks require a six-digit phone PIN and approval on the draft socket.
Run `cleanup` to revoke the draft herd enrollment and stop its processes;
screenshots and logs remain in its private run directory outside the repository.


## Email metadata and relogin

Sign-in requests Google `openid profile email`, Apple `email`, and GitHub
`user:email`. Provider-supplied email addresses and verification status are
stored in `identity_emails`, keyed by provider and stable subject. Account
responses join these rows through explicitly linked identities and return an
`emails` array (`provider`, `email`, `verified`). The herd stores this array in
its private `auth/credentials.json`; CLI status and account management show it.
An omitted email on a later sign-in preserves existing metadata; a supplied
list replaces that identity's previous addresses. Old accounts acquire email
metadata on their next provider sign-in. Google shows an account chooser so
users can distinguish accounts with the same display name. Emails are excluded
from sign-in audit logs and are never used as account identifiers or to merge
accounts.

Run `aih login --again` (or `aih-auth login --again`) to reauthenticate the
**same** account while the herd continues serving on its existing relay.
Cancellation, expiry, a different account, or a concurrent credential update
leaves existing credentials in place. On success, the proof key is unchanged,
the new credentials replace the old file atomically, and the published herd
entry moves to the new enrollment without changing its pairing secret.
`GET /v1/herd-entry` is a DPoP-protected, herd-only endpoint that reads only the
requesting enrollment's entry for this handover.

The previous enrollment is intentionally not revoked: an established relay
session can still depend on it. A private `previous-credentials-*.json` backup
is kept for later explicit revocation. Revoke it through account management
once relay sessions have moved to the new enrollment. Relogin does not stop or
restart the herd, remove its account pairing row, or unpair approved devices.

## Account deletion

Sign-in is optional on companion apps; SSH, Tailscale and approved pairing links work without an AIHerd account. Signed-in iOS and Android users can choose **Account → Delete account** and confirm. `DELETE /v1/account` requires an active permanent credential and a token-bound, single-use DPoP proof for the exact DELETE URL. Browser account management offers a confirmation page at `/account/delete`; its POST requires the signed-in browser, CSRF and Origin.

Deletion atomically removes account/profile/email/provider records, all enrollments and refresh grants, account discovery entries and pending authenticated requests. Unlinked enrollment IDs remain in `deleted_credentials` so relay revocation survives restarts, without retaining account IDs or emails. Local files and approved paired-device credentials remain independent. Private deployment backups expire after thirty days.

Apple refresh tokens are encrypted with a domain-separated key derived from the private signing key and retained only for Apple revocation on account deletion. Existing Apple identities lacking that token must reauthenticate with Apple before deletion; failed revocation preserves the account for retry. Preserve the signing key when backing up or restoring.
