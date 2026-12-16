# Instance configuration

Everything comes from environment variables. Keep the secret ones in your secret store; the
[Docker Swarm example](../examples/docker-swarm) mounts them as Docker secrets
(`/run/secrets/<lowercase name>`) and its `start.sh` exports each one as an env var. For a quick
local setup see [examples/docker-compose.yml](../examples/docker-compose.yml).

## Required

| Variable | What |
|---|---|
| `AVAL_DATABASE_URL` | Postgres (`postgres://…`). The schema is applied at boot (idempotent). |
| `AVAL_PUBLIC_ORIGIN` | Public origin of the PWA (`https://aval.example.com`), optionally with a path (`https://aval.example.com/a/acme`, see [Running under a path](#running-under-a-path)). Also the `iss` of the receipts and the base of the links in webhooks, callbacks and results (`url`). |
| `AVAL_INTERNAL_HOSTS` | Hosts (comma-separated) that may call the agent routes (`/v2/*`, `/mcp`) and the resource server routes (`/rs/*`). Any other `Host` gets 404 there (the agent routes too, unless `AVAL_AGENT_ROUTES=public`). Use a name only reachable on the private network. May be empty with `AVAL_AGENT_ROUTES=public` (then there is no `/rs/*`). The `Host` header is whatever the client sent: this only holds if no edge in front of the instance forwards a client's own `Host` to it (a CDN or proxy that passes unknown hosts through to the origin breaks it). Prefer `AVAL_INTERNAL_PORT`. |
| `AVAL_INTERNAL_PORT` | A second port (other than `PORT`) for the internal routes. When set, `/v2/*`, `/mcp` (unless `AVAL_AGENT_ROUTES=public`) and `/rs/*` answer only on this port, whatever the `Host`, and never on `PORT`; the hosts in `AVAL_INTERNAL_HOSTS` then only name the agent base URL shown with a new agent key. Publish `PORT` to the edge and keep this port on the private network (route the internal host here). Recommended whenever the public port sits behind a CDN or a shared proxy. |
| `AVAL_RECEIPT_KEY` | Ed25519 private JWK (`{"kty":"OKP","crv":"Ed25519","d":…,"x":…,"kid":…}`) that signs the receipts. The public key is served at `/.well-known/aval-jwks.json`. |
| `AVAL_OIDC_ISSUER` | OIDC issuer that **signs devices in** (keys from the discovery `jwks_uri`); it is the only way in. The id_token must be signed with an asymmetric algorithm and carry the `nonce` the server issued for that login (`POST /api/signin/start` returns a single-use ticket and its nonce, valid 10 minutes; `POST /api/signin/finish` consumes the ticket and returns the device token). |
| `AVAL_OIDC_CLIENT_ID` | Public (PKCE) client of the PWA at that issuer. Redirect: `<AVAL_PUBLIC_ORIGIN>/signin`. |
| `AVAL_ALLOWED_SUBJECTS` | `sub` values (comma-separated) of the people who may use the instance: who may sign in and keep using their devices. Required unless `AVAL_OPEN_SIGNUP=true`. Every call with a device token and every call with a PWA-created agent key checks the subject against this list, so removing a subject stops their devices, watches, passkeys and agent keys at once (`403 subject_not_allowed`; their rows stay until revoked). Each person sees only their own requests (see [People and ownership](#people-and-ownership)). |
| `AVAL_CLIENT_SECRET_<NAME>` | Optional. One per requester (agent/daemon) or resource server. `<NAME>` becomes the client name in lowercase, with `_` → `-`. These credentials belong to the default owner (`AVAL_DEFAULT_OWNER`). |

## Optional

| Variable | Default | What |
|---|---|---|
| `AVAL_RP_ID` | host of `AVAL_PUBLIC_ORIGIN` | WebAuthn RP ID (never includes the path). Changing it invalidates the enrolled passkeys. |
| `AVAL_OIDC_MAX_AGE` | `600` | Maximum age (s) of the id_token at sign-in. |
| `AVAL_OIDC_EXTRA_SCOPES` | — | Extra scopes (space-separated) the PWA asks for at sign-in, after `openid profile email`; served in `GET /api/config` as `oidc.extra_scopes`. Use it for provider-specific scopes, e.g. a provider's organization scope, so a new e-mail lands on that organization's sign-up (and its login policy) instead of the provider's default. |
| `AVAL_VAPID_PUBLIC_KEY` / `AVAL_VAPID_PRIVATE_KEY` | — | Web Push. Without them there is no Web Push. Changing them invalidates the subscriptions (the device turns notifications on again in Settings). |
| `AVAL_APNS_KEY` / `AVAL_APNS_KEY_ID` / `AVAL_APNS_TEAM_ID` / `AVAL_APNS_TOPIC` | — | Native push (APNs) for the iOS app: the Apple team's `.p8` key (PEM; a literal `\n` becomes a line break), key id, team id and the app's bundle ID. Without them, Web Push only. The app sends its token after login; each token records whether it is sandbox (development build) or production. |
| `AVAL_APPLE_APP_IDS` | — | App IDs (`TEAMID.bundle.id`, comma-separated) served at `/.well-known/apple-app-site-association`: Universal Links (`/d/<id>` opens in the app) and passkeys of the same RP ID inside the app. Empty = 404. The edge must serve this route with a direct 200 (no redirect or login). Only without a path in `AVAL_PUBLIC_ORIGIN`; under a path the host operator serves it (see below). |
| `AVAL_VAPID_SUBJECT` | `AVAL_PUBLIC_ORIGIN` | `mailto:` or `https:` contact of the operator. |
| `AVAL_POLICY` | (product default) | Policy as JSON, see below. |
| `AVAL_WEBHOOKS` | — | Outgoing instance webhooks as JSON, see [webhooks.md](webhooks.md). |
| `AVAL_TZ` | `UTC` | Time zone of the digest hours. |
| `AVAL_DIGEST_HOURS` | `9,18` | Hours (in that time zone) when the digest push of `notify: "later"` requests goes out. |
| `AVAL_CALLBACK_ALLOW_PRIVATE` | — | `1` lets API v2 callbacks target `http` and private addresses (self-hosted setups calling back into their own network). Default: public `https` only. Callback hosts are resolved with DNS queries (2 s timeout, 2 tries), not the system resolver, so names only in `/etc/hosts` do not resolve; with this set, a name DNS does not know falls back to the system resolver. See [api-v2.md](api-v2.md#callbacks). |
| `AVAL_CLIENT_IP_HEADER` | — (socket address) | Request header holding the client address, used by the per-address limits below. It must be a header your edge **sets and overwrites** (a client-supplied value would let anyone pick an address): behind a CDN that sets it, e.g. `cf-connecting-ip`; behind a proxy that overwrites it, `x-real-ip`. For a comma-separated header the first entry counts, which is only safe if the edge replaces the whole header. Without it, the TCP peer is used (behind a proxy that is the proxy itself, so every client shares one budget). |
| `AVAL_OPEN_RATE_LIMIT` | `30` | Calls per minute per client address to the routes anyone can call that create tickets: `POST /api/watch/enroll/start` (and, with its own budget of the same size, `/api/signin/start`); the routes that consume them (`/api/signin/finish`, `/api/watch/enroll/poll`) get four times as much. Over it: `429 slow_down` with `Retry-After`. In memory, per process. An IPv6 client counts as its /64 (here and in every per-address limit, except live watch enrollments). Watch pairing codes typed in the PWA are limited to this rate per person and per address. Live watch enrollments are also capped at 3 per address, an IPv6 client counting as its /48 there (5000 in all, a bound on the table that one party cannot reach with a few addresses). Expired sign-in and passkey tickets and watch enrollments are purged on those routes and every 10 minutes. |
| `AVAL_MAX_BODY_BYTES` | `262144` (256 KiB) | Largest request body on every route (`/api/*`, `/v2/*`, `/mcp`, `/rs/*`); larger is `413 payload_too_large` before the body is read. Keep a matching limit at the edge. |
| `AVAL_CSP_CONNECT_SRC` | — | Extra origins (space- or comma-separated) the PWA may `fetch`, added to the `Content-Security-Policy` `connect-src` (which already has the instance and the origin of `AVAL_OIDC_ISSUER`). Needed when the provider's token endpoint is on another origin than the issuer, or when your edge injects a script that reports somewhere. Same rules as `AVAL_CSP_SCRIPT_SRC`. |
| `AVAL_CSP_SCRIPT_SRC` | — | Extra origins (space- or comma-separated) scripts may load from, added to `script-src` (which is otherwise `'self'` only). For a script your edge injects into the PWA, e.g. a CDN's analytics beacon. Each entry must be an `https` origin (`https://host` or `https://host:port`, the host optionally starting with `*.`): no keywords such as `'unsafe-inline'`, no paths, no other wildcards. Anything else stops the server at startup. See [Extra CSP sources](#extra-csp-sources). |
| `AVAL_DEFAULT_OWNER` | the only subject of `AVAL_ALLOWED_SUBJECTS` | OIDC `sub` that owns the `AVAL_CLIENT_SECRET_<NAME>` credentials (requests they open, receipts resource servers consume) and the rows from before ownership existed. Required when there are env credentials and `AVAL_ALLOWED_SUBJECTS` does not have exactly one subject (the server refuses to start otherwise). |
| `AVAL_OPEN_SIGNUP` | — | `true` lets any subject of `AVAL_OIDC_ISSUER` sign in and create a passkey to approve (a hosted service). `AVAL_ALLOWED_SUBJECTS` is then not checked. |
| `AVAL_REQUIRE_VERIFIED_EMAIL` | `true` with `AVAL_OPEN_SIGNUP=true`, else `false` | `true` refuses a sign-in whose e-mail the provider does not report as verified (`email_verified` is `false` or absent): `403 email_not_verified`, before any person or device exists, and the PWA asks the person to confirm their e-mail with the link or code the provider sent, then sign in again. The claim is read from the id_token; when the id_token lacks it, from the provider's userinfo endpoint (with the access token of the same sign-in, and only for the same `sub`). `false` turns the check off; an explicit value overrides the default either way. A device already signed in is not affected (its token does not ask the provider again). See [Verified e-mail](#verified-e-mail). |
| `AVAL_BLOCKED_SUBJECTS` | — | `sub` values (comma-separated) the operator has stopped, with or without `AVAL_OPEN_SIGNUP`: refused at sign-in, on every call with one of their device tokens (`403 subject_not_allowed`) and on every agent call with their keys (or, for `AVAL_DEFAULT_OWNER`, with the env credentials). Their rows stay until they delete the account. Disabling the account at the identity provider alone is not enough: a device already signed in keeps its token. |
| `AVAL_AGENT_ROUTES` | `internal` | `public` also serves `/v2/*` and `/mcp` on the public host, with the limits of `AVAL_AGENT_RATE_LIMIT` and `AVAL_MAX_BODY_BYTES`. `/rs/*` stays on the internal hosts. Calls on the internal hosts are not rate limited. |
| `AVAL_AGENT_RATE_LIMIT` | `120` | With `AVAL_AGENT_ROUTES=public`: calls per minute per client address (see `AVAL_CLIENT_IP_HEADER`) and per credential on the public host. Over it: `429 slow_down` with `Retry-After`. In memory, per process. |
| `AVAL_AGENT_BASE_URL` | `AVAL_PUBLIC_ORIGIN` with public agent routes, else `https://<first internal host><path>` | Base URL shown with a new agent key in the PWA (API and MCP config). |
| `AVAL_MAX_PEOPLE` | — (no limit) | People the instance accepts in all (subjects with a device; revoking every device does not free a place, deleting the account does). Then a new person gets `403 signup_closed` ("Sign-up is temporarily closed"); existing people keep adding devices. See [Opening sign-up](#opening-sign-up). |
| `AVAL_NEW_PEOPLE_PER_DAY` | — (no limit) | New people (first sign-in of a subject) per UTC day, in all. Over it: `429 signup_closed` ("Sign-up is temporarily closed") with `Retry-After` until the next UTC day. |
| `AVAL_NEW_PEOPLE_PER_IP_PER_DAY` | — (no limit) | New people per client address (see `AVAL_CLIENT_IP_HEADER`) per UTC day. Over it: `429 signup_limited` ("Too many new accounts from this network today") with `Retry-After`. |
| `AVAL_PERSON_REQUESTS_PER_HOUR` | — (no limit) | Requests one person may open per rolling hour, across all their agent keys (and, for the default owner, the env credentials). Counted in the database, so it holds across replicas. Requests a standing approval answers at once neither count nor get refused. Over it: `429 slow_down` with `retry_after` (body) and `Retry-After` (header), in seconds. Applies on top of the per-credential `per_hour` of `AVAL_POLICY`. |
| `AVAL_MAX_KEYS_PER_PERSON` | `20` | Live agent keys one person may hold (Settings → Agent keys). Over it: `429 slow_down`. |
| `AVAL_RETENTION_DAYS` | — (keep forever) | Days finished requests are kept. See [Retention](#retention). |
| `AVAL_PAGES_DIR` | — | Directory with the operator's `terms.md` and `privacy.md` (either or both). See [Terms and Privacy pages](#terms-and-privacy-pages). |
| `AVAL_PUSH_SHOW_TITLE` | `1` | `0` sends push notifications without request titles or requester names ("N decisions are waiting for you."; the nudge says "Open to decide."; a failed execution says "An approved request failed to run.", without the agent's summary). APNs payloads reach Apple in clear; Web Push is end-to-end encrypted either way. |

Every response carries `Content-Security-Policy` (`default-src 'self'`, scripts from the instance
only, no framing: `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`,
`Referrer-Policy: no-referrer`, `X-Frame-Options: DENY` and a restrictive `Permissions-Policy`.

Each requester credential holds at most 20 long-poll calls (`wait`) at once, and so do all agent
keys of one person together; beyond that the call answers at once (`202` pending with
`retry_after: 5`). A person keeps at most 20 live signed-in devices (browsers, apps; watches apart):
a new sign-in retires the least recently used one.

Push registrations: a device keeps its 2 newest Web Push subscriptions and 2 newest APNs tokens, a
person 10 of each across devices; registering another drops the oldest. A registration the push
service reports gone is dropped at once, and one that fails 5 times in a row for any other reason
too. Each notification round sends to people in parallel (bounded), and rounds never overlap.

`AVAL_ESCALATE_AFTER_S` (v1) is no longer read.

## People and ownership

One instance can serve several people. A person is an OIDC subject (`sub`) of `AVAL_OIDC_ISSUER`:
they sign in with whatever the provider offers (password, passkey…), and that is the only sign-in:
the device gets a token that reads the inbox and denies. Approving takes a passkey of the account
**on that device** (platform authenticator, user verification; never a phone nearby through a QR
code), and so do the account's security changes. On its first approval the device uses a passkey of
the account it already has (synced, or kept after signing out) or creates one there
(`POST /api/passkey/register/options` and `/verify`, only within 60 minutes of the device's
sign-in and only until the device has a passkey; later it signs in again). An enrolled watch signs
with its own key.

**Passkey confirmation.** Creating an agent key, revoking another device, revoking a passkey
("lost or stolen") and deleting the account take `POST /api/passkey/challenge {purpose}`
(`agent_key`, `revoke_device`, `delete_account`; `409 no_passkey` while the account has none) and
then the action with `{ticket, webauthn}`: the ticket is for that purpose, person and device, used
once, valid 5 minutes. Without it the action answers `401 passkey_required`. Approving (batches) and
pairing a watch are signed with the passkey themselves. Reading, denying, dismissing, asking for a
retry, nudging, push registration, signing this device out and revoking an agent key or a standing
approval need only the device token: they release nothing and weaken nothing.

1. Every request belongs to one person. A request opened with an agent credential belongs to that
   credential's owner; standing approvals, callbacks, webhook deliveries and receipts (`owner` claim)
   follow the request.
2. A device only sees and acts on its person's requests, devices, standing approvals, agent keys and
   watch enrollments; pushes go to the owner's devices only, with their own digest. When an
   approved request's execution is reported `failed`, its owner gets a push too (their devices
   only; see [webhooks.md](webhooks.md#failures-reach-the-owner-without-a-webhook)).
3. Agent credentials: `AVAL_CLIENT_SECRET_<NAME>` belong to `AVAL_DEFAULT_OWNER`. People create
   their own in the PWA (Settings → Agent keys, `GET/POST /api/agent-keys`,
   `POST /api/agent-keys/:id/revoke`, which also ends the key's standing approvals): an `avk_…` secret shown once, stored as its sha256, at most 20
   live per person (`AVAL_MAX_KEYS_PER_PERSON`), named `a-z0-9-` (names of env credentials, `AVAL_POLICY` clients, resource
   servers, resource-server origins and webhook origins are reserved; a key whose name becomes
   reserved later is refused with `401`). They use the `default_client` limits of `AVAL_POLICY`.
4. Account deletion: `POST /api/passkey/challenge {purpose: "delete_account"}` then
   `POST /api/me/delete` with a fresh assertion of the person's passkey deletes their devices,
   passkeys, agent keys, requests (with receipts,
   events, standing approvals and callback deliveries), every webhook delivery about them whatever
   its status (requests, batches, `person.created`) and the instance events that name their devices
   or passkeys. Your webhook receivers keep what they already received. The account at the identity provider is not
   Aval's: the operator's integration deletes it, prompted by the `person.deleted` webhook
   ([webhooks.md](webhooks.md#person-events)).

**Upgrading an existing instance:** nothing to change when `AVAL_ALLOWED_SUBJECTS` has one subject:
that subject owns the env credentials and the boot migration gives every existing request and
standing approval to them (idempotent). With several subjects, set `AVAL_DEFAULT_OWNER`; before
ownership they shared one inbox, now each sees only their own requests.

## Opening sign-up

`AVAL_OPEN_SIGNUP=true` lets anyone with an account at the issuer use the instance. These guards
are each optional and change nothing until set:

1. **People.** A person is a subject with a device; a new person is a subject's first sign-in. `AVAL_MAX_PEOPLE` caps people in all, `AVAL_NEW_PEOPLE_PER_DAY` and
   `AVAL_NEW_PEOPLE_PER_IP_PER_DAY` cap new people per UTC day (in all and per client address).
   The sign-in (`POST /api/signin/finish`) checks them, one at a time across replicas, before the
   person or the device exists. The PWA
   shows "Sign-up is temporarily closed" or "Too many new accounts from this network today". The
   daily counts keep only a timestamp and a sha256 of the client address (no subject), for 2 days;
   nothing is recorded unless a daily limit is set.
2. **Requests.** `AVAL_PERSON_REQUESTS_PER_HOUR` caps what one person's agents open per hour, all
   keys together; `AVAL_MAX_KEYS_PER_PERSON` caps their keys.
3. **Data.** `AVAL_RETENTION_DAYS` deletes finished requests after N days ([Retention](#retention));
   account deletion is in Settings ([People and ownership](#people-and-ownership)).
4. **Your terms.** `AVAL_PAGES_DIR` serves your Terms and Privacy Policy and links them on the
   sign-in screen ([Terms and Privacy pages](#terms-and-privacy-pages)).
5. **Your identity provider.** The `person.created` and `person.deleted` webhooks
   ([webhooks.md](webhooks.md#person-events)) let it follow sign-ups and delete the identity when a
   person deletes their Aval account.

The per-address limits (`AVAL_OPEN_RATE_LIMIT`, `AVAL_NEW_PEOPLE_PER_IP_PER_DAY`, the public agent
routes) need `AVAL_CLIENT_IP_HEADER` behind a proxy; without it every client shares the proxy's
address.

### Verified e-mail

With open sign-up, an account the provider has not verified could be anyone's address. So with
`AVAL_OPEN_SIGNUP=true` the instance requires a verified e-mail by default
(`AVAL_REQUIRE_VERIFIED_EMAIL`, set it to `false` to opt out, or to `true` on a closed instance).
The PWA always asks for the `email` scope (with `openid profile` and `AVAL_OIDC_EXTRA_SCOPES`) so the
provider can send `email_verified`. Aval reads it from the id_token and, when the provider leaves it
out of the id_token, from userinfo. If the provider never reports it, every sign-in is refused: make
sure it does (some providers only include profile and e-mail claims in the id_token when told to, or
only in userinfo; both work).

A refused sign-in answers `403 email_not_verified` on `POST /api/signin/finish`. No person, device or
sign-up count is created, so the person simply confirms the e-mail and signs in again. Devices
already signed in keep their token.

### Extra CSP sources

The server sends a strict `Content-Security-Policy`: scripts from the instance only, `fetch` to the
instance and the OIDC issuer. If your edge injects something into the PWA, such as a CDN's
analytics beacon, add its origins instead of loosening the policy. For example, for a beacon loaded
from one origin that reports to another:

```sh
AVAL_CSP_SCRIPT_SRC=https://static.cloudflareinsights.com
AVAL_CSP_CONNECT_SRC=https://cloudflareinsights.com
```

Only `https` origins are accepted (a leading `*.` is the only wildcard); a keyword, a path or a
plain `http` origin is a startup error.

**Stopping a person.** Add their `sub` to `AVAL_BLOCKED_SUBJECTS` and restart: their devices
and agent keys stop at once (`403 subject_not_allowed`) and they cannot sign in again. Disabling the
account at the identity provider is not enough on its own, because a device already signed in keeps
its token.

**Your webhooks do not see everyone.** With open sign-up, a webhook destination without `origins`
receives only the requests of `AVAL_DEFAULT_OWNER` (and unowned ones from before ownership);
without a default owner, none that belong to a person. Other people are told about their own
requests by push, including failed executions ([webhooks.md](webhooks.md#open-sign-up)). Give
`origins` to destinations meant for your own env credentials, and say in your privacy page what
your receivers keep.

### Checklist before opening sign-up

1. Set the guards (they do nothing unset): `AVAL_MAX_PEOPLE`, `AVAL_NEW_PEOPLE_PER_DAY`,
   `AVAL_NEW_PEOPLE_PER_IP_PER_DAY`, `AVAL_PERSON_REQUESTS_PER_HOUR`, `AVAL_MAX_KEYS_PER_PERSON`
   (lower than the default 20) and `AVAL_RETENTION_DAYS`. With APNs, consider
   `AVAL_PUSH_SHOW_TITLE=0`.
2. Identity provider: require e-mail verification and turn on its bot protection for
   self-registration; every account there can become an Aval person. Keep
   `AVAL_REQUIRE_VERIFIED_EMAIL` on (the default with open sign-up) and check that the provider
   reports `email_verified` in the id_token or userinfo ([Verified e-mail](#verified-e-mail)). If
   the provider needs a scope to route new accounts to the right organization, set
   `AVAL_OIDC_EXTRA_SCOPES`.
3. Edge: set `AVAL_CLIENT_IP_HEADER` to a header the edge overwrites, make the origin reachable only
   through the edge, and add edge rate limits on `/api/signin/*`, `/api/passkey/*`,
   `/api/watch/enroll/*`, `/v2/*` and `/mcp` (Aval's own limits are in memory, per process, so they
   multiply with replicas). Keep `/rs/*` hosts internal.
4. Webhooks: `origins` on destinations meant for your env credentials, no `include_action` where
   strangers' content would land (destinations without `origins` already receive only the default
   owner's requests).
5. Pages: `AVAL_PAGES_DIR` with Terms and a Privacy Policy that names your webhook receivers, the
   retention period, the 2-day address hashes of the sign-up limits and what account deletion
   removes.
6. Keep `AVAL_BLOCKED_SUBJECTS` at hand (see above) and watch the logs for slow notification rounds.

## Retention

With `AVAL_RETENTION_DAYS=N`, the notification round (at most once an hour, one replica at a time,
in batches of 500) deletes, when every timestamp of the row is older than N days:

1. requests in a final state (approved, answered, denied, expired, cancelled), by `decided_at`,
   `expires_at` and the result's `executed_at`, with their events, receipts, callback and webhook
   deliveries. Open requests are never touched, nor a request whose standing approval is still on
   the books;
2. standing approvals revoked, expired or used up;
3. signed batches none of whose requests remain, delivered or dead webhook deliveries, and
   instance events not tied to a request (sign-ins, passkeys created, agent keys created).

Devices, passkeys and agent keys are kept: they go with account deletion or revocation.

## Terms and Privacy pages

With `AVAL_PAGES_DIR`, `terms.md` and `privacy.md` in that directory (either or both) are served at
`<AVAL_PUBLIC_ORIGIN>/terms` and `/privacy` as plain pages in the PWA's colors; an absent file is a
404. The files are read at most once a minute (edit them without a restart). The first `# heading`
becomes the page title. Only a small Markdown subset is rendered: `#`/`##`/`###` headings,
paragraphs, `-` and `1.` lists, `---`, `**bold**`, `*italics*`, `` `code` `` and links to `https:`,
`http:`, `mailto:` or relative paths. Everything else, raw HTML included, is shown as text.

When a page exists, the PWA sign-in screen says "By continuing you agree to the Terms and Privacy
Policy" with links, and Settings links them too. `GET /api/config` carries
`pages: { terms, privacy }` (absolute URL, or `null` when absent) for other clients.

## Running under a path

`AVAL_PUBLIC_ORIGIN` may carry a path, e.g. `https://aval.example.com/a/acme`. Then everything lives
under `/a/acme/`: the PWA and its assets, `/api/*`, `/v2/*`, `/mcp`, `/rs/*`, `/health` and
`/.well-known/aval-jwks.json`. Decision links (`url`), push targets, the receipt `iss`
(`https://aval.example.com/a/acme`), the OIDC redirect (`<AVAL_PUBLIC_ORIGIN>/signin`), the service
worker scope and the manifest `start_url`/`scope` all follow. `/a/acme` redirects to `/a/acme/`;
anything outside the path is a 404. The edge forwards the path unchanged (no stripping).

- The WebAuthn RP ID stays the host, so one passkey works for every instance on that host. Device
  tokens, data and receipt keys do not: each instance has its own database and enrollment. In the
  browser each instance keeps its own local storage and caches.
- `/.well-known/apple-app-site-association` must be at the host root, so Aval does not serve it under
  a path. The host operator serves it, listing each instance's paths (`/a/acme/d/*`, `/a/acme/`).
- The built PWA (`dist/web`) is the same for any path: it uses relative URLs, and the server rewrites
  `index.html` and the manifest for the path and adds `<meta name="aval-base" content="/a/acme/">`,
  which the app reads at runtime.

### Embedding

`createApp(deps)` (`src/server/app.ts`) returns a Hono app whose routes are relative to the path of
`deps.cfg.publicOrigin`. A host app mounts it at that same path; pass `webDir` to serve the PWA too:

```ts
import { Hono } from "hono"
import { createApp } from "./src/server/app.js"
import { basePathOf } from "./src/server/util.js"

const publicOrigin = "https://aval.example.com/a/acme"
const acme = createApp({ db, cfg: { publicOrigin, /* … */ }, signer, identity, push, webDir: "dist/web" })

const host = new Hono()
host.route(basePathOf(publicOrigin), acme) // "/a/acme"; Hono's basePath() works the same way
// host.route("/a/beta", createApp({ db: otherDb, cfg: { publicOrigin: "https://aval.example.com/a/beta", … }, … }))
```

The mount path must equal the path of `publicOrigin`. Give each instance its own database, receipt
key (`receiptSigner(jwk, publicOrigin)`) and notifier (`createNotifier({ …, basePath })`, so push
targets carry the path). Several instances in one process are independent apps; nothing is shared
between them.

## `AVAL_POLICY`

```jsonc
{
  // Default for any credential (product default: may open requests, 30 per hour, 50 open at most).
  "default_client": { "can_open": true, "per_hour": 30, "max_pending": 50 },
  // Per credential (overrides the default field by field).
  "clients": { "coordinator": { "per_hour": 100 } },
  // Resource servers: credentials that do not open requests, only check and consume receipts of
  // other requesters (see below).
  "resource_servers": { "gateway": { "types": ["aval_action"], "origins": ["coordinator"] } }
}
```

- `can_open`: may open requests (`POST /v2/requests`, MCP `request_approval`/`ask_question`).
  `per_hour` and `max_pending`: limits per credential (429 `slow_down` beyond them).
- A requester only sees its own requests; there is no cross-origin reading.
- `resource_servers.<name>.types`: detail types it may execute (in practice `["aval_action"]`).
  `origins`: only receipts of requests opened by these credentials (absent = any).

**Keys from the removed v1 API** are accepted and ignored, so an existing policy keeps loading (the
ones found are logged at startup): `risk_patterns`, `alt_decision`, `executors`, `action_handlers`,
`clients.*.can_read_all`, `clients.*.can_decide_alt` and `resource_servers.*.channels`. Aval no
longer classifies risk, decides outside an enrolled device, or builds commands from templates.

## Resource servers

A service that **executes** the action on the requester's behalf (e.g. a gateway that holds the
token of a messaging channel, which the agent never sees). It has its own credential
(`AVAL_CLIENT_SECRET_<NAME>`) and an entry in `resource_servers`. With that entry it does **not**
open requests nor use `/v2/*` or `/mcp`: only `/rs/*`, and only for the listed types and origins.

Flow (OAuth resource server pattern with RAR):

1. The requester has an approved request and its receipt (in the result of `POST /v2/requests`,
   `GET /v2/requests/:id`, the MCP tools or the callback). It sends the receipt and the action to the
   service, which must execute exactly the approved tool and input (with the approver's edits).
2. The service calls `POST /rs/grants/consume` with
   `{ "receipt", "action": { "type": "aval_action", "tool", "input" } }`. Aval checks the receipt's
   signature and validity, the allowed origin and type, and that `tool` and `input` are **exactly**
   the approved ones (canonical JSON). Then it consumes that action (each approved action is single
   use; the others of a batch stay available). Answers
   `{ ok, decision_id, origin, decided_via, action_hash, uses, max_uses }`, or 401/403/404/409.
3. Only with `ok` the service executes. Then it reports the result with
   `POST /rs/decisions/:id/result` (`{ "status": "ok"|"failed", "summary" }`).
