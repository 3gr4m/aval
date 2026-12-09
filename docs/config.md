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
| `AVAL_INTERNAL_HOSTS` | Hosts (comma-separated) that may call the agent routes (`/v2/*`, `/mcp`) and the resource server routes (`/rs/*`). Any other `Host` gets 404 there. Use a name only reachable on the private network. |
| `AVAL_RECEIPT_KEY` | Ed25519 private JWK (`{"kty":"OKP","crv":"Ed25519","d":…,"x":…,"kid":…}`) that signs the receipts. The public key is served at `/.well-known/aval-jwks.json`. |
| `AVAL_OIDC_ISSUER` | OIDC issuer that authorizes **device enrollment** (keys from the discovery `jwks_uri`). The id_token must be signed with an asymmetric algorithm and carry the `nonce` the PWA sent with that login. |
| `AVAL_OIDC_CLIENT_ID` | Public (PKCE) client of the PWA at that issuer. Redirect: `<AVAL_PUBLIC_ORIGIN>/signin`. |
| `AVAL_ALLOWED_SUBJECTS` | `sub` values (comma-separated) of the approvers: who may enroll a device and keep using it. Every call with a device token and every passkey login checks the subject against this list, so removing a subject stops their devices, watches and passkeys at once (`403 subject_not_allowed`; their rows stay until revoked). All listed subjects are interchangeable approvers: each one sees, approves and denies every request and manages every standing approval; the receipt's `sub` records who signed. |
| `AVAL_CLIENT_SECRET_<NAME>` | One per requester (agent/daemon) or resource server. `<NAME>` becomes the client name in lowercase, with `_` → `-`. |

## Optional

| Variable | Default | What |
|---|---|---|
| `AVAL_RP_ID` | host of `AVAL_PUBLIC_ORIGIN` | WebAuthn RP ID (never includes the path). Changing it invalidates the enrolled passkeys. |
| `AVAL_OIDC_MAX_AGE` | `600` | Maximum age (s) of the id_token at enrollment. |
| `AVAL_VAPID_PUBLIC_KEY` / `AVAL_VAPID_PRIVATE_KEY` | — | Web Push. Without them there is no Web Push. Changing them invalidates the subscriptions (the device turns notifications on again in Settings). |
| `AVAL_APNS_KEY` / `AVAL_APNS_KEY_ID` / `AVAL_APNS_TEAM_ID` / `AVAL_APNS_TOPIC` | — | Native push (APNs) for the iOS app: the Apple team's `.p8` key (PEM; a literal `\n` becomes a line break), key id, team id and the app's bundle ID. Without them, Web Push only. The app sends its token after login; each token records whether it is sandbox (development build) or production. |
| `AVAL_APPLE_APP_IDS` | — | App IDs (`TEAMID.bundle.id`, comma-separated) served at `/.well-known/apple-app-site-association`: Universal Links (`/d/<id>` opens in the app) and passkeys of the same RP ID inside the app. Empty = 404. The edge must serve this route with a direct 200 (no redirect or login). Only without a path in `AVAL_PUBLIC_ORIGIN`; under a path the host operator serves it (see below). |
| `AVAL_VAPID_SUBJECT` | `AVAL_PUBLIC_ORIGIN` | `mailto:` or `https:` contact of the operator. |
| `AVAL_POLICY` | (product default) | Policy as JSON, see below. |
| `AVAL_WEBHOOKS` | — | Outgoing instance webhooks as JSON, see [webhooks.md](webhooks.md). |
| `AVAL_TZ` | `UTC` | Time zone of the digest hours. |
| `AVAL_DIGEST_HOURS` | `9,18` | Hours (in that time zone) when the digest push of `notify: "later"` requests goes out. |
| `AVAL_CALLBACK_ALLOW_PRIVATE` | — | `1` lets API v2 callbacks target `http` and private addresses (self-hosted setups calling back into their own network). Default: public `https` only. See [api-v2.md](api-v2.md#callbacks). |
| `AVAL_CLIENT_IP_HEADER` | — (socket address) | Request header holding the client address, used by the per-address limits below. It must be a header your edge **sets and overwrites** (a client-supplied value would let anyone pick an address): behind a CDN that sets it, e.g. `cf-connecting-ip`; behind a proxy that overwrites it, `x-real-ip`. For a comma-separated header the first entry counts, which is only safe if the edge replaces the whole header. Without it, the TCP peer is used (behind a proxy that is the proxy itself, so every client shares one budget). |
| `AVAL_OPEN_RATE_LIMIT` | `30` | Calls per minute per client address to the routes anyone can call that create tickets: `POST /api/login/options`, `/api/enroll/options`, `/api/watch/enroll/start`. Over it: `429 slow_down` with `Retry-After`. In memory, per process. Live watch enrollments are also capped at 3 per address (200 in all). Expired login/enrollment tickets and watch enrollments are purged on those routes and every 10 minutes. |
| `AVAL_MAX_BODY_BYTES` | `262144` (256 KiB) | Largest request body on every route (`/api/*`, `/v2/*`, `/mcp`, `/rs/*`); larger is `413 payload_too_large` before the body is read. Keep a matching limit at the edge. |
| `AVAL_CSP_CONNECT_SRC` | — | Extra origins (space- or comma-separated) the PWA may `fetch`, added to the `Content-Security-Policy` `connect-src` (which already has the instance and the origin of `AVAL_OIDC_ISSUER`). Needed when the provider's token endpoint is on another origin than the issuer. |
| `AVAL_PUSH_SHOW_TITLE` | `1` | `0` sends push notifications without request titles or requester names ("N decisions are waiting for you."; the nudge says "Open to decide."). APNs payloads reach Apple in clear; Web Push is end-to-end encrypted either way. |

Every response carries `Content-Security-Policy` (`default-src 'self'`, scripts from the instance
only, no framing: `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`,
`Referrer-Policy: no-referrer`, `X-Frame-Options: DENY` and a restrictive `Permissions-Policy`.

Each requester credential holds at most 20 long-poll calls (`wait`) at once; beyond that the call
answers at once (`202` pending with `retry_after: 5`).

`AVAL_ESCALATE_AFTER_S` (v1) is no longer read.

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
