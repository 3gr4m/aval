# Aval

**Human-in-the-loop approvals for AI agents.** An agent that needs to do something sensitive (send a
message on your behalf, delete a resource, pay a bill) **asks** Aval; you decide on your own devices
(an offline-capable PWA, plus official native iOS and Apple Watch apps distributed separately) and sign each batch of decisions
with a **passkey**; the agent gets the answer and a **signed receipt** that only covers the exact
action you approved.

## The promise

- **What you see is what you sign.** The WebAuthn challenge is the canonical hash (JCS, RFC 8785) of
  the batch on your screen. A different action means a different hash, which means no receipt for it.
- **Receipts are verifiable without trusting the server.** Each receipt is a JWS that carries the
  approver's passkey assertion over the batch, so whoever executes the action and knows the
  approver's passkey public key can check that this exact tool and input were approved, without
  relying on the Aval server ([docs/api-v2.md](docs/api-v2.md#receipts)).
- **Aval does not judge what is asked:** no risk classification, no urgency levels. The requester
  describes the action and says how to notify (`notify: "now" | "later"`); the approver decides.
- **Denying is not signed:** only approving asks for the biometric; a denial grants nothing.

## Features

- **One request API**, over HTTP ([docs/api-v2.md](docs/api-v2.md)) or as MCP tools at `/mcp` for any
  AI harness ([docs/mcp.md](docs/mcp.md)). Four kinds: an exact action, an action with editable
  content (message, e-mail…), questions, and a batch of actions.
- **Standing approvals:** a request may ask that identical later requests from the same requester be
  approved at once, for N uses and/or a duration; the approver sees and signs that too, and can
  revoke it.
- **Offline-first PWA:** decide offline, sign when back online; Web Push notifications.
- **Integrations:** per-request callbacks and instance webhooks, both signed with
  Standard Webhooks ([docs/webhooks.md](docs/webhooks.md)).
- **Bring your own identity provider:** any OpenID Connect provider signs people in; it is the only
  sign-in. A passkey on the device is only for approving and for changes to the account.

## Quick start

Aval is a plain Node.js app: build it with npm, run it with Node 22 next to a Postgres database.

```bash
npm ci && npm run build      # typecheck, tests, PWA and server bundle into dist/
node dist/server.mjs         # needs the environment below
```

`dist/` is self-contained (the server is a single bundled file, no `node_modules` at runtime), so
deploying is copying `dist/` and `package.json` to the host. The fastest way to try it is the Docker
Compose example with Postgres ([examples/docker-compose.yml](examples/docker-compose.yml)), which
runs the stock `node:22` image over your build:

```bash
npm ci && npm run build
cp examples/.env.example examples/.env     # fill it in
docker compose -f examples/docker-compose.yml --env-file examples/.env up
```

Required environment (full reference in [docs/config.md](docs/config.md)):

| Variable | What |
|---|---|
| `AVAL_DATABASE_URL` | Postgres connection string; the schema is applied at boot |
| `AVAL_PUBLIC_ORIGIN` | Where approvers open the PWA (`https://aval.example.com`, or under a path: `https://aval.example.com/a/acme`, see [docs/config.md](docs/config.md#running-under-a-path)); passkeys need https except on localhost |
| `AVAL_INTERNAL_HOSTS` | Hosts that may call the agent API (`/v2`, `/mcp`, `/rs`); keep them off the internet (or expose `/v2` and `/mcp` with `AVAL_AGENT_ROUTES=public`) |
| `AVAL_RECEIPT_KEY` | Ed25519 private JWK that signs receipts (public key at `/.well-known/aval-jwks.json`) |
| `AVAL_OIDC_ISSUER`, `AVAL_OIDC_CLIENT_ID` | OIDC provider and public (PKCE) client used to enroll devices |
| `AVAL_ALLOWED_SUBJECTS` | OIDC `sub` values of the people who may use it (or `AVAL_OPEN_SIGNUP=true`) |
| `AVAL_CLIENT_SECRET_<NAME>` | Optional: one bearer token per requester (agent, gateway, machine), owned by `AVAL_DEFAULT_OWNER` |

Then sign in to the PWA, create your signing passkey, and point an agent at the internal host (or
create an agent key in Settings).

One instance can serve several people. Each person signs in with their normal OIDC login, creates a
signing passkey on their devices and sees only their own requests, devices, standing approvals and
agent keys; requests opened with a person's agent key (or, for the instance credentials, the default
owner's) go to that person alone. There are no accounts or tenants to manage beyond the identity
provider: one server, one database ([docs/config.md](docs/config.md#people-and-ownership)).

To open sign-up to anyone (`AVAL_OPEN_SIGNUP=true`), the instance has optional guards, all off
unless set: a cap on people and on new people per day and per network, requests per person per
hour, agent keys per person, a retention period for finished requests, your Terms and Privacy
Policy pages (shown on the sign-in screen), and `person.created` / `person.deleted` webhooks so
your identity provider can follow sign-ups and account deletions
([docs/config.md](docs/config.md#opening-sign-up)). Open sign-up also requires a verified e-mail
at sign-in by default (`AVAL_REQUIRE_VERIFIED_EMAIL`,
[docs/config.md](docs/config.md#verified-e-mail)).

A Docker Swarm example (stock Node image, the built `dist/` on a host directory, configuration in
Docker secrets) is in [examples/docker-swarm](examples/docker-swarm).

## Agent side

Each requester (agent, gateway or machine) has its own credential (`AVAL_CLIENT_SECRET_<NAME>` on the
server, a bearer token on the agent). The agent routes only answer on the internal hosts
(`AVAL_INTERNAL_HOSTS`).

**From an AI harness (MCP):** add the server once and the agent gets the tools
`request_approval`, `ask_question`, `get_request`, `list_requests`, `cancel_request` and
`report_result`:

```bash
claude mcp add --transport http aval https://aval.internal.example/mcp \
  --header "Authorization: Bearer $AVAL_TOKEN"
```

**Over HTTP:** open a request and hold for the decision (or pass a `callback` and get the result
POSTed later):

```bash
curl -s https://aval.internal.example/v2/requests -H "Authorization: Bearer $AVAL_TOKEN" \
  -H 'content-type: application/json' -d '{
    "kind": "action_with_content",
    "title": "Send a chat message to Maria",
    "action": { "tool": "chat.send", "input": { "to": "+1 555 0100" } },
    "content": { "text": "Hi Maria, confirming our meeting tomorrow at 10 am.", "editable": true },
    "wait": 50
  }'
# 200 → { "state": "approved", "content": { "text": "…", "edited": false }, "receipt": "<JWS>", … }
# 202 → still pending: GET /v2/requests/<id>?wait=50 until it is final
```

Execute exactly what the result says (the approved tool and input, with the approver's edits), then
report it with `POST /v2/requests/<id>/result`. A service that executes on the agent's behalf (a
**resource server**) checks and consumes the receipt at `/rs/grants/consume`
([docs/config.md](docs/config.md#resource-servers)).

## Sign-in and passkeys

Signing in is the identity provider alone: the device gets a token that reads the inbox and denies.
Approving takes a passkey **on that device** (platform authenticator with user verification; the
PWA never offers a phone nearby through a QR code). On the first approval the device uses a passkey
of the account it already has (synced) or creates one there, within 60 minutes of its sign-in (later
it signs in again first). Creating an agent key, revoking another device or a passkey, and deleting
the account also take a passkey confirmation ([docs/config.md](docs/config.md#people-and-ownership)).

Not every passkey provider signs by the WebAuthn standard. Some third-party password managers create
the passkey (attestation `none` does not check a signature), but every later signature fails
(`bad_signature`); platform keychains work. Therefore:

- the provider's AAGUID is stored with the credential and logged when it is created;
- signing only offers the account's live passkeys, as passkeys of this device (`allowCredentials`
  with the `internal` transport and the `client-device` hint);
- a passkey that does not sign is reported on the first approval, with the way out: sign this
  device out, sign in again and create the passkey in the system keychain;
- if the device is revoked, the PWA clears its local state and goes back to sign-in.

On iOS, without iCloud Keychain turned on (Settings → General → AutoFill & Passwords), the system
only offers "Other devices" (QR/security key) when creating the passkey.

## API (summary)

| Route | Who | What |
|---|---|---|
| `POST /v2/requests` | agent | opens a request (`action`, `action_with_content`, `decision`, `batch`); holds for the decision (`wait`) or answers at once with `callback` |
| `GET /v2/requests` | agent | its own requests, newest first (filters: state, session, ref, executed) |
| `GET /v2/requests/:id?wait=N`, `POST …/cancel`, `POST …/result` | agent | hold and re-ask; cancel; execution result |
| `POST /mcp` | agent (MCP client) | the same API as MCP tools (Streamable HTTP, stateless) |
| `POST /rs/grants/consume`, `POST /rs/decisions/:id/result` | resource server | checks and consumes a receipt (exact tool and input, one use per action); reports the result |
| `/api/*` | PWA / native apps | sign-in (OIDC), passkey creation and confirmation, inbox, signed batches, push, devices |
| `GET /api/standing`, `POST /api/standing/:id/revoke` | device (not the watch) | standing approvals: list and revoke |
| `/api/agent-keys`, `/api/me/delete` | device (not the watch) | the person's agent keys (list, revoke; create with a passkey confirmation); account deletion (passkey confirmation) |
| `/api/watch/*`, `POST /api/batches` with `watch_sig` | watch | approve on the wrist: a Secure Enclave key enrolled with the passkey signs the same batch challenge ([docs/watch.md](docs/watch.md)) |
| `POST /api/decisions/:id/deny` | device or watch | denies without signing (denying grants nothing); same state, events and webhooks as a batch |
| `GET /.well-known/aval-jwks.json` | anyone | public key of the receipts |

`/v2/*`, `/mcp` and `/rs/*` only answer on the internal port (`AVAL_INTERNAL_PORT`) or, without it,
on the hosts in `AVAL_INTERNAL_HOSTS` (`/v2/*` and `/mcp` also on the public origin with
`AVAL_AGENT_ROUTES=public`). The v1 API
(`/agent/*`, CIBA) and its CLI were removed; see
[docs/api-v2.md](docs/api-v2.md#removed-in-this-version).

## Layout

| Folder | What |
|---|---|
| `src/core` | Rules shared by the PWA and the server (and by native clients): JCS, hashes, batch challenge, grants. **Change here, change everywhere** (fixtures prove native clients match). |
| `src/server` | API (Hono + Postgres): API v2 (`v2.ts`), MCP (`mcp.ts`), policy (`policy.ts`), receipts (JWS EdDSA), notifications (Web Push, APNs), webhooks and callbacks |
| `src/web` | PWA (Preact + Vite): inbox, detail, review/sign, offline (SW + IndexedDB) |
| `test` | Core + API end to end with in-memory Postgres (PGlite), a software WebAuthn authenticator and a real webhook receiver |

## Development

```bash
npm ci
npm test            # no network or external database
npm run build       # typecheck + tests + PWA + dist/server.mjs
```

The build runs the tests: a broken test never reaches an environment.

**PWA end to end without an OIDC provider or database:** `scripts/dev-server.ts` starts the API with
in-memory Postgres and a fake OIDC provider (the command is in the file header). The whole flow runs
in Chromium with a virtual authenticator (CDP `WebAuthn.addVirtualAuthenticator`): enroll → open
requests over `/v2/requests` (`http://127.0.0.1:8099`, token `dev`) → decide → sign, including
deciding offline.

## Apps

The PWA is the reference client and is served by the server itself. Official iOS and Apple Watch
apps exist, but they are closed source and not part of this repository. The server supports them
(and any other native client) through documented APIs: native push enrollment (APNs) and Universal
Link association (`AVAL_APPLE_APP_IDS`), and approving on the wrist with a device-held key, see
[docs/watch.md](docs/watch.md).

## Licensing

Aval is free software.

| Paths | License |
|---|---|
| Everything not listed below (server `src/server`, PWA `src/web`, tests, examples, docs) | [AGPL-3.0-only](LICENSE) |
| `src/core` (canonical JSON, hashing, the signing protocol), `docs/api-v2.md`, `docs/mcp.md` (the protocol docs) | [Apache-2.0](LICENSE-APACHE) |

The protocol pieces are Apache-2.0 so that agents, gateways and resource servers can implement or
embed them without copyleft obligations. Each source file carries an SPDX header.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Report
vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
