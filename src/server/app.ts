// SPDX-License-Identifier: AGPL-3.0-only
// Aval routes. Two audiences, separated by host:
//   /v2/*, /mcp  agents (API v2 over HTTP or MCP), on the internal hosts (and on the public one with
//                AVAL_AGENT_ROUTES=public, rate limited)
//   /rs/*        resource servers (they consume receipts), only on the internal hosts
//   /api/*       the approver's device (PWA, app, watch), on the public host
// Ownership: every request belongs to one person (an OIDC subject). A device sees and acts on its
// subject's requests only; an agent credential belongs to one person (env credentials to the default
// owner, PWA-created ones to whoever created them) and opens requests for that person.
import { Hono, type Context, type MiddlewareHandler } from "hono"
import { bodyLimit } from "hono/body-limit"
import { createLocalJWKSet, jwtVerify } from "jose"
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransport,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server"
import { b64url } from "../core/b64.js"
import { canonicalize } from "../core/jcs.js"
import { forbiddenChar } from "../core/text.js"
import { batchChallenge, batchChallengeB64, GrantError, grantedHash, keyFingerprint, validateGranted, WATCH_POLL_PREFIX, watchEnrollChallengeB64 } from "../core/aval.js"
import type { BatchItem, Granted } from "../core/types.js"
import type { Db } from "./db.js"
import { Policy } from "./policy.js"
import { expireDue, MAX_PUSH_PER_DEVICE, MAX_PUSH_PER_PERSON, type PushSender } from "./push.js"
import { createReceipts, type ReceiptSigner } from "./receipts.js"
import { basePathOf, logEvent, originOf, randomToken, readBody, safeEqual, sha256hex, stripBase } from "./util.js"
import { mountWeb } from "./web.js"
import { randomInt } from "node:crypto"
import { audienceOf, failureDismissed, pendingRetry, toView, type DecisionRow } from "./views.js"
import { EmailNotVerifiedError, IdentityError, type IdentityVerifier } from "./identity.js"
import type { Emitter } from "./webhooks.js"
import { mountPages, pagesPresent } from "./pages.js"
import { parseWatchKey, publicKeySha256, verifyWatchSig, WatchKeyError } from "./watch.js"
import { enqueueCallback, enqueueSignal } from "./callbacks.js"
import { mountV2, onV2Decided, type Requester } from "./v2.js"
import { mountMcp } from "./mcp.js"
import { clientAddress, DEFAULT_MAX_BODY_BYTES, DEFAULT_OPEN_RATE_LIMIT, purgeExpired, RateLimiter, siteBucket } from "./limits.js"

export interface AppConfig {
  /**
   * Public URL of the instance, optionally with a path (`https://aval.example.com/a/acme`): receipt
   * `iss`, decision links and push targets derive from it. With a path, mount the app there
   * (`host.route("/a/acme", app)`); routes are registered relative to it.
   */
  publicOrigin: string
  rpId: string
  internalHosts: string[]
  /**
   * Set when the server listens on a separate internal port (AVAL_INTERNAL_PORT): the internal routes
   * (/rs/*, and the agent routes when they are internal) answer only on that listener, which marks its
   * requests with `env.avalInternal`. The Host header no longer decides. Unset: decided by Host
   * (`internalHosts`), which only holds when the edge never forwards a client's Host to the instance.
   */
  internalListener?: boolean
  clients: Map<string, string>
  /** `extraScopes` (AVAL_OIDC_EXTRA_SCOPES): added by the PWA to `openid profile email` at sign-in. */
  oidc: { issuer: string; clientId: string; extraScopes?: string[] }
  vapidPublicKey: string | null
  /** Instance with native push (APNs) configured. */
  apns?: boolean
  /** App IDs served in the apple-app-site-association; empty = the route answers 404. */
  appleAppIds?: string[]
  /** v2 callbacks may target http and private addresses (AVAL_CALLBACK_ALLOW_PRIVATE=1). */
  callbackAllowPrivate?: boolean
  /**
   * AVAL_ALLOWED_SUBJECTS: when set, devices and passkeys of a subject no longer listed stop working
   * (sign-in and device auth refuse them). Empty or absent: no check beyond the sign-in.
   */
  allowedSubjects?: string[]
  /**
   * AVAL_BLOCKED_SUBJECTS: people the operator stopped, with or without open sign-up. Refused at
   * sign-in, on every device call and on every agent call with their credentials.
   */
  blockedSubjects?: string[]
  /** Header with the client address set by the edge (AVAL_CLIENT_IP_HEADER); absent = socket address. */
  clientIpHeader?: string
  /** Calls per minute per address to the routes anyone can call (AVAL_OPEN_RATE_LIMIT). */
  openRateLimit?: number
  /** Largest request body, in bytes (AVAL_MAX_BODY_BYTES). */
  maxBodyBytes?: number
  /** Extra origins the PWA may fetch (CSP connect-src), besides itself and the OIDC issuer. */
  cspConnectSrc?: string[]
  /** Extra origins scripts may load from (CSP script-src), besides the instance itself. */
  cspScriptSrc?: string[]
  /** Concurrent long-poll holds per requester credential (beyond that, answers at once). */
  maxHoldsPerClient?: number
  /** Push bodies carry the request title (AVAL_PUSH_SHOW_TITLE, default true). */
  pushShowTitle?: boolean
  /**
   * Owner (OIDC subject) of the `clients` credentials (AVAL_DEFAULT_OWNER). Absent: the only subject
   * of `allowedSubjects`, if there is exactly one; otherwise those credentials are refused.
   */
  defaultOwner?: string | null
  /** AVAL_OPEN_SIGNUP: any subject of the issuer may enroll and use devices (no allow-list check). */
  openSignup?: boolean
  /** AVAL_AGENT_ROUTES: `public` also serves /v2/* and /mcp on the public host (default `internal`). */
  agentRoutes?: "public" | "internal"
  /** Calls per minute per address and per credential on the public agent routes (AVAL_AGENT_RATE_LIMIT). */
  agentRateLimit?: number
  /** Base URL of the agent routes shown with a new agent key (AVAL_AGENT_BASE_URL). */
  agentBaseUrl?: string | null
  /** Open sign-up limits (absent = no limit): people in all, new people per UTC day, per client address per UTC day. */
  maxPeople?: number
  newPeoplePerDay?: number
  newPeoplePerIpPerDay?: number
  /** Requests opened per person per rolling hour, across all their credentials (AVAL_PERSON_REQUESTS_PER_HOUR). */
  personRequestsPerHour?: number
  /** Live agent keys per person (AVAL_MAX_KEYS_PER_PERSON, default 20). */
  maxKeysPerPerson?: number
  /** Directory with `terms.md` / `privacy.md` served at `/terms` and `/privacy` (AVAL_PAGES_DIR). */
  pagesDir?: string
  version: string
}

export interface Deps {
  db: Db
  cfg: AppConfig
  signer: ReceiptSigner
  identity: IdentityVerifier
  push: PushSender
  policy?: Policy
  emitter?: Emitter
  /** Long-poll: interval between database queries (ms). */
  pollMs?: number
  /** Built PWA (`dist/web`) to serve under the same prefix; absent = API only. */
  webDir?: string
  /** Extra credential names people may not give their agent keys (AVAL_POLICY clients, webhook origins). */
  reservedClientNames?: string[]
}

type Vars = { client: string; requester: Requester; device: { id: string; subject: string; credential_id: string | null; kind: string; public_key: Buffer | null; created_at: Date } }

/** Pending watch enrollments live this long (pairing code shown on the watch). */
const WATCH_ENROLL_TTL_MIN = 10
/**
 * Live enrollments at most (the start route is unauthenticated), in all and per client address (an
 * IPv6 client counts as its /48 here). The overall cap only bounds the table: it is far above what one
 * party can hold with 3 per address, so filling it takes thousands of addresses.
 */
const WATCH_ENROLL_MAX = 5000
const WATCH_ENROLL_PER_SOURCE = 3

/**
 * After signing in with the identity provider, a device may create its passkey for this long. Later
 * it signs in again first: a device token alone never adds a passkey to the account.
 */
export const PASSKEY_SETUP_WINDOW_MIN = 60

/** Sensitive actions that take a fresh passkey check (POST /api/passkey/challenge, then the action). */
const STEP_UP_PURPOSES = ["agent_key", "revoke_device", "delete_account"] as const
type StepUpPurpose = (typeof STEP_UP_PURPOSES)[number]

/** Routes a watch device token may call (the rest of /api/* is for web devices). */
const WATCH_ROUTES = [/^\/api\/inbox$/, /^\/api\/batches$/, /^\/api\/decisions\/[^/]+(\/nudge|\/deny)?$/, /^\/api\/device\/forget$/]

const OPEN = ["pending", "delivered"]

/** The passkey was revoked or deleted between its read and the transaction that uses it. */
class CredentialGone extends Error {}

/**
 * ON CONFLICT guard for a push endpoint/APNs token already registered: it moves to the calling device
 * ($4 = its subject) unless it is held by a live device of another person.
 */
const NOT_ANOTHER_PERSON = (table: string) => `NOT EXISTS (SELECT 1 FROM devices o WHERE o.id = ${table}.device_id AND o.revoked_at IS NULL AND o.subject <> $4)`

/**
 * After registering a push endpoint or APNs token: keeps the newest MAX_PUSH_PER_DEVICE of the device
 * and MAX_PUSH_PER_PERSON across the person's devices (of that kind); older ones are dropped.
 */
async function keepNewestPush(q: Db["query"], table: "push_subscriptions" | "apns_tokens", key: "endpoint" | "token", dev: { id: string; subject: string }): Promise<void> {
  await q(`DELETE FROM ${table} WHERE ${key} IN (SELECT ${key} FROM ${table} WHERE device_id = $1 ORDER BY seq DESC OFFSET $2)`, [dev.id, MAX_PUSH_PER_DEVICE])
  await q(
    `DELETE FROM ${table} WHERE ${key} IN (
       SELECT t.${key} FROM ${table} t JOIN devices d ON d.id = t.device_id WHERE d.subject = $1 ORDER BY t.seq DESC OFFSET $2)`,
    [dev.subject, MAX_PUSH_PER_PERSON],
  )
}

/** Live passkey devices (browsers, apps) one person keeps; a new one retires the least recently used. */
export const MAX_DEVICES_PER_PERSON = 20

/** After a new passkey device of `subject`: retires the least recently used beyond the cap (watches apart). */
async function retireExtraDevices(q: Db["query"], subject: string): Promise<void> {
  const gone = await q<{ id: string }>(
    `UPDATE devices SET revoked_at = now() WHERE id IN (
       SELECT id FROM devices WHERE subject = $1 AND kind <> 'watch' AND revoked_at IS NULL
        ORDER BY coalesce(last_seen_at, created_at) DESC, created_at DESC OFFSET $2)
     RETURNING id`,
    [subject, MAX_DEVICES_PER_PERSON],
  )
  const ids = gone.rows.map((r) => r.id)
  if (!ids.length) return
  await q("DELETE FROM push_subscriptions WHERE device_id = ANY($1)", [ids])
  await q("DELETE FROM apns_tokens WHERE device_id = ANY($1)", [ids])
  for (const id of ids) await logEvent(q, null, "device_retired", { device_id: id })
}

/** Live agent credentials one person may hold, unless AVAL_MAX_KEYS_PER_PERSON says otherwise. */
const MAX_AGENT_KEYS = 20
const AGENT_KEY_NAME = /^[a-z0-9][a-z0-9-]{0,39}$/

/** Did this request come in on the internal listener (see AppConfig.internalListener)? */
function onInternalListener(c: Context): boolean {
  return (c.env as { avalInternal?: unknown } | undefined)?.avalInternal === true
}

function hostOf(c: Context): string {
  // Only the Host header (the reverse proxy preserves it). Not X-Forwarded-Host: a client coming through a CDN could forge it.
  return (c.req.header("host") ?? "").trim().replace(/:\d+$/, "").toLowerCase()
}

/**
 * Security headers on every response. The PWA has no inline script; styles may be inline (Preact
 * style attributes). It fetches itself and the OIDC issuer (discovery and token endpoint), plus any
 * extra origin configured (AVAL_CSP_CONNECT_SRC / AVAL_CSP_SCRIPT_SRC, e.g. a beacon the edge
 * injects). Nothing may frame it.
 */
function securityHeaders(cfg: Pick<AppConfig, "oidc" | "cspConnectSrc" | "cspScriptSrc">): MiddlewareHandler {
  let issuer = ""
  try {
    issuer = new URL(cfg.oidc.issuer).origin
  } catch {
    issuer = ""
  }
  const connect = [...new Set(["'self'", issuer, ...(cfg.cspConnectSrc ?? [])].filter(Boolean))].join(" ")
  const script = [...new Set(["'self'", ...(cfg.cspScriptSrc ?? [])])].join(" ")
  const csp = [
    "default-src 'self'",
    `script-src ${script}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    `connect-src ${connect}`,
    "worker-src 'self'",
    "manifest-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ")
  return async (c, next) => {
    await next()
    c.header("content-security-policy", csp)
    c.header("x-content-type-options", "nosniff")
    c.header("referrer-policy", "no-referrer")
    c.header("x-frame-options", "DENY")
    c.header("permissions-policy", "camera=(), microphone=(), geolocation=()")
  }
}

function apiError(c: Context, error: string, description: string, status: 401 | 403) {
  return c.json({ error, error_description: description }, status)
}

export function createApp(deps: Deps): Hono<{ Variables: Vars }> {
  const { db, cfg, signer, identity, push } = deps
  const policy = deps.policy ?? new Policy()
  const emitter: Emitter = deps.emitter ?? { decision: async () => {}, batch: async () => {}, person: async () => {} }
  const pollMs = deps.pollMs ?? 1500
  const receipts = createReceipts(db, signer)
  const app = new Hono<{ Variables: Vars }>()
  // Path prefix of the public origin ("" without one). Routes are registered relative to it: a host
  // mounts this app at the prefix (`host.route(base, app)`); route checks read the relative path.
  const base = basePathOf(cfg.publicOrigin)
  const relPath = (c: Context) => stripBase(c.req.path, base)
  // WebAuthn compares scheme, host and port only: passkeys work for any prefix on the same host.
  const webauthnOrigin = originOf(cfg.publicOrigin)
  // Every route: bounded request bodies (read before any handler), security headers.
  app.use("*", bodyLimit({ maxSize: cfg.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES, onError: (c) => c.json({ error: "payload_too_large", error_description: `body larger than ${cfg.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES} bytes` }, 413) }))
  app.use("*", securityHeaders(cfg))
  // Routes anyone can call: a per-address rate limit. Those that create tickets get the open limit;
  // those that consume them a wider one (a pairing watch polls until approved).
  const openLimiter = new RateLimiter(cfg.openRateLimit ?? DEFAULT_OPEN_RATE_LIMIT)
  const verifyLimiter = new RateLimiter(4 * (cfg.openRateLimit ?? DEFAULT_OPEN_RATE_LIMIT))
  // The OIDC nonce ticket precedes /api/signin/finish in every sign-in: its own budget, so a sign-in
  // does not count twice against the open limit.
  const signinLimiter = new RateLimiter(cfg.openRateLimit ?? DEFAULT_OPEN_RATE_LIMIT)
  for (const [path, limiter] of [
    ["/api/signin/start", signinLimiter], ["/api/watch/enroll/start", openLimiter],
    ["/api/signin/finish", verifyLimiter], ["/api/watch/enroll/poll", verifyLimiter],
  ] as const) {
    app.use(path, async (c, next) => {
      const wait = limiter.hit(clientAddress(c, cfg.clientIpHeader))
      if (wait) {
        c.header("retry-after", String(wait))
        return c.json({ error: "slow_down", error_description: "too many attempts from this address; wait a moment" }, 429)
      }
      await next()
    })
  }
  const allowed = cfg.allowedSubjects?.length && !cfg.openSignup ? new Set(cfg.allowedSubjects) : null
  /**
   * With an allow-list (and no open signup), only listed subjects keep using their devices, passkeys
   * and agent keys. A blocked subject (AVAL_BLOCKED_SUBJECTS) never does, and a subject starting with
   * `*` is never a person (reserved).
   */
  const blocked = new Set(cfg.blockedSubjects ?? [])
  const subjectAllowed = (subject: string) => !!subject && !subject.startsWith("*") && !blocked.has(subject) && (!allowed || allowed.has(subject))
  /** Owner of the env credentials (`clients`). */
  const defaultOwner = cfg.defaultOwner || (cfg.allowedSubjects?.length === 1 ? cfg.allowedSubjects[0]! : null)
  // Names a PWA-created credential may not take: they mean something instance-wide (policy, webhooks
  // and resource servers match credentials by name).
  const reservedNames = new Set<string>([
    ...cfg.clients.keys(),
    ...Object.keys(policy.resourceServers),
    ...Object.values(policy.resourceServers).flatMap((rs) => rs.origins ?? []),
    ...(deps.reservedClientNames ?? []),
  ])

  app.get("/health", async (c) => {
    try {
      await db.query("SELECT 1")
      return c.json({ ok: true, version: cfg.version })
    } catch {
      return c.json({ ok: false, version: cfg.version }, 503)
    }
  })

  const jwks = async (c: Context) => c.json(await signer.jwks())
  app.get("/.well-known/aval-jwks.json", jwks)

  // Universal Links (`/d/<id>` opens in the app) and passkeys in the app (same RP ID). Apple fetches this without following redirects.
  app.get("/.well-known/apple-app-site-association", (c) => {
    const apps = cfg.appleAppIds ?? []
    // Apple reads it at the host root only: under a prefix the host operator serves it (docs/config.md).
    if (!apps.length || base) return c.json({ error: "not_found" }, 404)
    return c.json({
      applinks: { details: [{ appIDs: apps, components: [{ "/": "/d/*" }, { "/": "/" }] }] },
      webcredentials: { apps },
    })
  })

  // ───────────────────────────── agents ─────────────────────────────

  // Agent credential (/v2/* and /mcp): on the internal hosts, and on the public host too with
  // AVAL_AGENT_ROUTES=public (then per-address and per-credential rate limits). The credential is an
  // env one (`clients`, owned by the default owner) or one a person created in the PWA (`avk_…`,
  // owned by that person). The v1 routes (/agent/*, CIBA) are gone: nothing is mounted there, so
  // they answer 404.
  const isInternal = (c: Context) => (cfg.internalListener ? onInternalListener(c) : cfg.internalHosts.includes(hostOf(c)))
  const agentLimit = cfg.agentRateLimit ?? 120
  const agentIpLimiter = new RateLimiter(agentLimit)
  const agentKeyLimiter = new RateLimiter(agentLimit)
  const slowDown = (c: Context, wait: number) => {
    c.header("retry-after", String(wait))
    return c.json({ error: "slow_down", error_description: "too many calls; wait a moment" }, 429)
  }
  const agentAuth: MiddlewareHandler<{ Variables: Vars }> = async (c, next) => {
    const internal = isInternal(c)
    if (!internal && cfg.agentRoutes !== "public") return c.json({ error: "not_found" }, 404)
    if (!internal) {
      const wait = agentIpLimiter.hit(clientAddress(c, cfg.clientIpHeader))
      if (wait) return slowDown(c, wait)
    }
    const auth = c.req.header("authorization") ?? ""
    const secret = auth.startsWith("Bearer ") ? auth.slice(7).trim() : ""
    let who: Requester | null = null
    let envClient: string | null = null
    for (const [name, value] of cfg.clients) if (secret && safeEqual(secret, value)) envClient = name
    if (envClient) {
      if (policy.resourceServers[envClient]) return apiError(c, "unauthorized_client", "a resource server may only use /rs/*", 403)
      if (!defaultOwner) return apiError(c, "invalid_client", "this credential has no owner (the operator sets AVAL_DEFAULT_OWNER)", 401)
      if (!subjectAllowed(defaultOwner)) return apiError(c, "subject_not_allowed", "the owner of this credential can no longer use this instance", 403)
      who = { client: envClient, owner: defaultOwner }
    } else if (secret.startsWith("avk_")) {
      const k = (
        await db.query<{ id: string; owner_subject: string; name: string; stale: boolean }>(
          "SELECT id, owner_subject, name, (last_used_at IS NULL OR last_used_at < now() - interval '1 minute') AS stale FROM agent_credentials WHERE secret_sha256 = $1 AND revoked_at IS NULL",
          [sha256hex(secret)],
        )
      ).rows[0]
      if (k && !subjectAllowed(k.owner_subject)) return apiError(c, "subject_not_allowed", "the owner of this credential can no longer use this instance", 403)
      // A name that became instance-wide after the key was created (a policy client, resource server
      // or webhook origin added later) would make the key act as that credential: refused.
      if (k && reservedNames.has(k.name)) return apiError(c, "invalid_client", `the name ${k.name} is now reserved on this instance; create a key with another name`, 401)
      if (k) {
        who = { client: k.name, owner: k.owner_subject, key: k.id }
        // last use, at most once a minute (no write per call under load)
        if (k.stale) await db.query("UPDATE agent_credentials SET last_used_at = now() WHERE id = $1", [k.id])
      }
    }
    if (!who) return apiError(c, "invalid_client", "invalid client credential", 401)
    if (!internal) {
      const wait = agentKeyLimiter.hit(`${who.key ?? who.client}`)
      if (wait) return slowDown(c, wait)
    }
    c.set("client", who.client)
    c.set("requester", who)
    await next()
  }

  // ───────────────────── resource servers (/rs/*) ─────────────────────
  // Whoever EXECUTES the action outside the agent (e.g. a gateway that holds the resource's
  // credential). The agent presents the receipt; the resource server asks here for the
  // confirmation and the single use.
  app.use("/rs/*", async (c, next) => {
    if (!isInternal(c)) return c.json({ error: "not_found" }, 404)
    const auth = c.req.header("authorization") ?? ""
    const secret = auth.startsWith("Bearer ") ? auth.slice(7).trim() : ""
    let client: string | null = null
    for (const [name, value] of cfg.clients) if (secret && safeEqual(secret, value)) client = name
    if (!client) return c.json({ error: "invalid_client" }, 401)
    if (!policy.resourceServers[client]) return c.json({ error: "unauthorized_client", error_description: `${client} is not a resource server` }, 403)
    // An env credential: it acts for the default owner (it only sees that person's receipts).
    if (!defaultOwner) return c.json({ error: "invalid_client", error_description: "this credential has no owner (the operator sets AVAL_DEFAULT_OWNER)" }, 401)
    // Stopping the owner (blocked or out of the allow-list) stops the resource servers at once too.
    if (!subjectAllowed(defaultOwner)) return c.json({ error: "subject_not_allowed", error_description: "the owner of this credential can no longer use this instance" }, 403)
    c.set("client", client)
    await next()
  })

  app.post("/rs/grants/consume", async (c) => {
    const rsName = c.get("client") as string
    const rs = policy.resourceServers[rsName]!
    const body = await readBody(c)
    const action = (body.action ?? {}) as Record<string, unknown>
    let claims: Record<string, unknown>
    try {
      ;({ payload: claims } = await jwtVerify(String(body.receipt ?? ""), createLocalJWKSet(await signer.jwks()), { issuer: cfg.publicOrigin, algorithms: ["EdDSA"], typ: "aval-receipt+jwt" }))
    } catch (err) {
      return c.json({ error: "invalid_receipt", error_description: (err as Error).message }, 401)
    }
    const aud = String(claims.aud ?? "")
    if (!rs.types.includes(String(action.type))) return c.json({ error: "forbidden_type", error_description: `${rsName} does not execute ${String(action.type)}` }, 403)
    const out = await db.tx(async (q) => {
      const r = await q<DecisionRow & { jti: string; exp: Date; uses: number; max_uses: number }>(
        `SELECT d.*, g.jti, g.exp, g.uses, g.max_uses FROM grants g JOIN decisions d ON d.id = g.decision_id
          WHERE g.jti = $1 FOR UPDATE OF g`,
        [String(claims.jti ?? "")],
      )
      const row = r.rows[0]
      if (!row || row.id !== claims.decision_id || audienceOf(row) !== aud || row.owner_subject !== defaultOwner) return { status: 404 as const, body: { error: "no_grant" } }
      // A receipt of an agent key revoked since: not redeemed (revocation also expires it, this covers the rest).
      if (row.credential_id?.startsWith("ak_")) {
        const live = await q("SELECT 1 FROM agent_credentials WHERE id = $1 AND revoked_at IS NULL", [row.credential_id])
        if (!live.rows[0]) return { status: 409 as const, body: { error: "revoked", error_description: "the agent key of this request was revoked" } }
      }
      if (rs.origins && !rs.origins.includes(row.client)) return { status: 403 as const, body: { error: "forbidden_origin", error_description: `${rsName} does not serve requests from ${row.client}` } }
      if (row.exp.getTime() <= Date.now()) return { status: 409 as const, body: { error: "expired", error_description: "receipt expired" } }
      if (row.uses >= row.max_uses) return { status: 409 as const, body: { error: "used", error_description: "receipt already used" } }
      // Each approved action is single use: the first not yet consumed detail equal to this action.
      const matches = row.granted!.authorization_details.map((d, idx) => ({ d, idx })).filter(({ d }) => sameAction(d, action))
      if (!matches.length) return { status: 403 as const, body: { error: "outside_grant", error_description: "the action is not the approved one (different fields)" } }
      const taken = new Set((await q<{ idx: number }>("SELECT idx FROM grant_uses WHERE jti = $1", [row.jti])).rows.map((u) => u.idx))
      const hit = matches.find((m) => !taken.has(m.idx))
      if (!hit) return { status: 409 as const, body: { error: "used", error_description: "this action of the receipt was already used" } }
      const actionHash = (hit.d as { action_hash: string }).action_hash
      await q("INSERT INTO grant_uses (jti, idx, action_hash, consumed_by) VALUES ($1,$2,$3,$4)", [row.jti, hit.idx, actionHash, rsName])
      const uses = row.uses + 1
      await q("UPDATE grants SET uses = $2, consumed_at = CASE WHEN $2 >= max_uses THEN now() ELSE consumed_at END WHERE jti = $1", [row.jti, uses])
      await logEvent(q, row.id, "consumed", { matched: actionHash, index: hit.idx, uses, max_uses: row.max_uses, by: rsName })
      return { status: 200 as const, body: { ok: true, decision_id: row.id, origin: row.client, decided_via: row.decided_via ?? "passkey", action_hash: actionHash, uses, max_uses: row.max_uses } }
    })
    return c.json(out.body, out.status)
  })

  app.post("/rs/decisions/:id/result", (c) => {
    const rs = policy.resourceServers[c.get("client") as string]!
    return recordResult(c, c.req.param("id"), { clients: rs.origins ?? null, owner: defaultOwner ?? "" })
  })

  async function expireIfDue(row: DecisionRow): Promise<DecisionRow> {
    if (OPEN.includes(row.state) && row.expires_at.getTime() <= Date.now()) {
      const done = await db.tx((q) => expireDue(q, emitter, { id: row.id }))
      return done[0] ?? (await db.query<DecisionRow>("SELECT * FROM decisions WHERE id = $1", [row.id])).rows[0]!
    }
    return row
  }

  /** Records the execution result (the agent that owns the request, or the resource server that executed it). */
  async function recordResult(c: Context, id: string, where: { client?: string; clients?: string[] | null; owner?: string }) {
    const out = await applyResult(id, await readBody(c), { ...where, ...(where.clients !== undefined ? { by: c.get("client") as string } : {}) })
    return c.json(out.body, out.status)
  }

  /** The same, without the HTTP context (API v2 over HTTP and MCP call this one). */
  async function applyResult(id: string, body: Record<string, unknown>, where: { client?: string; clients?: string[] | null; owner?: string; by?: string }): Promise<{ status: 200 | 400 | 409; body: Record<string, unknown> }> {
    const status = body.status === "ok" ? "ok" : body.status === "failed" ? "failed" : null
    if (!status) return { status: 400, body: { error: "invalid_request", error_description: "status: ok | failed" } }
    const exit = body.exit_code === undefined ? undefined : Number(body.exit_code)
    const summary = typeof body.summary === "string" ? body.summary.slice(0, 500) : undefined
    const bad = summary === undefined ? null : forbiddenChar(summary)
    if (bad) return { status: 400, body: { error: "invalid_request", error_description: `summary contains a control or invisible character (${bad})` } }
    const result = { status, ...(Number.isFinite(exit) ? { exit_code: exit } : {}), ...(summary ? { summary } : {}), at: new Date().toISOString(), ...(where.by !== undefined ? { by: where.by } : {}) }
    const row = await db.tx(async (q) => {
      const params: unknown[] = [id.toUpperCase(), JSON.stringify(result)]
      let filter = ""
      if (where.client) {
        params.push(where.client)
        filter = `AND client = $${params.length}`
      } else if (where.clients) {
        params.push(where.clients)
        filter = `AND client = ANY($${params.length})`
      }
      if (where.owner !== undefined) {
        params.push(where.owner)
        filter += ` AND owner_subject = $${params.length}`
      }
      const r = await q<DecisionRow>(
        `UPDATE decisions SET result = $2, executed_at = clock_timestamp(), rev = nextval('rev_seq')
          WHERE id = $1 ${filter} AND state IN ('approved','edited') RETURNING *`,
        params,
      )
      if (!r.rows[0]) return null
      await logEvent(q, r.rows[0].id, status === "ok" ? "executed" : "failed", result)
      await emitter.decision(q, status === "ok" ? "decision.executed" : "decision.failed", r.rows[0])
      return r.rows[0]
    })
    if (!row) return { status: 409, body: { error: "not_approved", error_description: "only an approved request (allowed to this client) has a result" } }
    push.kick() // deliver the webhook now, without waiting for the next notification round
    // A failure is told to the request's owner only (their own devices), after the commit and without
    // holding up the agent's answer. Rows without an owner (legacy) notify nobody.
    if (status === "failed" && row.owner_subject) void push.notifyFailed(row).catch((err) => console.error("push (failed):", (err as Error).message))
    return { status: 200, body: { id: row.id, result } }
  }

  // ───────────────────────────── device ─────────────────────────────

  app.get("/api/config", (c) =>
    c.json({
      version: cfg.version,
      rp_id: cfg.rpId,
      origin: cfg.publicOrigin,
      oidc: { issuer: cfg.oidc.issuer, client_id: cfg.oidc.clientId, extra_scopes: cfg.oidc.extraScopes ?? [] },
      vapid_public_key: cfg.vapidPublicKey,
      apns: cfg.apns ?? false,
      pages: pagesPresent(cfg.pagesDir, cfg.publicOrigin),
    }),
  )

  // ───────────────────── open sign-up limits ─────────────────────
  // A "person" is a subject with a device (revoked ones count: the passkey stays). A new person is the
  // first enrollment of a subject. Each limit is optional; without any, nothing below runs.
  const limitsPeople = !!(cfg.maxPeople || cfg.newPeoplePerDay || cfg.newPeoplePerIpPerDay)
  const countsSignups = !!(cfg.newPeoplePerDay || cfg.newPeoplePerIpPerDay)
  const isNewPerson = async (q: Db["query"], subject: string) => !(await q("SELECT 1 FROM devices WHERE subject = $1 LIMIT 1", [subject])).rows[0]
  /** Why a new person may not sign up now (null = may). `source` is the client address. */
  async function signupRefusal(q: Db["query"], source: string): Promise<{ status: 403 | 429; error: string; description: string; retryAfter?: number } | null> {
    if (cfg.maxPeople) {
      const n = Number((await q<{ n: string | number }>("SELECT count(DISTINCT subject) AS n FROM devices")).rows[0]?.n ?? 0)
      if (n >= cfg.maxPeople) return { status: 403, error: "signup_closed", description: "Sign-up is temporarily closed" }
    }
    if (countsSignups) {
      const r = await q<{ day: string | number; mine: string | number }>(
        `SELECT count(*) AS day, count(*) FILTER (WHERE source_sha256 = $1) AS mine
           FROM signups WHERE at >= date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'`,
        [sha256hex(`signup:${source}`)],
      )
      const row = r.rows[0]
      const retryAfter = Math.max(Math.ceil((86_400_000 - (Date.now() % 86_400_000)) / 1000), 1) // until the next UTC day
      if (cfg.newPeoplePerDay && Number(row?.day ?? 0) >= cfg.newPeoplePerDay) return { status: 429, error: "signup_closed", description: "Sign-up is temporarily closed", retryAfter }
      if (cfg.newPeoplePerIpPerDay && Number(row?.mine ?? 0) >= cfg.newPeoplePerIpPerDay) return { status: 429, error: "signup_limited", description: "Too many new accounts from this network today", retryAfter }
    }
    return null
  }
  const refuseSignup = (c: Context, r: NonNullable<Awaited<ReturnType<typeof signupRefusal>>>) => {
    if (r.retryAfter) c.header("retry-after", String(r.retryAfter))
    return c.json({ error: r.error, error_description: r.description }, r.status)
  }

  // OIDC nonce (Core 3.1.2.1 and 15.5.2), generated and kept by the server: the PWA asks for one
  // before going to the provider, sends it in the authorization request and, back with the id_token,
  // hands in the ticket. The ticket is single use and short lived, so an id_token is accepted only
  // once and only for a sign-in this server started (a nonce chosen by the browser would let a token
  // minted for another sign-in be replayed with the nonce it carries).
  app.post("/api/signin/start", async (c) => {
    const ticket = randomToken(18)
    const nonce = randomToken(24)
    await purgeExpired(db.query)
    await db.query("INSERT INTO enroll_tickets (id, kind, subject, challenge, expires_at) VALUES ($1, 'oidc', '', $2, now() + interval '10 minutes')", [ticket, nonce])
    return c.json({ ticket, nonce })
  })

  // Finishing a sign-in: the identity provider's id_token (with this server's nonce) is all it takes.
  // The device gets its token at once, without a passkey; the passkey comes on its first approval
  // (/api/passkey/register/*), within PASSKEY_SETUP_WINDOW_MIN of this sign-in.
  app.post("/api/signin/finish", async (c) => {
    const body = await readBody(c)
    let who
    try {
      // Consumed before the token is even looked at: a ticket serves one attempt, right or wrong.
      const t = await db.query<{ challenge: string }>(
        "DELETE FROM enroll_tickets WHERE id = $1 AND kind = 'oidc' AND expires_at > now() RETURNING challenge",
        [String(body.ticket ?? "")],
      )
      const nonce = t.rows[0]?.challenge
      if (!nonce) throw new IdentityError("sign-in expired or was already used; sign in again")
      who = await identity.verify(String(body.id_token ?? ""), nonce, typeof body.access_token === "string" ? body.access_token : undefined)
    } catch (err) {
      // Before any device: no person and no device exist for this sign-in.
      if (err instanceof EmailNotVerifiedError) return c.json({ error: "email_not_verified", error_description: err.message }, 403)
      if (err instanceof IdentityError) return c.json({ error: "unauthorized", error_description: err.message }, 401)
      throw err
    }
    if (!subjectAllowed(who.subject)) return c.json({ error: "subject_not_allowed", error_description: "this account cannot approve on this instance" }, 403)
    const name = String(body.device_name ?? "").slice(0, 80) || "device"
    const token = `avd_${randomToken(32)}`
    const deviceId = `dev_${randomToken(9)}`
    const subject = who.subject
    const label = (who.name ?? who.subject).slice(0, 200)
    const source = clientAddress(c, cfg.clientIpHeader)
    await purgeExpired(db.query)
    const refused = await db.tx(async (q) => {
      const isNew = await isNewPerson(q, subject)
      if (isNew && limitsPeople) {
        // One sign-up at a time across replicas: the counts below and the insert stay consistent.
        await q("SELECT pg_advisory_xact_lock(7413004)")
        const r = await signupRefusal(q, source)
        if (r) return r
      }
      await q("INSERT INTO devices (id, token_hash, subject, credential_id, name) VALUES ($1,$2,$3,NULL,$4)", [deviceId, sha256hex(token), subject, name])
      // While this lives, this device may create the passkey it approves with (not after: a device
      // token alone, e.g. copied off the device later, never adds a passkey to the account).
      await q(
        `INSERT INTO enroll_tickets (id, kind, subject, challenge, expires_at, device_id, label) VALUES ($1, 'setup', $2, '', now() + interval '${PASSKEY_SETUP_WINDOW_MIN} minutes', $3, $4)`,
        [randomToken(18), subject, deviceId, label],
      )
      await logEvent(q, null, "device_signed_in", { device_id: deviceId, name })
      await retireExtraDevices(q, subject)
      if (isNew && countsSignups) {
        await q("DELETE FROM signups WHERE at < now() - interval '2 days'")
        await q("INSERT INTO signups (source_sha256) VALUES ($1)", [sha256hex(`signup:${source}`)])
      }
      if (isNew) await emitter.person(q, "person.created", subject)
      return null
    })
    if (refused) return refuseSignup(c, refused)
    return c.json({ device_token: token, device_id: deviceId })
  })

  app.post("/api/watch/enroll/start", async (c) => {
    const body = await readBody(c)
    let key
    try {
      key = parseWatchKey(body.public_key)
    } catch (err) {
      if (err instanceof WatchKeyError) return c.json({ error: "invalid_request", error_description: err.message }, 400)
      throw err
    }
    const name = String(body.name ?? "").trim().slice(0, 60) || "Watch"
    const source = siteBucket(clientAddress(c, cfg.clientIpHeader))
    await purgeExpired(db.query)
    const active = await db.query<{ n: string | number; mine: string | number }>("SELECT count(*) AS n, count(*) FILTER (WHERE source = $1) AS mine FROM watch_enrollments", [source])
    if (Number(active.rows[0]?.mine ?? 0) >= WATCH_ENROLL_PER_SOURCE || Number(active.rows[0]?.n ?? 0) >= WATCH_ENROLL_MAX) {
      return c.json({ error: "slow_down", error_description: "too many watch enrollments in progress; try again in a few minutes" }, 429)
    }
    const ticket = randomToken(24)
    for (let i = 0; i < 5; i++) {
      const code = String(randomInt(0, 1_000_000)).padStart(6, "0")
      const r = await db.query(
        `INSERT INTO watch_enrollments (ticket, code, public_key, name, expires_at, source)
         SELECT $1, $2, $3, $4, now() + interval '${WATCH_ENROLL_TTL_MIN} minutes', $5
          WHERE NOT EXISTS (SELECT 1 FROM watch_enrollments WHERE code = $2) RETURNING ticket`,
        [ticket, code, key.raw, name, source],
      )
      if (r.rows[0]) return c.json({ ticket, code, expires_in: WATCH_ENROLL_TTL_MIN * 60, fingerprint: keyFingerprint(key.sha256) })
    }
    return c.json({ error: "slow_down", error_description: "try again" }, 429)
  })

  app.post("/api/watch/enroll/poll", async (c) => {
    const body = await readBody(c)
    const ticket = String(body.ticket ?? "")
    const e = (await db.query<{ public_key: Buffer; device_id: string | null }>("SELECT public_key, device_id FROM watch_enrollments WHERE ticket = $1 AND expires_at > now()", [ticket])).rows[0]
    const expired = () => c.json({ error: "expired", error_description: "enrollment expired; start again on the watch" }, 404)
    if (!e) return expired()
    if (!verifyWatchSig(e.public_key, new TextEncoder().encode(WATCH_POLL_PREFIX + ticket), body.sig)) return c.json({ error: "bad_signature", error_description: "the watch signature does not match" }, 401)
    if (!e.device_id) return c.json({ status: "pending" })
    const token = `avd_${randomToken(32)}`
    const issued = await db.tx(async (q) => {
      const del = await q("DELETE FROM watch_enrollments WHERE ticket = $1 AND device_id IS NOT NULL RETURNING device_id", [ticket])
      if (!del.rows[0]) return false
      const u = await q("UPDATE devices SET token_hash = $2 WHERE id = $1 AND revoked_at IS NULL RETURNING id", [e.device_id, sha256hex(token)])
      if (!u.rows[0]) return false
      await logEvent(q, null, "watch_token_issued", { device_id: e.device_id })
      return true
    })
    if (!issued) return expired()
    return c.json({ status: "approved", device_token: token, device_id: e.device_id })
  })

  app.use("/api/*", async (c, next) => {
    const open = ["/api/config", "/api/signin/start", "/api/signin/finish", "/api/watch/enroll/start", "/api/watch/enroll/poll"]
    if (open.includes(relPath(c))) return next()
    const auth = c.req.header("authorization") ?? ""
    const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : ""
    const r = token
      ? await db.query<Vars["device"]>(
          "UPDATE devices SET last_seen_at = now() WHERE token_hash = $1 AND revoked_at IS NULL RETURNING id, subject, credential_id, kind, public_key, created_at",
          [sha256hex(token)],
        )
      : { rows: [] }
    if (!r.rows[0]) return c.json({ error: "unauthorized", error_description: "device not enrolled or revoked" }, 401)
    if (!subjectAllowed(r.rows[0].subject)) return c.json({ error: "subject_not_allowed", error_description: "this account can no longer approve on this instance" }, 403)
    // A watch reads the inbox and signs batches with its own key; managing devices stays on the passkey devices.
    if (r.rows[0].kind === "watch" && !WATCH_ROUTES.some((re) => re.test(relPath(c)))) return c.json({ error: "forbidden", error_description: "route not available to the watch" }, 403)
    c.set("device", r.rows[0])
    await next()
  })

  // ───────────────────── passkeys (approvals and sensitive actions) ─────────────────────
  // Signing in does not touch a passkey. A passkey is what approves (batches, watch pairing) and what
  // confirms the actions that change the account's security (agent keys, revoking another device,
  // deleting the account). A device creates one on its first approval when the account has none it
  // can use, only within PASSKEY_SETUP_WINDOW_MIN of its sign-in.

  type CredRow = { id: string; public_key: Buffer; counter: string; transports: string[] | null }
  const liveCredential = async (id: string | undefined, subject: string) =>
    id ? (await db.query<CredRow>("SELECT id, public_key, counter, transports FROM credentials WHERE id = $1 AND subject = $2 AND revoked_at IS NULL", [id, subject])).rows[0] : undefined

  /**
   * After a passkey of the person signed on this device: it is the passkey this device approves with,
   * and the device's window to create one closes (a device token alone, later, never adds a passkey).
   */
  const bindPasskey = async (q: Db["query"], deviceId: string, credentialId: string) => {
    await q("UPDATE devices SET credential_id = $2 WHERE id = $1 AND kind <> 'watch' AND credential_id IS DISTINCT FROM $2", [deviceId, credentialId])
    await q("DELETE FROM enroll_tickets WHERE kind = 'setup' AND device_id = $1", [deviceId])
  }

  app.post("/api/passkey/register/options", async (c) => {
    const dev = c.get("device")
    const setup = (await db.query<{ label: string | null }>(
      "SELECT label FROM enroll_tickets WHERE kind = 'setup' AND device_id = $1 AND subject = $2 AND expires_at > now() LIMIT 1",
      [dev.id, dev.subject],
    )).rows[0]
    if (!setup) return c.json({ error: "signin_required", error_description: "to create a passkey on this device, sign in again first" }, 403)
    const options = await generateRegistrationOptions({
      rpName: "Aval",
      rpID: cfg.rpId,
      userName: setup.label ?? dev.subject,
      userDisplayName: setup.label ?? "Approver",
      userID: new TextEncoder().encode(dev.subject),
      attestationType: "none",
      // A passkey of this device (iCloud Keychain, Google Password Manager, Windows Hello…), never a
      // phone nearby through a QR code: approvals happen where the person is.
      authenticatorSelection: { authenticatorAttachment: "platform", residentKey: "preferred", userVerification: "required" },
      supportedAlgorithmIDs: [-7, -257],
      // No excludeCredentials on purpose: if the passkey on the device was replaced (a new key under the
      // same id), it has to be possible to create it again; the upsert below updates the public key.
    })
    const ticket = randomToken(18)
    await purgeExpired(db.query)
    await db.query("INSERT INTO enroll_tickets (id, kind, subject, challenge, expires_at, device_id) VALUES ($1, 'register', $2, $3, now() + interval '5 minutes', $4)", [ticket, dev.subject, options.challenge, dev.id])
    return c.json({ ticket, options })
  })

  app.post("/api/passkey/register/verify", async (c) => {
    const body = await readBody(c)
    const dev = c.get("device")
    const t = await db.query<{ challenge: string }>(
      "DELETE FROM enroll_tickets WHERE id = $1 AND kind = 'register' AND device_id = $2 AND subject = $3 AND expires_at > now() RETURNING challenge",
      [String(body.ticket ?? ""), dev.id, dev.subject],
    )
    if (!t.rows[0]) return c.json({ error: "invalid_ticket", error_description: "passkey creation expired; try again" }, 400)
    let v
    try {
      v = await verifyRegistrationResponse({
        response: body.response as RegistrationResponseJSON,
        expectedChallenge: t.rows[0].challenge,
        expectedOrigin: webauthnOrigin,
        expectedRPID: cfg.rpId,
        requireUserVerification: true,
      })
    } catch (err) {
      return c.json({ error: "invalid_credential", error_description: (err as Error).message }, 400)
    }
    if (!v.verified) return c.json({ error: "invalid_credential" }, 400)
    const cred = v.registrationInfo.credential
    // The AAGUID identifies the passkey provider (iCloud Keychain, password manager…): it helps to
    // diagnose a provider that signs with a key different from the registered one.
    const aaguid = v.registrationInfo.aaguid
    console.log(`passkey created: cred=${cred.id.slice(0, 10)} aaguid=${aaguid} fmt=${v.registrationInfo.fmt} backup=${v.registrationInfo.credentialBackedUp}`)
    const out = await db.tx(async (q) => {
      // The device must still be live (revoked meanwhile: no passkey through it).
      const live = await q("SELECT 1 FROM devices WHERE id = $1 AND revoked_at IS NULL FOR UPDATE", [dev.id])
      if (!live.rows[0]) return "gone" as const
      // Creating the same passkey again refreshes its key; a credential id of ANOTHER subject is never
      // touched (it would hand that subject's identity to whoever created it). A revoked passkey comes
      // back only with a new key (the old private key, wherever it is, stays out).
      const up = await q<{ revoked: boolean }>(
        `INSERT INTO credentials (id, subject, public_key, counter, transports, device_name, aaguid) VALUES ($1,$2,$3,$4,$5,$6,$7)
         ON CONFLICT (id) DO UPDATE SET public_key = EXCLUDED.public_key, counter = EXCLUDED.counter, aaguid = EXCLUDED.aaguid,
           revoked_at = CASE WHEN credentials.public_key = EXCLUDED.public_key THEN credentials.revoked_at ELSE NULL END
          WHERE credentials.subject = EXCLUDED.subject
         RETURNING revoked_at IS NOT NULL AS revoked`,
        [cred.id, dev.subject, Buffer.from(cred.publicKey), cred.counter, JSON.stringify(cred.transports ?? []), String(body.device_name ?? "").slice(0, 80) || "device", aaguid],
      )
      if (!up.rows[0]) return "conflict" as const
      if (up.rows[0].revoked) return "revoked" as const
      await bindPasskey(q, dev.id, cred.id)
      await logEvent(q, null, "passkey_created", { device_id: dev.id, credential_id: cred.id })
      return "ok" as const
    })
    if (out === "gone") return c.json({ error: "unauthorized", error_description: "device not enrolled or revoked" }, 401)
    if (out === "revoked") return c.json({ error: "passkey_revoked", error_description: "this passkey was revoked; delete it from your password manager and create a new one" }, 409)
    if (out === "conflict") {
      await logEvent(db.query, null, "credential_conflict", { credential_id: cred.id, subject_sha256: sha256hex(dev.subject) })
      return c.json({ error: "credential_conflict", error_description: "this passkey already belongs to another account" }, 409)
    }
    return c.json({ credential_id: cred.id, transports: cred.transports ?? [] })
  })

  /**
   * A fresh passkey check for one sensitive action (`purpose`): a single-use challenge, bound to the
   * person and the purpose, valid for 5 minutes. 409 `no_passkey` when the account has none yet.
   */
  app.post("/api/passkey/challenge", async (c) => {
    const body = await readBody(c)
    const dev = c.get("device")
    const purpose = String(body.purpose ?? "") as StepUpPurpose
    if (!STEP_UP_PURPOSES.includes(purpose)) return c.json({ error: "invalid_request", error_description: `purpose: ${STEP_UP_PURPOSES.join(" | ")}` }, 400)
    const creds = (await db.query<{ id: string; transports: AuthenticatorTransport[] | null }>(
      "SELECT id, transports FROM credentials WHERE subject = $1 AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 20",
      [dev.subject],
    )).rows
    if (!creds.length) return c.json({ error: "no_passkey", error_description: "create a passkey on this device first" }, 409)
    const options = await generateAuthenticationOptions({
      rpID: cfg.rpId,
      userVerification: "required",
      allowCredentials: creds.map((k) => ({ id: k.id, transports: k.transports ?? undefined })),
    })
    const ticket = randomToken(18)
    await purgeExpired(db.query)
    await db.query("INSERT INTO enroll_tickets (id, kind, subject, challenge, expires_at, device_id) VALUES ($1, $2, $3, $4, now() + interval '5 minutes', $5)", [ticket, `stepup:${purpose}`, dev.subject, options.challenge, dev.id])
    return c.json({ ticket, options })
  })

  /**
   * Checks the passkey confirmation of a sensitive action (body `ticket` + `webauthn`, from
   * /api/passkey/challenge with this purpose). Null when it passes; otherwise the error response.
   */
  async function stepUp(c: Context, purpose: StepUpPurpose, body: Record<string, unknown>): Promise<Response | null> {
    const dev = c.get("device") as Vars["device"]
    const t = await db.query<{ challenge: string }>(
      "DELETE FROM enroll_tickets WHERE id = $1 AND kind = $2 AND subject = $3 AND device_id = $4 AND expires_at > now() RETURNING challenge",
      [String(body.ticket ?? ""), `stepup:${purpose}`, dev.subject, dev.id],
    )
    if (!t.rows[0]) return c.json({ error: "passkey_required", error_description: "confirm with your passkey (the confirmation expired or is missing)" }, 401)
    const assertion = body.webauthn as AuthenticationResponseJSON | undefined
    const cred = await liveCredential(assertion?.id, dev.subject)
    if (!cred) return c.json({ error: "unknown_credential", error_description: "confirm with a passkey of this account" }, 401)
    let v
    try {
      v = await verifyAuthenticationResponse({
        response: assertion!,
        expectedChallenge: t.rows[0].challenge,
        expectedOrigin: webauthnOrigin,
        expectedRPID: cfg.rpId,
        credential: { id: cred.id, publicKey: new Uint8Array(cred.public_key), counter: Number(cred.counter), transports: cred.transports ?? undefined },
        requireUserVerification: true,
      })
    } catch (err) {
      return c.json({ error: "bad_signature", error_description: (err as Error).message }, 401)
    }
    if (!v.verified) return c.json({ error: "bad_signature" }, 401)
    const live = await db.query("UPDATE credentials SET counter = $2, last_used_at = now() WHERE id = $1 AND subject = $3 AND revoked_at IS NULL RETURNING id", [cred.id, v.authenticationInfo.newCounter, dev.subject])
    if (!live.rows[0]) return c.json({ error: "unknown_credential", error_description: "confirm with a passkey of this account" }, 401)
    await bindPasskey(db.query, dev.id, cred.id)
    return null
  }

  async function enrollmentByCode(code: string) {
    if (!/^\d{6}$/.test(code)) return null
    const r = await db.query<{ ticket: string; public_key: Buffer; name: string; expires_at: Date }>(
      "SELECT ticket, public_key, name, expires_at FROM watch_enrollments WHERE code = $1 AND expires_at > now() AND device_id IS NULL",
      [code],
    )
    return r.rows.length === 1 ? r.rows[0]! : null // two live enrollments with one code: refuse, the watch starts again
  }
  const noEnrollment = (c: Context) => c.json({ error: "not_found", error_description: "code not found or expired; check the watch" }, 404)
  // Pairing codes are 6 digits and anyone with an account may type one: a per-person and a per-address
  // rate limit keep a person (or many accounts from one network) from sweeping the codes of watches
  // being paired by someone else.
  const codeLimiter = new RateLimiter(cfg.openRateLimit ?? DEFAULT_OPEN_RATE_LIMIT)
  for (const path of ["/api/watch/enroll/lookup", "/api/watch/enroll/approve"]) {
    app.use(path, async (c, next) => {
      const wait = Math.max(codeLimiter.hit(`s:${c.get("device").subject}`), codeLimiter.hit(`a:${clientAddress(c, cfg.clientIpHeader)}`))
      if (wait) return slowDown(c, wait)
      await next()
    })
  }

  app.post("/api/watch/enroll/lookup", async (c) => {
    const body = await readBody(c)
    const e = await enrollmentByCode(String(body.code ?? "").trim())
    if (!e) return noEnrollment(c)
    const pk = publicKeySha256(e.public_key)
    return c.json({ name: e.name, public_key_sha256: pk, fingerprint: keyFingerprint(pk), expires_at: e.expires_at.toISOString() })
  })

  // A live passkey of the person signs sha256(JCS({purpose, code, public_key_sha256})): the owner vouches
  // for exactly this watch key. The assertion is kept with the watch (enrollment proof for receipts).
  app.post("/api/watch/enroll/approve", async (c) => {
    const body = await readBody(c)
    const dev = c.get("device")
    const code = String(body.code ?? "").trim()
    const assertion = body.webauthn as AuthenticationResponseJSON | undefined
    const e = await enrollmentByCode(code)
    if (!e) return noEnrollment(c)
    if (!assertion?.response?.signature) return c.json({ error: "unknown_credential", error_description: "sign with your passkey" }, 401)
    const cred = await liveCredential(assertion.id, dev.subject)
    if (!cred) return c.json({ error: "unknown_credential", error_description: "passkey not enrolled" }, 401)
    const pk = publicKeySha256(e.public_key)
    let v
    try {
      v = await verifyAuthenticationResponse({
        response: assertion,
        expectedChallenge: await watchEnrollChallengeB64(code, pk),
        expectedOrigin: webauthnOrigin,
        expectedRPID: cfg.rpId,
        credential: { id: cred.id, publicKey: new Uint8Array(cred.public_key), counter: Number(cred.counter), transports: cred.transports ?? undefined },
        requireUserVerification: true,
      })
    } catch (err) {
      return c.json({ error: "bad_signature", error_description: (err as Error).message }, 401)
    }
    if (!v.verified) return c.json({ error: "bad_signature" }, 401)
    const deviceId = `dev_${randomToken(9)}`
    const proof = {
      credential_id: cred.id,
      authenticator_data: assertion.response.authenticatorData,
      client_data_json: assertion.response.clientDataJSON,
      signature: assertion.response.signature,
      code,
      public_key_sha256: pk,
    }
    let ok
    try {
      ok = await db.tx(async (q) => {
        const claimed = await q(
          `UPDATE watch_enrollments SET device_id = $2, expires_at = now() + interval '${WATCH_ENROLL_TTL_MIN} minutes'
            WHERE ticket = $1 AND device_id IS NULL AND expires_at > now() RETURNING ticket`,
          [e.ticket, deviceId],
        )
        if (!claimed.rows[0]) return false
        const live = await q("UPDATE credentials SET counter = $2, last_used_at = now() WHERE id = $1 AND subject = $3 AND revoked_at IS NULL RETURNING id", [cred.id, v.authenticationInfo.newCounter, dev.subject])
        if (!live.rows[0]) throw new CredentialGone()
        await bindPasskey(q, dev.id, cred.id)
        // Placeholder token hash (nobody knows the token): the real one is issued on the watch's signed poll.
        await q(
          "INSERT INTO devices (id, token_hash, subject, credential_id, name, kind, public_key, enrolled_by, enrollment_proof) VALUES ($1,$2,$3,$4,$5,'watch',$6,$7,$8)",
          [deviceId, sha256hex(randomToken(32)), dev.subject, cred.id, e.name, e.public_key, dev.id, JSON.stringify(proof)],
        )
        await logEvent(q, null, "watch_enrolled", { device_id: deviceId, enrolled_by: dev.id, credential_id: cred.id, name: e.name, public_key_sha256: pk })
        return true
      })
    } catch (err) {
      if (err instanceof CredentialGone) return c.json({ error: "unknown_credential", error_description: "passkey not enrolled" }, 401)
      throw err
    }
    if (!ok) return noEnrollment(c)
    return c.json({ device_id: deviceId, name: e.name })
  })

  // The approver's devices (passkey and watch): list and revoke any of them, including this one.
  app.get("/api/devices", async (c) => {
    const me = c.get("device")
    const r = await db.query<{ id: string; name: string | null; kind: string; created_at: Date; last_seen_at: Date | null; public_key: Buffer | null; web_push: boolean; apns: boolean; passkey: boolean }>(
      `SELECT d.id, d.name, d.kind, d.created_at, d.last_seen_at, d.public_key, d.credential_id IS NOT NULL AS passkey,
              EXISTS (SELECT 1 FROM push_subscriptions s WHERE s.device_id = d.id) AS web_push,
              EXISTS (SELECT 1 FROM apns_tokens t WHERE t.device_id = d.id) AS apns
         FROM devices d WHERE d.subject = $1 AND d.revoked_at IS NULL ORDER BY d.created_at`,
      [me.subject],
    )
    return c.json({
      devices: r.rows.map((d) => ({
        id: d.id,
        name: d.name,
        kind: d.kind,
        current: d.id === me.id,
        // whether it has approved with a passkey yet (a signed-in device without one only reads and denies)
        ...(d.kind === "watch" ? {} : { passkey: d.passkey }),
        created_at: d.created_at.toISOString(),
        last_seen_at: d.last_seen_at?.toISOString() ?? null,
        push: d.apns ? "apns" : d.web_push ? "web" : null,
        ...(d.public_key ? { fingerprint: keyFingerprint(publicKeySha256(d.public_key)) } : {}),
      })),
    })
  })

  /**
   * Revoking a device. Another device, or revoking a passkey, takes a passkey confirmation (`ticket`
   * + `webauthn`, purpose revoke_device): a device token alone does not sign the person's other devices
   * out or revoke their passkey. A lost or stolen one can also take along (body flags):
   * `revoke_passkey`: the passkey it approves with (it no longer approves, pairs a watch or confirms
   * a sensitive action, wherever it is synced), with every device that approves with it (watches keep
   * their own key and stay, the owner revokes them apart). A new passkey needs a new sign-in.
   * `revoke_agent_keys`: the agent keys created on the revoked device(s), as if revoked one by one.
   */
  app.post("/api/devices/:id/revoke", async (c) => {
    const id = c.req.param("id")
    const me = c.get("device")
    const body = await readBody(c)
    // This device alone is "sign out" (as /api/device/forget), unless it also revokes the passkey.
    if (id !== me.id || body.revoke_passkey === true) {
      const exists = await db.query("SELECT 1 FROM devices WHERE id = $1 AND subject = $2 AND revoked_at IS NULL", [id, me.subject])
      if (!exists.rows[0]) return c.json({ error: "not_found" }, 404)
      const refused = await stepUp(c, "revoke_device", body)
      if (refused) return refused
    }
    const out = await db.tx(async (q) => {
      const r = await q<{ id: string; kind: string; credential_id: string | null }>(
        "UPDATE devices SET revoked_at = now() WHERE id = $1 AND subject = $2 AND revoked_at IS NULL RETURNING id, kind, credential_id",
        [id, me.subject],
      )
      const dev = r.rows[0]
      if (!dev) return null
      const gone = [dev.id]
      let passkey: string | null = null
      if (body.revoke_passkey === true && dev.kind !== "watch" && dev.credential_id) {
        const k = await q<{ id: string }>("UPDATE credentials SET revoked_at = now() WHERE id = $1 AND subject = $2 AND revoked_at IS NULL RETURNING id", [dev.credential_id, me.subject])
        passkey = k.rows[0]?.id ?? null
        const others = await q<{ id: string }>(
          "UPDATE devices SET revoked_at = now() WHERE credential_id = $1 AND subject = $2 AND kind <> 'watch' AND revoked_at IS NULL RETURNING id",
          [dev.credential_id, me.subject],
        )
        gone.push(...others.rows.map((o) => o.id))
      }
      await q("DELETE FROM push_subscriptions WHERE device_id = ANY($1)", [gone])
      await q("DELETE FROM apns_tokens WHERE device_id = ANY($1)", [gone])
      let keys: string[] = []
      if (body.revoke_agent_keys === true) {
        const k = await q<{ id: string }>("SELECT id FROM agent_credentials WHERE owner_subject = $1 AND created_by_device = ANY($2) AND revoked_at IS NULL", [me.subject, gone])
        keys = k.rows.map((x) => x.id)
        for (const key of keys) await revokeAgentKey(q, me.subject, key, me.id)
      }
      await logEvent(q, null, "device_revoked", { device_id: id, by: me.id, ...(passkey ? { passkey_revoked: passkey, devices_revoked: gone.slice(1) } : {}), ...(keys.length ? { agent_keys_revoked: keys } : {}) })
      return { devices: gone, passkey_revoked: !!passkey, agent_keys_revoked: keys.length }
    })
    if (!out) return c.json({ error: "not_found" }, 404)
    push.kick() // cancellations of the revoked keys' requests
    return c.json({ ok: true, ...out })
  })

  // "Open on iPhone": push to the subject's passkey devices (APNs + Web Push) pointing at the decision.
  app.post("/api/decisions/:id/nudge", async (c) => {
    const row = (await db.query<{ id: string; binding_message: string; state: string }>("SELECT id, binding_message, state FROM decisions WHERE id = $1 AND owner_subject = $2", [c.req.param("id"), c.get("device").subject])).rows[0]
    if (!row) return c.json({ error: "not_found" }, 404)
    if (!OPEN.includes(row.state)) return c.json({ error: "not_open", error_description: `${row.id} is already ${row.state}` }, 409)
    const devices = await db.query<{ id: string }>("SELECT id FROM devices WHERE subject = $1 AND kind <> 'watch' AND revoked_at IS NULL", [c.get("device").subject])
    let sent = 0
    for (const d of devices.rows) sent += await push.sendToDevice(d.id, { title: "Aval", body: cfg.pushShowTitle === false ? "Open to decide." : `Open to decide: ${row.binding_message}`, url: `${base}/d/${row.id}`, tag: `aval-${row.id}` })
    await logEvent(db.query, row.id, "nudge", { by: c.get("device").id, sent })
    return c.json({ sent })
  })

  // After a failed execution the owner may dismiss it (it leaves the inbox's "Failed to run" section;
  // history keeps it) or ask the agent to retry. Neither signs anything nor releases anything new:
  // Aval only records the wish and tells the requester (callback signal, webhook). A retry re-executes
  // under the original approval and receipt; whether that is still right is the agent's call.
  const FAILED = `state IN ('approved','edited') AND result->>'status' = 'failed'`
  /** Why a follow-up on a failed result does not apply: 404 (not this person's) or 409. */
  async function followUpRefusal(c: Context, id: string) {
    const row = (await db.query<DecisionRow>("SELECT * FROM decisions WHERE id = $1 AND owner_subject = $2", [id, c.get("device").subject])).rows[0]
    if (!row) return c.json({ error: "not_found" }, 404)
    if (row.result?.status !== "failed" || !["approved", "edited"].includes(row.state)) return c.json({ error: "not_failed", error_description: `${row.id} has no failed execution` }, 409)
    return c.json({ error: "retry_pending", error_description: `${row.id}: a retry was already requested and the agent has not reported again`, retry_requested_at: pendingRetry(row) }, 409)
  }

  app.post("/api/decisions/:id/dismiss", async (c) => {
    const dev = c.get("device")
    const id = c.req.param("id").toUpperCase()
    const out = await db.tx(async (q) => {
      const cur = (await q<DecisionRow>(`SELECT * FROM decisions WHERE id = $1 AND owner_subject = $2 AND ${FAILED} FOR UPDATE`, [id, dev.subject])).rows[0]
      if (!cur) return null
      if (failureDismissed(cur)) return cur // already dismissed: same answer
      const r = await q<DecisionRow>("UPDATE decisions SET failure_dismissed_at = clock_timestamp(), rev = nextval('rev_seq') WHERE id = $1 RETURNING *", [cur.id])
      await logEvent(q, cur.id, "failure_dismissed", { by: dev.id })
      return r.rows[0]!
    })
    if (!out) return followUpRefusal(c, id)
    return c.json({ decision: toView(out) })
  })

  app.post("/api/decisions/:id/retry", async (c) => {
    const dev = c.get("device")
    const id = c.req.param("id").toUpperCase()
    // At most one pending retry request: a new one only after the agent reported again.
    const out = await db.tx(async (q) => {
      const r = await q<DecisionRow>(
        `UPDATE decisions SET retry_requested_at = clock_timestamp(), rev = nextval('rev_seq')
          WHERE id = $1 AND owner_subject = $2 AND ${FAILED}
            AND (retry_requested_at IS NULL OR executed_at IS NULL OR retry_requested_at <= executed_at)
          RETURNING *`,
        [id, dev.subject],
      )
      const row = r.rows[0]
      if (!row) return null
      await logEvent(q, row.id, "retry_requested", { by: dev.id })
      await emitter.decision(q, "decision.retry_requested", row)
      await enqueueSignal(q, row, "retry_requested")
      return row
    })
    if (!out) return followUpRefusal(c, id)
    push.kick() // deliver the callback and the webhook now
    return c.json({ decision: toView(out) })
  })

  app.get("/api/inbox", async (c) => {
    const since = Math.max(Number(c.req.query("since") ?? 0) || 0, 0)
    await db.tx((q) => expireDue(q, emitter))
    // Fetching the inbox counts as "the approver opened the app" (the push notice is no longer needed).
    const subject = c.get("device").subject
    await db.query("UPDATE decisions SET state = 'delivered', delivered_at = now(), rev = nextval('rev_seq') WHERE state = 'pending' AND owner_subject = $1", [subject])
    // `open=1` (the watch): only what is still waiting for a decision.
    const onlyOpen = c.req.query("open") === "1"
    const r = await db.query<DecisionRow>(
      `SELECT * FROM decisions
        WHERE owner_subject = $3 AND rev > $1 AND ${onlyOpen ? "state = ANY($2)" : "($1 > 0 OR state = ANY($2) OR coalesce(decided_at, created_at) > now() - interval '7 days')"}
        ORDER BY rev LIMIT 500`,
      [since, OPEN, subject],
    )
    // The account's live passkeys: a device without its own yet tries these on its first approval.
    const creds = await db.query<{ id: string; transports: string[] | null }>("SELECT id, transports FROM credentials WHERE subject = $1 AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 20", [subject])
    const views = r.rows.map(toView)
    const cursor = views.length ? views[views.length - 1]!.rev : since
    return c.json({ decisions: views, cursor, server_time: new Date().toISOString(), credentials: creds.rows.map((x) => ({ id: x.id, transports: x.transports ?? [] })) })
  })

  app.get("/api/decisions/:id", async (c) => {
    const r = await db.query<DecisionRow>("SELECT * FROM decisions WHERE id = $1 AND owner_subject = $2", [c.req.param("id"), c.get("device").subject])
    if (!r.rows[0]) return c.json({ error: "not_found" }, 404)
    const ev = await db.query("SELECT at, kind, data FROM events WHERE decision_id = $1 ORDER BY id", [r.rows[0].id])
    return c.json({ decision: toView(r.rows[0]), events: ev.rows })
  })

  // Signed batch: one Face ID covers every item (spec §5.2). Idempotent by signature.
  // A watch signs the same batch challenge with its enrolled key (`watch_sig`, ES256) instead of WebAuthn.
  // Denying does not sign: it releases nothing (no grant, no receipt), so an enrolled device is enough
  // (PWA, app or watch token). Same path as the batch: same state, events and webhooks.
  app.post("/api/decisions/:id/deny", async (c) => {
    const body = await readBody(c)
    const row = (await db.query<DecisionRow>("SELECT * FROM decisions WHERE id = $1 AND owner_subject = $2", [c.req.param("id"), c.get("device").subject])).rows[0]
    if (!row) return c.json({ error: "not_found" }, 404)
    const g: Granted = { decision: "denied", authorization_details: [], comment: typeof body.comment === "string" ? body.comment.slice(0, 2000) : "" }
    const item: BatchItem = { id: row.id, request_hash: row.request_hash, decision: "denied", granted_hash: await grantedHash(g) }
    const dev = c.get("device")
    const out = await applyBatch(c, [item], new Map([[row.id, g]]), `deny:${randomToken(12)}`, "device", dev.credential_id ?? `device:${dev.id}`, null)
    return c.json(out.results[0]!.status === "late" ? { ...out, error: "late" } : out)
  })

  app.post("/api/batches", async (c) => {
    const body = await readBody(c)
    const dev = c.get("device")
    const isWatch = dev.kind === "watch"
    const assertion = body.webauthn as AuthenticationResponseJSON | undefined
    const watchSig = typeof body.watch_sig === "string" ? body.watch_sig : undefined
    const items = body.items as { id: string; granted: Granted }[] | undefined
    if (watchSig && !isWatch) return c.json({ error: "watch_sig_not_allowed", error_description: "only an enrolled watch signs with watch_sig" }, 403)
    if ((isWatch ? !watchSig || assertion : !assertion?.response?.signature) || !Array.isArray(items) || items.length < 1 || items.length > 50) {
      return c.json({ error: "invalid_request", error_description: isWatch ? "items (1 a 50) e watch_sig" : "items (1 a 50) e webauthn" }, 400)
    }
    const sigHash = sha256hex(isWatch ? watchSig! : assertion!.response.signature)
    // Idempotent replay: only of a batch signed on one of this person's devices.
    const prev = await db.query<{ result: unknown }>("SELECT b.result FROM batches b JOIN devices d ON d.id = b.device_id WHERE b.sig_hash = $1 AND d.subject = $2", [sigHash, dev.subject])
    if (prev.rows[0]) return c.json(prev.rows[0].result)

    const ids = items.map((i) => String(i.id))
    if (new Set(ids).size !== ids.length) return c.json({ error: "invalid_request", error_description: "repeated item" }, 400)
    const rows = await db.query<DecisionRow>("SELECT * FROM decisions WHERE id = ANY($1) AND owner_subject = $2", [ids, dev.subject])
    const byId = new Map(rows.rows.map((r) => [r.id, r]))
    const batchItems: BatchItem[] = []
    const validated = new Map<string, Granted>()
    for (const item of items) {
      const row = byId.get(item.id)
      if (!row) return c.json({ error: "batch_changed", error_description: `${item.id} does not exist` }, 409)
      try {
        const g = await validateGranted(toView(row), item.granted)
        validated.set(row.id, g)
        batchItems.push({ id: row.id, request_hash: row.request_hash, decision: g.decision, granted_hash: await grantedHash(g) })
      } catch (err) {
        if (err instanceof GrantError) return c.json({ error: "invalid_grant", error_description: `${item.id}: ${err.message}` }, 422)
        throw err
      }
    }
    if (isWatch) {
      if (!dev.public_key || !verifyWatchSig(dev.public_key, await batchChallenge(batchItems), watchSig)) {
        console.error(`batch refused: watch signature of ${dev.id} does not match items=${ids.join(",")}`)
        return c.json({ error: "bad_signature", error_description: "the watch signature does not match" }, 401)
      }
      const proof = { watch_sig: watchSig, public_key: b64url(dev.public_key), device_id: dev.id }
      return c.json(await applyBatch(c, batchItems, validated, sigHash, "watch", `watch:${dev.id}`, proof))
    }
    const webauthn = assertion!
    const credRow = await db.query<{ id: string; subject: string; public_key: Buffer; counter: string; transports: string[] | null; revoked_at: Date | null }>(
      "SELECT * FROM credentials WHERE id = $1",
      [webauthn.id],
    )
    const cred = credRow.rows[0]
    if (!cred || cred.subject !== dev.subject || cred.revoked_at) {
      console.error(`batch refused: unknown_credential ${webauthn.id} items=${ids.join(",")}`)
      return c.json({ error: "unknown_credential", error_description: "passkey not enrolled" }, 401)
    }
    const expectedChallenge = await batchChallengeB64(batchItems)
    // Refusal diagnostics: the challenge the server expects vs. what the device signed (nothing secret).
    const diag = () => {
      let got = "?"
      try {
        got = JSON.parse(Buffer.from(webauthn.response.clientDataJSON, "base64url").toString("utf8")).challenge
      } catch {
        got = "clientDataJSON unreadable"
      }
      return `items=${ids.join(",")} cred=${cred.id.slice(0, 10)} expected_challenge=${expectedChallenge} signed_challenge=${got} item_hashes=${JSON.stringify(batchItems.map((i) => [i.id, i.decision, i.request_hash.slice(7, 17), i.granted_hash.slice(7, 17)]))}`
    }
    let verified
    try {
      verified = await verifyAuthenticationResponse({
        response: webauthn,
        expectedChallenge,
        expectedOrigin: webauthnOrigin,
        expectedRPID: cfg.rpId,
        credential: { id: cred.id, publicKey: new Uint8Array(cred.public_key), counter: Number(cred.counter), transports: cred.transports ?? undefined },
        requireUserVerification: true,
      })
    } catch (err) {
      console.error(`batch refused: ${(err as Error).message} ${diag()}`)
      return c.json({ error: "bad_signature", error_description: (err as Error).message }, 401)
    }
    if (!verified.verified) {
      console.error(`batch refused: signature does not match ${diag()}`)
      return c.json({ error: "bad_signature", error_description: "the passkey on this device does not match the registered one: in Settings, sign out of this device, sign in again and approve to create a new passkey" }, 401)
    }

    const newCounter = verified.authenticationInfo.newCounter
    try {
      return c.json(await applyBatch(c, batchItems, validated, sigHash, "passkey", cred.id, webauthn, async (q) => {
        // Revoked (or deleted) since the read above: the whole batch rolls back.
        const live = await q("UPDATE credentials SET counter = $2, last_used_at = now() WHERE id = $1 AND subject = $3 AND revoked_at IS NULL RETURNING id", [cred.id, newCounter, dev.subject])
        if (!live.rows[0]) throw new CredentialGone()
        await bindPasskey(q, dev.id, cred.id)
      }))
    } catch (err) {
      if (err instanceof CredentialGone) return c.json({ error: "unknown_credential", error_description: "passkey not enrolled" }, 401)
      throw err
    }
  })

  /** Applies a verified batch (passkey or watch) in one transaction and records it with its proof. */
  async function applyBatch(
    c: Context,
    batchItems: BatchItem[],
    validated: Map<string, Granted>,
    sigHash: string,
    via: "passkey" | "watch" | "device",
    credentialId: string,
    proof: unknown,
    extra?: (q: Db["query"]) => Promise<void>,
  ) {
    const batchId = `B-${randomToken(9)}`
    const result = await db.tx(async (q) => {
      const results: { id: string; status: "applied" | "late"; state: string }[] = []
      const applied: DecisionRow[] = []
      for (const item of batchItems) {
        const g = validated.get(item.id)!
        const r = await q<DecisionRow>(
          `UPDATE decisions SET state = $2, decision = $2, granted = $3, decided_at = now(), batch_id = $4, decided_via = $6, rev = nextval('rev_seq')
            WHERE id = $1 AND state = ANY($5) AND expires_at > now() AND owner_subject = $7 RETURNING *`,
          [item.id, g.decision, JSON.stringify(g), batchId, OPEN, via, c.get("device").subject],
        )
        if (r.rows[0]) {
          applied.push(r.rows[0])
          await onV2Decided(q, r.rows[0])
          results.push({ id: item.id, status: "applied", state: g.decision })
          await logEvent(q, item.id, "decided", { decision: g.decision, batch_id: batchId, comment: g.comment || undefined, ...(via !== "passkey" ? { via, device_id: c.get("device").id } : {}) })
        } else {
          const cur = await q<{ state: string }>("SELECT state FROM decisions WHERE id = $1", [item.id])
          results.push({ id: item.id, status: "late", state: cur.rows[0]?.state ?? "unknown" })
          await logEvent(q, item.id, "late_decision", { decision: g.decision, batch_id: batchId })
        }
      }
      if (applied.length) await emitter.batch(q, batchId, applied)
      const out = { batch_id: batchId, results }
      await extra?.(q)
      await q(
        "INSERT INTO batches (id, device_id, credential_id, sig_hash, items, assertion, result) VALUES ($1,$2,$3,$4,$5,$6,$7)",
        [batchId, c.get("device").id, credentialId, sigHash, JSON.stringify(batchItems), JSON.stringify(proof), JSON.stringify(out)],
      )
      return out
    })
    // v2 approvals: issue the receipt now, so callbacks and standing approvals always find it.
    for (const r of result.results) {
      if (r.status !== "applied" || (r.state !== "approved" && r.state !== "edited")) continue
      const row = (await db.query<DecisionRow>("SELECT * FROM decisions WHERE id = $1 AND api_version = 2", [r.id])).rows[0]
      if (row) await receipts.issue(row).catch((err) => console.error(`receipt ${row.id}:`, (err as Error).message))
    }
    push.kick() // the batch confirmation (webhook) goes out right away
    return result
  }

  app.post("/api/push/subscribe", async (c) => {
    const body = await readBody(c)
    const endpoint = String(body.endpoint ?? "")
    const keys = body.keys as { p256dh?: string; auth?: string } | undefined
    if (!/^https:\/\//.test(endpoint) || !keys?.p256dh || !keys?.auth) return c.json({ error: "invalid_request" }, 400)
    if (!push.allowedEndpoint(endpoint)) return c.json({ error: "invalid_request", error_description: "unknown push endpoint" }, 400)
    const dev = c.get("device")
    const ok = await db.tx(async (q) => {
      const r = await q(
        `INSERT INTO push_subscriptions (endpoint, device_id, keys) VALUES ($1,$2,$3)
         ON CONFLICT (endpoint) DO UPDATE SET device_id = EXCLUDED.device_id, keys = EXCLUDED.keys, seq = nextval('push_seq'), failures = 0
          WHERE ${NOT_ANOTHER_PERSON("push_subscriptions")}
         RETURNING endpoint`,
        [endpoint, dev.id, JSON.stringify({ p256dh: keys.p256dh, auth: keys.auth }), dev.subject],
      )
      if (!r.rows[0]) return false
      await keepNewestPush(q, "push_subscriptions", "endpoint", dev)
      return true
    })
    if (!ok) return c.json({ error: "conflict", error_description: "this push endpoint belongs to another account's device" }, 409)
    return c.json({ ok: true })
  })

  // APNs token of the native app; the device is the one signed in inside the app.
  app.post("/api/push/apns", async (c) => {
    const body = await readBody(c)
    const token = String(body.token ?? "").toLowerCase()
    const env = body.env === "sandbox" ? "sandbox" : body.env === "production" ? "production" : null
    if (!/^[0-9a-f]{64,200}$/.test(token) || !env) return c.json({ error: "invalid_request" }, 400)
    const dev = c.get("device")
    const ok = await db.tx(async (q) => {
      const r = await q(
        `INSERT INTO apns_tokens (token, device_id, env) VALUES ($1,$2,$3)
         ON CONFLICT (token) DO UPDATE SET device_id = EXCLUDED.device_id, env = EXCLUDED.env, seq = nextval('push_seq'), failures = 0
          WHERE ${NOT_ANOTHER_PERSON("apns_tokens")}
         RETURNING token`,
        [token, dev.id, env, dev.subject],
      )
      if (!r.rows[0]) return false
      await keepNewestPush(q, "apns_tokens", "token", dev)
      return true
    })
    if (!ok) return c.json({ error: "conflict", error_description: "this push token belongs to another account's device" }, 409)
    return c.json({ ok: true })
  })

  app.post("/api/push/test", async (c) => {
    const sent = await push.sendToDevice(c.get("device").id, { title: "Aval", body: "Notifications are working on this device.", url: `${base}/`, tag: "aval-test" })
    return c.json({ sent })
  })

  app.post("/api/device/forget", async (c) => {
    await db.query("UPDATE devices SET revoked_at = now() WHERE id = $1", [c.get("device").id])
    await db.query("DELETE FROM push_subscriptions WHERE device_id = $1", [c.get("device").id])
    await db.query("DELETE FROM apns_tokens WHERE device_id = $1", [c.get("device").id])
    await logEvent(db.query, null, "device_revoked", { device_id: c.get("device").id })
    return c.json({ ok: true })
  })

  // ───────────────────── agent keys (the person's own credentials) ─────────────────────
  // A signed-in person creates credentials for their agents: Bearer on /v2 and /mcp, requests opened
  // with one belong to that person. Only the sha256 of the secret is stored; the secret is shown once.

  const agentBaseUrl = cfg.agentBaseUrl ?? (cfg.agentRoutes === "public" ? cfg.publicOrigin : cfg.internalHosts[0] ? `https://${cfg.internalHosts[0]}${base}` : null)
  const agentUrls = () => ({ agent_base_url: agentBaseUrl, mcp_url: agentBaseUrl ? `${agentBaseUrl}/mcp` : null })

  const maxKeys = cfg.maxKeysPerPerson ?? MAX_AGENT_KEYS

  app.get("/api/agent-keys", async (c) => {
    const r = await db.query<{ id: string; name: string; created_at: Date; last_used_at: Date | null; device_id: string | null; device_name: string | null; device_revoked: boolean | null }>(
      `SELECT a.id, a.name, a.created_at, a.last_used_at, a.created_by_device AS device_id, d.name AS device_name, d.revoked_at IS NOT NULL AS device_revoked
         FROM agent_credentials a LEFT JOIN devices d ON d.id = a.created_by_device
        WHERE a.owner_subject = $1 AND a.revoked_at IS NULL ORDER BY a.created_at`,
      [c.get("device").subject],
    )
    return c.json({
      keys: r.rows.map((k) => ({
        id: k.id,
        name: k.name,
        created_at: k.created_at.toISOString(),
        last_used_at: k.last_used_at?.toISOString() ?? null,
        // the device it was created on (to tell which keys a lost device made)
        created_by: k.device_id ? { device_id: k.device_id, name: k.device_name, revoked: !!k.device_revoked } : null,
      })),
      ...agentUrls(),
    })
  })

  app.post("/api/agent-keys", async (c) => {
    const body = await readBody(c)
    const dev = c.get("device")
    const name = String(body.name ?? "").trim().toLowerCase()
    if (!AGENT_KEY_NAME.test(name)) return c.json({ error: "invalid_request", error_description: "name: 1 to 40 of a-z, 0-9 and -, starting with a letter or digit" }, 400)
    if (reservedNames.has(name)) return c.json({ error: "invalid_request", error_description: `the name ${name} is reserved on this instance; pick another` }, 400)
    // A key opens requests in the person's name: creating one takes the passkey, not only a device token.
    const refused = await stepUp(c, "agent_key", body)
    if (refused) return refused
    const id = `ak_${randomToken(9)}`
    const secret = `avk_${randomToken(32)}`
    const created = await db.tx(async (q) => {
      // Serializes the count per person (two creations at once cannot pass the limit together).
      await q("SELECT pg_advisory_xact_lock(hashtext($1))", [`agent-keys:${dev.subject}`])
      const n = await q<{ n: string | number; taken: boolean }>(
        "SELECT count(*) AS n, bool_or(name = $2) AS taken FROM agent_credentials WHERE owner_subject = $1 AND revoked_at IS NULL",
        [dev.subject, name],
      )
      if (n.rows[0]?.taken) return "taken" as const
      if (Number(n.rows[0]?.n ?? 0) >= maxKeys) return "full" as const
      const r = await q<{ created_at: Date }>(
        "INSERT INTO agent_credentials (id, owner_subject, name, secret_sha256, created_by_device) VALUES ($1,$2,$3,$4,$5) RETURNING created_at",
        [id, dev.subject, name, sha256hex(secret), dev.id],
      )
      await logEvent(q, null, "agent_key_created", { key_id: id, name, device_id: dev.id })
      return r.rows[0]!.created_at
    })
    if (created === "taken") return c.json({ error: "conflict", error_description: `you already have a key named ${name}` }, 409)
    if (created === "full") return c.json({ error: "slow_down", error_description: `at most ${maxKeys} agent keys; revoke one first` }, 429)
    return c.json({ id, name, secret, created_at: created.toISOString(), ...agentUrls() }, 201)
  })

  /**
   * Revokes one agent key in the caller's transaction. Everything the key could still get ends with it:
   * its standing approvals, its open requests (cancelled, so nobody approves them for a key that is
   * cut off) and the receipts of its decided requests (expired, so a resource server no longer
   * redeems them). Callbacks to it stop being delivered. Returns false when there was no live key.
   */
  async function revokeAgentKey(q: Db["query"], subject: string, id: string, byDevice: string): Promise<boolean> {
    const k = await q("UPDATE agent_credentials SET revoked_at = now() WHERE id = $1 AND owner_subject = $2 AND revoked_at IS NULL RETURNING id", [id, subject])
    if (!k.rows[0]) return false
    // its standing approvals end with it (a new key, even with the same name, starts fresh)
    const st = await q("UPDATE standing_approvals SET revoked_at = now() WHERE credential_id = $1 AND owner_subject = $2 AND revoked_at IS NULL", [id, subject])
    const cancelled = await q<DecisionRow>(
      "UPDATE decisions SET state = 'cancelled', rev = nextval('rev_seq') WHERE credential_id = $1 AND owner_subject = $2 AND state = ANY($3) RETURNING *",
      [id, subject, OPEN],
    )
    for (const row of cancelled.rows) {
      await logEvent(q, row.id, "cancelled", { by: "agent_key_revoked", key_id: id })
      await emitter.decision(q, "decision.cancelled", row)
    }
    const grants = await q(
      "UPDATE grants SET exp = now() WHERE exp > now() AND decision_id IN (SELECT id FROM decisions WHERE credential_id = $1 AND owner_subject = $2)",
      [id, subject],
    )
    await logEvent(q, null, "agent_key_revoked", { key_id: id, device_id: byDevice, standing_revoked: st.rowCount, requests_cancelled: cancelled.rows.length, receipts_expired: grants.rowCount })
    return true
  }

  app.post("/api/agent-keys/:id/revoke", async (c) => {
    const dev = c.get("device")
    const id = c.req.param("id")
    const r = await db.tx((q) => revokeAgentKey(q, dev.subject, id, dev.id))
    if (!r) return c.json({ error: "not_found" }, 404)
    push.kick()
    return c.json({ ok: true })
  })

  // ───────────────────── account deletion ─────────────────────
  // Deletes everything of the person on this instance: devices (and their push registrations),
  // passkeys, agent keys, requests (with their receipts, events, standing approvals and pending
  // deliveries). It takes a passkey confirmation (purpose delete_account). The identity provider
  // account is not Aval's: the operator's integration deletes it.

  app.post("/api/me/delete", async (c) => {
    const body = await readBody(c)
    const dev = c.get("device")
    const refused = await stepUp(c, "delete_account", body)
    if (refused) return refused
    const deleted = await db.tx(async (q) => {
      const counts = await deletePerson(q, dev.subject)
      // Same transaction: the operator learns of every completed deletion (e.g. to delete the identity at the provider).
      await emitter.person(q, "person.deleted", dev.subject)
      return counts
    })
    push.kick() // deliver the webhook now
    return c.json({ ok: true, deleted })
  })

  const v2 = mountV2(app, {
    db, policy, emitter, push, receipts, signer, pollMs,
    callbackAllowPrivate: cfg.callbackAllowPrivate ?? false,
    publicOrigin: cfg.publicOrigin,
    agentAuth: agentAuth as MiddlewareHandler,
    maxHolds: cfg.maxHoldsPerClient,
    personRequestsPerHour: cfg.personRequestsPerHour,
    expireIfDue,
    applyResult,
  })
  mountMcp(app, { service: v2, agentAuth: agentAuth as MiddlewareHandler, version: cfg.version })
  mountPages(app, { pagesDir: cfg.pagesDir, basePath: base })
  if (deps.webDir) mountWeb(app, { webDir: deps.webDir, basePath: base })

  return app
}

/**
 * Is the action a resource server is about to execute the granted one? Only `aval_action` (API v2):
 * the exact tool and payload (with the approved content, after edits).
 */
export function sameAction(d: Granted["authorization_details"][number], a: Record<string, unknown>): boolean {
  if (d.type !== "aval_action" || a.type !== "aval_action") return false
  return a.tool === d.tool && canonicalize((a.input ?? null) as never) === canonicalize(d.input)
}

/** Deletes every row of one person (account deletion). Returns how many of each were removed. */
export async function deletePerson(q: Db["query"], subject: string): Promise<Record<string, number>> {
  const decisions = (await q<{ id: string }>("SELECT id FROM decisions WHERE owner_subject = $1", [subject])).rows.map((r) => r.id)
  const devices = (await q<{ id: string }>("SELECT id FROM devices WHERE subject = $1", [subject])).rows.map((r) => r.id)
  const passkeys = (await q<{ id: string }>("SELECT id FROM credentials WHERE subject = $1", [subject])).rows.map((r) => r.id)
  await q("DELETE FROM grant_uses WHERE jti IN (SELECT jti FROM grants WHERE decision_id = ANY($1))", [decisions])
  await q("DELETE FROM grants WHERE decision_id = ANY($1)", [decisions])
  await q("DELETE FROM callback_deliveries WHERE decision_id = ANY($1)", [decisions])
  await q("DELETE FROM callback_signals WHERE decision_id = ANY($1)", [decisions])
  // Every webhook delivery about the person, whatever its status (the receiver already has the
  // delivered ones): their requests, batches and person events. Rows from before the owner column
  // are matched on the body.
  await q(
    `DELETE FROM webhook_deliveries WHERE decision_id = ANY($1) OR owner_subject = $2
       OR (owner_subject IS NULL AND ((body::jsonb -> 'data' ->> 'subject') = $2 OR (body::jsonb -> 'data' -> 'items') @> jsonb_build_array(jsonb_build_object('owner', $2::text))))`,
    [decisions, subject],
  )
  await q(
    `DELETE FROM events WHERE decision_id = ANY($1)
       OR (decision_id IS NULL AND (data->>'device_id' = ANY($2) OR data->>'by' = ANY($2) OR data->>'enrolled_by' = ANY($2)
                                    OR data->>'credential_id' = ANY($3) OR data->>'subject' = $4))`,
    [decisions, devices, passkeys, subject],
  )
  await q("DELETE FROM standing_approvals WHERE owner_subject = $1", [subject])
  const d = await q("DELETE FROM decisions WHERE owner_subject = $1", [subject])
  await q("DELETE FROM push_subscriptions WHERE device_id = ANY($1)", [devices])
  await q("DELETE FROM apns_tokens WHERE device_id = ANY($1)", [devices])
  await q("DELETE FROM batches WHERE device_id = ANY($1)", [devices])
  await q("DELETE FROM watch_enrollments WHERE device_id = ANY($1)", [devices])
  const dv = await q("DELETE FROM devices WHERE subject = $1", [subject])
  const cr = await q("DELETE FROM credentials WHERE subject = $1", [subject])
  const ak = await q("DELETE FROM agent_credentials WHERE owner_subject = $1", [subject])
  await q("DELETE FROM enroll_tickets WHERE subject = $1", [subject])
  const counts = { decisions: d.rowCount, devices: dv.rowCount, passkeys: cr.rowCount, agent_keys: ak.rowCount }
  await logEvent(q, null, "account_deleted", { subject_sha256: sha256hex(subject), ...counts })
  return counts
}
