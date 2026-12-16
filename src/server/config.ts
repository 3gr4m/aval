// SPDX-License-Identifier: AGPL-3.0-only
// All instance configuration comes from the environment (in a deployment, from the secret store). Reference: docs/config.md.
import { readFileSync } from "node:fs"
import type { ApnsConfig } from "./apns.js"
import { DEFAULT_MAX_BODY_BYTES, DEFAULT_OPEN_RATE_LIMIT } from "./limits.js"
import { Policy } from "./policy.js"
import { DEFAULT_NOTIFY, type NotifyConfig } from "./push.js"
import { parseWebhooks, type WebhookConfig } from "./webhooks.js"

function env(name: string, fallback?: string): string {
  const v = process.env[name] ?? fallback
  if (v === undefined || v === "") throw new Error(`missing env ${name}`)
  return v
}

/** Credential of each origin: `AVAL_CLIENT_SECRET_<NAME>` becomes the client `<name>` (lowercase, _ → -). */
function clientSecrets(): Map<string, string> {
  const out = new Map<string, string>()
  for (const [k, v] of Object.entries(process.env)) {
    const m = /^AVAL_CLIENT_SECRET_([A-Z0-9_]+)$/.exec(k)
    if (m && v) out.set(m[1]!.toLowerCase().replace(/_/g, "-"), v)
  }
  return out
}

export interface Config {
  port: number
  databaseUrl: string
  publicOrigin: string
  rpId: string
  internalHosts: string[]
  /** AVAL_INTERNAL_PORT: a second listener for the internal routes (then the Host header no longer decides). */
  internalPort: number | null
  receiptKeyJwk: Record<string, unknown>
  vapid: { publicKey: string; privateKey: string; subject: string } | null
  /** Native push (APNs) for the iOS app; without a key, Web Push only. */
  apns: ApnsConfig | null
  /** App IDs (`TEAMID.bundle.id`) served in the apple-app-site-association (Universal Links + passkeys in the app). */
  appleAppIds: string[]
  oidc: { issuer: string; clientId: string; allowedSubjects: string[]; maxAgeS: number; openSignup: boolean; requireVerifiedEmail: boolean; extraScopes: string[]; blockedSubjects: string[] }
  clients: Map<string, string>
  /**
   * Owner (OIDC subject) of the `AVAL_CLIENT_SECRET_<NAME>` credentials: AVAL_DEFAULT_OWNER, or the only
   * subject of AVAL_ALLOWED_SUBJECTS. Null when neither applies (then env credentials are refused).
   */
  defaultOwner: string | null
  /** `/v2/*` and `/mcp` on the public origin too (`public`) or only on the internal hosts (`internal`). */
  agentRoutes: "public" | "internal"
  /** Calls per minute per address and per credential to the agent routes on the public origin. */
  agentRateLimit: number
  /** Base URL agents use (shown with a new agent key in the PWA). */
  agentBaseUrl: string | null
  policy: Policy
  webhooks: WebhookConfig[]
  notify: NotifyConfig
  /** API v2 callbacks may target http and private addresses (self-hosted setups). */
  callbackAllowPrivate: boolean
  /** Header with the client address, set by the edge (absent: socket address). */
  clientIpHeader: string | undefined
  /** Calls per minute per address to the routes anyone can call. */
  openRateLimit: number
  maxBodyBytes: number
  /** Extra CSP connect-src origins for the PWA (AVAL_CSP_CONNECT_SRC). */
  cspConnectSrc: string[]
  /** Extra CSP script-src origins (AVAL_CSP_SCRIPT_SRC). */
  cspScriptSrc: string[]
  pushShowTitle: boolean
  webDir: string
  /** Open sign-up limits (all optional; absent = no limit). */
  maxPeople: number | undefined
  newPeoplePerDay: number | undefined
  newPeoplePerIpPerDay: number | undefined
  /** Requests opened per person per rolling hour, across all their credentials (absent = no limit). */
  personRequestsPerHour: number | undefined
  /** Live agent keys per person (default 20). */
  maxKeysPerPerson: number
  /** Days final requests are kept (absent = forever). */
  retentionDays: number | undefined
  /** Directory with `terms.md` and `privacy.md`, served at `/terms` and `/privacy`. */
  pagesDir: string | undefined
}

function positiveInt(name: string, fallback: number): number {
  const raw = process.env[name]
  if (raw === undefined || raw === "") return fallback
  const n = Number(raw)
  if (!Number.isSafeInteger(n) || n < 1) throw new Error(`${name} must be a positive integer`)
  return n
}

/** A positive integer, or undefined when unset (no limit). */
function optionalPositiveInt(name: string): number | undefined {
  const raw = process.env[name]
  return raw === undefined || raw.trim() === "" ? undefined : positiveInt(name, 0)
}

/** Default live agent keys per person (AVAL_MAX_KEYS_PER_PERSON). */
export const DEFAULT_MAX_KEYS_PER_PERSON = 20

/** Default calls per minute per address and per credential on the public agent routes (AVAL_AGENT_RATE_LIMIT). */
export const DEFAULT_AGENT_RATE_LIMIT = 120

/** OAuth scope token (RFC 6749 §3.3): printable ASCII except space, `"` and `\\`. */
const SCOPE_TOKEN = /^[\x21\x23-\x5b\x5d-\x7e]+$/

/** AVAL_OIDC_EXTRA_SCOPES: space-separated scopes the PWA adds to `openid profile email` at sign-in. */
export function extraScopes(raw: string | undefined): string[] {
  const out = (raw ?? "").split(/\s+/).filter(Boolean)
  for (const s of out) if (!SCOPE_TOKEN.test(s)) throw new Error(`AVAL_OIDC_EXTRA_SCOPES: invalid scope ${JSON.stringify(s)}`)
  return [...new Set(out)].filter((s) => s !== "openid" && s !== "profile" && s !== "email")
}

/** A CSP source this instance accepts: an `https` origin (scheme, host, optional port), host optionally starting with `*.`. */
const CSP_ORIGIN = /^https:\/\/(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:\d{1,5})?$/

/**
 * AVAL_CSP_SCRIPT_SRC / AVAL_CSP_CONNECT_SRC: extra origins (space- or comma-separated) appended to a
 * CSP directive. Only `https` origins: no keywords ('unsafe-inline', 'self'…), no schemes alone, no
 * paths, no wildcard but a leading `*.` label. Anything else stops the server at startup.
 */
export function cspSources(name: string, raw: string | undefined): string[] {
  const out: string[] = []
  for (const entry of (raw ?? "").split(/[\s,]+/).filter(Boolean)) {
    const s = entry.replace(/\/$/, "").toLowerCase()
    if (!CSP_ORIGIN.test(s)) throw new Error(`${name}: ${JSON.stringify(entry)} is not an https origin (https://host[:port], optionally https://*.host)`)
    if (!out.includes(s)) out.push(s)
  }
  return out
}

/** AVAL_REQUIRE_VERIFIED_EMAIL: explicit true/false, else on exactly when sign-up is open. */
export function requireVerifiedEmail(raw: string | undefined, openSignup: boolean): boolean {
  const v = (raw ?? "").trim().toLowerCase()
  if (v === "") return openSignup
  if (v === "true" || v === "1") return true
  if (v === "false" || v === "0") return false
  throw new Error("AVAL_REQUIRE_VERIFIED_EMAIL must be true or false")
}

const list = (raw: string | undefined) => (raw ?? "").split(",").map((s) => s.trim()).filter(Boolean)

export function loadConfig(): Config {
  const publicOrigin = env("AVAL_PUBLIC_ORIGIN").replace(/\/+$/, "")
  // May carry a path (the instance under a prefix), never a query or fragment.
  const parsed = new URL(publicOrigin)
  if (parsed.search || parsed.hash || parsed.username || parsed.password) throw new Error("AVAL_PUBLIC_ORIGIN: scheme, host, port and an optional path only")
  const vapidPriv = process.env.AVAL_VAPID_PRIVATE_KEY
  const agentRoutes = process.env.AVAL_AGENT_ROUTES?.trim() || "internal"
  if (agentRoutes !== "public" && agentRoutes !== "internal") throw new Error("AVAL_AGENT_ROUTES must be public or internal")
  const internalHosts = list(process.env.AVAL_INTERNAL_HOSTS).map((h) => h.toLowerCase())
  if (!internalHosts.length && agentRoutes === "internal") throw new Error("missing env AVAL_INTERNAL_HOSTS (or set AVAL_AGENT_ROUTES=public)")
  const port = Number(env("PORT", "8080"))
  const internalPortRaw = process.env.AVAL_INTERNAL_PORT?.trim()
  const internalPort = internalPortRaw ? Number(internalPortRaw) : null
  if (internalPort !== null && (!Number.isInteger(internalPort) || internalPort < 1 || internalPort > 65535 || internalPort === port)) {
    throw new Error("AVAL_INTERNAL_PORT must be a TCP port other than PORT")
  }
  const allowedSubjects = list(process.env.AVAL_ALLOWED_SUBJECTS)
  const openSignup = process.env.AVAL_OPEN_SIGNUP === "true" || process.env.AVAL_OPEN_SIGNUP === "1"
  if (!openSignup && !allowedSubjects.length) throw new Error("set AVAL_ALLOWED_SUBJECTS (who may approve) or AVAL_OPEN_SIGNUP=true (anyone from the issuer)")
  const defaultOwner = process.env.AVAL_DEFAULT_OWNER?.trim() || (allowedSubjects.length === 1 ? allowedSubjects[0]! : null)
  const clients = clientSecrets()
  if (clients.size && !defaultOwner) throw new Error("AVAL_CLIENT_SECRET_* credentials need an owner: set AVAL_DEFAULT_OWNER (an OIDC subject)")
  return {
    port,
    internalPort,
    databaseUrl: env("AVAL_DATABASE_URL"),
    publicOrigin,
    rpId: env("AVAL_RP_ID", new URL(publicOrigin).hostname),
    internalHosts,
    receiptKeyJwk: JSON.parse(env("AVAL_RECEIPT_KEY")),
    vapid: vapidPriv ? { publicKey: env("AVAL_VAPID_PUBLIC_KEY"), privateKey: vapidPriv, subject: env("AVAL_VAPID_SUBJECT", publicOrigin) } : null,
    apns: process.env.AVAL_APNS_KEY
      ? { key: env("AVAL_APNS_KEY").replace(/\\n/g, "\n"), keyId: env("AVAL_APNS_KEY_ID"), teamId: env("AVAL_APNS_TEAM_ID"), topic: env("AVAL_APNS_TOPIC") }
      : null,
    appleAppIds: (process.env.AVAL_APPLE_APP_IDS ?? "").split(",").map((s) => s.trim()).filter(Boolean),
    oidc: {
      issuer: env("AVAL_OIDC_ISSUER").replace(/\/$/, ""),
      clientId: env("AVAL_OIDC_CLIENT_ID"),
      allowedSubjects,
      maxAgeS: Number(env("AVAL_OIDC_MAX_AGE", "600")),
      openSignup,
      requireVerifiedEmail: requireVerifiedEmail(process.env.AVAL_REQUIRE_VERIFIED_EMAIL, openSignup),
      extraScopes: extraScopes(process.env.AVAL_OIDC_EXTRA_SCOPES),
      blockedSubjects: list(process.env.AVAL_BLOCKED_SUBJECTS),
    },
    clients,
    defaultOwner,
    agentRoutes,
    agentRateLimit: positiveInt("AVAL_AGENT_RATE_LIMIT", DEFAULT_AGENT_RATE_LIMIT),
    agentBaseUrl:
      process.env.AVAL_AGENT_BASE_URL?.trim().replace(/\/+$/, "") ||
      (agentRoutes === "public" ? publicOrigin : internalHosts[0] ? `https://${internalHosts[0]}${parsed.pathname.replace(/\/+$/, "")}` : null),
    policy: Policy.fromEnv(process.env.AVAL_POLICY),
    webhooks: parseWebhooks(process.env.AVAL_WEBHOOKS),
    notify: {
      tz: env("AVAL_TZ", DEFAULT_NOTIFY.tz),
      digestHours: env("AVAL_DIGEST_HOURS", DEFAULT_NOTIFY.digestHours.join(",")).split(",").map(Number).filter((n) => n >= 0 && n < 24),
      showTitle: process.env.AVAL_PUSH_SHOW_TITLE !== "0" && process.env.AVAL_PUSH_SHOW_TITLE !== "false",
    },
    callbackAllowPrivate: process.env.AVAL_CALLBACK_ALLOW_PRIVATE === "1",
    clientIpHeader: process.env.AVAL_CLIENT_IP_HEADER?.trim().toLowerCase() || undefined,
    openRateLimit: positiveInt("AVAL_OPEN_RATE_LIMIT", DEFAULT_OPEN_RATE_LIMIT),
    maxBodyBytes: positiveInt("AVAL_MAX_BODY_BYTES", DEFAULT_MAX_BODY_BYTES),
    cspConnectSrc: cspSources("AVAL_CSP_CONNECT_SRC", process.env.AVAL_CSP_CONNECT_SRC),
    cspScriptSrc: cspSources("AVAL_CSP_SCRIPT_SRC", process.env.AVAL_CSP_SCRIPT_SRC),
    pushShowTitle: process.env.AVAL_PUSH_SHOW_TITLE !== "0" && process.env.AVAL_PUSH_SHOW_TITLE !== "false",
    webDir: env("AVAL_WEB_DIR", new URL("./web", import.meta.url).pathname),
    maxPeople: optionalPositiveInt("AVAL_MAX_PEOPLE"),
    newPeoplePerDay: optionalPositiveInt("AVAL_NEW_PEOPLE_PER_DAY"),
    newPeoplePerIpPerDay: optionalPositiveInt("AVAL_NEW_PEOPLE_PER_IP_PER_DAY"),
    personRequestsPerHour: optionalPositiveInt("AVAL_PERSON_REQUESTS_PER_HOUR"),
    maxKeysPerPerson: positiveInt("AVAL_MAX_KEYS_PER_PERSON", DEFAULT_MAX_KEYS_PER_PERSON),
    retentionDays: optionalPositiveInt("AVAL_RETENTION_DAYS"),
    pagesDir: process.env.AVAL_PAGES_DIR?.trim() || undefined,
  }
}

export function readVersion(): string {
  try {
    return JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version
  } catch {
    return "dev"
  }
}
