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
  receiptKeyJwk: Record<string, unknown>
  vapid: { publicKey: string; privateKey: string; subject: string } | null
  /** Native push (APNs) for the iOS app; without a key, Web Push only. */
  apns: ApnsConfig | null
  /** App IDs (`TEAMID.bundle.id`) served in the apple-app-site-association (Universal Links + passkeys in the app). */
  appleAppIds: string[]
  oidc: { issuer: string; clientId: string; allowedSubjects: string[]; maxAgeS: number }
  clients: Map<string, string>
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
  /** Extra CSP connect-src origins for the PWA. */
  cspConnectSrc: string[]
  pushShowTitle: boolean
  webDir: string
}

function positiveInt(name: string, fallback: number): number {
  const raw = process.env[name]
  if (raw === undefined || raw === "") return fallback
  const n = Number(raw)
  if (!Number.isSafeInteger(n) || n < 1) throw new Error(`${name} must be a positive integer`)
  return n
}

export function loadConfig(): Config {
  const publicOrigin = env("AVAL_PUBLIC_ORIGIN").replace(/\/+$/, "")
  // May carry a path (the instance under a prefix), never a query or fragment.
  const parsed = new URL(publicOrigin)
  if (parsed.search || parsed.hash || parsed.username || parsed.password) throw new Error("AVAL_PUBLIC_ORIGIN: scheme, host, port and an optional path only")
  const vapidPriv = process.env.AVAL_VAPID_PRIVATE_KEY
  return {
    port: Number(env("PORT", "8080")),
    databaseUrl: env("AVAL_DATABASE_URL"),
    publicOrigin,
    rpId: env("AVAL_RP_ID", new URL(publicOrigin).hostname),
    internalHosts: env("AVAL_INTERNAL_HOSTS").split(",").map((h) => h.trim().toLowerCase()).filter(Boolean),
    receiptKeyJwk: JSON.parse(env("AVAL_RECEIPT_KEY")),
    vapid: vapidPriv ? { publicKey: env("AVAL_VAPID_PUBLIC_KEY"), privateKey: vapidPriv, subject: env("AVAL_VAPID_SUBJECT", publicOrigin) } : null,
    apns: process.env.AVAL_APNS_KEY
      ? { key: env("AVAL_APNS_KEY").replace(/\\n/g, "\n"), keyId: env("AVAL_APNS_KEY_ID"), teamId: env("AVAL_APNS_TEAM_ID"), topic: env("AVAL_APNS_TOPIC") }
      : null,
    appleAppIds: (process.env.AVAL_APPLE_APP_IDS ?? "").split(",").map((s) => s.trim()).filter(Boolean),
    oidc: {
      issuer: env("AVAL_OIDC_ISSUER").replace(/\/$/, ""),
      clientId: env("AVAL_OIDC_CLIENT_ID"),
      allowedSubjects: env("AVAL_ALLOWED_SUBJECTS").split(",").map((s) => s.trim()).filter(Boolean),
      maxAgeS: Number(env("AVAL_OIDC_MAX_AGE", "600")),
    },
    clients: clientSecrets(),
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
    cspConnectSrc: (process.env.AVAL_CSP_CONNECT_SRC ?? "").split(/[\s,]+/).map((s) => s.trim()).filter(Boolean),
    pushShowTitle: process.env.AVAL_PUSH_SHOW_TITLE !== "0" && process.env.AVAL_PUSH_SHOW_TITLE !== "false",
    webDir: env("AVAL_WEB_DIR", new URL("./web", import.meta.url).pathname),
  }
}

export function readVersion(): string {
  try {
    return JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version
  } catch {
    return "dev"
  }
}
