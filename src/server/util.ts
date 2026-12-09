// SPDX-License-Identifier: AGPL-3.0-only
import { createHash, timingSafeEqual } from "node:crypto"
import type { Context } from "hono"
import { b64url } from "../core/b64.js"
import type { Db } from "./db.js"

export function randomToken(bytes = 32): string {
  return b64url(crypto.getRandomValues(new Uint8Array(bytes)))
}

export function sha256hex(text: string): string {
  return createHash("sha256").update(text).digest("hex")
}

export function safeEqual(a: string, b: string): boolean {
  const ha = createHash("sha256").update(a).digest()
  const hb = createHash("sha256").update(b).digest()
  return timingSafeEqual(ha, hb)
}

export async function logEvent(q: Db["query"], decisionId: string | null, kind: string, data: Record<string, unknown> = {}): Promise<void> {
  await q("INSERT INTO events (decision_id, kind, data) VALUES ($1, $2, $3)", [decisionId, kind, JSON.stringify(data)])
}

export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))

/** JSON or form body as an object; anything else (or invalid JSON) is `{}`. */
export async function readBody(c: Context): Promise<Record<string, unknown>> {
  const type = c.req.header("content-type") ?? ""
  if (type.includes("application/x-www-form-urlencoded")) {
    const form = await c.req.parseBody()
    return Object.fromEntries(Object.entries(form).map(([k, v]) => [k, typeof v === "string" ? v : ""]))
  }
  try {
    const body = await c.req.json()
    return body && typeof body === "object" ? (body as Record<string, unknown>) : {}
  } catch {
    return {}
  }
}

/**
 * Path prefix of a public origin: `https://aval.example.com/a/acme` → `/a/acme`; no path → "".
 * Every route of the app lives under it (the PWA, `/api/*`, `/v2/*`, `/mcp`, `/.well-known/aval-jwks.json`).
 */
export function basePathOf(publicOrigin: string): string {
  return new URL(publicOrigin).pathname.replace(/\/+$/, "")
}

/** Scheme, host and port only (what a browser puts in WebAuthn `clientData.origin`). */
export function originOf(publicOrigin: string): string {
  return new URL(publicOrigin).origin
}

/** Request path relative to the prefix (`/a/acme/api/inbox` → `/api/inbox`); outside the prefix, unchanged. */
export function stripBase(path: string, base: string): string {
  if (!base) return path
  if (path === base) return "/"
  return path.startsWith(`${base}/`) ? path.slice(base.length) : path
}
