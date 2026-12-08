// SPDX-License-Identifier: AGPL-3.0-only
// Limits for the routes anyone can call (no credential yet): client address, a per-address rate
// limit, and the periodic purge of expired enrollment and login tickets.
import { getConnInfo } from "@hono/node-server/conninfo"
import type { Context } from "hono"
import type { Db } from "./db.js"

/** Default body limit (AVAL_MAX_BODY_BYTES). */
export const DEFAULT_MAX_BODY_BYTES = 256 * 1024
/** Default calls per minute per address to the routes anyone can call (AVAL_OPEN_RATE_LIMIT). */
export const DEFAULT_OPEN_RATE_LIMIT = 30

/**
 * The client address: the configured header (AVAL_CLIENT_IP_HEADER, e.g. `cf-connecting-ip`), which
 * must be one the edge sets and overwrites, or else the socket's remote address. A comma-separated
 * value counts its first entry.
 */
export function clientAddress(c: Context, header: string | undefined): string {
  if (header) {
    const v = c.req.header(header)?.split(",")[0]?.trim()
    if (v) return v.slice(0, 100)
  }
  try {
    return getConnInfo(c).remote.address ?? "unknown"
  } catch {
    return "unknown" // no socket (in-process requests in tests)
  }
}

/** Fixed-window counter per key, in memory (one instance). */
export class RateLimiter {
  private hits = new Map<string, { n: number; until: number }>()
  constructor(
    readonly limit: number,
    readonly windowMs = 60_000,
  ) {}

  /** Counts one hit; returns the seconds to wait when over the limit, or 0. */
  hit(key: string, now = Date.now()): number {
    if (this.hits.size > 10_000) for (const [k, v] of this.hits) if (v.until <= now) this.hits.delete(k)
    const cur = this.hits.get(key)
    if (!cur || cur.until <= now) {
      this.hits.set(key, { n: 1, until: now + this.windowMs })
      return 0
    }
    cur.n++
    return cur.n > this.limit ? Math.ceil((cur.until - now) / 1000) : 0
  }
}

/**
 * Deletes expired login/enrollment tickets and expired watch enrollments; a watch approved but never
 * collected has a device row with no usable token, which is retired.
 */
export async function purgeExpired(q: Db["query"]): Promise<void> {
  await q("DELETE FROM enroll_tickets WHERE expires_at <= now()")
  const gone = await q<{ device_id: string | null }>("DELETE FROM watch_enrollments WHERE expires_at <= now() RETURNING device_id")
  const ids = gone.rows.map((r) => r.device_id).filter(Boolean)
  if (ids.length) await q("UPDATE devices SET revoked_at = now() WHERE id = ANY($1) AND revoked_at IS NULL", [ids])
}
