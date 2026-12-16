// SPDX-License-Identifier: AGPL-3.0-only
// Limits for the routes anyone can call (no credential yet): client address, a per-address rate
// limit, and the periodic purge of expired enrollment and login tickets.
import { isIP } from "node:net"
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
 * value counts its first entry. Returned as the bucket the per-address limits count: an IPv4 address
 * as is, an IPv6 address as its /64 (one subscriber's network), an IPv4-mapped IPv6 as the IPv4.
 */
export function clientAddress(c: Context, header: string | undefined): string {
  if (header) {
    const v = c.req.header(header)?.split(",")[0]?.trim()
    if (v) return addressBucket(v.slice(0, 100))
  }
  try {
    return addressBucket(getConnInfo(c).remote.address ?? "unknown")
  } catch {
    return "unknown" // no socket (in-process requests in tests)
  }
}

/** The 8 groups of an IPv6 address (null if it is not one). */
function ipv6Groups(ip: string): number[] | null {
  if (isIP(ip) !== 6) return null
  let text = ip
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(text)
  if (v4) {
    const o = v4[1]!.split(".").map(Number)
    text = text.slice(0, -v4[1]!.length) + `${((o[0]! << 8) | o[1]!).toString(16)}:${((o[2]! << 8) | o[3]!).toString(16)}`
  }
  const [head, tail] = text.split("::") as [string, string | undefined]
  const left = head ? head.split(":") : []
  const right = tail ? tail.split(":") : []
  const fill = tail === undefined ? [] : Array(8 - left.length - right.length).fill("0")
  const groups = [...left, ...fill, ...right].map((g) => parseInt(g, 16))
  return groups.length === 8 && groups.every((g) => Number.isInteger(g) && g >= 0 && g <= 0xffff) ? groups : null
}

/** Per-address limit bucket of an address string (see clientAddress). */
export function addressBucket(raw: string): string {
  const ip = raw.trim().replace(/^\[|\]$/g, "").split("%")[0]!
  if (isIP(ip) === 4) return ip
  const g = ipv6Groups(ip)
  if (!g) return raw
  // ::ffff:a.b.c.d (IPv4-mapped): the IPv4 address
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return [g[6]! >> 8, g[6]! & 255, g[7]! >> 8, g[7]! & 255].join(".")
  return `${g.slice(0, 4).map((x) => x.toString(16)).join(":")}::/64`
}

/**
 * A wider bucket for caps on live state an anonymous caller can hold: an IPv6 client counts as its /48
 * (a single site usually gets a /48, so it cannot spread over 65536 /64s); IPv4 stays per address.
 */
export function siteBucket(bucket: string): string {
  const m = /^([0-9a-f]+):([0-9a-f]+):([0-9a-f]+):[0-9a-f]+::\/64$/.exec(bucket)
  return m ? `${m[1]}:${m[2]}:${m[3]}::/48` : bucket
}

/**
 * Fixed-window counter per key, in memory (one process). Windows are aligned to `windowMs`: when one
 * ends, its whole map is dropped at once (no per-hit scan). At most `maxKeys` keys per window; beyond
 * that the oldest half of the window's keys is forgotten (memory stays bounded under a flood of new keys).
 */
export class RateLimiter {
  private hits = new Map<string, number>()
  private windowStart = 0
  constructor(
    readonly limit: number,
    readonly windowMs = 60_000,
    readonly maxKeys = 100_000,
  ) {}

  /** Counts one hit; returns the seconds to wait when over the limit, or 0. */
  hit(key: string, now = Date.now()): number {
    const start = now - (now % this.windowMs)
    if (start > this.windowStart) {
      this.windowStart = start
      this.hits = new Map()
    }
    const n = (this.hits.get(key) ?? 0) + 1
    if (n === 1 && this.hits.size >= this.maxKeys) {
      // Full: keep the newest half (amortized O(1) per hit; deleting one key at a time from the front
      // of a Map degrades to a scan).
      const keep = [...this.hits].slice(this.hits.size >> 1)
      this.hits = new Map(keep)
    }
    this.hits.set(key, n)
    return n > this.limit ? Math.max(Math.ceil((this.windowStart + this.windowMs - now) / 1000), 1) : 0
  }

  /** Keys counted in the current window. */
  get size(): number {
    return this.hits.size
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
