// SPDX-License-Identifier: AGPL-3.0-only
// API v2 callbacks: when a request with `callback.url` reaches a final state (approved, answered,
// denied, expired, cancelled), the result is POSTed there, signed with Standard Webhooks headers and
// the per-request secret returned at creation (`callback_secret`). Same outbox pattern as the instance
// webhooks: the delivery row is inserted in the transaction of the state change; delivery is at least
// once with retries (the receiver dedupes by `webhook-id`).
//
// SSRF guard: by default only `https` URLs whose host resolves to public addresses. Checked when the
// request is created and again before every attempt (DNS may change). Self-hosted setups that call
// back into a private network turn it off with AVAL_CALLBACK_ALLOW_PRIVATE=1 (then http is allowed too).
import { lookup as dnsLookup, type LookupAddress, type LookupOptions } from "node:dns"
import { Resolver as DnsResolver } from "node:dns/promises"
import { request as httpsRequest } from "node:https"
import { request as httpRequest } from "node:http"
import { BlockList, isIP } from "node:net"
import type { Db } from "./db.js"
import type { Receipts } from "./receipts.js"
import { mapLimit, randomToken } from "./util.js"
import { v2Result } from "./v2.js"
import type { DecisionRow } from "./views.js"
import { BACKOFF_S, sign } from "./webhooks.js"

export class CallbackUrlError extends Error {}

const blocked = new BlockList()
for (const [net, prefix] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
  ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24],
  ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
] as const) blocked.addSubnet(net, prefix, "ipv4")
for (const [net, prefix] of [["::", 128], ["::1", 128], ["64:ff9b::", 96], ["100::", 64], ["2001:db8::", 32], ["fc00::", 7], ["fe80::", 10], ["ff00::", 8]] as const) blocked.addSubnet(net, prefix, "ipv6")

/** Is this IP literal a private, loopback, link-local, reserved or multicast address? */
export function isPrivateAddress(ip: string): boolean {
  const v = isIP(ip)
  if (v === 4) return blocked.check(ip, "ipv4")
  if (v === 6) {
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip)
    if (mapped) return blocked.check(mapped[1]!, "ipv4")
    return blocked.check(ip, "ipv6")
  }
  return true // not an IP: refuse
}

type Resolver = (host: string) => Promise<string[]>

/** Per DNS query: an answer that takes longer fails (2 tries per name server). */
export const DNS_TIMEOUT_MS = 2_000

/**
 * Callback hosts are resolved with DNS queries (c-ares: asynchronous, with a timeout), never with
 * getaddrinfo (`dns.lookup`): that one runs on the small libuv thread pool with no timeout, so a few
 * slow names would hold every thread and stall the file system and crypto work of the whole server.
 */
export const callbackResolver = new DnsResolver({ timeout: DNS_TIMEOUT_MS, tries: 2 })
const NO_SUCH_NAME = new Set(["ENOTFOUND", "ENODATA"])

/** The A and AAAA addresses of `host`; fails when it has none or a query fails (timeout included). */
export async function resolveHost(host: string, r: Pick<DnsResolver, "resolve4" | "resolve6"> = callbackResolver): Promise<LookupAddress[]> {
  const [v4, v6] = await Promise.allSettled([r.resolve4(host), r.resolve6(host)])
  const out: LookupAddress[] = [
    ...(v4.status === "fulfilled" ? v4.value.map((address) => ({ address, family: 4 })) : []),
    ...(v6.status === "fulfilled" ? v6.value.map((address) => ({ address, family: 6 })) : []),
  ]
  if (out.length) return out
  const errs = [v4, v6].flatMap((x) => (x.status === "rejected" ? [x.reason as NodeJS.ErrnoException] : []))
  const err = errs.find((e) => !NO_SUCH_NAME.has(String(e.code))) ?? errs[0] ?? Object.assign(new Error(`${host} has no address`), { code: "ENODATA" })
  throw err
}

/**
 * Resolution for the private-network setup (AVAL_CALLBACK_ALLOW_PRIVATE=1): DNS queries first; only a
 * name DNS definitely does not know (e.g. one from /etc/hosts) falls back to the system resolver.
 */
async function resolveAllowingPrivate(host: string): Promise<LookupAddress[]> {
  try {
    return await resolveHost(host)
  } catch (err) {
    if (!NO_SUCH_NAME.has(String((err as NodeJS.ErrnoException).code))) throw err
    return new Promise((ok, fail) => dnsLookup(host, { all: true, verbatim: true }, (e, a) => (e ? fail(e) : ok(a))))
  }
}

const dnsResolve: Resolver = async (host) => (await resolveHost(host)).map((a) => a.address)

/**
 * The `lookup` of a pinned connection: resolves as above and refuses private addresses (unless
 * allowed). Answers both shapes Node asks for (`all` is set when it tries several addresses).
 */
export function pinnedLookup(allowPrivate: boolean, resolve: (host: string) => Promise<LookupAddress[]> = allowPrivate ? resolveAllowingPrivate : resolveHost) {
  return (host: string, options: LookupOptions, cb: (err: Error | null, address: string | LookupAddress[], family?: number) => void) => {
    resolve(host).then(
      (found) => {
        const fam = options.family === 4 || options.family === 6 ? options.family : options.family === "IPv4" ? 4 : options.family === "IPv6" ? 6 : 0
        const list = fam ? found.filter((a) => a.family === fam) : found
        if (!list.length) return cb(Object.assign(new Error(`${host} has no address of the requested family`), { code: "ENOTFOUND" }), "", 0)
        const bad = allowPrivate ? undefined : list.find((a) => isPrivateAddress(a.address))
        if (bad) return cb(new Error(`resolved to a private address (${bad.address})`), "", 0)
        if (options.all) cb(null, list)
        else cb(null, list[0]!.address, list[0]!.family)
      },
      (err: Error) => cb(err, "", 0),
    )
  }
}

/**
 * POST pinned to the checked addresses: the socket connects through a `lookup` that refuses private
 * addresses, so DNS rebinding between the check and the connection cannot reach the internal network.
 * Same contract as the bits of `fetch` used here (status, ok); no redirects are followed.
 */
export function pinnedPost(allowPrivate: boolean): typeof fetch {
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input))
    const body = String(init?.body ?? "")
    const headers = Object.fromEntries(new Headers(init?.headers).entries())
    const status = await new Promise<number>((resolve, reject) => {
      const req = (url.protocol === "https:" ? httpsRequest : httpRequest)(url, {
        method: "POST",
        headers: { ...headers, "content-length": Buffer.byteLength(body) },
        lookup: pinnedLookup(allowPrivate) as never,
        signal: init?.signal ?? undefined,
      }, (res) => {
        res.resume()
        res.on("end", () => resolve(res.statusCode ?? 0))
      })
      req.on("error", reject)
      req.end(body)
    })
    return { status, ok: status >= 200 && status < 300 } as Response
  }) as typeof fetch
}

/**
 * Checks a callback URL. `allowPrivate` (AVAL_CALLBACK_ALLOW_PRIVATE=1) accepts http and private
 * targets. Otherwise: https only, no credentials in the URL, and every resolved address public.
 */
export async function checkCallbackUrl(raw: string, opts: { allowPrivate: boolean; resolve?: Resolver }): Promise<URL> {
  let url: URL
  try {
    url = new URL(raw)
  } catch {
    throw new CallbackUrlError("callback.url is not a valid URL")
  }
  if (url.protocol !== "https:" && !(opts.allowPrivate && url.protocol === "http:")) throw new CallbackUrlError("callback.url must be https")
  if (url.username || url.password) throw new CallbackUrlError("callback.url must not carry credentials")
  if (opts.allowPrivate) return url
  const host = url.hostname.replace(/^\[|\]$/g, "")
  if (/^localhost$|\.localhost$|\.local$|\.internal$/i.test(host)) throw new CallbackUrlError("callback.url must point to a public address")
  let addresses: string[]
  if (isIP(host)) addresses = [host]
  else {
    try {
      addresses = await (opts.resolve ?? dnsResolve)(host)
    } catch {
      throw new CallbackUrlError(`callback.url host ${host} does not resolve`)
    }
  }
  if (!addresses.length || addresses.some(isPrivateAddress)) throw new CallbackUrlError("callback.url must point to a public address")
  return url
}

/** New per-request signing secret (Standard Webhooks format: whsec_ + base64 of 32 random bytes). */
export function newCallbackSecret(): string {
  return "whsec_" + Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64")
}

const FINAL = ["approved", "edited", "answered", "denied", "expired", "cancelled"]

/** Queues the callback of a request that reached a final state (in the transaction `q`). No-op without callback. */
export async function enqueueCallback(q: Db["query"], row: DecisionRow): Promise<void> {
  if (!row.callback_url || !FINAL.includes(row.state)) return
  await q("INSERT INTO callback_deliveries (id, decision_id, url) VALUES ($1,$2,$3) ON CONFLICT (decision_id) DO NOTHING", [`msg_${randomToken(18)}`, row.id, row.callback_url])
}

/** Signals a requester receives after the final state, on the same callback URL. */
export type CallbackSignal = "retry_requested"

/**
 * Queues a signal for the request's callback (in the transaction `q`). No-op without callback. The
 * body (the result object plus `event`) is built on the first attempt, like the final callback.
 */
export async function enqueueSignal(q: Db["query"], row: DecisionRow, event: CallbackSignal): Promise<void> {
  if (!row.callback_url) return
  await q("INSERT INTO callback_signals (id, decision_id, event, url) VALUES ($1,$2,$3,$4)", [`msg_${randomToken(18)}`, row.id, event, row.callback_url])
}

/** Deliveries in flight at once, and per owner per round (one person's slow URLs cannot take every slot). */
export const CALLBACK_CONCURRENCY = 10
export const CALLBACK_PER_OWNER_PER_ROUND = 3
/** Per attempt. */
export const CALLBACK_TIMEOUT_MS = 5_000
/** A destination that never answered (no HTTP status: timeout, refused, DNS) is given up after this many attempts. */
export const CALLBACK_NO_ANSWER_ATTEMPTS = 3

/** The final callback (one per request) and the later signals: same delivery, two outboxes. */
const TABLES = ["callback_deliveries", "callback_signals"] as const
interface Due {
  table: (typeof TABLES)[number]
  id: string
  decision_id: string
  url: string
  body: string | null
  attempts: number
  event?: CallbackSignal
}
const tag = (d: Due) => (d.event ? { event: d.event } : {})

export function createCallbackDeliverer(opts: { db: Db; receipts: Receipts; allowPrivate: boolean; publicOrigin?: string; fetchImpl?: typeof fetch; timeoutMs?: number; resolve?: Resolver }) {
  const doFetch = opts.fetchImpl ?? pinnedPost(opts.allowPrivate)
  const { db } = opts
  let running = false

  /**
   * One delivery attempt; true when delivered. `d.table` is one of TABLES (a constant, never input):
   * the final callback (body = the result object) or a later signal (body = the result object plus
   * `event`).
   */
  async function deliver(d: Due): Promise<boolean> {
    const table = d.table
    const row = (await db.query<DecisionRow>("SELECT * FROM decisions WHERE id = $1", [d.decision_id])).rows[0]
    if (!row?.callback_secret) {
      await db.query(`UPDATE ${table} SET status = 'dead', last_error = 'request or secret missing' WHERE id = $1`, [d.id])
      return false
    }
    // An agent key revoked since the request was opened gets nothing more (no result, no receipt).
    if (row.credential_id?.startsWith("ak_")) {
      const live = await db.query("SELECT 1 FROM agent_credentials WHERE id = $1 AND revoked_at IS NULL", [row.credential_id])
      if (!live.rows[0]) {
        await db.query(`UPDATE ${table} SET status = 'dead', last_error = 'agent key revoked' WHERE id = $1`, [d.id])
        await db.query("INSERT INTO events (decision_id, kind, data) VALUES ($1, 'callback_dead', $2)", [d.decision_id, JSON.stringify({ error: "agent key revoked", ...tag(d) })])
        return false
      }
    }
    let body = d.body
    if (body === null) {
      const result = await v2Result(row, opts.receipts, opts.publicOrigin)
      body = JSON.stringify(d.event ? { event: d.event, ...result } : result)
      await db.query(`UPDATE ${table} SET body = $2 WHERE id = $1`, [d.id, body])
    }
    let error: string | null = null
    let answered = false
    try {
      await checkCallbackUrl(d.url, { allowPrivate: opts.allowPrivate, resolve: opts.resolve })
    } catch (err) {
      // a URL that stopped being acceptable never will be again: give up at once
      await db.query(`UPDATE ${table} SET status = 'dead', attempts = attempts + 1, last_error = $2 WHERE id = $1`, [d.id, (err as Error).message])
      await db.query("INSERT INTO events (decision_id, kind, data) VALUES ($1, 'callback_dead', $2)", [d.decision_id, JSON.stringify({ error: (err as Error).message, ...tag(d) })])
      return false
    }
    const ts = Math.floor(Date.now() / 1000)
    try {
      const res = await doFetch(d.url, {
        method: "POST",
        redirect: "manual", // a redirect could point anywhere (SSRF): treated as a failure
        headers: { "content-type": "application/json", "user-agent": "Aval-Callbacks/1", "webhook-id": d.id, "webhook-timestamp": String(ts), "webhook-signature": sign(row.callback_secret, d.id, ts, body) },
        body,
        signal: AbortSignal.timeout(opts.timeoutMs ?? CALLBACK_TIMEOUT_MS),
      })
      answered = res.status > 0
      if (!res.ok) error = `http ${res.status}`
    } catch (err) {
      error = (err as Error).message
    }
    if (!error) {
      await db.query(`UPDATE ${table} SET status = 'delivered', delivered_at = now(), attempts = attempts + 1, last_error = NULL WHERE id = $1`, [d.id])
      await db.query("INSERT INTO events (decision_id, kind, data) VALUES ($1, 'callback_delivered', $2)", [d.decision_id, JSON.stringify({ attempts: d.attempts + 1, ...tag(d) })])
      return true
    }
    const wait = !answered && d.attempts + 1 >= CALLBACK_NO_ANSWER_ATTEMPTS ? undefined : BACKOFF_S[d.attempts]
    if (wait === undefined) {
      await db.query(`UPDATE ${table} SET status = 'dead', attempts = attempts + 1, last_error = $2 WHERE id = $1`, [d.id, error])
      await db.query("INSERT INTO events (decision_id, kind, data) VALUES ($1, 'callback_dead', $2)", [d.decision_id, JSON.stringify({ error, ...tag(d) })])
    } else {
      await db.query(`UPDATE ${table} SET attempts = attempts + 1, last_error = $2, next_at = now() + make_interval(secs => $3) WHERE id = $1`, [d.id, error, wait])
    }
    return false
  }

  return {
    /**
     * Delivers what is due. Safe with several replicas (SKIP LOCKED + 60 s lease), like the webhooks.
     * Claims round-robin per owner (fresh deliveries before retries, at most
     * CALLBACK_PER_OWNER_PER_ROUND per owner) and delivers CALLBACK_CONCURRENCY at once. A call while
     * the previous one still runs returns 0 at once.
     */
    async deliverDue(limit = 20): Promise<number> {
      if (running) return 0
      running = true
      try {
        const claimed: Due[] = []
        for (const table of TABLES) {
          const due = await db.query<{ id: string }>(
            `SELECT id FROM (
               SELECT c.id, c.attempts, c.created_at,
                      row_number() OVER (PARTITION BY coalesce(d.owner_subject, '') ORDER BY c.attempts, c.created_at) AS rn
                 FROM ${table} c LEFT JOIN decisions d ON d.id = c.decision_id
                WHERE c.status = 'pending' AND c.next_at <= now()
             ) due WHERE rn <= $2 ORDER BY rn, attempts, created_at LIMIT $1`,
            [limit, CALLBACK_PER_OWNER_PER_ROUND],
          )
          if (!due.rows.length) continue
          const got = await db.query<Omit<Due, "table">>(
            `UPDATE ${table} SET next_at = now() + interval '60 seconds'
              WHERE id IN (SELECT id FROM ${table} WHERE id = ANY($1) AND status = 'pending' AND next_at <= now() FOR UPDATE SKIP LOCKED)
              RETURNING id, decision_id, url, body, attempts${table === "callback_signals" ? ", event" : ""}`,
            [due.rows.map((r) => r.id)],
          )
          claimed.push(...got.rows.map((r) => ({ ...r, table })))
        }
        if (!claimed.length) return 0
        const done = await mapLimit(claimed, CALLBACK_CONCURRENCY, deliver, "callback")
        return done.filter(Boolean).length
      } finally {
        running = false
      }
    },
  }
}
