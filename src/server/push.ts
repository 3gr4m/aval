// SPDX-License-Identifier: AGPL-3.0-only
// Notifications: Web Push/APNs according to the request's `notify` (`now` right away, `later` in the
// digest), per person (each owner's requests go to that owner's devices only, with their own digest),
// expiry, and delivery of webhooks and callbacks. One replica at a time runs the notification
// round (advisory lock); webhook delivery tolerates several (SKIP LOCKED).
import * as webpush from "web-push"
import type { ApnsEnv, ApnsSender } from "./apns.js"
import { enqueueCallback } from "./callbacks.js"
import type { Db } from "./db.js"
import { purgeRetention } from "./retention.js"
import { logEvent, mapLimit } from "./util.js"
import type { DecisionRow } from "./views.js"
import type { Emitter } from "./webhooks.js"

export interface PushPayload {
  title: string
  body: string
  url: string
  tag: string
  count?: number
}

export interface PushSender {
  /** Asks for a notification round right away (new request). */
  kick(): void
  sendToDevice(deviceId: string, payload: PushPayload): Promise<number>
  /**
   * Tells the owner of an approved request that the agent reported it FAILED to execute: Web Push and
   * APNs to that person's devices only (never other people's, never an instance destination). Not
   * urgent. Rows without an owner (legacy) notify nobody.
   */
  notifyFailed(row: Pick<DecisionRow, "id" | "client" | "owner_subject" | "binding_message" | "result">): Promise<number>
  allowedEndpoint(endpoint: string): boolean
}

export interface NotifyConfig {
  /** Time zone for the digest hours of `notify: "later"` requests. */
  tz: string
  /** Hours (in that zone) at which the digest of `notify: "later"` requests goes out. */
  digestHours: number[]
  /**
   * Push bodies name the request (its title) and the requesters (AVAL_PUSH_SHOW_TITLE, default true).
   * false: only "N decisions are waiting for you.", so APNs never carries the titles in clear.
   */
  showTitle?: boolean
}

export const DEFAULT_NOTIFY: NotifyConfig = { tz: "UTC", digestHours: [9, 18] }

/** Push registrations kept per device and per person (the newest; older ones are dropped on register). */
export const MAX_PUSH_PER_DEVICE = 2
export const MAX_PUSH_PER_PERSON = 10
/** Consecutive failed sends (any error but "gone", which removes at once) before a registration is dropped. */
export const MAX_PUSH_FAILURES = 5
/** Sends in flight at once, per round and per person. */
const PUSH_CONCURRENCY = 10
const PUSH_TIMEOUT_MS = 5_000

const PUSH_HOSTS = [".push.apple.com", "fcm.googleapis.com", ".push.services.mozilla.com", ".notify.windows.com"]
const OPEN = ["pending", "delivered"]

export function allowedPushEndpoint(endpoint: string): boolean {
  try {
    const host = new URL(endpoint).hostname
    return PUSH_HOSTS.some((h) => (h.startsWith(".") ? host.endsWith(h) : host === h))
  } catch {
    return false
  }
}

interface OpenRow {
  id: string
  client: string
  owner_subject: string
  binding_message: string
  created_at: Date
  notified_at: Date | null
  delivered_at: Date | null
  /** Notification hint of the request: `now` pushes at once, `later` joins the digest. */
  notify: "now" | "later" | null
  /** Rows from the removed v1 API have no `notify`: their `urgency` stands in (`low` = later). */
  urgency: string
}

/** `now` unless the request asked for `later` (v1 rows: `urgency: "low"`). */
export const wantsNow = (r: Pick<OpenRow, "notify" | "urgency">): boolean => (r.notify ?? (r.urgency === "low" ? "later" : "now")) === "now"

/**
 * Decides whether the notification round pushes now. Exported for tests.
 * Any `now` request not yet notified: right away. Only `later`: at the digest hours (or after 12 h).
 */
export function pushDue(unnotified: Omit<OpenRow, "owner_subject">[], now: Date, cfg: Pick<NotifyConfig, "tz" | "digestHours"> = DEFAULT_NOTIFY): boolean {
  if (unnotified.length === 0) return false
  if (unnotified.some(wantsNow)) return true
  const hour = Number(new Intl.DateTimeFormat("en-US", { hour: "numeric", hourCycle: "h23", timeZone: cfg.tz }).format(now))
  return cfg.digestHours.includes(hour) || unnotified.some((r) => now.getTime() - r.created_at.getTime() >= 12 * 3600_000)
}

/** Push for an approved request whose execution failed. Same shape as the new-request push. */
export function failedPayload(row: Pick<DecisionRow, "id" | "client" | "binding_message" | "result">, basePath = "", showTitle = true): PushPayload {
  const url = `${basePath}/d/${row.id}`
  const tag = `aval-failed-${row.id}`
  if (!showTitle) return { title: "Aval", body: "An approved request failed to run.", url, tag }
  return { title: `Failed: ${row.binding_message}`, body: row.result?.summary || `${row.client} reported that the approved action failed.`, url, tag }
}

export function summarize(rows: Pick<OpenRow, "client" | "binding_message">[], showTitle = true): { title: string; body: string } {
  if (!showTitle) return { title: "Aval", body: rows.length === 1 ? "1 decision is waiting for you." : `${rows.length} decisions are waiting for you.` }
  if (rows.length === 1) return { title: "Aval · 1 decision", body: rows[0]!.binding_message }
  const per = new Map<string, number>()
  for (const r of rows) per.set(r.client, (per.get(r.client) ?? 0) + 1)
  return { title: `Aval · ${rows.length} decisions`, body: [...per].map(([c, n]) => `${c} ${n}`).join(" · ") }
}

/** Expires what is overdue (optionally one request only), records it and emits `decision.expired`. */
export async function expireDue(q: Db["query"], emitter: Emitter, opts: { id?: string; now?: Date } = {}): Promise<DecisionRow[]> {
  const r = await q<DecisionRow>(
    `UPDATE decisions SET state = 'expired', rev = nextval('rev_seq')
      WHERE state = ANY($1) AND expires_at <= $2 ${opts.id ? "AND id = $3" : ""} RETURNING *`,
    opts.id ? [OPEN, opts.now ?? new Date(), opts.id] : [OPEN, opts.now ?? new Date()],
  )
  for (const row of r.rows) {
    await logEvent(q, row.id, "expired")
    await emitter.decision(q, "decision.expired", row)
    await enqueueCallback(q, row)
  }
  return r.rows
}

export function createNotifier(opts: {
  db: Db
  vapid: { publicKey: string; privateKey: string; subject: string } | null
  /** Native app push (optional per instance). */
  apns?: ApnsSender | null
  emitter: Emitter
  deliverer: { deliverDue(): Promise<number> }
  cfg?: NotifyConfig
  tickMs?: number
  /** Path prefix of the public origin ("" without one): push targets open `<prefix>/d/<id>`. */
  basePath?: string
  /** AVAL_RETENTION_DAYS: the round also deletes what is done and older (at most once per `retentionEveryMs`). */
  retentionDays?: number
  retentionEveryMs?: number
  /** Web Push sender (tests); default web-push's sendNotification. */
  webPush?: (sub: { endpoint: string; keys: { p256dh: string; auth: string } }, payload: string, options: webpush.RequestOptions) => Promise<unknown>
}): PushSender & { start(): void; stop(): void; tick(now?: Date): Promise<void>; round(): Promise<void> } {
  const { db, vapid, emitter } = opts
  const apns = opts.apns ?? null
  const cfg = opts.cfg ?? DEFAULT_NOTIFY
  if (vapid) webpush.setVapidDetails(vapid.subject, vapid.publicKey, vapid.privateKey)
  let timer: NodeJS.Timeout | null = null
  let kickTimer: NodeJS.Timeout | null = null
  let retentionAt = 0
  let running = false
  const webPush = opts.webPush ?? ((sub, payload, options) => webpush.sendNotification(sub, payload, options))

  /** A failed send of a registration that is not "gone": counted, and dropped after MAX_PUSH_FAILURES in a row. */
  async function failed(table: "push_subscriptions" | "apns_tokens", key: string, value: string): Promise<void> {
    await db.query(`DELETE FROM ${table} WHERE ${key} = $1 AND failures + 1 >= $2`, [value, MAX_PUSH_FAILURES])
    await db.query(`UPDATE ${table} SET failures = failures + 1 WHERE ${key} = $1`, [value])
  }

  async function send(sub: { endpoint: string; keys: { p256dh: string; auth: string } }, payload: PushPayload, urgent: boolean): Promise<boolean> {
    if (!vapid && !opts.webPush) return false
    try {
      await webPush(sub, JSON.stringify(payload), { TTL: 86_400, urgency: urgent ? "high" : "normal", topic: payload.tag === "aval-inbox" ? "aval-inbox" : undefined, timeout: PUSH_TIMEOUT_MS })
      await db.query("UPDATE push_subscriptions SET last_ok_at = now(), failures = 0 WHERE endpoint = $1", [sub.endpoint])
      return true
    } catch (err) {
      const code = (err as { statusCode?: number }).statusCode
      if (code === 404 || code === 410) await db.query("DELETE FROM push_subscriptions WHERE endpoint = $1", [sub.endpoint])
      else {
        console.error("push:", code ?? (err as Error).message)
        await failed("push_subscriptions", "endpoint", sub.endpoint)
      }
      return false
    }
  }

  /** Pushes to one device, or to every device of one person (`to.subject`). Never to everyone. */
  async function sendAll(payload: PushPayload, urgent: boolean, to: { deviceId: string } | { subject: string }): Promise<number> {
    const [where, arg] = "deviceId" in to ? ["d.id = $1", to.deviceId] : ["d.subject = $1", to.subject]
    const subs = await db.query<{ endpoint: string; keys: { p256dh: string; auth: string } }>(
      `SELECT s.endpoint, s.keys FROM push_subscriptions s JOIN devices d ON d.id = s.device_id
        WHERE d.revoked_at IS NULL AND ${where}`,
      [arg],
    )
    const sent = await mapLimit(subs.rows, PUSH_CONCURRENCY, (s) => send(s, payload, urgent), "push")
    let ok = sent.filter(Boolean).length
    if (apns) {
      const tokens = await db.query<{ token: string; env: ApnsEnv }>(
        `SELECT t.token, t.env FROM apns_tokens t JOIN devices d ON d.id = t.device_id
          WHERE d.revoked_at IS NULL AND ${where}`,
        [arg],
      )
      const done = await mapLimit(tokens.rows, PUSH_CONCURRENCY, async (t) => {
        const r = await apns.send(t.token, t.env, payload, urgent).catch((e) => ({ ok: false, gone: false, status: 0, reason: (e as Error).message }))
        if (r.ok) {
          await db.query("UPDATE apns_tokens SET last_ok_at = now(), failures = 0 WHERE token = $1", [t.token])
          return true
        }
        if (r.gone) await db.query("DELETE FROM apns_tokens WHERE token = $1", [t.token])
        else {
          console.error("apns:", r.status, r.reason ?? "")
          await failed("apns_tokens", "token", t.token)
        }
        return false
      }, "apns")
      ok += done.filter(Boolean).length
    }
    return ok
  }

  async function tick(now = new Date()): Promise<void> {
    // The transaction only decides and enqueues; the network (push, webhooks) stays outside it.
    const plan = await db.tx(async (q) => {
      const lock = await q<{ ok: boolean }>("SELECT pg_try_advisory_xact_lock(7413002) AS ok")
      if (!lock.rows[0]!.ok) return null
      await expireDue(q, emitter, { now })
      // Unowned rows (from before ownership, on an instance without a default owner) notify nobody.
      const open = await q<OpenRow>(
        "SELECT id, client, owner_subject, binding_message, urgency, notify, created_at, notified_at, delivered_at FROM decisions WHERE state IN ('pending','delivered') AND owner_subject IS NOT NULL ORDER BY created_at",
      )
      const byOwner = new Map<string, OpenRow[]>()
      for (const r of open.rows) byOwner.set(r.owner_subject, [...(byOwner.get(r.owner_subject) ?? []), r])
      const pushes: { subject: string; payload: PushPayload; urgent: boolean; ids: string[] }[] = []
      for (const [subject, rows] of byOwner) {
        const unnotified = rows.filter((r) => !r.notified_at && !r.delivered_at)
        if (!pushDue(unnotified, now, cfg)) continue
        const waiting = rows.filter((r) => !r.delivered_at)
        const { title, body } = summarize(waiting, cfg.showTitle ?? true)
        // A single decision: tapping the notification opens it directly (the SW navigates the PWA to /d/<id>).
        const url = waiting.length === 1 ? `${opts.basePath ?? ""}/d/${waiting[0]!.id}` : `${opts.basePath ?? ""}/`
        const p = { subject, payload: { title, body, url, tag: "aval-inbox", count: rows.length }, urgent: unnotified.some(wantsNow), ids: unnotified.map((r) => r.id) }
        await q("UPDATE decisions SET notified_at = $2 WHERE id = ANY($1)", [p.ids, now])
        pushes.push(p)
      }
      return { pushes }
    })
    // Each person's pushes in parallel (bounded): one person's slow or dead endpoints cannot hold up
    // everyone else's notifications.
    await mapLimit(plan?.pushes ?? [], PUSH_CONCURRENCY, async (p) => {
      const sent = await sendAll(p.payload, p.urgent, { subject: p.subject })
      for (const id of p.ids) await logEvent(db.query, id, "push", { sent })
    }, "push round")
    await opts.deliverer.deliverDue()
    if (opts.retentionDays && now.getTime() - retentionAt >= (opts.retentionEveryMs ?? 3600_000)) {
      retentionAt = now.getTime()
      const n = await purgeRetention(db, opts.retentionDays, { now })
      if (n && (n.decisions || n.standing || n.batches || n.webhooks || n.events)) console.log(`retention: deleted ${n.decisions} requests, ${n.standing} standing approvals, ${n.batches} batches, ${n.webhooks} webhook deliveries, ${n.events} instance events`)
    }
  }

  /** Timer and kick rounds never overlap: a slow round makes the next one skip, not pile up. */
  const safeTick = async () => {
    if (running) return
    running = true
    const t0 = Date.now()
    try {
      await tick()
    } catch (err) {
      console.error("notifier:", (err as Error).message)
    } finally {
      running = false
      const ms = Date.now() - t0
      if (ms > 10_000) console.warn(`notifier: round took ${ms} ms`)
    }
  }

  return {
    kick() {
      if (kickTimer) return
      kickTimer = setTimeout(() => {
        kickTimer = null
        void safeTick()
      }, 2000)
    },
    sendToDevice: (deviceId, payload) => sendAll(payload, false, { deviceId }),
    async notifyFailed(row) {
      if (!row.owner_subject || row.result?.status !== "failed") return 0
      const sent = await sendAll(failedPayload(row, opts.basePath ?? "", cfg.showTitle ?? true), false, { subject: row.owner_subject })
      await logEvent(db.query, row.id, "push", { sent, reason: "failed" })
      return sent
    },
    allowedEndpoint: allowedPushEndpoint,
    tick,
    round: safeTick,
    start() {
      timer = setInterval(safeTick, opts.tickMs ?? 30_000)
    },
    stop() {
      apns?.close()
      if (timer) clearInterval(timer)
      if (kickTimer) clearTimeout(kickTimer)
    },
  }
}
