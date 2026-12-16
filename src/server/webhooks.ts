// SPDX-License-Identifier: AGPL-3.0-only
// Outgoing webhooks in the Standard Webhooks format (https://www.standardwebhooks.com/):
//   webhook-id, webhook-timestamp, webhook-signature: v1,<base64(HMAC-SHA256(key, "id.ts.body"))>
// The event is queued (table webhook_deliveries) IN THE SAME transaction as the state change
// (outbox): there is no event without a change and no change without an event. Delivery is at least
// once, with retries; the receiver deduplicates by webhook-id. Contract in docs/webhooks.md.
import { createHmac } from "node:crypto"
import type { Db } from "./db.js"
import { randomToken } from "./util.js"
import { pendingRetry, type DecisionRow } from "./views.js"

/** Request events: what a destination without `events` receives. */
export const DECISION_EVENTS = [
  "decision.pending",
  "batch.decided",
  "decision.executed",
  "decision.failed",
  "decision.retry_requested",
  "decision.expired",
  "decision.cancelled",
] as const
/** Person events (sign-up, account deletion): only to destinations that list them in `events`. */
export const PERSON_EVENTS = ["person.created", "person.deleted"] as const
export const WEBHOOK_EVENTS = [...DECISION_EVENTS, ...PERSON_EVENTS] as const
export type WebhookEvent = (typeof WEBHOOK_EVENTS)[number]
export type PersonEvent = (typeof PERSON_EVENTS)[number]
/** Events that no longer fire (API v1): accepted in `events` and dropped, so an old config still loads. */
export const REMOVED_EVENTS = ["decision.escalated"]

export interface WebhookConfig {
  id: string
  url: string
  secret: string
  events: WebhookEvent[]
  /** Only requests from these origins (clients). Absent = all. */
  origins?: string[]
  /** Includes authorization_details (command, message text…) in the payload. Default: no. */
  include_action?: boolean
}

export class WebhookConfigError extends Error {}

/** `AVAL_WEBHOOKS` (JSON). The secret comes in `secret` or, better, by env name in `secret_env`. */
export function parseWebhooks(raw: string | undefined, env: Record<string, string | undefined> = process.env): WebhookConfig[] {
  if (!raw) return []
  let list: unknown
  try {
    list = JSON.parse(raw)
  } catch {
    throw new WebhookConfigError("AVAL_WEBHOOKS is not JSON")
  }
  if (!Array.isArray(list)) throw new WebhookConfigError("AVAL_WEBHOOKS must be a list")
  return list.map((h: Record<string, unknown>, i) => {
    const id = String(h.id ?? `hook-${i + 1}`)
    const url = String(h.url ?? "")
    if (!/^https?:\/\//.test(url)) throw new WebhookConfigError(`${id}: an http(s) url is required`)
    const secret = typeof h.secret === "string" ? h.secret : typeof h.secret_env === "string" ? env[h.secret_env] : undefined
    if (!secret) throw new WebhookConfigError(`${id}: the secret is missing (secret or secret_env)`)
    const events = ((Array.isArray(h.events) ? h.events : DECISION_EVENTS) as string[]).filter((e) => !REMOVED_EVENTS.includes(e))
    for (const e of events) if (!(WEBHOOK_EVENTS as readonly string[]).includes(e)) throw new WebhookConfigError(`${id}: unknown event ${e}`)
    return {
      id,
      url,
      secret,
      events: events as WebhookEvent[],
      ...(Array.isArray(h.origins) ? { origins: h.origins.map(String) } : {}),
      include_action: h.include_action === true,
    }
  })
}

function keyBytes(secret: string): Buffer {
  return secret.startsWith("whsec_") ? Buffer.from(secret.slice(6), "base64") : Buffer.from(secret, "utf8")
}

export function sign(secret: string, id: string, timestamp: number, body: string): string {
  return "v1," + createHmac("sha256", keyBytes(secret)).update(`${id}.${timestamp}.${body}`).digest("base64")
}

/** For the receiver (and for tests): checks the signature and the time window (5 min). */
export function verify(secret: string, headers: { id: string; timestamp: string; signature: string }, body: string, nowS = Math.floor(Date.now() / 1000)): boolean {
  const ts = Number(headers.timestamp)
  if (!Number.isFinite(ts) || Math.abs(nowS - ts) > 300) return false
  const expected = sign(secret, headers.id, ts, body)
  return headers.signature.split(" ").some((s) => s === expected)
}

export function decisionData(r: DecisionRow, publicOrigin: string, includeAction: boolean) {
  return {
    id: r.id,
    state: r.state,
    binding_message: r.binding_message,
    origin: r.origin,
    owner: r.owner_subject ?? null,
    refs: r.refs ?? [],
    created_at: r.created_at,
    expires_at: r.expires_at,
    decided_at: r.decided_at,
    decision: r.decision ?? null,
    decided_via: r.decided_via ?? null,
    comment: r.granted?.comment || null,
    result: r.result ?? null,
    retry_requested_at: pendingRetry(r),
    url: `${publicOrigin}/d/${r.id}`,
    ...(includeAction ? { authorization_details: r.granted?.authorization_details ?? r.authorization_details } : {}),
  }
}

export interface Emitter {
  /** Enqueues (in transaction `q`) an event of a request. */
  decision(q: Db["query"], type: Exclude<WebhookEvent, "batch.decided" | PersonEvent>, row: DecisionRow): Promise<void>
  /** Enqueues a `batch.decided` (each destination receives only the items from the origins it subscribes to). */
  batch(q: Db["query"], batchId: string, rows: DecisionRow[]): Promise<void>
  /**
   * Enqueues a person event: `{subject, <created_at|deleted_at>}` and nothing else about the person.
   * Not filtered by `origins` (a person has none).
   */
  person(q: Db["query"], type: PersonEvent, subject: string): Promise<void>
}

/**
 * `defaultOwner` (AVAL_DEFAULT_OWNER): a destination with `origins` names env credentials, so it only
 * receives requests of that owner (a person's key can never pass for one of those names). Without a
 * default owner it only receives unowned requests: never one a person filed under a name it lists.
 *
 * `openSignup` (AVAL_OPEN_SIGNUP): anyone from the issuer can become a person here, so a destination
 * WITHOUT `origins` (an instance-wide one) no longer receives every person's requests: only those of
 * the default owner and those without an owner. Without a default owner it receives nothing that
 * belongs to a person. Each person is told about their own requests by push instead.
 */
export function createEmitter(hooks: WebhookConfig[], publicOrigin: string, opts: { defaultOwner?: string | null; openSignup?: boolean } = {}): Emitter {
  const ownerOk = (owner: string | null | undefined) => !owner || (!!opts.defaultOwner && owner === opts.defaultOwner)
  const wants = (h: WebhookConfig, type: WebhookEvent, row: Pick<DecisionRow, "client" | "owner_subject">) =>
    h.events.includes(type) &&
    (h.origins
      ? h.origins.includes(row.client) && (opts.defaultOwner ? row.owner_subject === opts.defaultOwner : !row.owner_subject)
      : !opts.openSignup || ownerOk(row.owner_subject))
  async function enqueue(q: Db["query"], h: WebhookConfig, type: WebhookEvent, decisionId: string | null, owner: string | null | undefined, data: unknown) {
    const id = `msg_${randomToken(18)}`
    const body = JSON.stringify({ type, timestamp: new Date().toISOString(), data })
    await q("INSERT INTO webhook_deliveries (id, hook_id, event_type, decision_id, owner_subject, body) VALUES ($1,$2,$3,$4,$5,$6)", [id, h.id, type, decisionId, owner ?? null, body])
  }
  return {
    async decision(q, type, row) {
      for (const h of hooks) if (wants(h, type, row)) await enqueue(q, h, type, row.id, row.owner_subject, { decision: decisionData(row, publicOrigin, !!h.include_action) })
    },
    async batch(q, batchId, rows) {
      for (const h of hooks) {
        const mine = rows.filter((r) => wants(h, "batch.decided", r))
        if (mine.length) await enqueue(q, h, "batch.decided", null, mine[0]!.owner_subject, { batch_id: batchId, decided_via: mine[0]!.decided_via ?? "passkey", items: mine.map((r) => decisionData(r, publicOrigin, !!h.include_action)) })
      }
    },
    async person(q, type, subject) {
      const at = new Date().toISOString()
      const data = { subject, [type === "person.created" ? "created_at" : "deleted_at"]: at }
      for (const h of hooks) if (h.events.includes(type)) await enqueue(q, h, type, null, subject, data)
    },
  }
}

/** Wait between attempts (s): ~22 h in total, then `dead`. */
export const BACKOFF_S = [30, 120, 600, 3600, 3 * 3600, 6 * 3600, 12 * 3600]

export function createDeliverer(opts: { db: Db; hooks: WebhookConfig[]; fetchImpl?: typeof fetch; timeoutMs?: number }) {
  const byId = new Map(opts.hooks.map((h) => [h.id, h]))
  const doFetch = opts.fetchImpl ?? fetch
  return {
    /** Delivers what is due. Safe with several replicas (SKIP LOCKED + 60 s lease). */
    async deliverDue(limit = 20): Promise<number> {
      if (!byId.size) return 0
      const claimed = await opts.db.query<{ id: string; hook_id: string; body: string; attempts: number; decision_id: string | null; event_type: string }>(
        `UPDATE webhook_deliveries SET next_at = now() + interval '60 seconds'
          WHERE id IN (SELECT id FROM webhook_deliveries WHERE status = 'pending' AND next_at <= now()
                        ORDER BY created_at LIMIT $1 FOR UPDATE SKIP LOCKED)
          RETURNING id, hook_id, body, attempts, decision_id, event_type`,
        [limit],
      )
      let ok = 0
      for (const d of claimed.rows) {
        const hook = byId.get(d.hook_id)
        if (!hook) {
          await opts.db.query("UPDATE webhook_deliveries SET status = 'dead', last_error = 'destination removed from config' WHERE id = $1", [d.id])
          continue
        }
        const ts = Math.floor(Date.now() / 1000)
        let error: string | null = null
        try {
          const res = await doFetch(hook.url, {
            method: "POST",
            headers: { "content-type": "application/json", "user-agent": "Aval-Webhooks/1", "webhook-id": d.id, "webhook-timestamp": String(ts), "webhook-signature": sign(hook.secret, d.id, ts, d.body) },
            body: d.body,
            signal: AbortSignal.timeout(opts.timeoutMs ?? 10_000),
          })
          if (!res.ok) error = `http ${res.status}`
        } catch (err) {
          error = (err as Error).message
        }
        if (!error) {
          ok++
          await opts.db.query("UPDATE webhook_deliveries SET status = 'delivered', delivered_at = now(), attempts = attempts + 1, last_error = NULL WHERE id = $1", [d.id])
          continue
        }
        const wait = BACKOFF_S[d.attempts]
        if (wait === undefined) {
          await opts.db.query("UPDATE webhook_deliveries SET status = 'dead', attempts = attempts + 1, last_error = $2 WHERE id = $1", [d.id, error])
          await opts.db.query("INSERT INTO events (decision_id, kind, data) VALUES ($1, 'webhook_dead', $2)", [d.decision_id, JSON.stringify({ hook: d.hook_id, event: d.event_type, error })])
        } else {
          await opts.db.query("UPDATE webhook_deliveries SET attempts = attempts + 1, last_error = $2, next_at = now() + make_interval(secs => $3) WHERE id = $1", [d.id, error, wait])
        }
      }
      return ok
    },
  }
}
