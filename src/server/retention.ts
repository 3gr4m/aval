// SPDX-License-Identifier: AGPL-3.0-only
// Retention (AVAL_RETENTION_DAYS): deletes what is done and older than N days, in small batches,
// from the notifier round. Open requests are never touched; neither is a decision behind a standing
// approval still in force (its uses need the original receipt).
import type { Db } from "./db.js"

export interface RetentionCounts {
  decisions: number
  standing: number
  batches: number
  webhooks: number
  events: number
}

/**
 * One pass: at most `maxBatches` batches of `batchSize` rows per table. One replica at a time
 * (advisory lock); a replica that finds it taken skips the pass.
 *
 * Deleted, when every timestamp is older than the cutoff:
 * 1. standing approvals revoked, expired or used up;
 * 2. requests in a final state (by `decided_at`, `expires_at` and `executed_at`), with their events,
 *    receipts (`grants`, `grant_uses`), callback and webhook deliveries;
 * 3. signed batches none of whose requests remain, delivered or dead webhook deliveries, and
 *    instance events not tied to a request (enrollments, logins, agent keys…).
 */
export async function purgeRetention(db: Db, days: number, opts: { batchSize?: number; maxBatches?: number; now?: Date } = {}): Promise<RetentionCounts | null> {
  const size = opts.batchSize ?? 500
  const maxBatches = opts.maxBatches ?? 20
  const cutoff = new Date((opts.now ?? new Date()).getTime() - days * 86_400_000)
  const out: RetentionCounts = { decisions: 0, standing: 0, batches: 0, webhooks: 0, events: 0 }
  for (let i = 0; i < maxBatches; i++) {
    const done = await db.tx(async (q) => {
      const lock = await q<{ ok: boolean }>("SELECT pg_try_advisory_xact_lock(7413003) AS ok")
      if (!lock.rows[0]!.ok) return null
      const st = await q(
        `DELETE FROM standing_approvals WHERE id IN (
           SELECT id FROM standing_approvals
            WHERE revoked_at < $1 OR expires_at < $1 OR (uses_left = 0 AND coalesce(last_used_at, created_at) < $1)
            LIMIT $2)`,
        [cutoff, size],
      )
      const ids = (
        await q<{ id: string }>(
          `SELECT d.id FROM decisions d
            WHERE d.state NOT IN ('pending', 'delivered') AND greatest(d.decided_at, d.expires_at, d.executed_at, d.created_at) < $1
              AND NOT EXISTS (SELECT 1 FROM standing_approvals s WHERE s.decision_id = d.id)
            LIMIT $2`,
          [cutoff, size],
        )
      ).rows.map((r) => r.id)
      if (ids.length) {
        await q("DELETE FROM grant_uses WHERE jti IN (SELECT jti FROM grants WHERE decision_id = ANY($1))", [ids])
        await q("DELETE FROM grants WHERE decision_id = ANY($1)", [ids])
        await q("DELETE FROM callback_deliveries WHERE decision_id = ANY($1)", [ids])
        await q("DELETE FROM callback_signals WHERE decision_id = ANY($1)", [ids])
        await q("DELETE FROM webhook_deliveries WHERE decision_id = ANY($1)", [ids])
        await q("DELETE FROM events WHERE decision_id = ANY($1)", [ids])
        await q("DELETE FROM decisions WHERE id = ANY($1)", [ids])
      }
      const b = await q(
        `DELETE FROM batches WHERE id IN (
           SELECT b.id FROM batches b WHERE b.received_at < $1 AND NOT EXISTS (SELECT 1 FROM decisions d WHERE d.batch_id = b.id) LIMIT $2)`,
        [cutoff, size],
      )
      const w = await q(
        `DELETE FROM webhook_deliveries WHERE id IN (
           SELECT id FROM webhook_deliveries WHERE status <> 'pending' AND created_at < $1 LIMIT $2)`,
        [cutoff, size],
      )
      const ev = await q("DELETE FROM events WHERE id IN (SELECT id FROM events WHERE decision_id IS NULL AND at < $1 LIMIT $2)", [cutoff, size])
      out.standing += st.rowCount
      out.decisions += ids.length
      out.batches += b.rowCount
      out.webhooks += w.rowCount
      out.events += ev.rowCount
      return Math.max(st.rowCount, ids.length, b.rowCount, w.rowCount, ev.rowCount) < size
    })
    if (done === null) return null
    if (done) break
  }
  return out
}
