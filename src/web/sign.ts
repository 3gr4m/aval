// SPDX-License-Identifier: AGPL-3.0-only
// Builds the batch and asks for ONE Face ID for it. The challenge is derived from what is on screen
// (spec §5.2), so signing works offline; sending goes through the outbox.
import { startAuthentication } from "@simplewebauthn/browser"
import { batchChallengeB64, buildGranted, grantedHash, requestHash } from "../core/aval"
import type { BatchItem, DecisionView, Draft, Granted } from "../core/types"
import { api, ApiError, Offline } from "./api"
import { delDraft, delOutbox, kv, outbox, putOutbox, saveDecisions, type OutboxBatch } from "./store"

/** Everything signing needs, computed BEFORE the tap (on iOS, Face ID must be called directly from the gesture). */
export interface Prepared {
  ids: string[]
  sent: { id: string; granted: Granted }[]
  challenge: string
  rpId: string
  allow: { id: string; transports: string[] }[]
}

/**
 * Only the passkey enrolled on THIS device (id saved at enrollment/sign-in). Without this, the system
 * or a password manager may offer another passkey for the same site, and the signature would not
 * match.
 */
async function allowedCredential(): Promise<{ id: string; transports: string[] }[]> {
  const mine = await kv.get<string>("credential_id")
  const all = (await kv.get<{ id: string; transports: string[] }[]>("credentials")) ?? []
  if (!mine) return all
  return [all.find((c) => c.id === mine) ?? { id: mine, transports: ["internal"] }]
}

export async function prepareBatch(entries: { view: DecisionView; draft: Draft }[]): Promise<Prepared> {
  const items: BatchItem[] = []
  const sent: { id: string; granted: Granted }[] = []
  for (const { view, draft } of entries) {
    if ((await requestHash(view)) !== view.request_hash) throw new Error(`${view.id}: the content does not match the server's hash; do not sign`)
    const g = await buildGranted(view, draft)
    items.push({ id: view.id, request_hash: view.request_hash, decision: g.decision, granted_hash: await grantedHash(g) })
    sent.push({ id: view.id, granted: g })
  }
  return {
    ids: entries.map((e) => e.view.id),
    sent,
    challenge: await batchChallengeB64(items),
    rpId: (await kv.get<{ rp_id: string }>("config"))?.rp_id ?? location.hostname,
    allow: await allowedCredential(),
  }
}

/** Signs the prepared batch: the FIRST thing is the Face ID prompt (no await before it). */
export async function signPrepared(p: Prepared): Promise<OutboxBatch> {
  const webauthn = await startAuthentication({
    optionsJSON: {
      challenge: p.challenge,
      rpId: p.rpId,
      allowCredentials: p.allow.map((c) => ({ id: c.id, type: "public-key", transports: c.transports as AuthenticatorTransport[] })),
      userVerification: "required",
      timeout: 120_000,
    },
  })
  const batch: OutboxBatch = { id: `L-${Date.now()}`, created_at: new Date().toISOString(), items: p.sent, webauthn, status: "queued", tries: 0 }
  await putOutbox(batch)
  for (const id of p.ids) await delDraft(id)
  return batch
}

/** Denying does not sign (it releases nothing): goes to the outbox without a passkey and is sent right away. */
export async function queueDenials(entries: { view: DecisionView; comment?: string }[]): Promise<void> {
  if (!entries.length) return
  const items = entries.map(({ view, comment }) => ({ id: view.id, granted: { decision: "denied", authorization_details: [], comment: comment ?? "" } as Granted }))
  await putOutbox({ id: `N-${Date.now()}`, created_at: new Date().toISOString(), items, webauthn: null, status: "queued", tries: 0 })
  for (const e of entries) await delDraft(e.view.id)
}

/** A follow-up on a failed execution: dismiss it from the inbox, or ask the agent to retry. */
export type FollowUpAction = "dismiss" | "retry"
interface FollowUp {
  id: string
  action: FollowUpAction
  at: string
}

/**
 * Dismissing or asking for a retry does not sign (it approves nothing new). Shown at once on this
 * device (also offline) and kept until it is sent with the outbox.
 */
export async function queueFollowUp(view: DecisionView, action: FollowUpAction): Promise<void> {
  const at = new Date().toISOString()
  const list = (await kv.get<FollowUp[]>("followups")) ?? []
  if (!list.some((f) => f.id === view.id && f.action === action)) await kv.set("followups", [...list, { id: view.id, action, at }])
  await saveDecisions([{ ...view, ...(action === "dismiss" ? { failure_dismissed_at: at } : { retry_requested_at: at }) }])
}

/** Sends the queued follow-ups. A refused one (e.g. the agent reported again meanwhile) is dropped and the server's view restored. */
async function flushFollowUps(out: FlushResult): Promise<void> {
  for (const f of (await kv.get<FollowUp[]>("followups")) ?? []) {
    try {
      const r = await api<{ decision: DecisionView }>(`/api/decisions/${f.id}/${f.action}`, { body: {}, timeoutMs: 15_000 })
      await saveDecisions([r.decision])
      out.sent++
    } catch (err) {
      if (err instanceof Offline) return
      if (!(err instanceof ApiError && err.code === "retry_pending")) out.errors.push(`${f.id}: ${err instanceof ApiError ? err.message : String(err)}`)
      await api<{ decision: DecisionView }>(`/api/decisions/${f.id}`).then((r) => saveDecisions([r.decision])).catch(() => {})
    }
    const left = ((await kv.get<FollowUp[]>("followups")) ?? []).filter((x) => !(x.id === f.id && x.action === f.action))
    await kv.set("followups", left)
  }
}

export interface FlushResult {
  sent: number
  late: string[]
  errors: string[]
}

/** Sends the outbox. Offline, it stops at the first error and leaves everything queued. */
export async function flushOutbox(): Promise<FlushResult> {
  const out: FlushResult = { sent: 0, late: [], errors: [] }
  const mine = await kv.get<string>("credential_id")
  for (const b of await outbox()) {
    if (b.webauthn === null) {
      // Denials (no signature): one call per request.
      try {
        for (const it of b.items) {
          const r = await api<{ results: { id: string; status: string; state: string }[] }>(`/api/decisions/${it.id}/deny`, { body: { comment: it.granted.comment ?? "" }, timeoutMs: 15_000 })
          for (const x of r.results) if (x.status === "late") out.late.push(`${x.id} (${x.state})`)
        }
        await delOutbox(b.id)
        out.sent++
      } catch (err) {
        if (err instanceof Offline) break
        const msg = err instanceof ApiError ? err.message : String(err)
        await putOutbox({ ...b, status: "error", error: msg, tries: b.tries + 1 })
        out.errors.push(msg)
      }
      continue
    }
    // A batch signed by another passkey (from an earlier enrollment) can never pass: discard it automatically.
    if (mine && (b.webauthn as { id?: string })?.id !== mine) {
      await delOutbox(b.id)
      out.errors.push("old batch (passkey from another enrollment) discarded; approve again")
      continue
    }
    try {
      const r = await api<{ results: { id: string; status: string; state: string }[] }>("/api/batches", { body: { items: b.items, webauthn: b.webauthn }, timeoutMs: 15_000 })
      for (const x of r.results) if (x.status === "late") out.late.push(`${x.id} (${x.state})`)
      await delOutbox(b.id)
      out.sent++
    } catch (err) {
      if (err instanceof Offline) break
      const msg = err instanceof ApiError ? err.message : String(err)
      await putOutbox({ ...b, status: "error", error: msg, tries: b.tries + 1 })
      out.errors.push(msg)
    }
  }
  await flushFollowUps(out)
  return out
}
