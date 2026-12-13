// SPDX-License-Identifier: AGPL-3.0-only
import type { DecisionView, NeutralRisk } from "../core/types.js"

/** Every view carries this (deprecated) risk: app versions loaded before v1 was removed read it. */
export const NEUTRAL_RISK: NeutralRisk = { level: "low", reversible: true, reasons: [] }

/**
 * A `decisions` row. Columns used only by the removed v1 API stay in the table (history), but are no
 * longer read: urgency, risk, last_poll_at, escalated_at.
 */
export interface DecisionRow {
  id: string
  /** Random id: v1 polled by it; v2 still fills it and receipts carry it as a claim. */
  auth_req_id: string
  client: string
  origin: DecisionView["origin"]
  binding_message: string
  context_md: string
  authorization_details: DecisionView["authorization_details"]
  group_id: string | null
  group_title: string | null
  nonce: string
  request_hash: string
  state: DecisionView["state"]
  created_at: Date
  expires_at: Date
  delivered_at: Date | null
  decided_at: Date | null
  decision: DecisionView["decision"]
  granted: DecisionView["granted"]
  batch_id: string | null
  rev: string | number
  refs: DecisionView["refs"] | null
  decided_via: string | null
  result: DecisionView["result"] | null
  // API v2 (absent on rows read before the migration ran in tests that build rows by hand)
  api_version?: number
  kind?: DecisionView["kind"] | null
  notify?: "now" | "later" | null
  callback_url?: string | null
  callback_secret?: string | null
  /** The person the request belongs to (OIDC subject); null only on rows from before ownership without a default owner. */
  owner_subject?: string | null
  /** Credential that opened it: an agent key id (`ak_…`) or `env:<name>`; null on rows from before. */
  credential_id?: string | null
  /** When the last result was recorded (database clock). */
  executed_at?: Date | null
  /** The owner dismissed the failed result from the inbox (applies while no later result exists). */
  failure_dismissed_at?: Date | null
  /** The owner asked the agent to retry the failed execution (pending while no later result exists). */
  retry_requested_at?: Date | null
}

/** A follow-up taken on the current result: set and later than the result it was taken on. */
function onCurrentResult(at: Date | null | undefined, r: Pick<DecisionRow, "executed_at">): string | null {
  return at && r.executed_at && at.getTime() > r.executed_at.getTime() ? at.toISOString() : null
}

/** The retry request still waiting for a new result (null when none, or when the agent already reported again). */
export const pendingRetry = (r: Pick<DecisionRow, "executed_at" | "retry_requested_at">): string | null => onCurrentResult(r.retry_requested_at, r)

/** The dismissal of the current failed result (null when not dismissed, or when a later result replaced it). */
export const failureDismissed = (r: Pick<DecisionRow, "executed_at" | "failure_dismissed_at">): string | null => onCurrentResult(r.failure_dismissed_at, r)

/**
 * Receipt `aud`: the credential name for env credentials; `<owner>/<name>` for agent keys a person
 * created (names are only unique per person, so two people's `laptop` keys never share an audience).
 */
export function audienceOf(row: Pick<DecisionRow, "client" | "owner_subject" | "credential_id">): string {
  return row.credential_id?.startsWith("ak_") ? `${row.owner_subject ?? ""}/${row.client}` : row.client
}

export function toView(r: DecisionRow): DecisionView {
  return {
    id: r.id,
    rev: Number(r.rev),
    nonce: r.nonce,
    origin: r.origin,
    binding_message: r.binding_message,
    context_md: r.context_md,
    authorization_details: r.authorization_details,
    group: r.group_title ? { id: r.group_id ?? r.group_title, title: r.group_title } : null,
    ...(r.refs?.length ? { refs: r.refs } : {}),
    risk: NEUTRAL_RISK,
    request_hash: r.request_hash,
    state: r.state,
    created_at: r.created_at.toISOString(),
    expires_at: r.expires_at.toISOString(),
    decided_at: r.decided_at ? r.decided_at.toISOString() : null,
    decision: r.decision ?? null,
    granted: r.granted ?? null,
    decided_via: r.decided_via ?? null,
    result: r.result ?? null,
    ...(r.result?.status === "failed" ? { failure_dismissed_at: failureDismissed(r), retry_requested_at: pendingRetry(r) } : {}),
    ...(r.api_version === 2 && r.kind ? { kind: r.kind } : {}),
  }
}
