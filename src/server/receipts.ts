// SPDX-License-Identifier: AGPL-3.0-only
// Receipt = EdDSA JWS from the server. It carries the batch's WebAuthn assertion, so whoever executes
// can verify against the passkey's public key without trusting the server (spec §5.3).
import { SignJWT, decodeJwt, exportJWK, importJWK, type JWK } from "jose"
import type { AuthenticationResponseJSON } from "@simplewebauthn/server"
import type { ActionDetail } from "../core/types.js"
import type { Db } from "./db.js"
import { logEvent, randomToken } from "./util.js"
import { audienceOf, type DecisionRow } from "./views.js"

/** A receipt is valid until 24 h after the decision (a callback retried for hours still carries a live one). */
export const REDEEM_WINDOW_S = 24 * 3600

export interface ReceiptSigner {
  sign(claims: Record<string, unknown>, expSeconds: number): Promise<string>
  jwks(): Promise<{ keys: JWK[] }>
}

export async function receiptSigner(privateJwk: Record<string, unknown>, issuer: string): Promise<ReceiptSigner> {
  const key = await importJWK(privateJwk as JWK, "EdDSA")
  const { d: _d, ...pub } = privateJwk as JWK
  const kid = (privateJwk.kid as string | undefined) ?? "aval-1"
  return {
    sign: (claims, expSeconds) =>
      new SignJWT(claims)
        .setProtectedHeader({ alg: "EdDSA", typ: "aval-receipt+jwt", kid })
        .setIssuer(issuer)
        .setIssuedAt()
        .setExpirationTime(expSeconds)
        .sign(key),
    jwks: async () => ({ keys: [{ ...pub, kid, alg: "EdDSA", use: "sig" }] }),
  }
}

/** Actions a receipt covers (one use each). */
function actionsOf(details: DecisionRow["authorization_details"]): ActionDetail[] {
  return details.filter((d): d is ActionDetail => d.type === "aval_action")
}

/**
 * Receipts of approved v2 decisions, stored in `grants` (one per decision), issued when the batch is
 * applied. Receipts issued by the removed v1 API stay in `grants` (resource servers can still consume
 * them until they expire).
 */
export function createReceipts(db: Db, signer: ReceiptSigner) {
  /** Issues the receipt of an approved decision (or returns the stored one, even if spent or expired). */
  async function issue(row: DecisionRow): Promise<{ token: string; exp: Date; uses: number; max_uses: number } | { error: string }> {
    const existing = await db.query<{ receipt: string; exp: Date; uses: number; max_uses: number }>("SELECT receipt, exp, uses, max_uses FROM grants WHERE decision_id = $1", [row.id])
    if (existing.rows[0]) return { token: existing.rows[0].receipt, ...existing.rows[0] }
    if (row.api_version !== 2) return { error: "request from API v1 (removed): no new receipt" }
    const decidedAt = row.decided_at!.getTime()
    const granted = row.granted!
    const actions = actionsOf(granted.authorization_details)
    const expMs = decidedAt + REDEEM_WINDOW_S * 1000
    const batch = await db.query<{ items: unknown; assertion: AuthenticationResponseJSON & { watch_sig?: string; public_key?: string; device_id?: string }; credential_id: string; device_id: string }>(
      "SELECT items, assertion, credential_id, device_id FROM batches WHERE id = $1",
      [row.batch_id],
    )
    const b = batch.rows[0]
    // Watch batch: the chain is passkey (enrollment proof) → watch key → batch challenge (docs/watch.md).
    const watchDev = b?.assertion.watch_sig
      ? (await db.query<{ subject: string; enrollment_proof: Record<string, unknown> | null }>("SELECT subject, enrollment_proof FROM devices WHERE id = $1", [b.device_id])).rows[0]
      : undefined
    const cred = b && !watchDev ? await db.query<{ subject: string }>("SELECT subject FROM credentials WHERE id = $1", [b.credential_id]) : null
    const jti = randomToken(18)
    const token = await signer.sign(
      {
        sub: watchDev?.subject ?? cred?.rows[0]?.subject ?? "unknown",
        // the person the request belongs to (equal to `sub`: only the owner's devices can sign it)
        owner: row.owner_subject ?? null,
        // the requester: unique per person for agent keys (see audienceOf)
        aud: audienceOf(row),
        azp: row.origin.agent_id ?? null,
        jti,
        decision_id: row.id,
        auth_req_id: row.auth_req_id,
        kind: row.kind,
        decision: granted.decision,
        authorization_details: granted.authorization_details,
        action_hashes: actions.map((a) => a.action_hash),
        ...(b && watchDev
          ? {
              watch: {
                public_key: b.assertion.public_key,
                signature: b.assertion.watch_sig,
                batch_items: b.items,
                enrollment: watchDev.enrollment_proof,
              },
            }
          : {}),
        webauthn: b && !watchDev
          ? {
              credential_id: b.credential_id,
              authenticator_data: b.assertion.response.authenticatorData,
              client_data_json: b.assertion.response.clientDataJSON,
              signature: b.assertion.response.signature,
              batch_items: b.items,
            }
          : null,
      },
      Math.floor(expMs / 1000),
    )
    const maxUses = Math.max(actions.length, 1)
    await db.query("INSERT INTO grants (jti, decision_id, kind, receipt, exp, max_uses) VALUES ($1,$2,'action',$3,to_timestamp($4),$5) ON CONFLICT (decision_id) DO NOTHING", [
      jti, row.id, token, expMs / 1000, maxUses,
    ])
    const again = await db.query<{ receipt: string; exp: Date; uses: number; max_uses: number }>("SELECT receipt, exp, uses, max_uses FROM grants WHERE decision_id = $1", [row.id])
    await logEvent(db.query, row.id, "receipt_issued", { jti: again.rows[0]!.receipt === token ? jti : "(concurrent)" })
    return { token: again.rows[0]!.receipt, ...again.rows[0]! }
  }

  return {
    issue,
  }
}

export type Receipts = ReturnType<typeof createReceipts>

/** Claims of a receipt this server signed (no verification: only for receipts read from our own DB). */
export const receiptClaims = (jws: string) => decodeJwt(jws)

export { exportJWK }
