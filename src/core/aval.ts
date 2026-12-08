// SPDX-License-Identifier: Apache-2.0
// Rules shared by the PWA and the server (and by native clients). Change here, change everywhere.
import { b64url, fromB64url } from "./b64.js"
import { digest, sha256 } from "./hash.js"
import { canonicalize } from "./jcs.js"
import type { ActionDetail, AuthorizationDetail, BatchItem, DecisionView, Draft, Granted } from "./types.js"

export const PROTOCOL = "aval-v1"

/** API v2 named content fields: the text of field `name` is the top-level string `input["content:<name>"]`. */
export const CONTENT_FIELD_PREFIX = "content:"
export const contentFieldKey = (name: string): string => CONTENT_FIELD_PREFIX + name
/** Keys of `input` reserved for the content of kind `action_with_content`. */
export const isContentKey = (key: string): boolean => key === "content" || key.startsWith(CONTENT_FIELD_PREFIX)

export function actionHash(d: Pick<ActionDetail, "tool" | "input" | "cwd" | "locations">): Promise<string> {
  return digest({ tool: d.tool, input: d.input, cwd: d.cwd ?? null, locations: d.locations })
}

/** Everything the PWA shows of the request. The PWA recomputes it and refuses to sign if it differs from the server's. */
export function requestHash(
  v: Pick<DecisionView, "id" | "nonce" | "origin" | "binding_message" | "context_md" | "authorization_details" | "refs">,
): Promise<string> {
  return digest({
    // `refs` only goes in when present: older requests (without refs) keep the same hash.
    refs: v.refs?.length ? v.refs : undefined,
    v: PROTOCOL,
    id: v.id,
    nonce: v.nonce,
    origin: v.origin,
    binding_message: v.binding_message,
    context_md: v.context_md,
    authorization_details: v.authorization_details,
  })
}

export function grantedHash(g: Granted): Promise<string> {
  return digest({ decision: g.decision, authorization_details: g.authorization_details, comment: g.comment })
}

/** WebAuthn challenge of a batch: sha256("aval-v1\n" + JCS(items sorted by id)). One biometric per batch. */
export async function batchChallenge(items: BatchItem[]): Promise<Uint8Array> {
  const sorted = [...items].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
  const plain = sorted.map((i) => ({ id: i.id, request_hash: i.request_hash, decision: i.decision, granted_hash: i.granted_hash }))
  return sha256(PROTOCOL + "\n" + canonicalize(plain))
}

export async function batchChallengeB64(items: BatchItem[]): Promise<string> {
  return b64url(await batchChallenge(items))
}

/** Domain tag of the watch enrollment challenge (keeps it apart from batch challenges). */
export const WATCH_ENROLL_PURPOSE = "aval-watch-enroll"

/**
 * WebAuthn challenge the owner's passkey signs to enroll a watch key:
 * sha256(JCS({purpose, code, public_key_sha256})), base64url. `public_key_sha256` is the base64url
 * sha256 of the watch's raw (X9.63) P-256 public key.
 */
export async function watchEnrollChallengeB64(code: string, publicKeySha256: string): Promise<string> {
  return b64url(await sha256(canonicalize({ purpose: WATCH_ENROLL_PURPOSE, code, public_key_sha256: publicKeySha256 })))
}

/** Prefix of the message a watch signs (with its enrolled key) to poll its enrollment: prefix + ticket. */
export const WATCH_POLL_PREFIX = "aval-watch-poll\n"

/** Short fingerprint both screens show so the owner can compare keys: first 4 bytes of the sha256, "ABCD 1234". */
export function keyFingerprint(publicKeySha256: string): string {
  const hex = [...fromB64url(publicKeySha256).slice(0, 4)].map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase()
  return `${hex.slice(0, 4)} ${hex.slice(4, 8)}`
}

export class GrantError extends Error {}

/** Builds the `Granted` from the choice on screen. The server also uses it to validate (see validateGranted). */
export async function buildGranted(v: Pick<DecisionView, "authorization_details">, draft: Draft): Promise<Granted> {
  const comment = (draft.comment ?? "").trim()
  if (draft.verdict === "deny") return { decision: "denied", authorization_details: [], comment }
  let edited = false
  let onlyQuestions = true
  const out: AuthorizationDetail[] = []
  for (const [i, d] of v.authorization_details.entries()) {
    if (d.type === "aval_action") {
      onlyQuestions = false
      const edits = draft.edits?.[i] ?? {}
      const input = { ...d.input }
      for (const [field, value] of Object.entries(edits)) {
        if (!(d.editable ?? []).includes(field)) throw new GrantError(`field ${field} is not editable`)
        if (typeof d.input[field] !== "string") throw new GrantError(`field ${field} is not text`)
        if (value !== d.input[field]) {
          input[field] = value
          edited = true
        }
      }
      out.push({ ...d, input, action_hash: await actionHash({ ...d, input }) })
    } else if (d.type === "aval_question") {
      const answers = draft.answers?.[i]
      if (!answers || answers.length !== d.questions.length) throw new GrantError("answer every question")
      for (const [qi, q] of d.questions.entries()) {
        const a = answers[qi]!
        const labels = new Set(q.options.map((o) => o.label))
        const list = Array.isArray(a) ? a : [a]
        if (!q.multiSelect && Array.isArray(a)) throw new GrantError(`question ${qi + 1} takes one answer`)
        if (list.length === 0) throw new GrantError(`question ${qi + 1} has no answer`)
        for (const item of list) {
          if (typeof item !== "string" || item.trim() === "") throw new GrantError(`pergunta ${qi + 1}: resposta vazia`)
          if (!labels.has(item) && !q.allowOther) throw new GrantError(`question ${qi + 1}: unknown option`)
        }
      }
      out.push({ ...d, answers })
    } else {
      // Other types (history rows from the removed v1 API: message, delete, payment, envelope) are
      // approved exactly as they are: nothing in them is editable, so their hashes never change.
      onlyQuestions = false
      out.push({ ...(d as AuthorizationDetail) })
    }
  }
  const decision = onlyQuestions ? "answered" : edited ? "edited" : "approved"
  return { decision, authorization_details: out, comment }
}

/**
 * The server does not trust the incoming `Granted`: it rebuilds it from the original request and the
 * allowed differences (edits to editable fields, answers) and requires canonical equality.
 */
export async function validateGranted(v: Pick<DecisionView, "authorization_details">, g: Granted): Promise<Granted> {
  if (g.decision === "denied") {
    if (g.authorization_details.length !== 0) throw new GrantError("a denial grants nothing")
    return { decision: "denied", authorization_details: [], comment: g.comment ?? "" }
  }
  if (g.authorization_details.length !== v.authorization_details.length) throw new GrantError("details do not match")
  const draft: Draft = { verdict: "approve", edits: {}, answers: {}, comment: g.comment ?? "" }
  for (const [i, d] of v.authorization_details.entries()) {
    const got = g.authorization_details[i]!
    if (got.type !== d.type) throw new GrantError("detail type changed")
    if (d.type === "aval_action" && got.type === "aval_action") {
      const edits: Record<string, string> = {}
      for (const field of d.editable ?? []) {
        if (typeof got.input[field] === "string" && got.input[field] !== d.input[field]) edits[field] = got.input[field] as string
      }
      draft.edits![i] = edits
    } else if (got.type === "aval_question") {
      draft.answers![i] = got.answers ?? []
    }
  }
  const rebuilt = await buildGranted(v, draft)
  if (canonicalize(rebuilt) !== canonicalize({ ...g, comment: g.comment ?? "" })) throw new GrantError("grant differs from what is allowed")
  return rebuilt
}
