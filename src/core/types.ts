// SPDX-License-Identifier: Apache-2.0
import type { Json } from "./jcs.js"

export type Decision = "approved" | "edited" | "answered" | "denied"
export type State =
  | "pending" // open, not yet fetched by the PWA
  | "delivered" // o PWA buscou (≈ quem aprova abriu o app)
  | "approved"
  | "edited"
  | "answered"
  | "denied"
  | "expired"
  | "cancelled"
export const OPEN_STATES: readonly State[] = ["pending", "delivered"]

export interface Origin {
  client: string // credential that opened it (policy is per credential)
  daemon?: string // name of the agent runtime/host
  agent_id?: string // agent id in its runtime: the one to wake up
  agent_title?: string
  via?: string // request delegated by another agent
  requested_by?: string
  session?: string // correlation: session/conversation/call it came from (e.g. a voice call id)
  channel?: string // where the request came from (e.g. "chat", "voice")
}

/** External reference (task, ticket, person…): opaque to Aval; the integrator gives it meaning. */
export interface ExternalRef {
  system: string
  id: string
  url?: string
  label?: string
}

/**
 * How the decision was taken. `passkey` is the default; `watch` = signed by an enrolled watch's
 * Secure Enclave key (enrolled with the passkey); `device` = denied from an enrolled device (denying
 * is not signed); `standing` = approved by a standing approval. History rows from the removed v1 API
 * may carry other values (e.g. `voice`).
 */
export type DecidedVia = "passkey" | "watch" | "device" | "standing" | (string & {})

/** API v2 request kinds (docs/api-v2.md). Each maps onto `authorization_details`. */
export type V2Kind = "action" | "action_with_content" | "decision" | "batch"

/**
 * Standing approval asked by a v2 action request: once approved, later requests from the same
 * requester with exactly the same kind + tool + input are approved at once while uses/time remain.
 * Lives inside the `aval_action` detail, so it is part of what the approver sees and signs.
 */
export interface StandingTerms {
  uses?: number
  duration_s?: number
}

export interface ExecutionResult {
  status: "ok" | "failed"
  exit_code?: number
  summary?: string
  at: string
}

/**
 * Exact action to execute. `action_hash` = digest({tool, input, cwd, locations}). `cwd` is always null
 * in v2 requests (v1 Bash actions carried the working directory).
 */
export interface ActionDetail {
  type: "aval_action"
  actions: ["execute"]
  locations: string[]
  tool: string
  input: { [key: string]: Json }
  cwd: string | null
  /** String fields of `input` the approver may edit before approving. */
  editable?: string[]
  /** v2 only: standing approval asked by the requester (signed with the rest of the detail). */
  standing?: StandingTerms
  /**
   * v2 `action_with_content` with named fields: order, labels and display hint of each field (signed
   * with the rest of the detail). The text of field `name` is `input["content:<name>"]`.
   */
  content_fields?: ContentField[]
  /**
   * v2 only: presentation hint from the requester (chat bubbles or an e-mail). Signed with the rest of
   * the detail (request and granted hashes) but not part of `action_hash`. It only changes how the
   * action is drawn: clients still show the tool and the full input (collapsed technical details).
   */
  display?: DisplayHint
  action_hash: string
}

/** Render the content as outgoing chat bubbles under a contact header. */
export interface ChatDisplay {
  as: "chat"
  /** Key of `input` (a string) shown as the contact name. */
  title_field?: string
  /** Key of `input` (a string) shown under the name (e.g. the number the message goes to). */
  subtitle_field?: string
  /**
   * Splits each text into several bubbles: whitespace (space, tab, line feed) and at most one of the
   * markers in `SPLIT_MARKERS`, so it can never hide text. The bubbles joined with it are the text.
   */
  split?: string
}

/** One attachment as drawn: an item of the `input` array named by `attachments_field`. */
export interface DisplayAttachment {
  name: string
  size?: number
  mime?: string
  /** Any other keys of the item (shown with it: nothing signed is hidden). */
  extra?: { [key: string]: Json }
}

/**
 * Render the action as an e-mail. Header rows are keys of `input` (strings), never free text: what
 * is shown is what the action carries. Subject and body come from content fields; attachments from
 * the `input` array named by `attachments_field`.
 */
export interface EmailDisplay {
  as: "email"
  from_field?: string
  to_field?: string
  cc_field?: string
  bcc_field?: string
  /** Content field holding the subject (default "subject"). */
  subject_field?: string
  /** Content field holding the body (default "text"; single-text content is always the body). */
  body_field?: string
  /** Key of `input` holding the attachments: an array of names or of `{ name, size?, mime?, … }`. */
  attachments_field?: string
}

export type DisplayHint = ChatDisplay | EmailDisplay

/** One named text field of a v2 content (its text lives in `input[contentFieldKey(name)]`). */
export interface ContentField {
  name: string
  label: string
  multiline: boolean
}

export interface QuestionOption {
  label: string
  description?: string
}
export interface Question {
  question: string
  header?: string
  options: QuestionOption[]
  multiSelect?: boolean
  allowOther?: boolean
}
/** Questions in the AskUserQuestion shape. Answers come back in `answers`, aligned with `questions`. */
export interface QuestionDetail {
  type: "aval_question"
  questions: Question[]
  answers?: (string | string[])[]
}

/**
 * Details the server creates: an exact action or questions. History rows from the removed v1 API also
 * hold other types (`aval_message`, `aval_delete`, `aval_payment`, `aval_envelope`); clients show
 * those generically and approving one passes it through unchanged (see `buildGranted`).
 */
export type AuthorizationDetail = ActionDetail | QuestionDetail

/** @deprecated Always neutral: kept in the device API only for app versions loaded before v1 was removed. */
export interface NeutralRisk {
  level: "low"
  reversible: true
  reasons: []
}

/** The request as the PWA receives and shows it (everything in `request_hash`, plus the state). */
export interface DecisionView {
  id: string
  rev: number
  nonce: string
  origin: Origin
  binding_message: string
  context_md: string
  authorization_details: AuthorizationDetail[]
  group: { id: string; title: string } | null
  refs?: ExternalRef[]
  /** @deprecated Always neutral; do not read (see NeutralRisk). */
  risk?: NeutralRisk
  request_hash: string
  state: State
  created_at: string
  expires_at: string
  decided_at?: string | null
  decision?: Decision | null
  granted?: Granted | null
  decided_via?: DecidedVia | null
  result?: ExecutionResult | null
  /** Failed result only: when the owner dismissed it from the inbox (null: not dismissed). */
  failure_dismissed_at?: string | null
  /** Failed result only: when the owner asked the agent to retry, while no newer result exists (null: none pending). */
  retry_requested_at?: string | null
  /** v2 requests only: the request kind (display hint; history rows from v1 have no kind). */
  kind?: V2Kind
}

/** What was granted (RFC 9396 §7 `authorization_details`). */
export interface Granted {
  decision: Decision
  authorization_details: AuthorizationDetail[]
  comment: string
}

/** What the approver chose on screen, before it becomes `Granted`. */
export interface Draft {
  verdict: "approve" | "deny"
  /** by detail index: field → new text */
  edits?: Record<number, Record<string, string>>
  /** by detail index (aval_question): answers aligned with the questions */
  answers?: Record<number, (string | string[])[]>
  comment?: string
}

export interface BatchItem {
  id: string
  request_hash: string
  decision: Decision
  granted_hash: string
}
