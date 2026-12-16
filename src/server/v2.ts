// SPDX-License-Identifier: AGPL-3.0-only
// API v2 (docs/api-v2.md): the request API, over HTTP here and over MCP (mcp.ts). Each kind maps onto
// `authorization_details`, which is what the PWA, the iOS app and the watch show and sign:
//   action               → one aval_action (tool + input)
//   action_with_content  → one aval_action whose input carries `content` (editable: ["content"]), or,
//                          with named fields, `content:<name>` per field (+ `content_fields` descriptor)
//                          (both action kinds may carry a `display` hint: chat or e-mail presentation)
//   decision             → one aval_question
//   batch                → several aval_action (approve all or deny; no editing)
// No risk classification. Standing approvals (decision 8) and per-request callbacks live here too.
import type { Context, Hono, MiddlewareHandler } from "hono"
import { actionHash, contentFieldKey, isContentKey, requestHash } from "../core/aval.js"
import { digest } from "../core/hash.js"
import type { Json } from "../core/jcs.js"
import { HINT_INPUT_FIELDS, isAllowedSplit, MAX_SPLIT_LENGTH, SPLIT_MARKERS } from "../core/display.js"
import { forbiddenChar } from "../core/text.js"
import type { ActionDetail, AuthorizationDetail, ChatDisplay, ContentField, DisplayHint, EmailDisplay, ExternalRef, Granted, Origin, Question, QuestionDetail, StandingTerms, V2Kind } from "../core/types.js"
import { CallbackUrlError, checkCallbackUrl, enqueueCallback, newCallbackSecret } from "./callbacks.js"
import type { Db } from "./db.js"
import type { Policy } from "./policy.js"
import type { PushSender } from "./push.js"
import { receiptClaims, REDEEM_WINDOW_S, type Receipts, type ReceiptSigner } from "./receipts.js"
import { logEvent, randomToken, readBody, sleep } from "./util.js"
import { audienceOf, NEUTRAL_RISK, pendingRetry, type DecisionRow } from "./views.js"
import type { Emitter } from "./webhooks.js"

export const V2_KINDS: readonly V2Kind[] = ["action", "action_with_content", "decision", "batch"]
export const WAIT_DEFAULT_S = 50
export const WAIT_MAX_S = 55
/** Concurrent long-poll holds per requester credential; beyond that a call answers at once. */
export const MAX_HOLDS_PER_CLIENT = 20
const OPEN = ["pending", "delivered"]

export class V2Error extends Error {}

/**
 * Who calls the agent routes: the credential name (`client`, the request's origin and the receipt's
 * `aud`) and the person it belongs to (`owner`). `key` is the id of a credential created in the PWA
 * (absent for the `AVAL_CLIENT_SECRET_<NAME>` ones, whose limits come from AVAL_POLICY by name).
 */
export interface Requester {
  client: string
  owner: string
  key?: string
}

// ───────────────────────────── validation ─────────────────────────────

function isJson(v: unknown, depth = 0): v is Json {
  if (depth > 8) return false
  if (v === null || typeof v === "string" || typeof v === "boolean") return true
  if (typeof v === "number") return Number.isFinite(v)
  if (Array.isArray(v)) return v.every((x) => isJson(x, depth + 1))
  if (typeof v === "object") return Object.values(v as object).every((x) => isJson(x, depth + 1))
  return false
}

/** Nesting limit of a request body (the input itself is limited to 8 levels by `isJson`). */
const MAX_DEPTH = 16

/**
 * Every string of the body, object keys included, is free of control and invisible characters
 * (`forbiddenChar`): what the approver reads is what the bytes say. Runs before any other check.
 */
export function assertCleanStrings(v: unknown, path = "body", depth = 0): void {
  if (depth > MAX_DEPTH) throw new V2Error(`${path} is nested too deeply`)
  const check = (s: string, where: string) => {
    const bad = forbiddenChar(s)
    if (bad) throw new V2Error(`${where} contains a control or invisible character (${bad}); only tab and line feed are allowed`)
  }
  if (typeof v === "string") return check(v, path)
  if (Array.isArray(v)) return v.forEach((x, i) => assertCleanStrings(x, `${path}[${i}]`, depth + 1))
  if (v && typeof v === "object") {
    for (const [k, x] of Object.entries(v)) {
      check(k, `${path} key ${JSON.stringify(k.slice(0, 40))}`)
      assertCleanStrings(x, `${path}.${k}`, depth + 1)
    }
  }
}

function obj(v: unknown, field: string, allowed: readonly string[]): Record<string, unknown> {
  if (!v || typeof v !== "object" || Array.isArray(v)) throw new V2Error(`${field} must be an object`)
  for (const k of Object.keys(v)) if (!allowed.includes(k)) throw new V2Error(`${field}.${k} is not a known field`)
  return v as Record<string, unknown>
}

function text(v: unknown, field: string, max: number, opts: { optional?: boolean; min?: number } = {}): string | undefined {
  if (v === undefined || v === null) {
    if (opts.optional) return undefined
    throw new V2Error(`${field} is required`)
  }
  if (typeof v !== "string") throw new V2Error(`${field} must be a string`)
  if (v.length > max) throw new V2Error(`${field} is longer than ${max} characters`)
  if (v.trim().length < (opts.min ?? (opts.optional ? 0 : 1))) throw new V2Error(`${field} is too short`)
  return v
}

function int(v: unknown, field: string, min: number, max: number): number | undefined {
  if (v === undefined || v === null) return undefined
  if (typeof v !== "number" || !Number.isInteger(v) || v < min || v > max) throw new V2Error(`${field} must be an integer from ${min} to ${max}`)
  return v
}

function jsonInput(v: unknown, field: string): { [k: string]: Json } {
  if (!v || typeof v !== "object" || Array.isArray(v) || !isJson(v)) throw new V2Error(`${field} must be a JSON object`)
  if (JSON.stringify(v).length > 16_000) throw new V2Error(`${field} is too large (16000 characters of JSON at most)`)
  return v as { [k: string]: Json }
}

function parseQuestions(raw: unknown): Question[] {
  if (!Array.isArray(raw) || raw.length < 1 || raw.length > 10) throw new V2Error("questions: 1 to 10 questions")
  return raw.map((q, qi) => {
    const w = `questions[${qi}]`
    const o = obj(q, w, ["question", "header", "options", "multi_select", "multiSelect", "allow_other", "allowOther"])
    if (!Array.isArray(o.options) || o.options.length < 2 || o.options.length > 10) throw new V2Error(`${w}.options: 2 to 10 options`)
    const options = o.options.map((op, oi) => {
      if (typeof op === "string") return { label: text(op, `${w}.options[${oi}]`, 200)! }
      const p = obj(op, `${w}.options[${oi}]`, ["label", "description"])
      const description = text(p.description, `${w}.options[${oi}].description`, 500, { optional: true })
      return { label: text(p.label, `${w}.options[${oi}].label`, 200)!, ...(description ? { description } : {}) }
    })
    if (new Set(options.map((x) => x.label)).size !== options.length) throw new V2Error(`${w}: repeated option labels`)
    const header = text(o.header, `${w}.header`, 40, { optional: true })
    const flag = (snake: unknown, camel: unknown, name: string) => {
      const v = snake ?? camel
      if (v !== undefined && typeof v !== "boolean") throw new V2Error(`${w}.${name} must be a boolean`)
      return v === true
    }
    return {
      question: text(o.question, `${w}.question`, 1000)!,
      ...(header ? { header } : {}),
      options,
      multiSelect: flag(o.multi_select, o.multiSelect, "multi_select"),
      allowOther: flag(o.allow_other, o.allowOther, "allow_other"),
    }
  })
}

function parseRefs(raw: unknown): ExternalRef[] {
  if (raw === undefined || raw === null) return []
  if (!Array.isArray(raw) || raw.length > 10) throw new V2Error("refs: a list of at most 10")
  return raw.map((r, i) => {
    const o = obj(r, `refs[${i}]`, ["system", "id", "url", "label"])
    const url = text(o.url, `refs[${i}].url`, 500, { optional: true })
    if (url && !/^https?:\/\//.test(url)) throw new V2Error(`refs[${i}].url must be http(s)`)
    const label = text(o.label, `refs[${i}].label`, 120, { optional: true })
    return { system: text(o.system, `refs[${i}].system`, 40)!, id: text(o.id, `refs[${i}].id`, 200)!, ...(url ? { url } : {}), ...(label ? { label } : {}) }
  })
}

const ORIGIN_FIELDS = { daemon: 80, agent_id: 80, agent_title: 200, via: 80, requested_by: 300, session: 200, channel: 40 } as const

export interface V2Request {
  kind: V2Kind
  title: string
  context: string
  details: AuthorizationDetail[]
  standing: StandingTerms | null
  notify: "now" | "later"
  expires_in: number
  group: { id: string; title: string } | null
  refs: ExternalRef[]
  origin: Omit<Origin, "client">
  callback: string | null
  wait: number
}

const TOP = ["kind", "title", "context", "action", "content", "display", "questions", "actions", "standing", "notify", "expires_in", "group", "refs", "origin", "callback", "wait"] as const

async function actionDetail(tool: string, input: { [k: string]: Json }, location: string, extra: { editable?: string[]; standing?: StandingTerms; fields?: ContentField[]; display?: DisplayHint } = {}): Promise<ActionDetail> {
  const base = { type: "aval_action" as const, actions: ["execute"] as ["execute"], locations: [location], tool, input, cwd: null }
  return {
    ...base,
    ...(extra.editable ? { editable: extra.editable } : {}),
    ...(extra.standing ? { standing: extra.standing } : {}),
    ...(extra.fields ? { content_fields: extra.fields } : {}),
    // signed with the detail (request/granted hashes), outside action_hash: it is presentation only
    ...(extra.display ? { display: extra.display } : {}),
    action_hash: await actionHash(base),
  }
}

const FIELD_NAME = /^[a-z][a-z0-9_]{0,31}$/
export const MAX_CONTENT_FIELDS = 10
export const MAX_DISPLAY_ATTACHMENTS = 20

/** Free-text hint keys of the first version, now refused: the hint names `input` keys instead. */
const RETIRED_HINT_KEYS: Record<string, string> = { title: "title_field", subtitle: "subtitle_field", from: "from_field", to: "to_field", cc: "cc_field", bcc: "bcc_field", attachments: "attachments_field" }

/**
 * `display` (kinds action and action_with_content): how to draw the request, as chat bubbles or as an
 * e-mail. Kept as given (only the keys sent). It never carries free text: `*_field` keys name keys of
 * `input` (the requester's `action.input`, strings; `attachments_field` an array), and
 * `subject_field`/`body_field` name content fields (`fields`, when the content has named fields).
 */
function parseDisplay(raw: unknown, input: { [k: string]: Json }, content: "none" | "text" | { fields: string[] }): DisplayHint {
  const as = raw && typeof raw === "object" && !Array.isArray(raw) ? (raw as Record<string, unknown>).as : undefined
  if (as === "chat" || as === "email") {
    for (const k of Object.keys(raw as object)) {
      if (RETIRED_HINT_KEYS[k]) throw new V2Error(`display.${k} is not accepted (no free text in hints): put the value in action.input and name its key in display.${RETIRED_HINT_KEYS[k]}`)
    }
  }
  /** A key of `input` holding a non-empty string. */
  const inputRef = (o: Record<string, unknown>, k: string): string | undefined => {
    const name = o[k]
    if (name === undefined) return undefined
    if (typeof name !== "string" || !name) throw new V2Error(`display.${k} must name a key of action.input`)
    if (!Object.hasOwn(input, name)) throw new V2Error(`display.${k}: action.input has no key ${JSON.stringify(name)}`)
    const v = input[name]
    if (k === "attachments_field") {
      if (!Array.isArray(v) || v.length > MAX_DISPLAY_ATTACHMENTS) throw new V2Error(`display.${k}: action.input.${name} must be a list of at most ${MAX_DISPLAY_ATTACHMENTS} attachments`)
      v.forEach((a, i) => {
        const w = `action.input.${name}[${i}]`
        if (typeof a === "string") return void text(a, w, 200)
        const p = a && typeof a === "object" && !Array.isArray(a) ? (a as Record<string, unknown>) : null
        if (!p) throw new V2Error(`${w} must be a name or an object with name`)
        text(p.name, `${w}.name`, 200)
        if (p.size !== undefined && (typeof p.size !== "number" || !Number.isSafeInteger(p.size) || p.size < 0)) throw new V2Error(`${w}.size must be a non-negative integer (bytes)`)
        text(p.mime, `${w}.mime`, 100, { optional: true })
      })
    } else if (typeof v !== "string" || !v.trim()) throw new V2Error(`display.${k}: action.input.${name} must be a non-empty string`)
    return name
  }
  const put = <T extends object>(target: T, k: string, v: unknown) => {
    if (v !== undefined) (target as Record<string, unknown>)[k] = v
  }
  if (as === "chat") {
    const o = obj(raw, "display", ["as", ...HINT_INPUT_FIELDS.chat, "split"])
    const out: ChatDisplay = { as: "chat" }
    for (const k of HINT_INPUT_FIELDS.chat) put(out, k, inputRef(o, k))
    if (o.split !== undefined) {
      if (typeof o.split !== "string" || !isAllowedSplit(o.split)) {
        throw new V2Error(`display.split must be 1 to ${MAX_SPLIT_LENGTH} characters of space, tab and line feed with at most one of ${SPLIT_MARKERS.join(" ")} (e.g. "\n⸻\n")`)
      }
      out.split = o.split
    }
    return out
  }
  if (as === "email") {
    const o = obj(raw, "display", ["as", ...HINT_INPUT_FIELDS.email, "subject_field", "body_field"])
    const out: EmailDisplay = { as: "email" }
    for (const k of HINT_INPUT_FIELDS.email) put(out, k, inputRef(o, k))
    for (const k of ["subject_field", "body_field"] as const) {
      if (o[k] === undefined) continue
      if (typeof o[k] !== "string" || !FIELD_NAME.test(o[k])) throw new V2Error(`display.${k} must match ${FIELD_NAME.source}`)
      if (typeof content !== "object") throw new V2Error(`display.${k} needs content.fields (with a single text, the text is the body)`)
      if (!content.fields.includes(o[k])) throw new V2Error(`display.${k}: no content field named ${o[k]}`)
      out[k] = o[k]
    }
    return out
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new V2Error("display must be an object")
  throw new V2Error('display.as must be "chat" or "email"')
}

function bool(v: unknown, field: string): boolean | undefined {
  if (v === undefined) return undefined
  if (typeof v !== "boolean") throw new V2Error(`${field} must be a boolean`)
  return v
}

/**
 * `content` of kind action_with_content, mapped onto top-level string keys of `input` (the core edits
 * only those): the single text `{ text, editable? }` → `input.content`; named fields
 * `{ fields: [{ name, label?, text, editable?, multiline? }] }` → `input["content:<name>"]`, with
 * order, labels and display hints in the detail's `content_fields` (signed with the rest).
 */
function parseContent(raw: unknown): { input: { [k: string]: string }; editable: string[]; fields?: ContentField[] } {
  const ct = obj(raw, "content", ["text", "editable", "fields"])
  if (ct.fields === undefined) {
    const editable = bool(ct.editable, "content.editable")
    return { input: { content: text(ct.text, "content.text", 100_000)! }, editable: editable ? ["content"] : [] }
  }
  if (ct.text !== undefined || ct.editable !== undefined) throw new V2Error("content: either { text, editable } or { fields }, not both")
  if (!Array.isArray(ct.fields) || ct.fields.length < 1 || ct.fields.length > MAX_CONTENT_FIELDS) throw new V2Error(`content.fields: 1 to ${MAX_CONTENT_FIELDS} fields`)
  const input: { [k: string]: string } = {}
  const editable: string[] = []
  const fields: ContentField[] = []
  for (const [i, f] of ct.fields.entries()) {
    const w = `content.fields[${i}]`
    const o = obj(f, w, ["name", "label", "text", "editable", "multiline"])
    if (typeof o.name !== "string" || !FIELD_NAME.test(o.name)) throw new V2Error(`${w}.name must match ${FIELD_NAME.source}`)
    const key = contentFieldKey(o.name)
    if (key in input) throw new V2Error(`${w}.name: repeated field ${o.name}`)
    input[key] = text(o.text, `${w}.text`, 20_000, { min: 0 })!
    if (bool(o.editable, `${w}.editable`)) editable.push(key)
    fields.push({ name: o.name, label: text(o.label, `${w}.label`, 80, { optional: true }) || o.name, multiline: bool(o.multiline, `${w}.multiline`) ?? true })
  }
  return { input, editable, fields }
}

/** Validates a POST /v2/requests body (strictly: unknown fields are refused) and maps it onto details. */
export async function parseV2Request(raw: unknown, client: string): Promise<V2Request> {
  const body = obj(raw, "body", TOP)
  assertCleanStrings(body)
  const kind = body.kind as V2Kind
  if (!V2_KINDS.includes(kind)) throw new V2Error(`kind must be one of ${V2_KINDS.join(" | ")}`)
  const location = `agent://${client}`
  const only = (field: string, kinds: V2Kind[]) => {
    if (body[field] !== undefined && !kinds.includes(kind)) throw new V2Error(`${field} is not allowed for kind ${kind}`)
  }
  only("action", ["action", "action_with_content"])
  only("content", ["action_with_content"])
  only("display", ["action", "action_with_content"])
  only("questions", ["decision"])
  only("actions", ["batch"])
  only("standing", ["action", "action_with_content"])

  let standing: StandingTerms | null = null
  if (body.standing !== undefined) {
    const s = obj(body.standing, "standing", ["uses", "duration_s"])
    const uses = int(s.uses, "standing.uses", 1, 1000)
    const duration = int(s.duration_s, "standing.duration_s", 60, 30 * 86_400)
    if (uses === undefined && duration === undefined) throw new V2Error("standing needs uses and/or duration_s")
    standing = { ...(uses !== undefined ? { uses } : {}), ...(duration !== undefined ? { duration_s: duration } : {}) }
  }

  const details: AuthorizationDetail[] = []
  if (kind === "action" || kind === "action_with_content") {
    if (body.action === undefined) throw new V2Error(`action is required for kind ${kind}`)
    const a = obj(body.action, "action", ["tool", "input"])
    const tool = text(a.tool, "action.tool", 120)!
    let input = jsonInput(a.input ?? {}, "action.input")
    const requesterInput = input
    let editable: string[] | undefined
    let fields: ContentField[] | undefined
    // Content keys only ever come from `content` (a card draws them as content, not as input rows):
    // in any other kind they would be signed without being shown.
    const reserved = Object.keys(input).find(isContentKey)
    if (reserved) throw new V2Error(`action.input.${reserved} is reserved for the content of kind action_with_content ("content" and "content:*")`)
    if (kind === "action_with_content") {
      if (body.content === undefined) throw new V2Error("content is required for kind action_with_content")
      const c = parseContent(body.content)
      input = { ...input, ...c.input }
      if (c.editable.length) editable = c.editable
      fields = c.fields
    }
    const display = body.display === undefined ? undefined : parseDisplay(body.display, requesterInput, kind === "action" ? "none" : fields ? { fields: fields.map((f) => f.name) } : "text")
    details.push(await actionDetail(tool, input, location, { editable, standing: standing ?? undefined, fields, display }))
  } else if (kind === "decision") {
    details.push({ type: "aval_question", questions: parseQuestions(body.questions) })
  } else {
    if (!Array.isArray(body.actions) || body.actions.length < 1 || body.actions.length > 20) throw new V2Error("actions: 1 to 20 actions")
    for (const [i, raw] of body.actions.entries()) {
      // approve-all only: no content, no editable fields
      const a = obj(raw, `actions[${i}]`, ["tool", "input"])
      const input = jsonInput(a.input ?? {}, `actions[${i}].input`)
      const reserved = Object.keys(input).find(isContentKey)
      if (reserved) throw new V2Error(`actions[${i}].input.${reserved} is reserved for the content of kind action_with_content ("content" and "content:*")`)
      details.push(await actionDetail(text(a.tool, `actions[${i}].tool`, 120)!, input, location))
    }
  }

  const notify = (body.notify ?? "now") as V2Request["notify"]
  if (notify !== "now" && notify !== "later") throw new V2Error('notify must be "now" or "later"')
  const expiresIn = int(body.expires_in, "expires_in", 60, 7 * 86_400) ?? 86_400
  let group: V2Request["group"] = null
  if (body.group !== undefined) {
    const g = obj(body.group, "group", ["id", "title"])
    const title = text(g.title, "group.title", 120)!
    group = { id: text(g.id, "group.id", 120, { optional: true }) ?? title, title }
  }
  const originRaw = body.origin === undefined ? {} : obj(body.origin, "origin", Object.keys(ORIGIN_FIELDS))
  const origin: Record<string, string> = {}
  for (const [k, max] of Object.entries(ORIGIN_FIELDS)) {
    const v = text(originRaw[k], `origin.${k}`, max, { optional: true })
    if (v) origin[k] = v
  }
  let callback: string | null = null
  if (body.callback !== undefined) callback = text(obj(body.callback, "callback", ["url"]).url, "callback.url", 2000)!
  let wait = WAIT_DEFAULT_S
  if (body.wait !== undefined) {
    if (typeof body.wait !== "number" || !Number.isFinite(body.wait) || body.wait < 0) throw new V2Error(`wait must be a number of seconds (0 to ${WAIT_MAX_S})`)
    wait = Math.min(body.wait, WAIT_MAX_S)
  }
  return {
    kind,
    title: text(body.title, "title", 200, { min: 3 })!,
    context: text(body.context, "context", 8000, { optional: true }) ?? "",
    details,
    standing,
    notify,
    expires_in: expiresIn,
    group,
    refs: parseRefs(body.refs),
    origin,
    callback,
    wait,
  }
}

/** What a standing approval matches: kind + tool + input (content included, as approved). */
export function standingHash(kind: V2Kind, d: ActionDetail): Promise<string> {
  return digest({ kind, tool: d.tool, input: d.input })
}

// ───────────────────────────── result ─────────────────────────────

export type V2State = "pending" | "approved" | "answered" | "denied" | "expired" | "cancelled"

export function v2State(state: DecisionRow["state"]): V2State {
  if (state === "pending" || state === "delivered") return "pending"
  if (state === "edited") return "approved"
  return state
}

/** The result object (sync response, poll response and callback body share it). */
export async function v2Result(row: DecisionRow, receipts: Receipts, publicOrigin?: string): Promise<Record<string, unknown>> {
  const state = v2State(row.state)
  const granted = state === "approved" || state === "answered" ? row.granted : null
  const details = granted?.authorization_details ?? row.authorization_details
  const kind = (row.kind ?? "action") as V2Kind
  const out: Record<string, unknown> = {
    id: row.id,
    kind,
    state,
    decided_via: state === "pending" || state === "expired" || state === "cancelled" ? null : row.decided_via ?? "passkey",
    title: row.binding_message,
    ...(publicOrigin ? { url: `${publicOrigin}/d/${row.id}` } : {}),
  }
  const actionOf = (d: AuthorizationDetail) => {
    const a = d as ActionDetail
    return { tool: a.tool, input: a.input }
  }
  if (kind === "action") out.action = actionOf(details[0]!)
  else if (kind === "action_with_content") {
    const d = details[0] as ActionDetail
    const original = (row.authorization_details[0] as ActionDetail).input
    out.action = { tool: d.tool, input: Object.fromEntries(Object.entries(d.input).filter(([k]) => !isContentKey(k))) }
    if (d.content_fields) {
      const fields = d.content_fields.map((f) => {
        const key = contentFieldKey(f.name)
        return { name: f.name, text: d.input[key], edited: d.input[key] !== original[key] }
      })
      out.content = { fields, edited: fields.some((f) => f.edited) }
    } else out.content = { text: d.input.content, edited: d.input.content !== original.content }
  } else if (kind === "decision") {
    const q = details[0] as QuestionDetail
    out.questions = q.questions
    out.answers = q.answers ?? null
  } else out.actions = details.map(actionOf)
  out.comment = row.granted?.comment ?? ""
  if (state === "approved") {
    const r = await receipts.issue(row)
    out.receipt = "error" in r ? null : r.token
    if ("error" in r) out.receipt_error = r.error
  }
  const by = (row as DecisionRow & { decided_by?: Record<string, unknown> | null }).decided_by
  if (row.decided_via === "standing" && by) out.standing = { id: by.standing_id, use: by.use, of: by.of ?? null, expires_at: by.expires_at ?? null, decision_id: by.decision_id }
  out.created_at = row.created_at.toISOString()
  out.expires_at = row.expires_at.toISOString()
  out.decided_at = row.decided_at ? row.decided_at.toISOString() : null
  out.execution = row.result ?? null
  // The approver asked to try a failed execution again (null once a newer result is reported).
  out.retry_requested_at = pendingRetry(row)
  return out
}

// ───────────────────────────── routes ─────────────────────────────

export interface V2Context {
  db: Db
  policy: Policy
  emitter: Emitter
  push: PushSender
  receipts: Receipts
  signer: ReceiptSigner
  pollMs: number
  callbackAllowPrivate: boolean
  /** Base for the `url` of each request (opens the decision in the PWA/app). */
  publicOrigin?: string
  agentAuth: MiddlewareHandler
  /** Concurrent holds per requester credential (default MAX_HOLDS_PER_CLIENT). */
  maxHolds?: number
  /** Requests opened per person per rolling hour, across all their credentials (absent = no limit). */
  personRequestsPerHour?: number
  expireIfDue(row: DecisionRow): Promise<DecisionRow>
  applyResult(id: string, body: Record<string, unknown>, where: { client?: string; owner?: string }): Promise<V2Outcome>
}

/** What a v2 operation answers: the HTTP status and the JSON body (HTTP and MCP render it their way). */
export interface V2Outcome {
  status: 200 | 202 | 400 | 401 | 403 | 404 | 409 | 429
  body: Record<string, unknown>
}

/** Filters of the list (all optional): see docs/api-v2.md. */
export interface V2ListFilters {
  /** `open`, `final` or states, comma-separated (`pending`, `approved`, `answered`, `denied`, `expired`, `cancelled`). */
  state?: string
  /** `origin.session` */
  session?: string
  /** `system:id` of one of the request's refs */
  ref?: string
  executed?: boolean
  /** true: the approver asked to retry and no newer result was reported yet; false: the others. */
  retry_requested?: boolean
  /** 1 to 200 (default 50) */
  limit?: number
}

/**
 * The v2 operations, independent of the transport: the HTTP routes (/v2/*) and the MCP tools (/mcp)
 * call these. `who` is the authenticated requester credential and its owner: a requester only ever
 * sees requests it opened, for that owner.
 */
export interface V2Service {
  /** POST /v2/requests: validates, applies a standing approval or opens the request, then holds up to `wait`. */
  open(who: Requester, raw: unknown, opts?: { signal?: AbortSignal }): Promise<V2Outcome>
  /** GET /v2/requests/:id: holds up to `waitS` seconds (0 = plain read). */
  read(who: Requester, id: string, waitS: number, opts?: { signal?: AbortSignal }): Promise<V2Outcome>
  /** GET /v2/requests: the requester's own requests, newest first. */
  list(who: Requester, filters: V2ListFilters): Promise<V2Outcome>
  cancel(who: Requester, id: string): Promise<V2Outcome>
  result(who: Requester, id: string, body: Record<string, unknown>): Promise<V2Outcome>
}

/** The credential id of a requester: its agent key id, or `env:<name>` for an env credential. */
export const credentialOf = (who: Requester): string => who.key ?? `env:${who.client}`

/** The requester of a stored row (its credential name, owner and agent key). */
const requesterOf = (row: DecisionRow): Requester => ({
  client: row.client,
  owner: row.owner_subject ?? "",
  ...(row.credential_id?.startsWith("ak_") ? { key: row.credential_id } : {}),
})

/**
 * The agent routes see a request only through the credential that opened it: an agent key by its id
 * (a new key that reuses a revoked key's name starts with nothing), an env credential as `env:<name>`.
 * Rows from before credential ids count as the env credential of their name.
 */
const BY_CREDENTIAL = "coalesce(credential_id, 'env:' || client)"

interface StandingRow {
  id: string
  client: string
  credential_id: string | null
  hash: string
  kind: V2Kind
  tool: string
  input: Record<string, unknown>
  title: string
  decision_id: string
  uses_total: number | null
  uses_left: number | null
  uses_count: number
  expires_at: Date | null
  created_at: Date
  last_used_at: Date | null
  revoked_at: Date | null
}

function invalid(description: string, status: 400 | 401 | 403 | 404 | 409 | 429 = 400, error = "invalid_request"): V2Outcome {
  return { status, body: { error, error_description: description } }
}

/** Renders an outcome as the HTTP response (pending answers carry Retry-After). */
function respond(c: Context, out: V2Outcome) {
  if ((out.status === 202 || out.status === 429) && typeof out.body.retry_after === "number") c.header("retry-after", String(out.body.retry_after))
  return c.json(out.body, out.status)
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function mountV2(app: Hono<any>, ctx: V2Context): V2Service {
  const service = createV2Service(ctx)
  app.use("/v2/*", ctx.agentAuth)
  const who = (c: Context) => c.get("requester") as Requester
  app.post("/v2/requests", async (c) => {
    let raw: unknown
    try {
      raw = await c.req.json()
    } catch {
      return respond(c, invalid("body must be JSON"))
    }
    return respond(c, await service.open(who(c), raw, { signal: c.req.raw.signal }))
  })
  app.get("/v2/requests", async (c) => {
    const q = c.req.query()
    const bool = (v: string | undefined) => (v === "true" ? true : v === "false" ? false : undefined)
    return respond(c, await service.list(who(c), { state: q.state, session: q.session, ref: q.ref, executed: bool(q.executed), retry_requested: bool(q.retry_requested), limit: q.limit === undefined ? undefined : Number(q.limit) }))
  })
  app.get("/v2/requests/:id", async (c) => {
    const w = Number(c.req.query("wait") ?? 0)
    return respond(c, await service.read(who(c), c.req.param("id"), Number.isFinite(w) ? w : 0, { signal: c.req.raw.signal }))
  })
  app.post("/v2/requests/:id/cancel", async (c) => respond(c, await service.cancel(who(c), c.req.param("id"))))
  app.post("/v2/requests/:id/result", async (c) => respond(c, await service.result(who(c), c.req.param("id"), await readBody(c))))
  mountStanding(app, ctx)
  return service
}

export function createV2Service(ctx: V2Context): V2Service {
  const { db, policy, emitter, push, receipts, signer } = ctx
  const urlOf = (id: string) => (ctx.publicOrigin ? { url: `${ctx.publicOrigin}/d/${id}` } : {})
  const result = (row: DecisionRow) => v2Result(row, receipts, ctx.publicOrigin)

  async function load(id: string, who: Requester): Promise<DecisionRow | null> {
    const r = await db.query<DecisionRow>(
      `SELECT * FROM decisions WHERE id = $1 AND client = $2 AND owner_subject = $3 AND ${BY_CREDENTIAL} = $4 AND api_version = 2`,
      [id.toUpperCase(), who.client, who.owner, credentialOf(who)],
    )
    return r.rows[0] ?? null
  }

  const holds = new Map<string, number>()
  const maxHolds = ctx.maxHolds ?? MAX_HOLDS_PER_CLIENT

  /**
   * Hold and re-ask: waits up to `waitS` for a final state; 200 with the result, or 202 pending.
   * Stops early (pending) when `signal` aborts (the caller went away). A credential already holding
   * `maxHolds` calls gets a plain read (pending answers carry retry_after 5); so does a person whose
   * agent keys, together, already hold `maxHolds` (several keys do not multiply the cap).
   */
  async function hold(row: DecisionRow, waitS: number, signal?: AbortSignal): Promise<V2Outcome> {
    const owner = row.owner_subject ?? ""
    const keys = [`c:${owner}\n${row.client}`, ...(row.credential_id?.startsWith("ak_") ? [`p:${owner}`] : [])]
    if (waitS > 0 && keys.some((k) => (holds.get(k) ?? 0) >= maxHolds)) waitS = 0
    if (waitS > 0) for (const k of keys) holds.set(k, (holds.get(k) ?? 0) + 1)
    try {
      const deadline = Date.now() + waitS * 1000
      row = await ctx.expireIfDue(row)
      while (OPEN.includes(row.state) && Date.now() < deadline && !signal?.aborted) {
        await sleep(Math.min(ctx.pollMs, Math.max(deadline - Date.now(), 0)))
        const fresh = await load(row.id, requesterOf(row))
        if (!fresh) return invalid("the request no longer exists", 404, "not_found") // e.g. its owner deleted the account
        row = await ctx.expireIfDue(fresh)
      }
      // The key may have been revoked while this call waited: no result (nor receipt) for it.
      if (row.credential_id?.startsWith("ak_")) {
        const live = await db.query("SELECT 1 FROM agent_credentials WHERE id = $1 AND revoked_at IS NULL", [row.credential_id])
        if (!live.rows[0]) return invalid("this agent key was revoked", 401, "invalid_client")
      }
      if (OPEN.includes(row.state)) return { status: 202, body: { id: row.id, kind: row.kind, state: "pending", retry_after: waitS > 0 ? 0 : 5, ...urlOf(row.id) } }
      return { status: 200, body: await result(row) }
    } finally {
      if (waitS > 0) {
        for (const k of keys) {
          const n = (holds.get(k) ?? 1) - 1
          if (n > 0) holds.set(k, n)
          else holds.delete(k)
        }
      }
    }
  }

  /** Columns of a new v2 decision row; returns the inserted row. */
  async function insert(q: Db["query"], who: Requester, p: V2Request, extra: { secret: string | null; approved?: { granted: Granted; by: Record<string, unknown> } }): Promise<DecisionRow> {
    const seq = await q<{ n: string }>("SELECT nextval('decision_seq') AS n")
    const id = `D-${seq.rows[0]!.n}`
    const client = who.client
    const origin = { ...p.origin, client }
    const nonce = randomToken(16)
    const refs = p.refs.length ? p.refs : undefined
    const hash = await requestHash({ id, nonce, origin, binding_message: p.title, context_md: p.context, authorization_details: p.details, refs })
    const a = extra.approved
    // `urgency` and `risk` are NOT NULL columns from v1: filled with what `notify` means and a neutral risk.
    const r = await q<DecisionRow>(
      `INSERT INTO decisions (id, auth_req_id, client, origin, binding_message, context_md, authorization_details, urgency, group_id, group_title,
                              risk, nonce, request_hash, state, expires_at, refs, api_version, kind, notify, callback_url, callback_secret,
                              decision, granted, decided_at, decided_via, decided_by, owner_subject, credential_id)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14, now() + make_interval(secs => $15), $16, 2, $17, $18, $19, $20,
               $21, $22, CASE WHEN $21::text IS NULL THEN NULL ELSE now() END, $23, $24, $25, $26)
       RETURNING *`,
      [id, randomToken(24), client, JSON.stringify(origin), p.title, p.context, JSON.stringify(p.details), p.notify === "later" ? "low" : "normal",
        p.group?.id ?? null, p.group?.title ?? null, JSON.stringify(NEUTRAL_RISK), nonce, hash, a ? a.granted.decision : "pending", p.expires_in,
        refs ? JSON.stringify(refs) : null, p.kind, p.notify, p.callback, extra.secret,
        a ? a.granted.decision : null, a ? JSON.stringify(a.granted) : null, a ? "standing" : null, a ? JSON.stringify(a.by) : null, who.owner, credentialOf(who)],
    )
    await logEvent(q, id, "opened", { client, agent_id: origin.agent_id, api: 2, kind: p.kind, notify: p.notify })
    return r.rows[0]!
  }

  /**
   * Standing approval: an active record of this requester (and owner) with exactly this kind + tool + input
   * approves the request at once. The use is taken atomically (the UPDATE re-checks uses/expiry/
   * revocation under the row lock), so concurrent requests never exceed the uses. Returns null when
   * nothing matches (or the last use was just taken): the request then goes to the approver.
   */
  async function useStanding(who: Requester, p: V2Request, secret: string | null, caps: (q: Db["query"]) => Promise<V2Outcome | null>): Promise<DecisionRow | V2Outcome | null> {
    const client = who.client
    const d = p.details[0] as ActionDetail
    const hash = await standingHash(p.kind, d)
    const cands = await db.query<StandingRow>(
      `SELECT * FROM standing_approvals WHERE client = $1 AND hash = $2 AND owner_subject = $3 AND credential_id = $4 AND revoked_at IS NULL
          AND (expires_at IS NULL OR expires_at > now()) AND (uses_left IS NULL OR uses_left > 0) ORDER BY created_at`,
      [client, hash, who.owner, credentialOf(who)],
    )
    for (const s of cands.rows) {
      const orig = (await db.query<DecisionRow>("SELECT * FROM decisions WHERE id = $1", [s.decision_id])).rows[0]
      const original = orig ? await receipts.issue(orig) : { error: "original decision missing" }
      if ("error" in original) continue
      const row = await db.tx(async (q): Promise<DecisionRow | V2Outcome | null> => {
        const refused = await caps(q)
        if (refused) return refused
        const u = await q<StandingRow>(
          `UPDATE standing_approvals SET uses_left = uses_left - 1, uses_count = uses_count + 1, last_used_at = now()
            WHERE id = $1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now()) AND (uses_left IS NULL OR uses_left > 0)
            RETURNING *`,
          [s.id],
        )
        const st = u.rows[0]
        if (!st) return null
        const by = { standing_id: st.id, use: st.uses_count, of: st.uses_total, expires_at: st.expires_at ? st.expires_at.toISOString() : null, decision_id: st.decision_id }
        const granted: Granted = { decision: "approved", authorization_details: p.details, comment: "" }
        const row = await insert(q, who, p, { secret, approved: { granted, by } })
        // Server-signed receipt: the approver's original receipt (scope proven by the passkey or
        // watch) plus "use k of N" vouched by the server.
        const jti = randomToken(18)
        const expS = Math.floor(row.decided_at!.getTime() / 1000) + REDEEM_WINDOW_S
        const claims = receiptClaims(original.token)
        const token = await signer.sign(
          {
            sub: claims.sub ?? "unknown",
            owner: who.owner,
            aud: audienceOf(row),
            azp: row.origin.agent_id ?? null,
            jti,
            decision_id: row.id,
            auth_req_id: row.auth_req_id,
            kind: p.kind,
            decision: "approved",
            authorization_details: granted.authorization_details,
            action_hashes: [d.action_hash],
            standing: { id: st.id, use: st.uses_count, of: st.uses_total, expires_at: by.expires_at, decision_id: st.decision_id, receipt: original.token },
          },
          expS,
        )
        await q("INSERT INTO grants (jti, decision_id, kind, receipt, exp, max_uses) VALUES ($1,$2,'standing',$3,to_timestamp($4),1)", [jti, row.id, token, expS])
        await logEvent(q, row.id, "decided", { decision: "approved", via: "standing", standing_id: st.id, use: st.uses_count, of: st.uses_total })
        await logEvent(q, st.decision_id, "standing_used", { standing_id: st.id, by: row.id, use: st.uses_count, of: st.uses_total })
        await emitter.batch(q, `standing:${st.id}:${st.uses_count}`, [row])
        await enqueueCallback(q, row)
        return row
      })
      if (row) return row
    }
    return null
  }

  async function open(who: Requester, raw: unknown, opts: { signal?: AbortSignal } = {}): Promise<V2Outcome> {
    const client = who.client
    const limits = who.key ? policy.defaultClient : policy.client(client)
    if (!limits.canOpen) return invalid(`${client} may not open requests (instance policy)`, 403, "unauthorized_client")
    let p: V2Request
    try {
      p = await parseV2Request(raw, client)
      if (p.callback) await checkCallbackUrl(p.callback, { allowPrivate: ctx.callbackAllowPrivate })
    } catch (err) {
      if (err instanceof V2Error || err instanceof CallbackUrlError) return invalid(err.message)
      throw err
    }
    /**
     * The credential's caps (maxPending, perHour), counted and enforced inside the inserting
     * transaction under a lock per owner and credential name: concurrent opens cannot all pass on
     * the same count. Returns the refusal, or null.
     */
    const overCredentialCaps = async (q: Db["query"]): Promise<V2Outcome | null> => {
      await q("SELECT pg_advisory_xact_lock(hashtext($1))", [`client-requests:${who.owner}\n${client}`])
      const counts = await q<{ open: string; hour: string }>(
        `SELECT count(*) FILTER (WHERE state = ANY($2)) AS open, count(*) FILTER (WHERE created_at > now() - interval '1 hour') AS hour FROM decisions WHERE client = $1 AND owner_subject = $3`,
        [client, OPEN, who.owner],
      )
      const { open, hour } = counts.rows[0]!
      if (Number(open) >= limits.maxPending) return invalid(`${open} requests already open (max ${limits.maxPending})`, 429, "slow_down")
      if (Number(hour) >= limits.perHour) return invalid(`limit of ${limits.perHour} requests per hour`, 429, "slow_down")
      return null
    }
    // Early answer (no lock): most refusals stop here; the transaction below decides.
    const early = await overCredentialCaps(db.query)
    if (early) return early
    const secret = p.callback ? newCallbackSecret() : null

    // A request that asks for a standing approval itself always goes to the approver.
    if ((p.kind === "action" || p.kind === "action_with_content") && !p.standing) {
      const row = await useStanding(who, p, secret, overCredentialCaps)
      if (row && "status" in row) return row
      if (row) {
        if (secret) {
          push.kick() // delivers the callback
          return { status: 202, body: { id: row.id, state: v2State(row.state), callback_secret: secret, ...urlOf(row.id) } }
        }
        return { status: 200, body: await result(row) }
      }
    }

    const perHour = ctx.personRequestsPerHour
    const row = await db.tx(async (q) => {
      const refused = await overCredentialCaps(q)
      if (refused) return { refused }
      if (perHour) {
        // Counted in the database (all replicas see it), serialized per person. Standing approvals
        // (which reach nobody) neither count nor get refused: they returned above.
        await q("SELECT pg_advisory_xact_lock(hashtext($1))", [`person-requests:${who.owner}`])
        const n = await q<{ n: string | number; oldest: Date | null }>(
          `SELECT count(*) AS n, min(created_at) AS oldest FROM decisions
            WHERE owner_subject = $1 AND created_at > now() - interval '1 hour' AND decided_via IS DISTINCT FROM 'standing'`,
          [who.owner],
        )
        if (Number(n.rows[0]?.n ?? 0) >= perHour) {
          const oldest = n.rows[0]?.oldest ? new Date(n.rows[0].oldest).getTime() : Date.now()
          return { retryAfter: Math.max(Math.ceil((oldest + 3600_000 - Date.now()) / 1000), 1) }
        }
      }
      const row = await insert(q, who, p, { secret })
      await emitter.decision(q, "decision.pending", row)
      return row
    })
    if ("refused" in row && row.refused) return row.refused
    if ("retryAfter" in row) {
      return { status: 429, body: { error: "slow_down", error_description: `limit of ${perHour} requests per hour for this person (all agent keys together); retry in ${row.retryAfter} s`, retry_after: row.retryAfter } }
    }
    push.kick()
    if (secret) return { status: 202, body: { id: row.id, state: "pending", callback_secret: secret, ...urlOf(row.id) } }
    return hold(row, p.wait, opts.signal)
  }

  async function read(who: Requester, id: string, waitS: number, opts: { signal?: AbortSignal } = {}): Promise<V2Outcome> {
    const row = await load(id, who)
    if (!row) return invalid("unknown request", 404, "not_found")
    return hold(row, Math.min(Math.max(waitS, 0), WAIT_MAX_S), opts.signal)
  }

  async function list(who: Requester, f: V2ListFilters): Promise<V2Outcome> {
    const where = ["client = $1", "owner_subject = $2", `${BY_CREDENTIAL} = $3`, "api_version = 2"]
    const args: unknown[] = [who.client, who.owner, credentialOf(who)]
    const add = (sql: string, v: unknown) => {
      args.push(v)
      where.push(sql.replace("?", `$${args.length}`))
    }
    if (f.state) {
      const map: Record<string, string[]> = { open: OPEN, pending: OPEN, approved: ["approved", "edited"], answered: ["answered"], denied: ["denied"], expired: ["expired"], cancelled: ["cancelled"], final: ["approved", "edited", "answered", "denied", "expired", "cancelled"] }
      const states = f.state.split(",").flatMap((x) => map[x.trim()] ?? [])
      if (!states.length) return invalid("state: open, final, pending, approved, answered, denied, expired or cancelled")
      add("state = ANY(?)", states)
    }
    if (f.session) add("origin->>'session' = ?", f.session)
    if (f.ref) {
      const i = f.ref.indexOf(":")
      if (i < 1) return invalid("ref: system:id")
      add("refs @> ?::jsonb", JSON.stringify([{ system: f.ref.slice(0, i), id: f.ref.slice(i + 1) }]))
    }
    if (f.executed === false) where.push("result IS NULL")
    else if (f.executed === true) where.push("result IS NOT NULL")
    const retryPending = "(retry_requested_at IS NOT NULL AND executed_at IS NOT NULL AND retry_requested_at > executed_at)"
    if (f.retry_requested === true) where.push(retryPending)
    else if (f.retry_requested === false) where.push(`NOT ${retryPending}`)
    const limit = Math.min(Math.max(Number(f.limit ?? 50) || 50, 1), 200)
    const rows = await db.query<DecisionRow>(`SELECT * FROM decisions WHERE ${where.join(" AND ")} ORDER BY created_at DESC LIMIT ${limit}`, args)
    const out = []
    for (const r of rows.rows) out.push(await result(await ctx.expireIfDue(r)))
    return { status: 200, body: { requests: out } }
  }

  async function cancel(who: Requester, id: string): Promise<V2Outcome> {
    const row = await db.tx(async (q) => {
      const r = await q<DecisionRow>(
        `UPDATE decisions SET state = 'cancelled', rev = nextval('rev_seq') WHERE id = $1 AND client = $2 AND owner_subject = $4 AND ${BY_CREDENTIAL} = $5 AND api_version = 2 AND state = ANY($3) RETURNING *`,
        [id.toUpperCase(), who.client, OPEN, who.owner, credentialOf(who)],
      )
      if (!r.rows[0]) return null
      await logEvent(q, r.rows[0].id, "cancelled", { by: who.client })
      await emitter.decision(q, "decision.cancelled", r.rows[0])
      await enqueueCallback(q, r.rows[0])
      return r.rows[0]
    })
    if (!row) {
      const cur = await load(id, who)
      if (!cur) return invalid("unknown request", 404, "not_found")
      return { status: 409, body: { error: "not_open", error_description: `${cur.id} is ${v2State(cur.state)}`, state: v2State(cur.state) } }
    }
    push.kick()
    return { status: 200, body: await result(row) }
  }

  async function report(who: Requester, id: string, body: Record<string, unknown>): Promise<V2Outcome> {
    const row = await load(id, who)
    if (!row) return invalid("unknown request", 404, "not_found")
    return ctx.applyResult(row.id, body, { client: row.client, owner: who.owner })
  }

  return { open, read, list, cancel, result: report }
}

// ─────────── approver side: standing approvals (device token; watch tokens excluded) ───────────
// Only the device subject's own standing approvals.

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function mountStanding(app: Hono<any>, { db }: V2Context): void {
  app.get("/api/standing", async (c) => {
    const me = c.get("device") as { subject: string }
    const r = await db.query<StandingRow>("SELECT * FROM standing_approvals WHERE owner_subject = $1 ORDER BY created_at DESC LIMIT 200", [me.subject])
    const now = Date.now()
    return c.json({
      standing: r.rows.map((s) => ({
        id: s.id,
        client: s.client,
        credential_id: s.credential_id,
        kind: s.kind,
        title: s.title,
        tool: s.tool,
        input: s.input,
        decision_id: s.decision_id,
        uses_total: s.uses_total,
        uses_left: s.uses_left,
        uses_count: s.uses_count,
        expires_at: s.expires_at ? s.expires_at.toISOString() : null,
        created_at: s.created_at.toISOString(),
        last_used_at: s.last_used_at ? s.last_used_at.toISOString() : null,
        revoked_at: s.revoked_at ? s.revoked_at.toISOString() : null,
        active: !s.revoked_at && (!s.expires_at || s.expires_at.getTime() > now) && (s.uses_left === null || s.uses_left > 0),
      })),
    })
  })

  app.post("/api/standing/:id/revoke", async (c) => {
    const dev = c.get("device") as { id: string; subject: string }
    const r = await db.tx(async (q) => {
      const u = await q<StandingRow>("UPDATE standing_approvals SET revoked_at = now() WHERE id = $1 AND owner_subject = $2 AND revoked_at IS NULL RETURNING *", [c.req.param("id"), dev.subject])
      if (u.rows[0]) await logEvent(q, u.rows[0].decision_id, "standing_revoked", { standing_id: u.rows[0].id, device_id: dev.id })
      return u.rows[0] ?? null
    })
    if (!r) return c.json({ error: "not_found", error_description: "standing approval not found or already revoked" }, 404)
    return c.json({ id: r.id, revoked_at: r.revoked_at!.toISOString() })
  })
}

/**
 * Called in the transaction of a passkey/watch batch for each applied v2 row: creates the standing
 * record when an approved action asked for one, and queues the callback.
 */
export async function onV2Decided(q: Db["query"], row: DecisionRow): Promise<void> {
  if (row.api_version !== 2) return
  const d = row.granted?.authorization_details[0]
  if ((row.state === "approved" || row.state === "edited") && (row.kind === "action" || row.kind === "action_with_content") && d?.type === "aval_action" && d.standing) {
    const s = d.standing
    const id = `S-${randomToken(9)}`
    await q(
      `INSERT INTO standing_approvals (id, client, hash, kind, tool, input, title, decision_id, uses_total, uses_left, expires_at, owner_subject, credential_id)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9, CASE WHEN $10::int IS NULL THEN NULL ELSE now() + make_interval(secs => $10::int) END, $11, $12)`,
      [id, row.client, await standingHash(row.kind, d), row.kind, d.tool, JSON.stringify(d.input), row.binding_message, row.id, s.uses ?? null, s.duration_s ?? null, row.owner_subject ?? null,
        row.credential_id ?? `env:${row.client}`],
    )
    await logEvent(q, row.id, "standing_created", { standing_id: id, uses: s.uses ?? null, duration_s: s.duration_s ?? null })
  }
  await enqueueCallback(q, row)
}
