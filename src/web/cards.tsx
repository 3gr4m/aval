// SPDX-License-Identifier: AGPL-3.0-only
// Cards by type (`authorization_details.type`: action or questions) and a ONE-tap decision: Approve/Deny (or
// tapping an option) asks for Face ID right away and signs that item. The challenge is computed before the tap
// (on iOS, WebAuthn must be called directly from the gesture) and remains the hash of what is on screen.
import { useEffect, useLayoutEffect, useRef, useState } from "preact/hooks"
import { buildGranted, contentFieldKey } from "../core/aval"
import { chatBubbles, hintAttachments, inputText, otherInput } from "../core/display"
import type { Json } from "../core/jcs"
import type { ActionDetail, ChatDisplay, EmailDisplay, ExecutionResult, StandingTerms, AuthorizationDetail, DecisionView, Draft, QuestionDetail } from "../core/types"
import { NeedPasskey, requestPasskeySetup } from "./passkey"
import { prepareBatch, signPrepared, flushOutbox, queueDenials, type Prepared } from "./sign"

export const onlyQuestions = (v: DecisionView) => v.authorization_details.every((x) => x.type === "aval_question")

/**
 * What the agent reported after an approval. A failure stands out (badge, summary) because the approval
 * did not produce the action the person signed for.
 */
export function ResultNote({ r, compact }: { r: ExecutionResult; compact?: boolean }) {
  const exit = r.exit_code !== undefined ? ` · exit code ${r.exit_code}` : ""
  if (r.status === "ok") return compact ? null : <p>Executed {relTime(r.at)}{exit}{r.summary ? ` · ${r.summary}` : ""}</p>
  return (
    <div class="result-failed" role="status">
      <div class="row"><span class="chip failed">Failed</span><span class="small">{compact ? "" : "The approved action did not complete · "}{relTime(r.at)}{exit}</span></div>
      {r.summary && <div class="result-summary">{r.summary}</div>}
    </div>
  )
}

export type FollowUpFn = (d: DecisionView, action: "dismiss" | "retry") => void

/**
 * What the owner can do about a failed execution: ask the agent to retry (Aval only tells the agent;
 * it runs under the original approval) or dismiss it from the inbox. Once a retry is requested, it
 * waits for the agent's next report.
 */
export function FailedActions({ d, onFollowUp }: { d: DecisionView; onFollowUp: FollowUpFn }) {
  if (d.result?.status !== "failed" || !(d.state === "approved" || d.state === "edited")) return null
  if (d.retry_requested_at) return <div class="row failed-actions"><span class="chip retry">Retry requested</span><span class="small">{relTime(d.retry_requested_at)}, waiting for the agent</span></div>
  const retry = () => {
    if (confirm("Ask the agent to run the approved action again? It runs under your original approval; the agent decides whether that is still right or asks you again.")) onFollowUp(d, "retry")
  }
  return (
    <div class="row failed-actions">
      <button onClick={(e) => { e.preventDefault(); e.stopPropagation(); retry() }}>Ask agent to retry</button>
      {!d.failure_dismissed_at && <button class="link" onClick={(e) => { e.preventDefault(); e.stopPropagation(); onFollowUp(d, "dismiss") }}>Dismiss</button>}
    </div>
  )
}

export function relTime(iso: string, future = false): string {
  const ms = new Date(iso).getTime() - Date.now()
  const abs = Math.abs(ms)
  const txt = abs < 60_000 ? "now" : abs < 3600_000 ? `${Math.round(abs / 60_000)} min` : abs < 86_400_000 ? `${Math.round(abs / 3600_000)} h` : `${Math.round(abs / 86_400_000)} d`
  if (txt === "now") return txt
  return future || ms > 0 ? `in ${txt}` : `${txt} ago`
}

/** Prepares (hash + challenge) whenever the draft changes; the button is only enabled once the preparation is ready. */
function usePrepared(view: DecisionView, draft: Draft | null): { p: Prepared | null; error: string | null } {
  const [state, setState] = useState<{ p: Prepared | null; error: string | null }>({ p: null, error: null })
  const key = JSON.stringify(draft)
  const epoch = usePasskeyEpoch()
  useEffect(() => {
    let alive = true
    setState({ p: null, error: null })
    if (!draft) return
    prepareBatch([{ view, draft }])
      .then((p) => alive && setState({ p, error: null }))
      .catch((e) => alive && setState({ p: null, error: (e as Error).message }))
    return () => {
      alive = false
    }
  }, [view.id, view.request_hash, key, epoch])
  return state
}

/** Changes when this device gets a passkey (or the account's list changes): what was prepared to sign is prepared again. */
export function usePasskeyEpoch(): number {
  const [n, setN] = useState(0)
  useEffect(() => {
    const on = () => setN((x) => x + 1)
    addEventListener("aval-passkey-changed", on)
    return () => removeEventListener("aval-passkey-changed", on)
  }, [])
  return n
}

export type SignedFn = (msg: string) => void

/** One tap = Face ID = signed. In selection mode, it only saves the draft (goes to "Review and sign N"). */
export function SignButton(props: { view: DecisionView; draft: Draft; label: string; cls?: string; select?: boolean; onDraft?: (d: Draft) => void; onSigned: SignedFn }) {
  const { p, error } = usePrepared(props.view, props.select ? null : props.draft)
  const [busy, setBusy] = useState(false)
  if (props.select) return <button class={props.cls} onClick={() => props.onDraft?.(props.draft)}>{props.label}</button>
  return (
    <button
      class={props.cls}
      disabled={!p || busy}
      title={error ?? undefined}
      onClick={async () => {
        if (!p) return
        setBusy(true)
        try {
          await signPrepared(p) // first call: Face ID
          const r = await flushOutbox()
          props.onSigned(r.sent ? (r.late.length ? `Arrived late: ${r.late.join(", ")}` : `${props.view.id}: signed and sent.`) : r.errors.length ? `Error sending: ${r.errors[0]}` : `${props.view.id}: signed; will be sent when online.`)
        } catch (e) {
          if (e instanceof NeedPasskey) requestPasskeySetup(e.reason)
          else props.onSigned((e as Error).name === "NotAllowedError" ? "Face ID cancelled." : String((e as Error).message ?? e))
        } finally {
          setBusy(false)
        }
      }}
    >
      {props.label}
    </button>
  )
}

/** Deny: no Face ID (releases nothing). In selection mode, it only saves the draft. */
export function DenyButton(props: { view: DecisionView; label: string; comment?: string; select?: boolean; onDraft?: (d: Draft) => void; onSigned: SignedFn }) {
  const [busy, setBusy] = useState(false)
  if (props.select) return <button class="deny" onClick={() => props.onDraft?.({ verdict: "deny", comment: props.comment })}>{props.label}</button>
  return (
    <button
      class="deny"
      disabled={busy}
      onClick={async () => {
        setBusy(true)
        try {
          await queueDenials([{ view: props.view, comment: props.comment }])
          const r = await flushOutbox()
          props.onSigned(r.sent ? (r.late.length ? `Arrived late: ${r.late.join(", ")}` : `${props.view.id}: denied.`) : r.errors.length ? `Error sending: ${r.errors[0]}` : `${props.view.id}: denied; will be sent when online.`)
        } catch (e) {
          props.onSigned(String((e as Error).message ?? e))
        } finally {
          setBusy(false)
        }
      }}
    >
      {props.label}
    </button>
  )
}

function fmtDuration(s: number): string {
  return s < 3600 ? `${Math.round(s / 60)} min` : s < 86_400 ? `${Math.round(s / 3600)} h` : `${Math.round(s / 86_400)} d`
}

/** Terms of the requested standing approval (part of what is signed). */
export function standingText(t: StandingTerms): string {
  const parts = [t.uses !== undefined ? `up to ${t.uses} ${t.uses === 1 ? "use" : "uses"}` : "", t.duration_s !== undefined ? `for ${fmtDuration(t.duration_s)}` : ""].filter(Boolean)
  return parts.join(", ")
}

type FieldView = { key: string; label: string; multiline: boolean }
type EditProps = { edits?: Record<string, string>; onEdit?: (f: string, v: string) => void }

/** Content: a single text (`input.content`) or named fields, in the signed order and with the signed labels. */
function contentFieldsOf(a: ActionDetail): FieldView[] {
  return (a.content_fields
    ? a.content_fields.map((f) => ({ key: contentFieldKey(f.name), label: f.label, multiline: f.multiline }))
    : [{ key: "content", label: "content", multiline: true }]
  ).filter((f) => typeof a.input[f.key] === "string")
}

const valueOf = (a: ActionDetail, key: string, edits?: Record<string, string>) => edits?.[key] ?? (a.input[key] as string)
const canEdit = (a: ActionDetail, key: string, onEdit?: unknown) => !!onEdit && (a.editable ?? []).includes(key)

/** A content field: text, or an input/textarea when editable and being edited. */
function FieldItem({ a, f, named, edits, onEdit }: { a: ActionDetail; f: FieldView; named: boolean } & EditProps) {
  const value = valueOf(a, f.key, edits)
  if (canEdit(a, f.key, onEdit))
    return (
      <label class="field">
        <span class="small">{f.label} (editable)</span>
        {f.multiline ? (
          <textarea class="mail-edit" rows={Math.min(14, value.split("\n").length + 2)} value={value} onInput={(e) => onEdit!(f.key, (e.target as HTMLTextAreaElement).value)} />
        ) : (
          <input class="other" value={value} onInput={(e) => onEdit!(f.key, (e.target as HTMLInputElement).value)} />
        )}
      </label>
    )
  return (
    <div>
      {named && <div class="small">{f.label}</div>}
      {f.multiline ? <div class="mail">{value}</div> : <div class="subject">{value || "(empty)"}</div>}
    </div>
  )
}

/**
 * Display hints never override the truth: a hint only changes the presentation. The tool and the whole
 * `input` (content included) are always at hand, collapsed, so that a hint cannot hide a different payload.
 */
function TechDetails({ a }: { a: ActionDetail }) {
  return (
    <details class="tech" onClick={(e) => e.stopPropagation()}>
      <summary>technical details · <span class="mono">{a.tool}</span></summary>
      <pre class="cmd">{JSON.stringify(a.input, null, 2)}</pre>
      {a.cwd && <div class="small">in {a.cwd}</div>}
    </details>
  )
}

function StandingNote({ a }: { a: ActionDetail }) {
  return a.standing ? <div class="small">Standing approval: identical requests from this agent will be approved without asking, {standingText(a.standing)}. You can revoke it in Settings.</div> : null
}

/**
 * The rest of the action's data (`input` keys the hint does not draw): always visible, so the real
 * destination shows up even if the hint displays something else in the header.
 */
function InputRows({ a }: { a: ActionDetail }) {
  const rows = otherInput(a)
  if (!rows.length) return null
  return (
    <div class="input-rows">
      {rows.map(([k, v]) => (
        <div key={k} class="mail-row"><span class="small">{k}</span> {fmtJson(v)}</div>
      ))}
    </div>
  )
}

const fmtJson = (v: Json) => (typeof v === "string" ? v : JSON.stringify(v))

/**
 * `chat` hint: the content as sent bubbles (one per field; `split` breaks each text into several).
 * The name and the line below come from `input` keys; the bubbles, joined with the separator, are the text.
 */
function ChatBody({ a, compact, edits, onEdit }: { a: ActionDetail; compact?: boolean } & EditProps) {
  const disp = a.display as ChatDisplay
  const fields = contentFieldsOf(a)
  const title = inputText(a, disp.title_field) ?? "Conversation"
  const subtitle = inputText(a, disp.subtitle_field)
  return (
    <div class="tbody">
      <div class="chat-head">
        <div class="avatar">{title.trim().charAt(0).toUpperCase() || "?"}</div>
        <div class="chat-who">
          <b>{title}</b>
          {subtitle && <div class="small">{subtitle}</div>}
        </div>
      </div>
      <InputRows a={a} />
      <div class={`chat ${compact ? "compact" : ""}`}>
        {fields.map((f) => {
          const value = valueOf(a, f.key, edits)
          if (canEdit(a, f.key, onEdit))
            return (
              <label key={f.key} class="bubble-field">
                <span class="small">{a.content_fields ? `${f.label} (editable)` : "message (editable)"}{disp.split ? ` · "${disp.split.trim() || JSON.stringify(disp.split)}" separates bubbles` : ""}</span>
                <textarea class="bubble-edit" rows={Math.min(12, value.split("\n").length + 2)} value={value} onInput={(e) => onEdit!(f.key, (e.target as HTMLTextAreaElement).value)} />
              </label>
            )
          return chatBubbles(value, disp.split).map((p, i) =>
            p.trim() === "" ? <div key={`${f.key}-${i}`} class="bubble empty">{p === "" ? "(empty)" : "(blank)"}</div> : <div key={`${f.key}-${i}`} class={`bubble ${compact ? "clamp" : ""}`}>{p}</div>,
          )
        })}
      </div>
      <StandingNote a={a} />
      <TechDetails a={a} />
    </div>
  )
}

function fmtSize(n: number): string {
  return n < 1024 ? `${n} B` : n < 1_048_576 ? `${Math.round(n / 1024)} KB` : `${(n / 1_048_576).toFixed(1)} MB`
}

/**
 * `email` hint: header (From/To/Cc/Bcc) with the values from `input`, subject and body taken from the
 * named fields, attachments (the list from `input`). On the card, all header rows are shown.
 */
function EmailBody({ a, compact, edits, onEdit }: { a: ActionDetail; compact?: boolean } & EditProps) {
  const disp = a.display as EmailDisplay
  const fields = contentFieldsOf(a)
  const has = (key: string) => fields.some((f) => f.key === key)
  const named = !!a.content_fields
  const subjectKey = named && has(contentFieldKey(disp.subject_field ?? "subject")) ? contentFieldKey(disp.subject_field ?? "subject") : null
  const bodyKey = named ? (has(contentFieldKey(disp.body_field ?? "text")) ? contentFieldKey(disp.body_field ?? "text") : null) : has("content") ? "content" : null
  const others = fields.filter((f) => f.key !== subjectKey && f.key !== bodyKey)
  const rows = ([["From", disp.from_field], ["To", disp.to_field], ["Cc", disp.cc_field], ["Bcc", disp.bcc_field]] as const)
    .map(([k, field]) => [k, inputText(a, field)] as const)
    .filter(([, v]) => v)
  const atts = hintAttachments(a, disp.attachments_field)
  const subject = subjectKey ? valueOf(a, subjectKey, edits) : null
  const body = bodyKey ? valueOf(a, bodyKey, edits) : null
  return (
    <div class="tbody">
      <div class="mail-head">
        {rows.map(([k, v]) => (
          <div key={k} class="mail-row"><span class="small">{k}</span> {v}</div>
        ))}
      </div>
      <InputRows a={a} />
      {subjectKey &&
        (canEdit(a, subjectKey, onEdit) ? (
          <label class="field"><span class="small">Subject (editable)</span>
            <input class="other subject-edit" value={subject!} onInput={(e) => onEdit!(subjectKey, (e.target as HTMLInputElement).value)} />
          </label>
        ) : (
          <div class="subject">{subject || "(no subject)"}</div>
        ))}
      {bodyKey &&
        (canEdit(a, bodyKey, onEdit) ? (
          <label class="field"><span class="small">Text (editable)</span>
            <textarea class="mail-edit" rows={Math.min(16, body!.split("\n").length + 2)} value={body!} onInput={(e) => onEdit!(bodyKey, (e.target as HTMLTextAreaElement).value)} />
          </label>
        ) : (
          <div class={`mail ${compact ? "compact clamp" : ""}`}>{body}</div>
        ))}
      {others.map((f) => <FieldItem key={f.key} a={a} f={f} named edits={edits} onEdit={onEdit} />)}
      {atts.length > 0 && (
        <ul class="atts">
          {atts.map((t, i) => (
            <li key={i}>
              <span class="clip">📎</span>{t.name}
              {t.size !== undefined || t.mime ? <span class="small"> · {[t.size !== undefined ? fmtSize(t.size) : "", t.mime ?? ""].filter(Boolean).join(" · ")}</span> : null}
              {t.extra ? <div class="small mono">{JSON.stringify(t.extra)}</div> : null}
            </li>
          ))}
        </ul>
      )}
      <StandingNote a={a} />
      <TechDetails a={a} />
    </div>
  )
}

/** Action: what is shown is exactly what is signed (tool, data and content), hiding nothing. */
function ActionBody({ a, compact, edits, onEdit }: { a: ActionDetail; compact?: boolean } & EditProps) {
  // the request's display hint (signed with the rest); unknown types fall back to the generic form
  if (a.display?.as === "chat") return <ChatBody a={a} compact={compact} edits={edits} onEdit={onEdit} />
  if (a.display?.as === "email") return <EmailBody a={a} compact={compact} edits={edits} onEdit={onEdit} />
  const fields = contentFieldsOf(a)
  const shown = new Set(fields.map((f) => f.key))
  const rest = Object.fromEntries(Object.entries(a.input).filter(([k]) => !shown.has(k))) // nothing signed stays hidden
  const data = Object.keys(rest).length ? JSON.stringify(rest, null, 2) : null
  return (
    <div class="tbody">
      <div class="label">Action · {a.tool}</div>
      {data && <pre class="cmd">{data}</pre>}
      {fields.map((f) => <FieldItem key={f.key} a={a} f={f} named={!!a.content_fields} edits={edits} onEdit={onEdit} />)}
      {a.cwd && <div class="small">in {a.cwd}</div>}
      <StandingNote a={a} />
    </div>
  )
}

/**
 * Detail of another type: legacy API v1 requests (message, delete, spend, envelope) that remain in
 * the history. Shows the type and the data as received, without interpreting it.
 */
function OtherBody({ d, compact }: { d: Record<string, unknown>; compact?: boolean }) {
  const { type, ...rest } = d
  return (
    <div class="tbody">
      <div class="label">{String(type ?? "request")} · legacy request</div>
      {compact ? <div class="small">Open to see the data.</div> : <pre class="cmd">{JSON.stringify(rest, null, 2)}</pre>}
    </div>
  )
}

/** Body of a detail, by type. `edit` turns on the editable fields (detail view only). */
export function DetailBody(props: { d: AuthorizationDetail; compact?: boolean; edit?: { values: Record<string, string>; set: (f: string, v: string) => void; on: boolean } }) {
  const { d, edit } = props
  switch (d.type) {
    case "aval_action":
      return <ActionBody a={d} compact={props.compact} edits={edit?.on ? edit.values : undefined} onEdit={edit?.on ? edit.set : undefined} />
    case "aval_question":
      return <div class="tbody">{d.questions.map((q, i) => <div key={i} class="question">{q.header ? <span class="chip">{q.header}</span> : null} {q.question}</div>)}</div>
    default:
      return <OtherBody d={d as unknown as Record<string, unknown>} compact={props.compact} />
  }
}

/** Simple question (1 question, single choice): the options become buttons; tap = answer + Face ID. */
export function simpleQuestion(v: DecisionView): QuestionDetail | null {
  if (v.authorization_details.length !== 1) return null
  const q = v.authorization_details[0]!
  return q.type === "aval_question" && q.questions.length === 1 && !q.questions[0]!.multiSelect ? q : null
}

export function hasEditable(v: DecisionView): boolean {
  return v.authorization_details.some((d) => d.type === "aval_action" && (d.editable ?? []).length > 0)
}

/** How it was decided, when it was not by this device's passkey. */
export function decidedViaText(via: string): string {
  if (via === "watch") return "decided on the watch"
  if (via === "standing") return "approved by standing approval"
  return `decided via ${via}`
}

/**
 * With no layout to measure (nothing rendered yet): text that certainly does not fit on the card. With
 * a layout, the measurement wins (`.clamp` with content beyond its height).
 */
const LONG_LINES = 8
const LONG_CHARS = 700

export function longContent(d: DecisionView): boolean {
  return d.authorization_details.some((x) => {
    if (x.type !== "aval_action" || !x.display) return false
    const split = x.display.as === "chat" ? x.display.split : undefined
    return contentFieldsOf(x).some((f) => chatBubbles(x.input[f.key] as string, split).some((t) => t.length > LONG_CHARS || t.split("\n").length > LONG_LINES))
  })
}

/** Some part is cut off on the card (measured), or too long when there is no layout yet. */
function isClamped(root: HTMLElement | null, d: DecisionView): boolean {
  const els = [...(root?.querySelectorAll<HTMLElement>(".clamp") ?? [])]
  if (!els.length || els.every((e) => e.clientHeight === 0)) return longContent(d)
  return els.some((e) => e.scrollHeight > e.clientHeight + 1)
}

/** Inbox card: the content up front and a one-tap decision (or a draft in selection mode).
 *  Id, deadline, origin and technical details live in the detail view. Text cut off on the card:
 *  approving is only possible after "Show all" (what is signed is the whole text). */
export function Card(props: { d: DecisionView; draft?: Draft; select: boolean; onOpen: () => void; onDraft: (d: Draft) => void; onSigned: SignedFn }) {
  const { d, select } = props
  const q = simpleQuestion(d)
  const complex = d.authorization_details.length > 1 || (d.authorization_details.some((x) => x.type === "aval_question") && !q)
  const [expanded, setExpanded] = useState(false)
  const [clamped, setClamped] = useState(() => longContent(d))
  const body = useRef<HTMLDivElement>(null)
  useLayoutEffect(() => {
    if (expanded) return setClamped(false)
    const measure = () => setClamped(isClamped(body.current, d))
    measure()
    // fonts and width change the layout: measure again
    let alive = true
    void document.fonts?.ready.then(() => alive && measure())
    addEventListener("resize", measure)
    return () => {
      alive = false
      removeEventListener("resize", measure)
    }
  }, [d.id, d.request_hash, expanded])
  return (
    <div class={`card ${props.draft ? "ready" : ""}`}>
      <div ref={body} onClick={props.onOpen}>
        {!q && <div class="binding">{d.binding_message}</div>}
        {d.authorization_details.filter((x) => x.type !== "aval_question").map((x, i) => <DetailBody key={i} d={x} compact={!expanded} />)}
        {q && <div class="binding">{q.questions[0]!.question}</div>}
        {props.draft && <div class="small">selected</div>}
      </div>
      {clamped && <div class="small">Long text: view everything before approving.</div>}
      <div class="actions">
        {complex ? (
          <button class="primary" onClick={props.onOpen}>Open</button>
        ) : q ? (
          <>
            {q.questions[0]!.options.map((o) => (
              <SignButton key={o.label} view={d} draft={{ verdict: "approve", answers: { 0: [o.label] } }} label={o.label} cls="opt-btn" select={select} onDraft={props.onDraft} onSigned={props.onSigned} />
            ))}
            {q.questions[0]!.allowOther && <button onClick={props.onOpen}>Other…</button>}
          </>
        ) : (
          <>
            <DenyButton view={d} label="Deny" select={select} onDraft={props.onDraft} onSigned={props.onSigned} />
            {hasEditable(d) && <button onClick={props.onOpen}>Edit</button>}
            {clamped ? (
              <button class="primary" onClick={() => setExpanded(true)}>Show all</button>
            ) : (
              <SignButton view={d} draft={{ verdict: "approve" }} label="Approve" cls="primary" select={select} onDraft={props.onDraft} onSigned={props.onSigned} />
            )}
          </>
        )}
      </div>
    </div>
  )
}

function QuestionForm({ q, answers, onAnswer }: { q: QuestionDetail; answers: (string | string[])[]; onAnswer: (i: number, v: string | string[]) => void }) {
  return (
    <div class="detail-box">
      {q.questions.map((qq, i) => {
        const cur = answers[i]
        const known = new Set(qq.options.map((o) => o.label))
        const other = typeof cur === "string" && !known.has(cur) ? cur : Array.isArray(cur) ? cur.find((x) => !known.has(x)) ?? "" : ""
        return (
          <fieldset key={i}>
            <legend>{qq.header ? <span class="chip">{qq.header}</span> : null} {qq.question}</legend>
            {qq.options.map((o) => {
              const checked = qq.multiSelect ? Array.isArray(cur) && cur.includes(o.label) : cur === o.label
              return (
                <label key={o.label} class="opt">
                  <input type={qq.multiSelect ? "checkbox" : "radio"} name={`q${i}`} checked={checked} onChange={() => {
                    if (!qq.multiSelect) return onAnswer(i, o.label)
                    const list = Array.isArray(cur) ? cur : []
                    onAnswer(i, checked ? list.filter((x) => x !== o.label) : [...list, o.label])
                  }} />
                  <span><b>{o.label}</b>{o.description ? <span class="small"> — {o.description}</span> : null}</span>
                </label>
              )
            })}
            {qq.allowOther && (
              <input class="other" placeholder="Other answer" value={other} onInput={(e) => {
                const v = (e.target as HTMLInputElement).value
                if (!qq.multiSelect) return onAnswer(i, v)
                const list = (Array.isArray(cur) ? cur : []).filter((x) => known.has(x))
                onAnswer(i, v ? [...list, v] : list)
              }} />
            )}
          </fieldset>
        )
      })}
    </div>
  )
}

/** Detail: everything about the request, editing (message text, editable fields) and a one-tap decision. */
export function DetailView(props: { d: DecisionView; initial?: Draft; select: boolean; onDraft: (d: Draft | null) => void; onSigned: SignedFn; onFollowUp: FollowUpFn; events: { at: string; kind: string }[] | null; decisionLabel: Record<string, string> }) {
  const { d } = props
  const [edits, setEdits] = useState<Record<number, Record<string, string>>>(props.initial?.edits ?? {})
  const [editing, setEditing] = useState(false)
  const [answers, setAnswers] = useState<Record<number, (string | string[])[]>>(props.initial?.answers ?? {})
  const [comment, setComment] = useState(props.initial?.comment ?? "")
  const [commenting, setCommenting] = useState(!!props.initial?.comment)
  const [valid, setValid] = useState<string | null>(null)
  const approve: Draft = { verdict: "approve", edits, answers, comment }
  const key = JSON.stringify(approve)
  useEffect(() => {
    buildGranted(d, approve).then(() => setValid(null)).catch((e) => setValid((e as Error).message))
  }, [key])
  const isQ = onlyQuestions(d)
  const edited = Object.values(edits).some((e) => Object.keys(e).length > 0)
  const open = d.state === "pending" || d.state === "delivered"
  return (
    <main class={`pad ${open ? "with-bar" : ""}`}>
      <button class="link" onClick={() => history.back()}>‹ back</button>
      <div class="binding big">{d.binding_message}</div>
      {/* v2, decided: show what was approved (with the approver's edits), which is what the receipt carries */}
      {(!open && d.kind && d.granted?.authorization_details.length ? d.granted.authorization_details : d.authorization_details).map((x, i) =>
        x.type === "aval_question" ? (
          <QuestionForm key={i} q={x} answers={answers[i] ?? []} onAnswer={(qi, v) => { const list = [...(answers[i] ?? x.questions.map(() => ""))]; list[qi] = v; setAnswers({ ...answers, [i]: list }) }} />
        ) : (
          <div key={i} class="detail-box">
            <DetailBody d={x} edit={{ on: editing && open, values: edits[i] ?? {}, set: (f, v) => setEdits({ ...edits, [i]: { ...(edits[i] ?? {}), [f]: v } }) }} />
          </div>
        ),
      )}
      {d.context_md && (
        <details open={d.context_md.length < 400}>
          <summary>The agent says</summary>
          <div class="context">{d.context_md}</div>
        </details>
      )}
      <details class="about">
        <summary>about this request</summary>
        <p class="small">
          {d.id} · {d.origin.client}{d.origin.daemon && d.origin.daemon !== d.origin.client ? ` (${d.origin.daemon})` : ""}
          {d.origin.agent_title ? ` › ${d.origin.agent_title}` : ""}{d.origin.via ? ` · via ${d.origin.via}` : ""} · opened {relTime(d.created_at)}
          {open ? ` · expires ${relTime(d.expires_at, true)}` : ""}
        </p>
        {d.refs?.length ? (
          <p class="small">Linked to: {d.refs.map((r, i) => (
            <span key={i}>{i > 0 ? " · " : ""}{r.url ? <a href={r.url} target="_blank" rel="noopener noreferrer">{r.label ?? `${r.system} ${r.id}`}</a> : (r.label ?? `${r.system} ${r.id}`)}</span>
          ))}</p>
        ) : null}
      </details>
      {open ? (
        <>
          <div class="row">
            {hasEditable(d) && !editing && <button class="link" onClick={() => setEditing(true)}>✎ edit before approving</button>}
            <span class="grow" />
            {!commenting && <button class="link" onClick={() => setCommenting(true)}>comment</button>}
          </div>
          {commenting && (
            <label class="field"><span class="small">Comment for the agent</span>
              <textarea rows={2} value={comment} onInput={(e) => setComment((e.target as HTMLTextAreaElement).value)} />
            </label>
          )}
          {valid && (isQ || edited) && <p class="small">{valid}</p>}
          {props.select && <p class="small">Selection mode: the choice goes to "Review and sign".</p>}
          {props.initial && <button class="link" onClick={() => props.onDraft(null)}>remove from selection</button>}
          <div class="bar actions">
            <DenyButton view={d} label={isQ ? "Decline" : "Deny"} comment={comment} select={props.select} onDraft={props.onDraft} onSigned={props.onSigned} />
            {!valid && <SignButton view={d} draft={approve} label={isQ ? "Answer" : edited ? "Approve with edits" : "Approve"} cls="primary" select={props.select} onDraft={props.onDraft} onSigned={props.onSigned} />}
          </div>
        </>
      ) : (
        <div class="detail-box">
          <div class="label">{props.decisionLabel[d.state] ?? d.state}{d.decided_at ? ` ${relTime(d.decided_at)}` : ""}</div>
          {d.decided_via && d.decided_via !== "passkey" && d.decided_via !== "device" && <p class="small">{decidedViaText(d.decided_via)}</p>}
          {d.granted?.comment && <p>Comment: {d.granted.comment}</p>}
          {d.result && <ResultNote r={d.result} />}
          <FailedActions d={d} onFollowUp={props.onFollowUp} />
          {props.events && <ul class="small">{props.events.map((e, i) => <li key={i}>{new Date(e.at).toLocaleString(undefined)} — {e.kind}</li>)}</ul>}
        </div>
      )}
    </main>
  )
}
