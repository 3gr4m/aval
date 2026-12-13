// SPDX-License-Identifier: AGPL-3.0-only
// MCP endpoint (docs/mcp.md): the v2 request API as MCP tools, over Streamable HTTP at /mcp.
// Same credential and host rule as /v2/* (agent secret as `Authorization: Bearer`, internal hosts
// only unless AVAL_AGENT_ROUTES=public). Stateless: each HTTP request gets a fresh server bound to the authenticated requester, and
// the tools call the same V2Service as the HTTP routes (no loopback).
//
// Long waits: a tool call holds up to MCP_WAIT_MAX_S (below the usual 60 s client timeout); if the
// approver has not decided yet the tool returns state "pending" and the agent calls get_request
// again. The MCP Tasks extension (io.modelcontextprotocol/tasks) is not supported by the pinned SDK
// server-side, so it is future work (docs/mcp.md).
import type { Hono, MiddlewareHandler } from "hono"
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js"
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js"
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js"
import * as z from "zod"
import type { Requester, V2Outcome, V2Service } from "./v2.js"

/** Longest hold inside one tool call (MCP clients commonly time out a request at 60 s). */
export const MCP_WAIT_MAX_S = 50

export const MCP_INSTRUCTIONS = `Aval asks a human (the approver) to decide, on their phone or watch, before you act.
Use it before anything sensitive or hard to undo (deleting, paying, deploying, changing shared or production state, sending a message or e-mail on someone's behalf, anything you were told to confirm first), and to ask questions you should not answer yourself.
1. Show exactly what will run: the approver sees and signs the tool and payload you send, and the receipt covers only that.
2. After approval, run only the action returned in the result (tool, input and content as approved, including the approver's edits), once. Never run something different.
3. Denied, expired or cancelled: do not do it. Read the approver's comment and adapt.
4. Pending: call get_request with the id until the state is final. Do not act meanwhile.
5. After executing, report the outcome with report_result.
6. To pick up where you left off, list_requests shows your open requests and the approved ones not yet reported.
7. If an execution failed, the approver may ask you to retry (retry_requested_at is set; list_requests with retry_requested true finds them). A retry runs under the original approval and receipt: run it again only if that is still right, otherwise open a new request. Report the new outcome with report_result.`

// ───────────────────────────── input schemas ─────────────────────────────

const str = (max: number) => z.string().max(max)
const jsonObject = z.record(z.string(), z.unknown())

const common = {
  title: z.string().min(3).max(200).describe("The line the approver reads first: what will happen, in plain words (e.g. \"Delete the staging database\")."),
  context: str(8000).optional().describe("Short markdown shown under the title: why, what changes, how to undo. Do not repeat the payload."),
  notify: z.enum(["now", "later"]).optional().describe('"now" (default) pushes a notification at once. Use "later" when it can wait: it joins the batched/digest notification.'),
  expires_in: z.number().int().min(60).max(604_800).optional().describe("Seconds until the request expires without a decision (default 86400)."),
  group: z.strictObject({ id: str(120).optional(), title: str(120) }).optional().describe("Groups related requests for the approver (same id = same group)."),
  refs: z
    .array(z.strictObject({ system: str(40), id: str(200), url: str(500).optional(), label: str(120).optional() }))
    .max(10)
    .optional()
    .describe("External references shown to the approver (ticket, document, thread)."),
  origin: z
    .strictObject({
      daemon: str(80).optional(),
      agent_id: str(80).optional(),
      agent_title: str(200).optional(),
      via: str(80).optional(),
      requested_by: str(300).optional(),
      session: str(200).optional(),
      channel: str(40).optional(),
    })
    .optional()
    .describe('Who is asking (shown to the approver): agent_id, agent_title, session, requested_by… `via` defaults to "mcp".'),
  callback: z.strictObject({ url: str(2000) }).optional().describe("Optional: return at once and POST the signed result to this URL when final (see the Aval API docs). Without it, wait with get_request."),
  wait: z.number().min(0).max(MCP_WAIT_MAX_S).optional().describe(`Seconds to hold this call for the decision (default and max ${MCP_WAIT_MAX_S}; 0 returns at once).`),
}

const action = z.strictObject({
  tool: str(120).describe('The tool, command or API you will call, exactly (e.g. "Bash", "github.create_issue", "payments.transfer").'),
  input: jsonObject.optional().describe('The exact payload you will pass to it (e.g. {"command": "rm -rf build"}). This is what gets signed.'),
})

const requestApprovalInput = z.strictObject({
  kind: z.enum(["action", "action_with_content", "batch"]).describe("action: one exact action. action_with_content: an action carrying a text the approver may edit. batch: several known actions approved together."),
  ...common,
  action: action.optional().describe("Kinds action and action_with_content: the exact action."),
  content: z
    .strictObject({
      text: z.string().min(1).max(100_000).optional().describe("A single text (message, e-mail body, post). Not inside action.input. Use either text or fields."),
      editable: z.boolean().optional().describe("With text: true lets the approver edit the text before approving."),
      fields: z
        .array(
          z.strictObject({
            name: z.string().regex(/^[a-z][a-z0-9_]{0,31}$/).describe('Field id, unique (e.g. "subject", "text").'),
            label: str(80).optional().describe("What the approver reads above the field (default: the name)."),
            text: str(20_000).describe("The field's text."),
            editable: z.boolean().optional().describe("true lets the approver edit this field before approving."),
            multiline: z.boolean().optional().describe("false shows a single line (e.g. a subject); default true."),
          }),
        )
        .min(1)
        .max(10)
        .optional()
        .describe("Several named texts in order (e.g. an e-mail: subject and text), each editable or not. Use either fields or text."),
    })
    .optional()
    .describe("Kind action_with_content only: { text, editable? } or { fields: [...] }."),
  display: z
    .union([
      z.strictObject({
        as: z.literal("chat"),
        title_field: str(200).optional().describe('Key of action.input (a string) shown as the contact name (e.g. "to_name" with input {"to_name": "Maria Souza"}).'),
        subtitle_field: str(200).optional().describe('Key of action.input (a string) shown under the name, typically the real destination (e.g. "to").'),
        split: z.string().min(1).max(20).optional().describe('Splits the text into several bubbles: spaces, tabs and line feeds plus at most one of ⸻ --- *** (e.g. "\\n⸻\\n"). Without it: one bubble per text/field.'),
      }),
      z.strictObject({
        as: z.literal("email"),
        from_field: str(200).optional().describe("Key of action.input (a string) shown as From."),
        to_field: str(200).optional().describe("Key of action.input (a string) shown as To."),
        cc_field: str(200).optional().describe("Key of action.input (a string) shown as Cc."),
        bcc_field: str(200).optional().describe("Key of action.input (a string) shown as Bcc."),
        subject_field: z.string().regex(/^[a-z][a-z0-9_]{0,31}$/).optional().describe('content.fields name holding the subject (default "subject").'),
        body_field: z.string().regex(/^[a-z][a-z0-9_]{0,31}$/).optional().describe('content.fields name holding the body (default "text"; a single content.text is the body).'),
        attachments_field: str(200).optional().describe("Key of action.input holding the attachments: a list (at most 20) of names or of {name, size?, mime?, …}."),
      }),
    ])
    .optional()
    .describe("Kinds action and action_with_content: how to present the request. No free text: every header value is a key of action.input, so the approver sees what the action really carries (and every other input key is listed too). chat: the content as chat bubbles under a contact header. email: header rows, subject and body from content fields, attachments from an input list."),
  actions: z.array(action).min(1).max(20).optional().describe("Kind batch only: 1 to 20 actions, each shown in full; approve all or deny (no editing)."),
  standing: z
    .strictObject({
      uses: z.number().int().min(1).max(1000).optional().describe("How many later identical requests are approved at once."),
      duration_s: z.number().int().min(60).max(2_592_000).optional().describe("For how long (seconds) after the approval."),
    })
    .optional()
    .describe("Kinds action and action_with_content: ask for a standing approval of exactly this action (see the tool description)."),
})

const question = z.strictObject({
  question: str(1000).describe("The question, complete and self-contained."),
  header: str(40).optional().describe("Very short label (a few words)."),
  options: z
    .array(z.union([str(200), z.strictObject({ label: str(200), description: str(500).optional() })]))
    .min(2)
    .max(10)
    .describe("2 to 10 options: strings, or { label, description }."),
  multi_select: z.boolean().optional().describe("true allows several options."),
  allow_other: z.boolean().optional().describe("true lets the approver type a free answer."),
})

const askQuestionInput = z.strictObject({
  ...common,
  questions: z.array(question).min(1).max(10).describe("1 to 10 questions."),
})

const idInput = { id: z.string().min(1).max(40).describe('The request id returned when it was opened (e.g. "D-12").') }

const resultOutput = z.looseObject({
  id: z.string(),
  kind: z.string().optional(),
  state: z.enum(["pending", "approved", "answered", "denied", "expired", "cancelled"]),
})

// ───────────────────────────── descriptions ─────────────────────────────

const REQUEST_APPROVAL = `Ask the human approver to approve an exact action BEFORE you perform it. Use it before sensitive or irreversible steps (delete, pay, deploy, change shared or production state, send a message or e-mail on someone's behalf) or whenever you were asked to confirm first.

What is shown is what is signed: put in action.tool the tool/command/API you will call and in action.input the exact payload you will pass (e.g. tool "Bash" with input {"command": "..."}, or a tool name with its arguments). The approver sees and signs exactly that.

Kinds:
- action: yes/no on one exact action.
- action_with_content: the action carries a text (message, e-mail body, post). Put the text in content.text (not in action.input); set content.editable: true when the approver may want to reword it. For several texts (e.g. an e-mail's subject and body) use content.fields instead: [{name, label, text, editable, multiline}], each editable or not.
- batch: several known actions approved together (approve all or deny), e.g. deleting five listed records. Use actions instead of action.

The result (structured content and JSON text) is the Aval request:
- approved: execute exactly action (with content.text, or each content.fields[].text, which the approver may have edited) or actions FROM THE RESULT, once, and nothing different. receipt is a signed proof of the approval for whoever executes. Then call report_result.
- denied: do not do it. Read comment (the approver's reason) and adapt; do not retry the same thing unchanged.
- pending: no decision within this call. Call get_request with the id, again until final. Do not act meanwhile.
- expired or cancelled: do not do it.

Options:
- standing {uses, duration_s}: for a routine action you will repeat. Once approved, later requests with exactly the same kind, tool and input (and content) are approved at once while uses/time remain. One byte different is a new request.
- display (presentation only): use {as: "chat", title_field, subtitle_field, split?} for messages you send on the user's behalf (chat apps, SMS…) and {as: "email", from_field, to_field, cc_field, bcc_field, attachments_field, subject_field?, body_field?} for e-mails (with content.fields subject and text). The *_field values name keys of action.input (e.g. input {"to": "+1 555 0100", "to_name": "Maria"} with title_field "to_name", subtitle_field "to"): hints carry no free text, and input keys they do not draw are shown as plain rows.
- Text rules: no control or invisible characters anywhere (only tab and line feed; bidi overrides, zero-width characters and the like are refused). Request bodies are limited in size (256 KiB by default).
- notify "later": non-urgent requests (batched notification instead of an immediate push).
- context: short markdown with why and impact. group, refs, origin: correlation shown to the approver.`

const ASK_QUESTION = `Ask the human approver one or more questions you cannot or should not decide yourself (which option, which target, go/no-go with alternatives). Each question has 2 to 10 options; multi_select allows several answers and allow_other lets the approver type a free answer.

The result has answers aligned with questions (a string, or a list for multi_select), state "answered". Answers are not a signed approval of an action: to then perform something sensitive, call request_approval with that exact action.
If the result is pending, call get_request with the id until final. denied: the approver refused to answer (read comment).`

const GET_REQUEST = `Read a request you opened and wait for its decision. Holds up to wait seconds (default and max ${MCP_WAIT_MAX_S}) and returns as soon as the request is final; if still pending, call it again with the same id. Final states: approved (with receipt: execute exactly the action in the result), answered, denied (do not do it), expired, cancelled. execution shows what report_result recorded; retry_requested_at is set when the approver asked you to retry a failed execution (cleared by your next report_result). Use wait: 0 to just read.`

const LIST_REQUESTS = `List your own requests, newest first, each as the same result object get_request returns. Use it to pick up where you left off (after a restart or in a new session): state "open" finds requests still waiting for the approver; state "approved" with executed false finds approved actions not yet executed and reported. With retry_requested true it finds failed executions the approver asked you to retry. Filters: state (open, final, or states comma-separated: pending, approved, answered, denied, expired, cancelled), session (origin.session), ref ("system:id" of a ref), executed, retry_requested, limit (default 50, max 200).`

const CANCEL_REQUEST = "Cancel a request that is still pending (no longer needed, or you will ask differently). Final: the approver no longer sees it as open. Fails if it was already decided."

const REPORT_RESULT = "Report how the execution of an approved request went: status ok or failed, optional exit_code and a short summary. The approver sees it in the history. Call once, after executing the approved action or batch (and again after a retry the approver asked for: the new result replaces the old one)."

// ───────────────────────────── rendering ─────────────────────────────

const quote = (s: string) => JSON.stringify(s)

function answerText(a: unknown): string {
  if (Array.isArray(a)) return a.map(String).join(", ")
  return a === null || a === undefined ? "(no answer)" : String(a)
}

/** One line for the model: the state and what to do next. */
export function summarize(body: Record<string, unknown>): string {
  const id = String(body.id)
  const comment = typeof body.comment === "string" && body.comment ? body.comment : ""
  const withComment = comment ? ` Approver's comment: ${quote(comment)}.` : ""
  // With a callback the answer is only { id, state, callback_secret }: the full result goes to the URL.
  if (body.callback_secret) return `${String(body.state)}: ${id}. The full result (with the receipt when approved) is POSTed to the callback URL; keep callback_secret to verify it. Do not act until it arrives.`
  switch (body.state) {
    case "pending":
      return `pending: ${id} is waiting for the approver. Call get_request with id ${quote(id)} to keep waiting. Do not act meanwhile.`
    case "approved": {
      if (body.retry_requested_at) return `approved, RETRY REQUESTED: the execution of ${id} failed and the approver asked you to try again. A retry runs under the original approval and receipt: if running exactly the same action again is still right, do it once and call report_result; otherwise open a new request.${withComment}`
      const standing = body.standing as { use?: number; of?: number | null } | undefined
      const via = standing ? ` by standing approval (use ${standing.use}${standing.of ? ` of ${standing.of}` : ""})` : ""
      const content = body.content as { edited?: boolean; fields?: { name: string; edited?: boolean }[] } | undefined
      if (body.kind === "batch") return `approved${via}: ${id}. Execute exactly the ${(body.actions as unknown[]).length} actions in this result, once each, then call report_result.${withComment}`
      if (content?.fields) {
        const changed = content.fields.filter((f) => f.edited).map((f) => f.name)
        return `approved${via}${changed.length ? " WITH EDITED CONTENT" : ""}: ${id}. Execute exactly action with the texts of content.fields from this result${changed.length ? ` (the approver changed ${changed.join(", ")}: use the new text)` : ""}, once, then call report_result.${withComment}`
      }
      if (content) return `approved${via}${content.edited ? " WITH EDITED CONTENT" : ""}: ${id}. Execute exactly action with content.text from this result${content.edited ? " (the approver changed the text: use the new one)" : ""}, once, then call report_result.${withComment}`
      return `approved${via}: ${id}. Execute exactly action from this result, once, then call report_result.${withComment}`
    }
    case "answered": {
      const qs = (body.questions as { question: string }[] | undefined) ?? []
      const as = (body.answers as unknown[] | null) ?? []
      return `answered: ${qs.map((q, i) => `${q.question} → ${answerText(as[i])}`).join("; ")}.${withComment}`
    }
    case "denied":
      return `denied${comment ? `: ${comment}` : ""}. Do not do it.`
    case "expired":
      return `expired: ${id} had no decision in time. Do not do it; ask again if it is still needed.`
    case "cancelled":
      return `cancelled: ${id}.`
    default:
      return String(body.state)
  }
}

/** A v2 outcome as a tool result: structured content plus the same JSON as text (for clients that only read text). */
export function toolResult(out: V2Outcome): CallToolResult {
  if (out.status >= 400) {
    // no structuredContent: the error body does not match the output schema, and MCP clients reject the whole result
    return { isError: true, content: [{ type: "text", text: `${String(out.body.error)}: ${String(out.body.error_description ?? "")}`.trim() }] }
  }
  return { content: [{ type: "text", text: summarize(out.body) }, { type: "text", text: JSON.stringify(out.body) }], structuredContent: out.body }
}

const clampWait = (w: number | undefined) => Math.min(Math.max(w ?? MCP_WAIT_MAX_S, 0), MCP_WAIT_MAX_S)

// ───────────────────────────── server ─────────────────────────────

/** An MCP server whose tools act as `who` (the authenticated requester and its owner). */
export function createMcpServer(service: V2Service, who: Requester, opts: { version: string; signal?: AbortSignal }): McpServer {
  const server = new McpServer({ name: "aval", version: opts.version }, { instructions: MCP_INSTRUCTIONS })
  const signalOf = (s: AbortSignal) => (opts.signal ? AbortSignal.any([s, opts.signal]) : s)

  const open = async (raw: Record<string, unknown>, signal: AbortSignal) => {
    const origin = { ...((raw.origin as Record<string, string> | undefined) ?? {}) }
    origin.via ??= "mcp"
    return toolResult(await service.open(who, { ...raw, origin, wait: clampWait(raw.wait as number | undefined) }, { signal: signalOf(signal) }))
  }

  server.registerTool(
    "request_approval",
    { title: "Request approval", description: REQUEST_APPROVAL, inputSchema: requestApprovalInput, outputSchema: resultOutput, annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false } },
    (args, extra) => open(args, extra.signal),
  )
  server.registerTool(
    "ask_question",
    { title: "Ask the approver", description: ASK_QUESTION, inputSchema: askQuestionInput, outputSchema: resultOutput, annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false } },
    (args, extra) => open({ kind: "decision", ...args }, extra.signal),
  )
  server.registerTool(
    "get_request",
    {
      title: "Get request",
      description: GET_REQUEST,
      inputSchema: z.strictObject({ ...idInput, wait: z.number().min(0).max(MCP_WAIT_MAX_S).optional().describe(`Seconds to hold for a final state (default and max ${MCP_WAIT_MAX_S}; 0 = just read).`) }),
      outputSchema: resultOutput,
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    },
    async ({ id, wait }, extra) => toolResult(await service.read(who, id, clampWait(wait), { signal: signalOf(extra.signal) })),
  )
  server.registerTool(
    "list_requests",
    {
      title: "List requests",
      description: LIST_REQUESTS,
      inputSchema: z.strictObject({
        state: str(200).optional().describe('"open", "final", or states comma-separated (e.g. "approved,denied").'),
        session: str(200).optional().describe("Only requests whose origin.session is this."),
        ref: str(250).optional().describe('Only requests with this ref, as "system:id".'),
        executed: z.boolean().optional().describe("true: execution reported; false: not reported yet."),
        retry_requested: z.boolean().optional().describe("true: failed executions the approver asked you to retry (no newer report yet)."),
        limit: z.number().int().min(1).max(200).optional().describe("At most this many (default 50)."),
      }),
      outputSchema: z.looseObject({ requests: z.array(resultOutput) }),
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    },
    async (filters) => {
      const out = await service.list(who, filters)
      if (out.status >= 400) return toolResult(out)
      const list = out.body.requests as Record<string, unknown>[]
      const lines = list.map((r) => `${String(r.id)} ${String(r.state)}${r.retry_requested_at ? " (retry requested)" : r.execution ? " (executed)" : ""}: ${String(r.title)}`)
      const head = list.length ? `${list.length} request${list.length === 1 ? "" : "s"}:` : "no requests match."
      return { content: [{ type: "text", text: [head, ...lines].join("\n") }, { type: "text", text: JSON.stringify(out.body) }], structuredContent: out.body }
    },
  )
  server.registerTool(
    "cancel_request",
    { title: "Cancel request", description: CANCEL_REQUEST, inputSchema: z.strictObject(idInput), outputSchema: resultOutput, annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false } },
    async ({ id }) => toolResult(await service.cancel(who, id)),
  )
  server.registerTool(
    "report_result",
    {
      title: "Report execution result",
      description: REPORT_RESULT,
      inputSchema: z.strictObject({
        ...idInput,
        status: z.enum(["ok", "failed"]),
        exit_code: z.number().int().optional(),
        summary: str(500).optional().describe("One or two lines: what happened."),
      }),
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    },
    async ({ id, ...body }) => {
      const out = await service.result(who, id, body)
      if (out.status >= 400) return toolResult(out)
      return { content: [{ type: "text", text: `recorded: ${id} ${body.status}.` }, { type: "text", text: JSON.stringify(out.body) }], structuredContent: out.body }
    },
  )
  return server
}

export interface McpMount {
  service: V2Service
  agentAuth: MiddlewareHandler
  version: string
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function mountMcp(app: Hono<any>, { service, agentAuth, version }: McpMount): void {
  app.use("/mcp", agentAuth)
  app.post("/mcp", async (c) => {
    // One message per HTTP request: JSON-RPC batches (removed from MCP in 2025-06-18) would let one
    // request (one hit of each rate limit) carry many tool calls.
    let parsed: unknown
    try {
      parsed = await c.req.raw.clone().json()
    } catch {
      parsed = undefined // not JSON: the transport answers with a parse error
    }
    if (Array.isArray(parsed)) return c.json({ jsonrpc: "2.0", error: { code: -32600, message: "Invalid Request: batches are not supported, send one message per request" }, id: null }, 400)
    const signal = c.req.raw.signal
    const server = createMcpServer(service, c.get("requester") as Requester, { version, signal })
    // Stateless (no session id): every POST carries everything it needs.
    const transport = new WebStandardStreamableHTTPServerTransport({ sessionIdGenerator: undefined })
    await server.connect(transport)
    signal.addEventListener("abort", () => void server.close(), { once: true })
    return transport.handleRequest(c.req.raw)
  })
  // Stateless server: no standalone SSE stream and no session to delete.
  app.on(["GET", "DELETE"], "/mcp", (c) => {
    c.header("allow", "POST")
    return c.json({ jsonrpc: "2.0", error: { code: -32000, message: "Method not allowed: this MCP server is stateless, use POST" }, id: null }, 405)
  })
}
