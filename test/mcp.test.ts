// SPDX-License-Identifier: AGPL-3.0-only
// MCP endpoint end to end: the SDK client over Streamable HTTP against /mcp (through app.fetch and
// through a real Node HTTP server), each tool, decisions taken through the PWA batch path, auth.
// Same harness as v2.test.ts (PGlite + soft WebAuthn).
import { serve, type ServerType } from "@hono/node-server"
import { Client } from "@modelcontextprotocol/sdk/client/index.js"
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js"
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js"
import { createLocalJWKSet, exportJWK, generateKeyPair, jwtVerify } from "jose"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { batchChallengeB64, buildGranted, grantedHash, requestHash } from "../src/core/aval.js"
import type { DecisionView, Draft } from "../src/core/types.js"
import { createApp } from "../src/server/app.js"
import { migrate } from "../src/server/db.js"
import { IdentityError } from "../src/server/identity.js"
import { MCP_WAIT_MAX_S, summarize } from "../src/server/mcp.js"
import { Policy } from "../src/server/policy.js"
import { receiptSigner } from "../src/server/receipts.js"
import { memoryDb } from "./helpers/pglite.js"
import { SoftAuthenticator } from "./helpers/softauthn.js"

const ORIGIN = "https://aval.test"
const RP = "aval.test"
const INT = "aval.internal.test"
const SECRET = "agent-one-secret"
const SECRET2 = "agent-two-secret"

type App = ReturnType<typeof createApp>
let app: App
let db: Awaited<ReturnType<typeof memoryDb>>
let jwks: ReturnType<typeof createLocalJWKSet>
let deviceToken = ""
let httpServer: ServerType
let httpUrl = ""
const authn = new SoftAuthenticator(RP, ORIGIN)
const clients: Client[] = []

async function call(method: string, path: string, opts: { body?: unknown; host?: string; token?: string } = {}) {
  const res = await app.request(path, {
    method,
    headers: { host: opts.host ?? RP, "content-type": "application/json", ...(opts.token ? { authorization: `Bearer ${opts.token}` } : {}) },
    body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
  })
  const text = await res.text()
  return { status: res.status, body: (text ? JSON.parse(text) : {}) as Record<string, any> }
}
const device = (method: string, path: string, body?: unknown) => call(method, path, { body, token: deviceToken })

/** fetch that hands the request to the Hono app with the given Host (the internal-host rule reads it). */
function viaApp(host: string) {
  return async (url: string | URL, init?: RequestInit) => app.request(String(url), { ...init, headers: { ...Object.fromEntries(new Headers(init?.headers)), host } })
}

async function connect(opts: { token?: string | null; host?: string; url?: string } = {}): Promise<Client> {
  const token = opts.token === undefined ? SECRET : opts.token
  const transport = new StreamableHTTPClientTransport(new URL(opts.url ?? `http://${INT}/mcp`), {
    ...(opts.url ? {} : { fetch: viaApp(opts.host ?? INT) }),
    requestInit: { headers: token ? { authorization: `Bearer ${token}` } : {} },
  })
  const client = new Client({ name: "aval-test", version: "1.0.0" })
  await client.connect(transport)
  clients.push(client)
  return client
}

type Result = CallToolResult & { structuredContent: Record<string, any> }
async function tool(client: Client, name: string, args: Record<string, unknown>): Promise<Result> {
  return (await client.callTool({ name, arguments: args })) as Result
}
const text = (r: CallToolResult) => (r.content as { type: string; text: string }[]).map((c) => c.text).join("\n")

async function view(id: string): Promise<DecisionView> {
  const r = await device("GET", "/api/inbox?since=0")
  const v = (r.body.decisions as DecisionView[]).find((d) => d.id === id)
  expect(v, `${id} in the inbox`).toBeTruthy()
  return v!
}
/** What the PWA does: check the request hash, build the granted, sign the batch challenge with the passkey. */
async function approve(id: string, draft: Draft = { verdict: "approve" }) {
  const v = await view(id)
  expect(await requestHash(v)).toBe(v.request_hash)
  const g = await buildGranted(v, draft)
  const items = [{ id: v.id, request_hash: v.request_hash, decision: g.decision, granted_hash: await grantedHash(g) }]
  const r = await device("POST", "/api/batches", { items: [{ id: v.id, granted: g }], webauthn: authn.get(await batchChallengeB64(items)) })
  expect(r.status, JSON.stringify(r.body)).toBe(200)
  expect(r.body.results[0].status).toBe("applied")
}
async function claims(jws: string) {
  return (await jwtVerify(jws, jwks, { issuer: ORIGIN })).payload as Record<string, any>
}
/** Waits until a request with this title is open and returns its id (for calls that are holding). */
async function openId(title: string): Promise<string> {
  for (let i = 0; i < 80; i++) {
    const r = await db.query<{ id: string }>("SELECT id FROM decisions WHERE binding_message = $1 AND state IN ('pending','delivered')", [title])
    if (r.rows[0]) return r.rows[0].id
    await new Promise((res) => setTimeout(res, 25))
  }
  throw new Error(`no open request titled ${title}`)
}

const restart = { kind: "action", title: "Restart the worker", action: { tool: "service.restart", input: { name: "worker" } } }

beforeAll(async () => {
  db = await memoryDb()
  await migrate(db)
  const { privateKey } = await generateKeyPair("EdDSA", { extractable: true })
  const signer = await receiptSigner({ ...(await exportJWK(privateKey)), kid: "t1" }, ORIGIN)
  jwks = createLocalJWKSet(await signer.jwks())
  const base = {
    db,
    signer,
    policy: new Policy({ default_client: { per_hour: 1000, max_pending: 1000 } }),
    identity: { verify: async (t: string) => { if (t !== "id-token-ok") throw new IdentityError("no"); return { subject: "approver-sub" } } },
    push: { kick: () => {}, notifyFailed: async () => 0, sendToDevice: async () => 0, allowedEndpoint: () => true },
    pollMs: 50,
  }
  const cfg = { publicOrigin: ORIGIN, rpId: RP, internalHosts: [INT], clients: new Map([["agent-one", SECRET], ["agent-two", SECRET2]]), oidc: { issuer: "https://z", clientId: "c" }, defaultOwner: "approver-sub", vapidPublicKey: null, version: "test" }
  app = createApp({ ...base, cfg })
  // a second app on the same database, served over real HTTP (loopback is its internal host)
  const served = createApp({ ...base, cfg: { ...cfg, internalHosts: ["127.0.0.1"] } })
  await new Promise<void>((r) => {
    httpServer = serve({ fetch: served.fetch, port: 0, hostname: "127.0.0.1" }, (info) => {
      httpUrl = `http://127.0.0.1:${info.port}/mcp`
      r()
    })
  })

  const o = await call("POST", "/api/enroll/options", { body: { id_token: "id-token-ok", ticket: (await call("POST", "/api/signin/start", { body: {} })).body.ticket } })
  const v = await call("POST", "/api/enroll/verify", { body: { ticket: o.body.ticket, response: authn.create(o.body.options.challenge), device_name: "iPhone" } })
  expect(v.status, JSON.stringify(v.body)).toBe(200)
  deviceToken = v.body.device_token
})

afterAll(async () => {
  await Promise.all(clients.map((c) => c.close().catch(() => {})))
  await new Promise<void>((r) => httpServer.close(() => r()))
})

describe("mcp: endpoint and auth", () => {
  it("lists the tools with descriptions that teach how to use Aval, and server instructions", async () => {
    const client = await connect()
    const { tools } = await client.listTools()
    expect(tools.map((t) => t.name).sort()).toEqual(["ask_question", "cancel_request", "get_request", "list_requests", "report_result", "request_approval"])
    const ra = tools.find((t) => t.name === "request_approval")!
    expect(ra.description).toMatch(/what is shown is what is signed/i)
    expect(ra.description).toMatch(/standing/)
    expect(ra.description).toMatch(/notify "later"/)
    expect(ra.inputSchema.properties!.kind).toMatchObject({ enum: ["action", "action_with_content", "batch"] })
    expect(Object.keys(ra.inputSchema.properties!)).toEqual(expect.arrayContaining(["standing", "notify", "expires_in", "context", "refs", "group", "callback", "origin", "wait"]))
    expect(tools.find((t) => t.name === "get_request")!.annotations).toMatchObject({ readOnlyHint: true })
    expect(client.getInstructions()).toMatch(/run only the action returned in the result/)
    expect(client.getServerVersion()).toMatchObject({ name: "aval", version: "test" })
  })

  it("same credential and internal-host rule as /v2/*", async () => {
    await expect(connect({ token: null })).rejects.toThrow()
    await expect(connect({ token: "wrong" })).rejects.toThrow()
    await expect(connect({ host: RP })).rejects.toThrow()
    const init = { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "x", version: "1" } } }
    expect((await call("POST", "/mcp", { host: INT, body: init })).status).toBe(401)
    expect((await call("POST", "/mcp", { host: INT, token: "wrong", body: init })).status).toBe(401)
    expect((await call("POST", "/mcp", { host: RP, token: SECRET, body: init })).status).toBe(404)
    expect((await call("GET", "/mcp", { host: INT, token: SECRET })).status).toBe(405) // stateless: no standalone stream
  })

  it("works over a real Node HTTP server", async () => {
    const client = await connect({ url: httpUrl })
    expect((await client.listTools()).tools).toHaveLength(6)
    const r = await tool(client, "request_approval", { ...restart, title: "Over real HTTP", wait: 0 })
    expect(r.structuredContent).toMatchObject({ state: "pending" })
    const id = r.structuredContent.id
    const waiting = tool(client, "get_request", { id, wait: 10 })
    await new Promise((res) => setTimeout(res, 150))
    await approve(id)
    const done = await waiting
    expect(done.structuredContent).toMatchObject({ id, state: "approved", action: restart.action })
    expect((await claims(done.structuredContent.receipt)).decision_id).toBe(id)
  })
})

describe("mcp: tools", () => {
  it("request_approval → pending → approved through the PWA → get_request with the receipt → report_result", async () => {
    const client = await connect()
    const r = await tool(client, "request_approval", { ...restart, wait: 0, context: "The worker is stuck.", notify: "later", refs: [{ system: "ticket", id: "T-1" }] })
    expect(r.isError).toBeFalsy()
    const id = r.structuredContent.id as string
    expect(r.structuredContent).toMatchObject({ id, kind: "action", state: "pending", url: `${ORIGIN}/d/${id}` })
    expect(text(r)).toContain(`Call get_request with id "${id}"`)
    const v = await view(id)
    expect(v.origin).toMatchObject({ client: "agent-one", via: "mcp" })
    expect(v.context_md).toBe("The worker is stuck.")

    await approve(id, { verdict: "approve", comment: "go ahead" })
    const g = await tool(client, "get_request", { id, wait: 0 })
    expect(g.structuredContent).toMatchObject({ id, kind: "action", state: "approved", decided_via: "passkey", action: restart.action, comment: "go ahead" })
    expect(text(g)).toMatch(/^approved: .*Execute exactly action from this result.*go ahead/s)
    expect(JSON.parse((g.content as { text: string }[])[1]!.text)).toEqual(g.structuredContent) // same JSON as text
    expect(await claims(g.structuredContent.receipt)).toMatchObject({ aud: "agent-one", decision_id: id, decision: "approved", sub: "approver-sub" })

    const rep = await tool(client, "report_result", { id, status: "ok", summary: "restarted" })
    expect(rep.isError).toBeFalsy()
    expect((await tool(client, "get_request", { id, wait: 0 })).structuredContent.execution).toMatchObject({ status: "ok", summary: "restarted" })
  })

  it("retry requested by the approver: get_request and list_requests show it until the next report_result", async () => {
    const client = await connect()
    const id = (await tool(client, "request_approval", { ...restart, title: "Restart the queue", wait: 0 })).structuredContent.id as string
    await approve(id)
    expect((await tool(client, "report_result", { id, status: "failed", exit_code: 1, summary: "timeout" })).isError).toBeFalsy()
    expect((await tool(client, "get_request", { id, wait: 0 })).structuredContent.retry_requested_at).toBeNull()
    expect((await tool(client, "list_requests", { retry_requested: true })).structuredContent.requests.map((x: { id: string }) => x.id)).not.toContain(id)

    const asked = await device("POST", `/api/decisions/${id}/retry`, {})
    expect(asked.status, JSON.stringify(asked.body)).toBe(200)
    const g = await tool(client, "get_request", { id, wait: 0 })
    expect(g.structuredContent.retry_requested_at).toBe(asked.body.decision.retry_requested_at)
    expect(g.structuredContent.execution).toMatchObject({ status: "failed", summary: "timeout" })
    expect(text(g)).toMatch(/RETRY REQUESTED.*original approval and receipt.*report_result.*new request/s)
    const l = await tool(client, "list_requests", { retry_requested: true })
    expect(l.structuredContent.requests.map((x: { id: string }) => x.id)).toEqual([id])
    expect(text(l)).toContain(`${id} approved (retry requested)`)

    expect((await tool(client, "report_result", { id, status: "ok", summary: "restarted" })).isError).toBeFalsy()
    expect((await tool(client, "get_request", { id, wait: 0 })).structuredContent).toMatchObject({ retry_requested_at: null, execution: { status: "ok" } })
    expect((await tool(client, "list_requests", { retry_requested: true })).structuredContent.requests).toEqual([])
  })

  it("request_approval holds the call and returns the decision when it comes in time", async () => {
    const client = await connect()
    const calling = tool(client, "request_approval", { ...restart, title: "Held over MCP", wait: 10 })
    const id = await openId("Held over MCP")
    await approve(id)
    const r = await calling
    expect(r.structuredContent).toMatchObject({ id, state: "approved" })
    expect(r.structuredContent.receipt).toBeTruthy()
  })

  it("the hold is capped below the usual client timeout", () => {
    expect(MCP_WAIT_MAX_S).toBeLessThan(60)
  })

  it("with a callback the summary points to the callback, whatever the state", () => {
    expect(summarize({ id: "D-9", state: "pending", callback_secret: "whsec_x" })).toMatch(/^pending: D-9\. The full result .* POSTed to the callback URL/)
    expect(summarize({ id: "D-9", state: "approved", callback_secret: "whsec_x" })).toMatch(/^approved: D-9\. The full result \(with the receipt/)
  })

  it("action_with_content: the edited text comes back and is what the receipt signs", async () => {
    const client = await connect()
    const r = await tool(client, "request_approval", { kind: "action_with_content", title: "Send the reply", action: { tool: "chat.send", input: { to: "maria" } }, content: { text: "See you at 10.", editable: true }, wait: 0 })
    const id = r.structuredContent.id
    await approve(id, { verdict: "approve", edits: { 0: { content: "See you at 10:30." } } })
    const g = await tool(client, "get_request", { id })
    expect(g.structuredContent).toMatchObject({ state: "approved", action: { tool: "chat.send", input: { to: "maria" } }, content: { text: "See you at 10:30.", edited: true } })
    expect(text(g)).toMatch(/WITH EDITED CONTENT/)
    expect((await claims(g.structuredContent.receipt)).authorization_details[0].input.content).toBe("See you at 10:30.")
  })

  it("action_with_content with named fields: schema, edited field in the result and the summary", async () => {
    const client = await connect()
    const ra = (await client.listTools()).tools.find((t) => t.name === "request_approval")!
    expect(Object.keys((ra.inputSchema.properties!.content as { properties: object }).properties)).toEqual(["text", "editable", "fields"])
    expect(ra.description).toMatch(/content\.fields/)
    const fields = [{ name: "subject", label: "Subject", text: "Meeting", editable: true, multiline: false }, { name: "text", label: "Message", text: "See you at 10.", editable: true }]
    const r = await tool(client, "request_approval", { kind: "action_with_content", title: "Send the e-mail", action: { tool: "mail.send", input: { to: "maria" } }, content: { fields }, wait: 0 })
    const id = r.structuredContent.id
    await approve(id, { verdict: "approve", edits: { 0: { "content:text": "See you at 10:30." } } })
    const g = await tool(client, "get_request", { id })
    expect(g.structuredContent).toMatchObject({ state: "approved", action: { input: { to: "maria" } }, content: { fields: [{ name: "subject", text: "Meeting", edited: false }, { name: "text", text: "See you at 10:30.", edited: true }], edited: true } })
    expect(text(g)).toMatch(/WITH EDITED CONTENT.*content\.fields.*changed text/)
    const bad = await tool(client, "request_approval", { kind: "action_with_content", title: "Send the e-mail", action: { tool: "mail.send" }, content: { text: "x", fields }, wait: 0 })
    expect(bad.isError).toBe(true) // a readable error, not a protocol error
    expect(text(bad)).toMatch(/^invalid_request: content: either/)
  })

  it("display: the schema and description teach it; chat and e-mail hints reach the signed detail; bad hints are readable errors", async () => {
    const client = await connect()
    const ra = (await client.listTools()).tools.find((t) => t.name === "request_approval")!
    expect(ra.inputSchema.properties).toHaveProperty("display")
    expect(ra.description).toMatch(/display.*"chat".*on the user's behalf.*"email".*e-mails/s)
    expect(ra.description).toMatch(/title_field.*keys of action.input/s)
    const chat = { as: "chat", title_field: "to_name", subtitle_field: "to", split: "\n⸻\n" }
    const r1 = await tool(client, "request_approval", { kind: "action_with_content", title: "Message to Maria", action: { tool: "chat.send", input: { to: "+1 555 0100", to_name: "Maria Souza" } }, content: { text: "Hi\n⸻\nHow are you?", editable: true }, display: chat, wait: 0 })
    expect(r1.isError).toBeFalsy()
    expect((await view(r1.structuredContent.id)).authorization_details[0]).toMatchObject({ display: chat })
    const email = { as: "email", to_field: "to", attachments_field: "files" }
    const r2 = await tool(client, "request_approval", { kind: "action", title: "Send the draft", action: { tool: "mail.send_draft", input: { id: "d1", to: "maria@example.com", files: [{ name: "a.pdf", size: 10, mime: "application/pdf" }] } }, display: email, wait: 0 })
    expect((await view(r2.structuredContent.id)).authorization_details[0]).toMatchObject({ display: email })
    // free text in a hint is not part of the schema any more
    const free = await tool(client, "request_approval", { kind: "action", title: "Send the draft", action: { tool: "mail.send_draft", input: { to: "x@example.com" } }, display: { as: "email", to: "ana@example.com" }, wait: 0 })
    expect(free.isError).toBe(true)
    const bad = await tool(client, "request_approval", { kind: "action", title: "Send the draft", action: { tool: "mail.send_draft" }, display: { as: "email", subject_field: "subject" }, wait: 0 })
    expect(bad.isError).toBe(true)
    expect(text(bad)).toMatch(/^invalid_request: display.subject_field needs content.fields/)
    const unknown = await tool(client, "request_approval", { kind: "action", title: "Send", action: { tool: "x" }, display: { as: "sms" }, wait: 0 })
    expect(unknown.isError).toBe(true)
  })

  it("batch: all actions come back approved", async () => {
    const client = await connect()
    const actions = [{ tool: "dns.delete", input: { record: "a.example" } }, { tool: "dns.delete", input: { record: "b.example" } }]
    const r = await tool(client, "request_approval", { kind: "batch", title: "Clean up DNS", actions, wait: 0 })
    await approve(r.structuredContent.id)
    const g = await tool(client, "get_request", { id: r.structuredContent.id })
    expect(g.structuredContent).toMatchObject({ kind: "batch", state: "approved", actions })
    expect((await claims(g.structuredContent.receipt)).action_hashes).toHaveLength(2)
    expect(text(g)).toMatch(/the 2 actions/)
  })

  it("ask_question: answers aligned with the questions", async () => {
    const client = await connect()
    const r = await tool(client, "ask_question", {
      title: "Which backup?",
      questions: [{ question: "Keep which backup?", options: ["Daily", { label: "Weekly", description: "sundays" }] }, { question: "Notify whom?", options: ["Ops", "Dev"], multi_select: true, allow_other: true }],
      wait: 0,
    })
    const id = r.structuredContent.id
    expect(r.structuredContent).toMatchObject({ kind: "decision", state: "pending" })
    await approve(id, { verdict: "approve", answers: { 0: ["Weekly", ["Ops", "Security"]] } })
    const g = await tool(client, "get_request", { id })
    expect(g.structuredContent).toMatchObject({ kind: "decision", state: "answered", answers: ["Weekly", ["Ops", "Security"]] })
    expect(g.structuredContent).not.toHaveProperty("receipt")
    expect(text(g)).toContain("Keep which backup? → Weekly; Notify whom? → Ops, Security")
  })

  it("deny: final, no receipt, the comment reaches the agent", async () => {
    const client = await connect()
    const r = await tool(client, "request_approval", { ...restart, wait: 0 })
    const id = r.structuredContent.id
    expect((await device("POST", `/api/decisions/${id}/deny`, { comment: "not during business hours" })).status).toBe(200)
    const g = await tool(client, "get_request", { id })
    expect(g.isError).toBeFalsy()
    expect(g.structuredContent).toMatchObject({ state: "denied", comment: "not during business hours" })
    expect(g.structuredContent).not.toHaveProperty("receipt")
    expect(text(g)).toMatch(/^denied: not during business hours\. Do not do it\./)
  })

  it("standing approval: asked and approved once, the identical request through MCP is approved at once", async () => {
    const client = await connect()
    const job = { kind: "action", title: "Run the nightly report", action: { tool: "report.run", input: { name: "mcp-nightly" } } }
    const r = await tool(client, "request_approval", { ...job, standing: { uses: 2 }, wait: 0 })
    await approve(r.structuredContent.id)
    for (const k of [1, 2]) {
      const again = await tool(client, "request_approval", { ...job, wait: 0 })
      expect(again.structuredContent).toMatchObject({ state: "approved", decided_via: "standing", standing: { use: k, of: 2, decision_id: r.structuredContent.id } })
      expect(text(again)).toContain(`by standing approval (use ${k} of 2)`)
      expect((await claims(again.structuredContent.receipt)).standing.decision_id).toBe(r.structuredContent.id)
    }
    const third = await tool(client, "request_approval", { ...job, wait: 0 })
    expect(third.structuredContent.state).toBe("pending") // used up: back to the approver
    await tool(client, "cancel_request", { id: third.structuredContent.id })
  })

  it("list_requests: own requests with the v2 filters", async () => {
    const client = await connect({ token: SECRET2 })
    const session = { session: "list-session" }
    const a = await tool(client, "request_approval", { ...restart, title: "List A", origin: session, refs: [{ system: "ticket", id: "L-1" }], wait: 0 })
    const b = await tool(client, "request_approval", { ...restart, title: "List B", origin: session, wait: 0 })
    await approve(b.structuredContent.id)
    const all = await tool(client, "list_requests", { session: "list-session" })
    expect(all.structuredContent.requests.map((r: { id: string }) => r.id)).toEqual([b.structuredContent.id, a.structuredContent.id]) // newest first
    expect(text(all)).toContain(`2 requests:\n${b.structuredContent.id} approved: List B\n${a.structuredContent.id} pending: List A`)
    const open = await tool(client, "list_requests", { session: "list-session", state: "open" })
    expect(open.structuredContent.requests.map((r: { id: string }) => r.id)).toEqual([a.structuredContent.id])
    const notRun = await tool(client, "list_requests", { state: "approved", executed: false, session: "list-session" })
    expect(notRun.structuredContent.requests).toHaveLength(1)
    expect(notRun.structuredContent.requests[0].receipt).toBeTruthy()
    expect((await tool(client, "list_requests", { ref: "ticket:L-1" })).structuredContent.requests.map((r: { id: string }) => r.id)).toEqual([a.structuredContent.id])
    const bad = await tool(client, "list_requests", { state: "nope" })
    expect(bad.isError).toBe(true)
    expect(text(bad)).toMatch(/^invalid_request: state:/)
    // another requester's requests are not listed
    const mine = await tool(await connect(), "list_requests", { session: "list-session" })
    expect(mine.structuredContent.requests).toEqual([])
    expect(text(mine)).toBe("no requests match.\n{\"requests\":[]}")
    await tool(client, "cancel_request", { id: a.structuredContent.id })
  })

  it("cancel_request: final; a second cancel is an error", async () => {
    const client = await connect()
    const r = await tool(client, "request_approval", { ...restart, wait: 0 })
    const id = r.structuredContent.id
    const c = await tool(client, "cancel_request", { id })
    expect(c.structuredContent).toMatchObject({ id, state: "cancelled" })
    const again = await tool(client, "cancel_request", { id })
    expect(again.isError).toBe(true)
    expect(text(again)).toMatch(/^not_open: .* is cancelled/)
  })

  it("errors are tool errors with the v2 description; requesters only see their own requests", async () => {
    const client = await connect()
    const noAction = await tool(client, "request_approval", { kind: "action", title: "Missing action", wait: 0 })
    expect(noAction.isError).toBe(true)
    expect(text(noAction)).toMatch(/invalid_request: action is required for kind action/)
    const badKind = await tool(client, "request_approval", { ...restart, kind: "decision" })
    expect(badKind.isError).toBe(true)
    const extra = await tool(client, "request_approval", { ...restart, surprise: 1 })
    expect(extra.isError).toBe(true)
    const r = await tool(client, "request_approval", { ...restart, wait: 0 })
    const other = await connect({ token: SECRET2 })
    const g = await tool(other, "get_request", { id: r.structuredContent.id, wait: 0 })
    expect(g.isError).toBe(true)
    expect(text(g)).toMatch(/^not_found/)
    const rep = await tool(client, "report_result", { id: r.structuredContent.id, status: "ok" })
    expect(rep.isError).toBe(true) // not approved
    await tool(client, "cancel_request", { id: r.structuredContent.id })
  })
})
