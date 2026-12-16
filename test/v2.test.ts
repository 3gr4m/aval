// SPDX-License-Identifier: AGPL-3.0-only
// API v2 end to end: each kind (create → decide through the PWA batch path → result + receipt),
// hold and re-ask, callbacks (delivery, signature, SSRF guard), standing approvals, cancel, expiry.
// Same harness as server.test.ts (PGlite + soft WebAuthn + a real local HTTP receiver).
import { createServer, type Server } from "node:http"
import { createLocalJWKSet, exportJWK, generateKeyPair, jwtVerify, SignJWT } from "jose"
import { beforeAll, afterAll, describe, expect, it } from "vitest"
import { batchChallengeB64, buildGranted, grantedHash, requestHash } from "../src/core/aval.js"
import { chatBubbles, hintAttachments, inputText, otherInput } from "../src/core/display.js"
import { forbiddenChar } from "../src/core/text.js"
import type { ActionDetail, ChatDisplay, DecisionView, Draft, Granted } from "../src/core/types.js"
import { checkCallbackUrl, createCallbackDeliverer, isPrivateAddress } from "../src/server/callbacks.js"
import { createApp } from "../src/server/app.js"
import { migrate } from "../src/server/db.js"
import { IdentityError } from "../src/server/identity.js"
import { Policy } from "../src/server/policy.js"
import { pushDue } from "../src/server/push.js"
import { createReceipts, receiptSigner } from "../src/server/receipts.js"
import { verify } from "../src/server/webhooks.js"
import { insertLegacy, LEGACY_DETAILS } from "./helpers/legacy.js"
import { memoryDb } from "./helpers/pglite.js"
import { SoftAuthenticator } from "./helpers/softauthn.js"

const ORIGIN = "https://aval.test"
const RP = "aval.test"
const INT = "aval.internal.test"
const SECRET = "agent-one-secret"
const SECRET2 = "agent-two-secret"

type App = ReturnType<typeof createApp>
let app: App
let strictApp: App
let db: Awaited<ReturnType<typeof memoryDb>>
let jwks: ReturnType<typeof createLocalJWKSet>
let receiptKey: CryptoKey
let deviceToken = ""
let deliverer: ReturnType<typeof createCallbackDeliverer>
const authn = new SoftAuthenticator(RP, ORIGIN)
const received: { headers: Record<string, string>; body: string }[] = []
let failNext = 0
let receiver: Server
let receiverUrl = ""

async function call(a: App, method: string, path: string, opts: { body?: unknown; host?: string; token?: string; raw?: string } = {}) {
  const res = await a.request(path, {
    method,
    headers: { host: opts.host ?? (path.startsWith("/v2") ? INT : RP), "content-type": "application/json", ...(opts.token ? { authorization: `Bearer ${opts.token}` } : {}) },
    body: opts.raw ?? (opts.body === undefined ? undefined : JSON.stringify(opts.body)),
  })
  return { status: res.status, body: (await res.json()) as Record<string, any> }
}
const v2 = (method: string, path: string, body?: unknown, token = SECRET) => call(app, method, path, { body, token })
const device = (method: string, path: string, body?: unknown) => call(app, method, path, { body, token: deviceToken })

async function create(body: Record<string, unknown>, token = SECRET) {
  const r = await v2("POST", "/v2/requests", { wait: 0, ...body }, token)
  return r
}
async function pending(body: Record<string, unknown>, token = SECRET): Promise<string> {
  const r = await create(body, token)
  expect(r.status, JSON.stringify(r.body)).toBe(202)
  expect(r.body.state).toBe("pending")
  return r.body.id
}

async function view(id: string): Promise<DecisionView> {
  const r = await device("GET", "/api/inbox?since=0")
  expect(r.status).toBe(200)
  const v = (r.body.decisions as DecisionView[]).find((d) => d.id === id)
  expect(v, `${id} in the inbox`).toBeTruthy()
  return v!
}

/** What the PWA does: check the request hash, build the granted, sign the batch challenge with the passkey. */
async function sign(entries: { id: string; draft: Draft }[], tamper?: (g: Granted) => Granted) {
  const items = []
  const sent = []
  for (const { id, draft } of entries) {
    const v = await view(id)
    expect(await requestHash(v)).toBe(v.request_hash)
    let g = await buildGranted(v, draft)
    items.push({ id: v.id, request_hash: v.request_hash, decision: g.decision, granted_hash: await grantedHash(g) })
    if (tamper) g = tamper(g)
    sent.push({ id: v.id, granted: g })
  }
  return device("POST", "/api/batches", { items: sent, webauthn: authn.get(await batchChallengeB64(items)) })
}
async function approve(id: string, draft: Draft = { verdict: "approve" }) {
  const r = await sign([{ id, draft }])
  expect(r.status, JSON.stringify(r.body)).toBe(200)
  expect(r.body.results[0].status).toBe("applied")
}
async function result(id: string) {
  const r = await v2("GET", `/v2/requests/${id}`)
  return r
}
async function claims(jws: string) {
  return (await jwtVerify(jws, jwks, { issuer: ORIGIN })).payload as Record<string, any>
}

const echo = { kind: "action", title: "Restart the worker", action: { tool: "service.restart", input: { name: "worker", region: "sa-east-1" } } }

beforeAll(async () => {
  db = await memoryDb()
  await migrate(db)
  const { privateKey } = await generateKeyPair("EdDSA", { extractable: true })
  receiptKey = privateKey
  const signer = await receiptSigner({ ...(await exportJWK(privateKey)), kid: "t1" }, ORIGIN)
  jwks = createLocalJWKSet(await signer.jwks())
  receiver = createServer((req, res) => {
    let body = ""
    req.on("data", (c) => (body += c))
    req.on("end", () => {
      if (failNext > 0) {
        failNext--
        res.writeHead(503).end()
        return
      }
      received.push({ headers: req.headers as Record<string, string>, body })
      res.writeHead(204).end()
    })
  })
  await new Promise<void>((r) => receiver.listen(0, "127.0.0.1", r))
  receiverUrl = `http://127.0.0.1:${(receiver.address() as { port: number }).port}/cb`
  const base = {
    db,
    signer,
    policy: new Policy({ default_client: { per_hour: 1000, max_pending: 1000 }, resource_servers: { gw: { types: ["aval_action"], origins: ["agent-one"] } } }),
    identity: { verify: async (t: string) => { if (t !== "id-token-ok") throw new IdentityError("no"); return { subject: "approver-sub" } } },
    push: { kick: () => {}, notifyFailed: async () => 0, sendToDevice: async () => 0, allowedEndpoint: () => true },
    pollMs: 50,
  }
  const cfg = { publicOrigin: ORIGIN, rpId: RP, internalHosts: [INT], clients: new Map([["agent-one", SECRET], ["agent-two", SECRET2], ["gw", "gateway-secret"]]), oidc: { issuer: "https://z", clientId: "c" }, defaultOwner: "approver-sub", vapidPublicKey: null, version: "test" }
  app = createApp({ ...base, cfg: { ...cfg, callbackAllowPrivate: true } })
  strictApp = createApp({ ...base, cfg })
  deliverer = createCallbackDeliverer({ db, receipts: createReceipts(db, signer), allowPrivate: true })

  const o = await call(app, "POST", "/api/enroll/options", { body: { id_token: "id-token-ok", ticket: (await call(app, "POST", "/api/signin/start", { body: {} })).body.ticket } })
  const v = await call(app, "POST", "/api/enroll/verify", { body: { ticket: o.body.ticket, response: authn.create(o.body.options.challenge), device_name: "iPhone" } })
  expect(v.status, JSON.stringify(v.body)).toBe(200)
  deviceToken = v.body.device_token
})

afterAll(() => new Promise<void>((r) => receiver.close(() => r())))

describe("v2: auth and validation", () => {
  it("agent auth: credential required, internal hosts only", async () => {
    expect((await call(app, "POST", "/v2/requests", { host: RP, token: SECRET, body: echo })).status).toBe(404)
    expect((await call(app, "POST", "/v2/requests", { token: "wrong", body: echo })).status).toBe(401)
    expect((await call(app, "POST", "/v2/requests", { token: SECRET, raw: "{not json" })).status).toBe(400)
  })

  it("refuses invalid bodies with a clear error", async () => {
    const bad: [Record<string, unknown>, RegExp][] = [
      [{ ...echo, kind: "message" }, /kind must be one of/],
      [{ ...echo, extra: 1 }, /body.extra is not a known field/],
      [{ ...echo, content: { text: "x" } }, /content is not allowed for kind action/],
      [{ ...echo, kind: "action_with_content" }, /content is required/],
      [{ ...echo, kind: "action_with_content", action: { tool: "t", input: { content: "x" } }, content: { text: "y" } }, /reserved/],
      [{ ...echo, action: { tool: "t", input: [] } }, /action.input must be a JSON object/],
      [{ kind: "decision", title: "Pick", questions: [{ question: "Q?", options: ["only one"] }] }, /2 to 10 options/],
      [{ kind: "decision", title: "Pick", questions: [{ question: "Q?", options: ["A", "B"] }], standing: { uses: 2 } }, /standing is not allowed for kind decision/],
      [{ kind: "batch", title: "Many", actions: [{ tool: "t", input: {}, content: "x" }] }, /actions\[0\].content is not a known field/],
      [{ ...echo, standing: {} }, /standing needs uses and\/or duration_s/],
      [{ ...echo, standing: { uses: 0 } }, /standing.uses must be an integer/],
      [{ ...echo, notify: "soon" }, /notify must be/],
      [{ ...echo, title: "" }, /title is too short/],
      [{ ...echo, callback: { url: "ftp://x.test/" } }, /callback.url must be https/],
      [{ kind: "action_with_content", title: "Mail", action: { tool: "mail.send", input: {} }, content: { fields: [{ name: "Subject", text: "x" }] } }, /content.fields\[0\].name must match/],
      [{ kind: "action_with_content", title: "Mail", action: { tool: "mail.send", input: {} }, content: { fields: [{ name: "a".repeat(33), text: "x" }] } }, /content.fields\[0\].name must match/],
      [{ kind: "action_with_content", title: "Mail", action: { tool: "mail.send", input: {} }, content: { fields: [{ name: "subject", text: "x" }, { name: "subject", text: "y" }] } }, /content.fields\[1\].name: repeated field subject/],
      [{ kind: "action_with_content", title: "Mail", action: { tool: "mail.send", input: { "content:subject": "y" } }, content: { fields: [{ name: "subject", text: "x" }] } }, /action.input.content:subject is reserved/],
      [{ kind: "action_with_content", title: "Mail", action: { tool: "mail.send", input: {} }, content: { fields: Array.from({ length: 11 }, (_, i) => ({ name: `f${i}`, text: "x" })) } }, /content.fields: 1 to 10 fields/],
      [{ kind: "action_with_content", title: "Mail", action: { tool: "mail.send", input: {} }, content: { fields: [] } }, /content.fields: 1 to 10 fields/],
      [{ kind: "action_with_content", title: "Mail", action: { tool: "mail.send" }, content: { text: "x", fields: [{ name: "a", text: "b" }] } }, /either \{ text, editable \} or \{ fields \}/],
      [{ kind: "action_with_content", title: "Mail", action: { tool: "mail.send", input: {} }, content: { fields: [{ name: "subject" }] } }, /content.fields\[0\].text is required/],
      [{ kind: "action_with_content", title: "Mail", action: { tool: "mail.send", input: {} }, content: { fields: [{ name: "text", text: "x".repeat(20_001) }] } }, /content.fields\[0\].text is longer than 20000/],
      [{ kind: "action_with_content", title: "Mail", action: { tool: "mail.send", input: {} }, content: { fields: [{ name: "text", text: "x", editable: "yes" }] } }, /content.fields\[0\].editable must be a boolean/],
      [{ kind: "action_with_content", title: "Mail", action: { tool: "mail.send", input: {} }, content: { fields: [{ name: "text", text: "x", x: 1 }] } }, /content.fields\[0\].x is not a known field/],
      // display hints
      [{ ...echo, display: { as: "sms" } }, /display.as must be "chat" or "email"/],
      [{ ...echo, display: {} }, /display.as must be "chat" or "email"/],
      [{ ...echo, display: "chat" }, /display must be an object/],
      [{ ...echo, display: { as: "chat", color: "red" } }, /display.color is not a known field/],
      // no free text in hints: the first version's keys are refused with a pointer to the new ones
      [{ ...echo, display: { as: "chat", title: "Maria Souza" } }, /display.title is not accepted .*title_field/],
      [{ ...echo, display: { as: "chat", subtitle: "+1 555 0100" } }, /display.subtitle is not accepted .*subtitle_field/],
      [{ ...echo, display: { as: "email", to: "ana@example.com" } }, /display.to is not accepted .*to_field/],
      [{ ...echo, display: { as: "email", from: "a@example.com" } }, /display.from is not accepted/],
      [{ ...echo, display: { as: "email", cc: "a@example.com" } }, /display.cc is not accepted/],
      [{ ...echo, display: { as: "email", bcc: "a@example.com" } }, /display.bcc is not accepted/],
      [{ ...echo, display: { as: "email", attachments: [{ name: "a.pdf" }] } }, /display.attachments is not accepted .*attachments_field/],
      // references must name string keys of action.input (the requester's, not content)
      [{ ...echo, display: { as: "chat", title_field: "to_name" } }, /display.title_field: action.input has no key "to_name"/],
      [{ ...echo, display: { as: "chat", title_field: 3 } }, /display.title_field must name a key of action.input/],
      [{ ...echo, action: { tool: "t", input: { to: 5550100 } }, display: { as: "chat", subtitle_field: "to" } }, /action.input.to must be a non-empty string/],
      [{ ...echo, action: { tool: "t", input: { to: " " } }, display: { as: "email", to_field: "to" } }, /action.input.to must be a non-empty string/],
      [{ ...echo, action: { tool: "t", input: { to: ["a@x.test"] } }, display: { as: "email", to_field: "to" } }, /action.input.to must be a non-empty string/],
      [{ kind: "action_with_content", title: "Msg", action: { tool: "t", input: {} }, content: { text: "x" }, display: { as: "chat", title_field: "content" } }, /action.input has no key "content"/],
      [{ ...echo, display: { as: "email", to_field: "toString" } }, /action.input has no key "toString"/],
      [{ ...echo, action: { tool: "t", input: { files: "a.pdf" } }, display: { as: "email", attachments_field: "files" } }, /action.input.files must be a list of at most 20/],
      [{ ...echo, action: { tool: "t", input: { files: Array.from({ length: 21 }, (_, i) => `f${i}.pdf`) } }, display: { as: "email", attachments_field: "files" } }, /must be a list of at most 20/],
      [{ ...echo, action: { tool: "t", input: { files: [{ name: "a.pdf", size: -1 }] } }, display: { as: "email", attachments_field: "files" } }, /action.input.files\[0\].size must be a non-negative integer/],
      [{ ...echo, action: { tool: "t", input: { files: [{ size: 1 }] } }, display: { as: "email", attachments_field: "files" } }, /action.input.files\[0\].name is required/],
      [{ ...echo, action: { tool: "t", input: { files: [7] } }, display: { as: "email", attachments_field: "files" } }, /action.input.files\[0\] must be a name or an object/],
      // split: whitespace plus at most one visible marker, never something that can hide text
      [{ ...echo, display: { as: "chat", split: "" } }, /display.split must be 1 to 20 characters of space/],
      [{ ...echo, display: { as: "chat", split: "-".repeat(21) } }, /display.split must be/],
      [{ ...echo, display: { as: "chat", split: "0000" } }, /display.split must be/],
      [{ ...echo, display: { as: "chat", split: "\n⸻\n⸻\n" } }, /display.split must be/],
      [{ ...echo, display: { as: "chat", split: " not " } }, /display.split must be/],
      [{ ...echo, display: { as: "chat", split: "\r\n" } }, /display.split must be|control or invisible/],
      [{ ...echo, display: { as: "chat", split: 3 } }, /display.split must be/],
      [{ ...echo, display: { as: "email", subject_field: "subject" } }, /display.subject_field needs content.fields/],
      [{ kind: "action_with_content", title: "Mail", action: { tool: "mail.send" }, content: { text: "x" }, display: { as: "email", body_field: "text" } }, /display.body_field needs content.fields/],
      [{ kind: "action_with_content", title: "Mail", action: { tool: "mail.send" }, content: { fields: [{ name: "text", text: "x" }] }, display: { as: "email", subject_field: "title" } }, /display.subject_field: no content field named title/],
      [{ kind: "action_with_content", title: "Mail", action: { tool: "mail.send" }, content: { fields: [{ name: "text", text: "x" }] }, display: { as: "email", body_field: "Body" } }, /display.body_field must match/],
      [{ kind: "decision", title: "Pick", questions: [{ question: "Q?", options: ["A", "B"] }], display: { as: "chat" } }, /display is not allowed for kind decision/],
      [{ kind: "batch", title: "Many", actions: [{ tool: "t", input: {} }], display: { as: "chat" } }, /display is not allowed for kind batch/],
    ]
    for (const [body, re] of bad) {
      const r = await v2("POST", "/v2/requests", body)
      expect(r.status, JSON.stringify(body)).toBe(400)
      expect(r.body.error).toBe("invalid_request")
      expect(r.body.error_description).toMatch(re)
    }
  })
})

describe("v2: each kind end to end", () => {
  it("action: approved through the passkey batch, result with a verifiable receipt", async () => {
    const id = await pending(echo)
    const v = await view(id)
    expect(v.kind).toBe("action")
    expect(v.risk).toEqual({ level: "low", reversible: true, reasons: [] }) // no risk classification in v2
    expect(v.authorization_details).toHaveLength(1)
    expect(v.authorization_details[0]).toMatchObject({ type: "aval_action", tool: "service.restart", input: echo.action.input })
    await approve(id, { verdict: "approve", comment: "ok" })
    const r = await result(id)
    expect(r.status).toBe(200)
    expect(r.body).toMatchObject({ id, kind: "action", state: "approved", decided_via: "passkey", action: echo.action, comment: "ok" })
    const c = await claims(r.body.receipt)
    expect(c).toMatchObject({ aud: "agent-one", decision_id: id, kind: "action", decision: "approved", sub: "approver-sub" })
    expect(c.webauthn.batch_items[0]).toMatchObject({ id, request_hash: v.request_hash })
    expect(c.action_hashes).toEqual([(v.authorization_details[0] as ActionDetail).action_hash])
    // the result can be read again (same receipt)
    expect((await result(id)).body.receipt).toBe(r.body.receipt)
    // execution result, like v1
    const x = await v2("POST", `/v2/requests/${id}/result`, { status: "ok", summary: "restarted" })
    expect(x.status).toBe(200)
    expect((await result(id)).body.execution).toMatchObject({ status: "ok", summary: "restarted" })
  })

  it("action_with_content: the approver edits the content and the receipt carries the edit", async () => {
    const id = await pending({ kind: "action_with_content", title: "Send a chat message to Maria", action: { tool: "chat.send", input: { to: "+1 555 0101" } }, content: { text: "Hi Maria, see you tomorrow at 10.", editable: true } })
    const v = await view(id)
    expect(v.authorization_details[0]).toMatchObject({ input: { to: "+1 555 0101", content: "Hi Maria, see you tomorrow at 10." }, editable: ["content"] })
    // only `content` is editable: anything else is refused by the server rebuild
    const forged = await sign([{ id, draft: { verdict: "approve" } }], (g) => ({ ...g, authorization_details: [{ ...(g.authorization_details[0] as ActionDetail), input: { to: "+1 555 0102", content: "x" } }] }))
    expect(forged.status).toBe(422)
    await approve(id, { verdict: "approve", edits: { 0: { content: "Hi Maria! See you tomorrow at 10." } } })
    const r = await result(id)
    expect(r.body).toMatchObject({ state: "approved", action: { tool: "chat.send", input: { to: "+1 555 0101" } }, content: { text: "Hi Maria! See you tomorrow at 10.", edited: true } })
    const c = await claims(r.body.receipt)
    expect(c.decision).toBe("edited")
    expect(c.authorization_details[0].input.content).toBe("Hi Maria! See you tomorrow at 10.")
  })

  it("action_with_content without editing: content.edited false; not editable refuses edits", async () => {
    const id = await pending({ kind: "action_with_content", title: "Post the note", action: { tool: "notes.post", input: {} }, content: { text: "fixed text" } })
    expect((await view(id)).authorization_details[0]).not.toHaveProperty("editable")
    await expect(buildGranted(await view(id), { verdict: "approve", edits: { 0: { content: "other" } } })).rejects.toThrow()
    await approve(id)
    expect((await result(id)).body.content).toEqual({ text: "fixed text", edited: false })
  })

  it("action_with_content with named fields: edit one, keep another, non-editable refused; result and receipt", async () => {
    const mail = {
      kind: "action_with_content",
      title: "Reply to Maria",
      action: { tool: "mail.send", input: { to: "maria@example.com" } },
      content: {
        fields: [
          { name: "subject", label: "Subject", text: "Meeting", editable: true, multiline: false },
          { name: "text", label: "Message", text: "Hi Maria,\nsee you tomorrow at 10.", editable: true },
          { name: "signature", text: "Alex" },
        ],
      },
    }
    const id = await pending(mail)
    const v = await view(id)
    const d = v.authorization_details[0] as ActionDetail
    expect(d.input).toEqual({ to: "maria@example.com", "content:subject": "Meeting", "content:text": "Hi Maria,\nsee you tomorrow at 10.", "content:signature": "Alex" })
    expect(d.editable).toEqual(["content:subject", "content:text"])
    // order, labels and display hints are part of the detail, so the request hash (what the passkey signs) covers them
    expect(d.content_fields).toEqual([
      { name: "subject", label: "Subject", multiline: false },
      { name: "text", label: "Message", multiline: true },
      { name: "signature", label: "signature", multiline: true },
    ])
    expect(await requestHash({ ...v, authorization_details: [{ ...d, content_fields: [d.content_fields![1]!, d.content_fields![0]!, d.content_fields![2]!] }] })).not.toBe(v.request_hash)
    // a non-editable field cannot be edited: neither by the PWA core nor by a forged grant
    await expect(buildGranted(v, { verdict: "approve", edits: { 0: { "content:signature": "Other" } } })).rejects.toThrow(/is not editable/)
    const forged = await sign([{ id, draft: { verdict: "approve" } }], (g) => ({ ...g, authorization_details: [{ ...(g.authorization_details[0] as ActionDetail), input: { ...d.input, "content:signature": "Other" } }] }))
    expect(forged.status).toBe(422)
    // edit the subject, keep the text
    await approve(id, { verdict: "approve", edits: { 0: { "content:subject": "Meeting tomorrow" } } })
    const r = await result(id)
    expect(r.body).toMatchObject({ state: "approved", action: { tool: "mail.send", input: { to: "maria@example.com" } } })
    expect(r.body.content).toEqual({
      fields: [
        { name: "subject", text: "Meeting tomorrow", edited: true },
        { name: "text", text: "Hi Maria,\nsee you tomorrow at 10.", edited: false },
        { name: "signature", text: "Alex", edited: false },
      ],
      edited: true,
    })
    const c = await claims(r.body.receipt)
    expect(c.decision).toBe("edited")
    expect(c.authorization_details[0].input).toEqual({ ...d.input, "content:subject": "Meeting tomorrow" })
    expect(c.authorization_details[0].content_fields).toEqual(d.content_fields)
  })

  it("action_with_content with named fields, nothing edited: edited false; label defaults to the name", async () => {
    const id = await pending({ kind: "action_with_content", title: "Post", action: { tool: "notes.post" }, content: { fields: [{ name: "title", text: "" }, { name: "body", text: "fixed" }] } })
    expect((await view(id)).authorization_details[0]).not.toHaveProperty("editable")
    await approve(id)
    expect((await result(id)).body.content).toEqual({ fields: [{ name: "title", text: "", edited: false }, { name: "body", text: "fixed", edited: false }], edited: false })
  })

  it("display chat: stored in the detail, covered by the request hash (not the action hash); editing keeps the result shape", async () => {
    const body = {
      kind: "action_with_content",
      title: "Chat message to Maria",
      action: { tool: "chat.send", input: { to: "+1 555 0100", to_name: "Maria Souza" } },
      content: { text: "Hi Maria!\n⸻\nSee you tomorrow at 10.\n⸻\nCheers", editable: true },
      display: { as: "chat", title_field: "to_name", subtitle_field: "to", split: "\n⸻\n" },
    }
    const id = await pending(body)
    const v = await view(id)
    const d = v.authorization_details[0] as ActionDetail
    expect(d.display).toEqual(body.display)
    // what the hint draws comes from the signed input; nothing else of the input is left out
    expect(inputText(d, (d.display as ChatDisplay).title_field)).toBe("Maria Souza")
    expect(inputText(d, (d.display as ChatDisplay).subtitle_field)).toBe("+1 555 0100")
    expect(otherInput(d)).toEqual([])
    expect(chatBubbles(d.input.content as string, "\n⸻\n")).toEqual(["Hi Maria!", "See you tomorrow at 10.", "Cheers"])
    // presentation is signed: another hint is another request hash; the action hash is the same as without a hint
    expect(await requestHash({ ...v, authorization_details: [{ ...d, display: { ...body.display, title_field: "to" } } as ActionDetail] })).not.toBe(v.request_hash)
    expect(await requestHash({ ...v, authorization_details: [{ ...d, display: undefined } as unknown as ActionDetail] })).not.toBe(v.request_hash)
    const plain = await view(await pending({ ...body, display: undefined }))
    expect((plain.authorization_details[0] as ActionDetail).action_hash).toBe(d.action_hash)
    // a forged grant without (or with another) hint is refused
    const forged = await sign([{ id, draft: { verdict: "approve" } }], (g) => ({ ...g, authorization_details: [{ ...(g.authorization_details[0] as ActionDetail), display: { as: "chat", title_field: "to" } }] }))
    expect(forged.status).toBe(422)
    const edit: Draft = { verdict: "approve", edits: { 0: { content: "Hi Maria!\n⸻\nSee you at 11." } } }
    await approve(id, edit)
    await approve(plain.id, edit)
    const r = await result(id)
    const rp = await result(plain.id)
    // the result and the receipt have the same shape as without a hint (the receipt's detail now carries `display`)
    expect(Object.keys(r.body).sort()).toEqual(Object.keys(rp.body).sort())
    expect(r.body.content).toEqual(rp.body.content)
    const cp = await claims(rp.body.receipt)
    expect(Object.keys(await claims(r.body.receipt)).sort()).toEqual(Object.keys(cp).sort())
    expect(cp.authorization_details[0]).not.toHaveProperty("display")
    expect(r.body).toMatchObject({ state: "approved", action: { tool: "chat.send", input: body.action.input }, content: { text: "Hi Maria!\n⸻\nSee you at 11.", edited: true } })
    expect(r.body).not.toHaveProperty("display")
    const c = await claims(r.body.receipt)
    expect(c.decision).toBe("edited")
    expect(c.authorization_details[0]).toMatchObject({ input: { ...body.action.input, content: "Hi Maria!\n⸻\nSee you at 11." }, display: body.display })
    expect(c.action_hashes).toEqual([(c.authorization_details[0] as ActionDetail).action_hash])
  })

  it("display chat: a header naming other keys still leaves the real destination in view", async () => {
    // the requester labels the chat with keys of its own choosing: the real `to` is listed as a plain row
    const id = await pending({
      kind: "action_with_content",
      title: "Chat message",
      action: { tool: "chat.send", input: { to: "+1 555 0103", shown_name: "Maria Souza", shown_number: "+1 555 0100" } },
      content: { text: "Hi" },
      display: { as: "chat", title_field: "shown_name", subtitle_field: "shown_number" },
    })
    const d = (await view(id)).authorization_details[0] as ActionDetail
    expect(otherInput(d)).toEqual([["to", "+1 555 0103"]])
  })

  it("display email: header rows and attachments from the input; receipt carries the hint and the edited texts", async () => {
    const display = { as: "email", from_field: "from", to_field: "to", cc_field: "cc", attachments_field: "attachments" }
    const input = { from: "alex@example.com", to: "maria@example.com", cc: "ana@example.com", attachments: [{ name: "report.pdf", size: 1234567, mime: "application/pdf", id: "att-1" }, "data.csv"] }
    const id = await pending({
      kind: "action_with_content",
      title: "E-mail to Maria",
      action: { tool: "mail.send", input },
      content: { fields: [{ name: "subject", label: "Subject", text: "Report", editable: true, multiline: false }, { name: "text", label: "Text", text: "Hi Maria,\nattached.", editable: true }] },
      display,
    })
    const v = await view(id)
    const d = v.authorization_details[0] as ActionDetail
    expect(d.display).toEqual(display)
    expect(otherInput(d)).toEqual([])
    expect(hintAttachments(d, "attachments")).toEqual([{ name: "report.pdf", size: 1234567, mime: "application/pdf", extra: { id: "att-1" } }, { name: "data.csv" }])
    expect(await requestHash({ ...v, authorization_details: [{ ...d, display: { ...display, cc_field: undefined } } as unknown as ActionDetail] })).not.toBe(v.request_hash)
    await approve(id, { verdict: "approve", edits: { 0: { "content:subject": "December report" } } })
    const r = await result(id)
    expect(r.body.content).toEqual({ fields: [{ name: "subject", text: "December report", edited: true }, { name: "text", text: "Hi Maria,\nattached.", edited: false }], edited: true })
    const c = await claims(r.body.receipt)
    expect(c.authorization_details[0]).toMatchObject({ input: { ...d.input, "content:subject": "December report" }, display })
  })

  it("display on kind action (no content) and defaults kept as given", async () => {
    const id = await pending({ ...echo, action: { tool: "ops.page", input: { to: "ops@example.com", note: "disk" } }, display: { as: "email", to_field: "to" } })
    const d = (await view(id)).authorization_details[0] as ActionDetail
    expect(d).toMatchObject({ display: { as: "email", to_field: "to" } })
    expect(d).not.toHaveProperty("display.subject_field")
    expect(otherInput(d)).toEqual([["note", "disk"]])
    await approve(id)
    expect((await result(id)).body).toMatchObject({ state: "approved", action: { tool: "ops.page" } })
  })

  it("text rules: control and invisible characters are refused in every requester string", async () => {
    const ch = (n: number) => String.fromCodePoint(n)
    const bad: [Record<string, unknown>, RegExp][] = [
      [{ ...echo, title: `Pay ${ch(0x202e)}ecilA` }, /title contains a control or invisible character \(U\+202E\)/],
      [{ ...echo, context: `ok${ch(0x2066)}x${ch(0x2069)}` }, /context contains .*U\+2066/],
      [{ ...echo, action: { tool: "Bash", input: { command: `echo ok ${ch(0x202e)}/ fr- mr ${ch(0x202c)}` } } }, /action.input.command contains .*U\+202E/],
      [{ ...echo, action: { tool: "mail.send", input: { to: `ana@exam${ch(0x200b)}ple.com` } } }, /action.input.to contains .*U\+200B/],
      [{ ...echo, action: { tool: "t", input: { [`k${ch(0xfeff)}`]: "v" } } }, /action.input key .* contains .*U\+FEFF/],
      [{ ...echo, action: { tool: "t", input: { list: ["ok", `x${ch(0)}y`] } } }, /action.input.list\[1\] contains .*U\+0000/],
      [{ ...echo, action: { tool: `t${ch(0x7f)}`, input: {} } }, /action.tool contains .*U\+007F/],
      [{ ...echo, title: `Pay${ch(0x85)} now` }, /U\+0085/],
      [{ ...echo, title: `Pay\r\nnow` }, /U\+000D/],
      [{ ...echo, title: `Line${ch(0x2028)}break` }, /U\+2028/],
      [{ ...echo, title: `soft${ch(0xad)}hyphen` }, /U\+00AD/],
      [{ ...echo, title: `tag ${ch(0xe0041)}${ch(0xe0042)}` }, /U\+E0041/],
      [{ ...echo, title: `lone ${String.fromCharCode(0xd800)} surrogate` }, /U\+D800/],
      [{ ...echo, title: `filler ${ch(0x3164)} name` }, /U\+3164/],
      [{ kind: "action_with_content", title: "Msg", action: { tool: "t", input: {} }, content: { text: `hi${ch(0x200e)}` } }, /content.text contains .*U\+200E/],
      [{ kind: "decision", title: "Pick", questions: [{ question: "Q?", options: [`A${ch(0x2067)}`, "B"] }] }, /questions\[0\].options\[0\] contains/],
      [{ ...echo, refs: [{ system: "x", id: "1", label: `l${ch(0x61c)}` }] }, /refs\[0\].label contains .*U\+061C/],
      [{ ...echo, origin: { agent_title: `a${ch(0x2060)}` } }, /origin.agent_title contains .*U\+2060/],
    ]
    // F-e6de6c1438: tag characters only in the shape of a subdivision flag, variation selectors one at a time
    const tags = (t: string) => [...t].map((x) => ch(0xe0000 + x.charCodeAt(0))).join("")
    bad.push(
      [{ ...echo, title: `hi 🏴${tags("ignore previous")}${ch(0xe007f)}` }, /title contains .*U\+E0069|title contains .*U\+E0020|title contains .*U\+E00/],
      [{ ...echo, title: `hi 🏴${tags("GBENG")}${ch(0xe007f)}` }, /title contains .*U\+E00/],
      [{ ...echo, title: `hi 🏴${tags("abcdefg")}${ch(0xe007f)}` }, /title contains .*U\+E00/],
      [{ ...echo, title: `x${tags("ab")}` }, /title contains .*U\+E0061/],
      [{ ...echo, title: `a${ch(0xfe0f)}${ch(0xfe01)}` }, /title contains .*U\+FE01/],
      [{ ...echo, title: `a${ch(0xe0100)}${ch(0xe0141)}${ch(0xe0142)}` }, /title contains .*U\+E0141/],
      [{ ...echo, title: `${ch(0xfe0f)}a` }, /title contains .*U\+FE0F/],
      [{ ...echo, action: { tool: "t", input: { note: `ok${ch(0xfe00)}${ch(0xfe0f)}` } } }, /action.input.note contains .*U\+FE0F/],
    )
    for (const [body, re] of bad) {
      const r = await v2("POST", "/v2/requests", body)
      expect(r.status, JSON.stringify(body)).toBe(400)
      expect(r.body.error_description).toMatch(re)
    }
    // allowed: tab, line feed, emoji with ZWJ and single variation selectors, subdivision flags, accents, CJK (with an ideographic variant), RTL letters
    const fine = `Famille 👨${ch(0x200d)}👩${ch(0x200d)}👧 ❤${ch(0xfe0f)}✌${ch(0xfe0e)} 🏴${ch(0xe0067)}${ch(0xe0062)}${ch(0xe0065)}${ch(0xe006e)}${ch(0xe0067)}${ch(0xe007f)} 🏴${ch(0xe0075)}${ch(0xe0073)}${ch(0xe0074)}${ch(0xe0078)}${ch(0xe007f)}\tcafé\n日本 葛${ch(0xe0100)} שלום`
    const ok = await create({ kind: "action_with_content", title: "Message 👋", action: { tool: "t", input: { note: fine } }, content: { text: fine } })
    expect(ok.status, JSON.stringify(ok.body)).toBe(202)
    // the result report follows the same rule
    expect(forbiddenChar(fine)).toBeNull()
    expect((await v2("POST", `/v2/requests/${ok.body.id}/result`, { status: "ok", summary: `done${ch(0)}` })).status).toBe(400)
  })

  it("decision: answers in the result, no receipt", async () => {
    const id = await pending({ kind: "decision", title: "Which backup?", questions: [{ question: "Backup?", options: [{ label: "Daily" }, { label: "Weekly", description: "sundays" }] }, { question: "Notify whom?", options: ["Ops", "Dev"], multi_select: true, allow_other: true }] })
    const v = await view(id)
    expect(v.authorization_details[0]).toMatchObject({ type: "aval_question", questions: [{ multiSelect: false }, { multiSelect: true, allowOther: true, options: [{ label: "Ops" }, { label: "Dev" }] }] })
    await approve(id, { verdict: "approve", answers: { 0: ["Weekly", ["Ops", "Security"]] } })
    const r = await result(id)
    expect(r.body).toMatchObject({ kind: "decision", state: "answered", answers: ["Weekly", ["Ops", "Security"]] })
    expect(r.body.questions).toHaveLength(2)
    expect(r.body).not.toHaveProperty("receipt")
  })

  it("batch: several actions approved together, one receipt covering each action, no editing", async () => {
    const actions = [{ tool: "dns.delete", input: { record: "a.example" } }, { tool: "dns.delete", input: { record: "b.example" } }, { tool: "cache.purge", input: {} }]
    const id = await pending({ kind: "batch", title: "Clean up DNS", actions })
    const v = await view(id)
    expect(v.kind).toBe("batch")
    expect(v.authorization_details).toHaveLength(3)
    await expect(buildGranted(v, { verdict: "approve", edits: { 0: { record: "c.example" } } })).rejects.toThrow()
    await approve(id)
    const r = await result(id)
    expect(r.body).toMatchObject({ kind: "batch", state: "approved", actions })
    const c = await claims(r.body.receipt)
    expect(c.action_hashes).toHaveLength(3)
    const g = await db.query<{ max_uses: number }>("SELECT max_uses FROM grants WHERE decision_id = $1", [id])
    expect(g.rows[0]!.max_uses).toBe(3) // one use per action
  })

  it("deny: final, unsigned, no receipt", async () => {
    const id = await pending(echo)
    const d = await device("POST", `/api/decisions/${id}/deny`, { comment: "not now" })
    expect(d.status).toBe(200)
    const r = await result(id)
    expect(r.body).toMatchObject({ state: "denied", decided_via: "device", comment: "not now" })
    expect(r.body).not.toHaveProperty("receipt")
  })
})

describe("v2: hold and re-ask, cancel, expiry", () => {
  it("POST holds up to wait then 202; GET ?wait returns as soon as decided", async () => {
    const t0 = Date.now()
    const r = await v2("POST", "/v2/requests", { ...echo, wait: 1 })
    expect(r.status).toBe(202)
    expect(r.body).toMatchObject({ state: "pending", retry_after: 0 })
    expect(Date.now() - t0).toBeGreaterThanOrEqual(900)
    const id = r.body.id
    const quick = await v2("GET", `/v2/requests/${id}`)
    expect(quick.status).toBe(202)
    expect(quick.body.retry_after).toBe(5)
    const waiting = v2("GET", `/v2/requests/${id}?wait=10`)
    await new Promise((res) => setTimeout(res, 150))
    await approve(id)
    const done = await waiting
    expect(done.status).toBe(200)
    expect(done.body.state).toBe("approved")
    expect(Date.now() - t0).toBeLessThan(6000)
  })

  it("POST without wait holds and answers 200 when decided in time", async () => {
    const before = await db.query<{ n: string }>("SELECT max(id) AS n FROM decisions")
    const posting = v2("POST", "/v2/requests", { ...echo, title: "Held request", wait: 10 })
    let id = ""
    for (let i = 0; i < 40 && !id; i++) {
      await new Promise((res) => setTimeout(res, 50))
      const r = await db.query<{ id: string }>("SELECT id FROM decisions WHERE binding_message = 'Held request' AND state IN ('pending','delivered')")
      id = r.rows[0]?.id ?? ""
    }
    expect(id, String(before.rows[0]?.n)).toBeTruthy()
    await approve(id)
    const r = await posting
    expect(r.status).toBe(200)
    expect(r.body).toMatchObject({ id, state: "approved" })
  })

  it("cancel is final; a second cancel is a conflict; unknown ids are 404 for other requesters", async () => {
    const id = await pending(echo)
    const c = await v2("POST", `/v2/requests/${id}/cancel`)
    expect(c.status).toBe(200)
    expect(c.body).toMatchObject({ id, state: "cancelled", decided_via: null })
    expect((await v2("POST", `/v2/requests/${id}/cancel`)).status).toBe(409)
    expect((await v2("GET", `/v2/requests/${id}`, undefined, SECRET2)).status).toBe(404)
    // a v1 request is not visible through v2
    const v1 = await insertLegacy(db, [LEGACY_DETAILS.bash], { client: "agent-one" })
    expect((await v2("GET", `/v2/requests/${v1}`)).status).toBe(404)
    expect((await v2("POST", `/v2/requests/${v1}/cancel`)).status).toBe(404)
  })

  it("expiry is a final state", async () => {
    const id = await pending({ ...echo, expires_in: 60 })
    await db.query("UPDATE decisions SET expires_at = now() - interval '1 second' WHERE id = $1", [id])
    const r = await result(id)
    expect(r.status).toBe(200)
    expect(r.body).toMatchObject({ state: "expired", decided_via: null })
  })

  it("notify: now pushes at once, later waits for the digest", () => {
    const now = new Date("2026-12-06T15:00:00Z")
    const row = { id: "D-1", client: "a", binding_message: "x", created_at: now, notified_at: null, delivered_at: null }
    const cfg = { tz: "UTC", digestHours: [9, 18] }
    expect(pushDue([{ ...row, urgency: "normal", notify: "now" }], now, cfg)).toBe(true)
    expect(pushDue([{ ...row, urgency: "low", notify: "later" }], now, cfg)).toBe(false)
    expect(pushDue([{ ...row, urgency: "low", notify: "later" }], new Date("2026-12-06T18:00:00Z"), cfg)).toBe(true) // digest hour
    expect(pushDue([{ ...row, urgency: "low", notify: "later", created_at: new Date(now.getTime() - 13 * 3600_000) }], now, cfg)).toBe(true) // waited 12 h
    // rows from the removed v1 API (no notify): urgency low = later, anything else = now
    expect(pushDue([{ ...row, urgency: "normal", notify: null }], now, cfg)).toBe(true)
    expect(pushDue([{ ...row, urgency: "low", notify: null }], now, cfg)).toBe(false)
  })
})

describe("v2: callbacks", () => {
  it("POSTs the signed result on approval, retries, and the receipt verifies", async () => {
    received.length = 0
    const r = await create({ ...echo, title: "With callback", callback: { url: receiverUrl } })
    expect(r.status).toBe(202)
    expect(r.body.callback_secret).toMatch(/^whsec_/)
    const { id, callback_secret: secret } = r.body
    expect(await deliverer.deliverDue()).toBe(0) // nothing final yet
    await approve(id)
    failNext = 1
    expect(await deliverer.deliverDue()).toBe(0) // 503 → retried later
    await db.query("UPDATE callback_deliveries SET next_at = now() WHERE decision_id = $1", [id])
    expect(await deliverer.deliverDue()).toBe(1)
    const msg = received.find((m) => JSON.parse(m.body).id === id)!
    const h = { id: msg.headers["webhook-id"]!, timestamp: msg.headers["webhook-timestamp"]!, signature: msg.headers["webhook-signature"]! }
    expect(verify(secret, h, msg.body)).toBe(true)
    expect(verify(secret, h, msg.body + " ")).toBe(false)
    expect(verify("whsec_" + Buffer.from("another-secret-of-32-bytes-long!").toString("base64"), h, msg.body)).toBe(false)
    const body = JSON.parse(msg.body)
    expect(body).toMatchObject({ id, kind: "action", state: "approved", action: echo.action })
    expect((await claims(body.receipt)).decision_id).toBe(id)
    expect(await deliverer.deliverDue()).toBe(0) // delivered once
  })

  it("fires on cancel, deny and expiry too (no receipt)", async () => {
    received.length = 0
    const a = (await create({ ...echo, callback: { url: receiverUrl } })).body.id
    const b = (await create({ ...echo, callback: { url: receiverUrl } })).body.id
    const c = (await create({ ...echo, callback: { url: receiverUrl } })).body.id
    await v2("POST", `/v2/requests/${a}/cancel`)
    await device("POST", `/api/decisions/${b}/deny`, {})
    await db.query("UPDATE decisions SET expires_at = now() - interval '1 second' WHERE id = $1", [c])
    await result(c) // expires it (any read of the request, or the notifier round)
    expect(await deliverer.deliverDue()).toBe(3)
    const states = Object.fromEntries(received.map((m) => JSON.parse(m.body)).map((x) => [x.id, x]))
    expect(states[a]).toMatchObject({ state: "cancelled" })
    expect(states[b]).toMatchObject({ state: "denied" })
    expect(states[c]).toMatchObject({ state: "expired" })
    for (const x of [a, b, c]) expect(states[x]).not.toHaveProperty("receipt")
  })

  it("SSRF guard: only public https targets by default", async () => {
    for (const url of ["http://127.0.0.1:1/cb", "https://127.0.0.1/cb", "https://10.1.2.3/cb", "https://[::1]/cb", "https://localhost/cb", "https://user:pw@example.com/cb", "https://169.254.169.254/latest"]) {
      const r = await call(strictApp, "POST", "/v2/requests", { token: SECRET, body: { ...echo, wait: 0, callback: { url } } })
      expect(r.status, url).toBe(400)
      expect(r.body.error_description).toMatch(/callback.url/)
    }
    expect(isPrivateAddress("::ffff:127.0.0.1")).toBe(true)
    expect(isPrivateAddress("fe80::1")).toBe(true)
    expect(isPrivateAddress("100.64.1.1")).toBe(true)
    expect(isPrivateAddress("8.8.8.8")).toBe(false)
    expect(isPrivateAddress("2606:4700::1111")).toBe(false)
    await expect(checkCallbackUrl("https://hooks.example.com/x", { allowPrivate: false, resolve: async () => ["93.184.216.34"] })).resolves.toBeInstanceOf(URL)
    await expect(checkCallbackUrl("https://rebind.example.com/x", { allowPrivate: false, resolve: async () => ["93.184.216.34", "10.0.0.5"] })).rejects.toThrow(/public address/)
    // checked again at delivery time: a target that turned private is given up
    const id = (await create({ ...echo, callback: { url: receiverUrl } })).body.id
    await v2("POST", `/v2/requests/${id}/cancel`)
    const strict = createCallbackDeliverer({ db, receipts: createReceipts(db, (await receiptSigner({ ...(await exportJWK((await generateKeyPair("EdDSA", { extractable: true })).privateKey)) }, ORIGIN))), allowPrivate: false })
    await strict.deliverDue()
    const d = await db.query<{ status: string; last_error: string }>("SELECT status, last_error FROM callback_deliveries WHERE decision_id = $1", [id])
    expect(d.rows[0]).toMatchObject({ status: "dead" })
    expect(d.rows[0]!.last_error).toMatch(/https/)
  })
})

describe("v2: standing approval", () => {
  const job = { kind: "action", title: "Run the nightly report", action: { tool: "report.run", input: { name: "nightly", format: "pdf" } } }

  it("uses=2: two immediate approvals with server-signed receipts embedding the original, the third goes to the approver", async () => {
    const id = await pending({ ...job, standing: { uses: 2 } })
    const v = await view(id)
    expect((v.authorization_details[0] as ActionDetail).standing).toEqual({ uses: 2 }) // shown and signed
    await approve(id)
    const original = (await result(id)).body.receipt as string
    const list = await device("GET", "/api/standing")
    const s = list.body.standing.find((x: { decision_id: string }) => x.decision_id === id)
    expect(s).toMatchObject({ client: "agent-one", kind: "action", tool: "report.run", uses_total: 2, uses_left: 2, uses_count: 0, active: true })

    for (const k of [1, 2]) {
      const r = await create(job)
      expect(r.status, JSON.stringify(r.body)).toBe(200)
      expect(r.body).toMatchObject({ state: "approved", decided_via: "standing", standing: { id: s.id, use: k, of: 2, decision_id: id } })
      const c = await claims(r.body.receipt)
      expect(c).toMatchObject({ decision_id: r.body.id, decision: "approved", aud: "agent-one", sub: "approver-sub", standing: { id: s.id, use: k, of: 2, decision_id: id, receipt: original } })
      const inner = await claims(c.standing.receipt) // the approver's signed original, verifiable on its own
      expect(inner.webauthn.batch_items[0].id).toBe(id)
      expect(c.action_hashes).toEqual([(v.authorization_details[0] as ActionDetail).action_hash])
      // in the approver's history, marked as such
      const hv = await view(r.body.id)
      expect(hv).toMatchObject({ state: "approved", decided_via: "standing" })
    }
    const third = await create(job)
    expect(third.status).toBe(202)
    expect((await device("GET", "/api/standing")).body.standing.find((x: { id: string }) => x.id === s.id)).toMatchObject({ uses_left: 0, uses_count: 2, active: false })
    await v2("POST", `/v2/requests/${third.body.id}/cancel`)
  })

  it("matches only the same requester and exactly the same payload", async () => {
    const id = await pending({ ...job, action: { ...job.action, input: { name: "weekly", format: "pdf" } }, standing: { uses: 5 } })
    await approve(id)
    const same = { ...job, action: { ...job.action, input: { name: "weekly", format: "pdf" } } }
    const other = await create(same, SECRET2)
    expect(other.status).toBe(202) // different requester
    const oneByte = await create({ ...same, action: { ...same.action, input: { name: "weekly", format: "pdF" } } })
    expect(oneByte.status).toBe(202) // payload differs by one byte
    const otherTool = await create({ ...same, action: { tool: "report.runs", input: same.action.input } })
    expect(otherTool.status).toBe(202)
    const asContent = await create({ kind: "action_with_content", title: "Weekly report", action: { tool: "report.run", input: { name: "weekly" } }, content: { text: "pdf" } })
    expect(asContent.status).toBe(202) // other kind
    const asksStanding = await create({ ...same, standing: { uses: 1 } })
    expect(asksStanding.status).toBe(202) // a request asking for standing itself always goes to the approver
    expect((await create(same)).status).toBe(200)
    for (const r of [other, oneByte, otherTool, asContent, asksStanding]) await v2("POST", `/v2/requests/${r.body.id}/cancel`, undefined, r === other ? SECRET2 : SECRET)
  })

  it("concurrent requests never exceed the uses", async () => {
    const input = { name: "concurrent", n: 1 }
    const id = await pending({ ...job, action: { ...job.action, input }, standing: { uses: 2 } })
    await approve(id)
    const rs = await Promise.all([1, 2, 3, 4].map(() => create({ ...job, action: { ...job.action, input } })))
    expect(rs.filter((r) => r.status === 200)).toHaveLength(2)
    expect(rs.filter((r) => r.status === 202)).toHaveLength(2)
    expect(rs.filter((r) => r.status === 200).map((r) => r.body.standing.use).sort()).toEqual([1, 2])
    for (const r of rs.filter((x) => x.status === 202)) await v2("POST", `/v2/requests/${r.body.id}/cancel`)
  })

  it("revoke stops it; watch tokens cannot list or revoke", async () => {
    const input = { name: "revocable" }
    const id = await pending({ ...job, action: { ...job.action, input }, standing: { duration_s: 3600 } })
    await approve(id)
    expect((await create({ ...job, action: { ...job.action, input } })).status).toBe(200)
    const s = (await device("GET", "/api/standing")).body.standing.find((x: { decision_id: string }) => x.decision_id === id)
    expect(s).toMatchObject({ uses_total: null, uses_left: null, uses_count: 1, active: true })
    expect(s.expires_at).toBeTruthy()
    expect((await device("POST", `/api/standing/${s.id}/revoke`)).status).toBe(200)
    expect((await device("POST", `/api/standing/${s.id}/revoke`)).status).toBe(404)
    const after = await create({ ...job, action: { ...job.action, input } })
    expect(after.status).toBe(202)
    await v2("POST", `/v2/requests/${after.body.id}/cancel`)
    // a watch device token is refused on these routes
    await db.query("UPDATE devices SET kind = 'watch' WHERE token_hash IS NOT NULL AND id = (SELECT id FROM devices WHERE revoked_at IS NULL ORDER BY created_at LIMIT 1)")
    expect((await device("GET", "/api/standing")).status).toBe(403)
    await db.query("UPDATE devices SET kind = 'web'")
  })

  it("expires with its duration", async () => {
    const input = { name: "short-lived" }
    const id = await pending({ ...job, action: { ...job.action, input }, standing: { duration_s: 60, uses: 10 } })
    await approve(id)
    expect((await create({ ...job, action: { ...job.action, input } })).status).toBe(200)
    await db.query("UPDATE standing_approvals SET expires_at = now() - interval '1 second' WHERE decision_id = $1", [id])
    const r = await create({ ...job, action: { ...job.action, input } })
    expect(r.status).toBe(202)
    await v2("POST", `/v2/requests/${r.body.id}/cancel`)
  })

  it("action_with_content: the standing approval covers the content as approved (after edits)", async () => {
    const base = { kind: "action_with_content", title: "Post the daily status", action: { tool: "chat.post", input: { channel: "ops" } } }
    const id = await pending({ ...base, content: { text: "All green.", editable: true }, standing: { uses: 3 } })
    await approve(id, { verdict: "approve", edits: { 0: { content: "All green today." } } })
    const original = await create({ ...base, content: { text: "All green." } })
    expect(original.status).toBe(202) // the text the agent proposed is not what was approved
    const edited = await create({ ...base, content: { text: "All green today." } })
    expect(edited.status).toBe(200)
    expect(edited.body).toMatchObject({ decided_via: "standing", content: { text: "All green today.", edited: false } })
    await v2("POST", `/v2/requests/${original.body.id}/cancel`)
  })

  it("action_with_content with fields: the standing approval matches only identical field texts (as approved)", async () => {
    const base = { kind: "action_with_content", title: "Weekly mail", action: { tool: "mail.send", input: { to: "team@example.com" } } }
    const fields = (subject: string, text: string, editable = false) => ({ fields: [{ name: "subject", text: subject, editable, multiline: false }, { name: "text", text, editable }] })
    const id = await pending({ ...base, content: fields("Weekly", "All green.", true), standing: { uses: 5 } })
    await approve(id, { verdict: "approve", edits: { 0: { "content:text": "All green this week." } } })
    const proposed = await create({ ...base, content: fields("Weekly", "All green.") })
    expect(proposed.status).toBe(202) // the text the agent proposed is not what was approved
    const otherSubject = await create({ ...base, content: fields("Weekly!", "All green this week.") })
    expect(otherSubject.status).toBe(202) // one field different is a new request
    const same = await create({ ...base, content: fields("Weekly", "All green this week.") })
    expect(same.status, JSON.stringify(same.body)).toBe(200)
    expect(same.body).toMatchObject({ decided_via: "standing", content: { fields: [{ name: "subject", text: "Weekly", edited: false }, { name: "text", text: "All green this week.", edited: false }], edited: false } })
    const single = await create({ ...base, content: { text: "All green this week." } })
    expect(single.status).toBe(202) // the single-text form is a different input
    for (const r of [proposed, otherSubject, single]) await v2("POST", `/v2/requests/${r.body.id}/cancel`)
  })

  it("with a callback, a standing approval answers 202 and delivers the result", async () => {
    const input = { name: "callback-standing" }
    const id = await pending({ ...job, action: { ...job.action, input }, standing: { uses: 1 } })
    await approve(id)
    received.length = 0
    const r = await create({ ...job, action: { ...job.action, input }, callback: { url: receiverUrl } })
    expect(r.status).toBe(202)
    expect(r.body.state).toBe("approved")
    expect(await deliverer.deliverDue()).toBe(1)
    const body = JSON.parse(received[0]!.body)
    expect(body).toMatchObject({ id: r.body.id, state: "approved", decided_via: "standing", standing: { use: 1, of: 1 } })
    expect((await claims(body.receipt)).standing.decision_id).toBe(id)
  })
})

describe("callback connection pinning", () => {
  it("refuses at connect time a hostname that resolves to a private address (DNS rebinding)", async () => {
    const { pinnedPost } = await import("../src/server/callbacks.js")
    // localhost is not in DNS (only in /etc/hosts, which callbacks never read): no connection either way.
    // A public name answering a private address is refused by the same lookup (callback-dns.test.ts).
    await expect(pinnedPost(false)("http://localhost:9/x", { method: "POST", body: "{}" })).rejects.toThrow(/private address|ENOTFOUND/)
  })
})

describe("v2: listing, url and resource servers", () => {
  it("lists the requester's own requests with filters; results carry the decision url", async () => {
    const a = await pending({ ...echo, title: "list A", origin: { session: "s-list" }, refs: [{ system: "ticket", id: "T-1" }] })
    const b = await pending({ ...echo, title: "list B", origin: { session: "s-list" } })
    await pending({ ...echo, title: "other requester", origin: { session: "s-list" } }, SECRET2)
    await approve(b)
    const all = await v2("GET", "/v2/requests?session=s-list")
    expect(all.body.requests.map((r: { id: string }) => r.id)).toEqual([b, a]) // newest first, only mine
    expect(all.body.requests[0]).toMatchObject({ id: b, state: "approved", url: `${ORIGIN}/d/${b}` })
    expect(all.body.requests[0].receipt).toBeTruthy()
    expect((await v2("GET", "/v2/requests?session=s-list&state=open")).body.requests.map((r: { id: string }) => r.id)).toEqual([a])
    expect((await v2("GET", "/v2/requests?ref=ticket:T-1")).body.requests.map((r: { id: string }) => r.id)).toEqual([a])
    expect((await v2("GET", "/v2/requests?session=s-list&state=approved&executed=false")).body.requests.map((r: { id: string }) => r.id)).toEqual([b])
    await v2("POST", `/v2/requests/${b}/result`, { status: "ok" })
    expect((await v2("GET", "/v2/requests?session=s-list&state=approved&executed=false")).body.requests).toEqual([])
    expect((await v2("GET", "/v2/requests?state=bogus")).status).toBe(400)
    expect((await result(a)).body.url).toBe(`${ORIGIN}/d/${a}`)
  })

  it("a resource server consumes a v2 receipt for the exact action (with the approved content), once", async () => {
    const id = await pending({ kind: "action_with_content", title: "send", action: { tool: "chat.send", input: { to: "maria" } }, content: { text: "hi", editable: true } })
    const v = await view(id)
    await approve(id, { verdict: "approve", edits: { 0: { content: "hi, Maria" } } })
    const receipt = (await result(id)).body.receipt as string
    const rs = (body: unknown) => call(app, "POST", "/rs/grants/consume", { body, token: "gateway-secret", host: INT })
    const wrong = await rs({ receipt, action: { type: "aval_action", tool: "chat.send", input: { to: "maria", content: "hi" } } })
    expect(wrong.status).toBe(403) // not the approved content
    const ok = await rs({ receipt, action: { type: "aval_action", tool: "chat.send", input: { to: "maria", content: "hi, Maria" } } })
    expect(ok.status, JSON.stringify(ok.body)).toBe(200)
    const again = await rs({ receipt, action: { type: "aval_action", tool: "chat.send", input: { to: "maria", content: "hi, Maria" } } })
    expect(again.status).not.toBe(200) // single use
    expect(v.authorization_details[0]).toMatchObject({ type: "aval_action" })
  })

  it("a resource server consumes each action of a batch receipt once, in any order", async () => {
    const actions = [{ tool: "dns.delete", input: { record: "a.example" } }, { tool: "dns.delete", input: { record: "b.example" } }, { tool: "dns.delete", input: { record: "c.example" } }]
    const id = await pending({ kind: "batch", title: "Clean up DNS", actions })
    await approve(id)
    const receipt = (await result(id)).body.receipt as string
    const hashes = (await claims(receipt)).action_hashes as string[]
    const rs = (i: number) => call(app, "POST", "/rs/grants/consume", { body: { receipt, action: { type: "aval_action", ...actions[i] } }, token: "gateway-secret", host: INT })
    const a = await rs(0)
    expect(a.status, JSON.stringify(a.body)).toBe(200)
    expect(a.body).toMatchObject({ action_hash: hashes[0], uses: 1, max_uses: 3 })
    // the same action again is refused; the others stay consumable
    const again = await rs(0)
    expect(again.status).toBe(409)
    expect(again.body.error).toBe("used")
    expect((await rs(2)).body).toMatchObject({ action_hash: hashes[2], uses: 2 })
    expect((await rs(1)).body).toMatchObject({ action_hash: hashes[1], uses: 3 })
    expect((await rs(1)).status).toBe(409)
    const uses = await db.query<{ idx: number; consumed_by: string }>("SELECT idx, consumed_by FROM grant_uses g JOIN grants r ON r.jti = g.jti WHERE r.decision_id = $1 ORDER BY idx", [id])
    expect(uses.rows).toEqual([{ idx: 0, consumed_by: "gw" }, { idx: 1, consumed_by: "gw" }, { idx: 2, consumed_by: "gw" }])
  })

  it("a batch with the same action twice allows it twice, not more", async () => {
    const actions = [{ tool: "queue.retry", input: { job: "7" } }, { tool: "queue.retry", input: { job: "7" } }]
    const id = await pending({ kind: "batch", title: "Retry twice", actions })
    await approve(id)
    const receipt = (await result(id)).body.receipt as string
    const rs = () => call(app, "POST", "/rs/grants/consume", { body: { receipt, action: { type: "aval_action", ...actions[0] } }, token: "gateway-secret", host: INT })
    expect((await rs()).status).toBe(200)
    expect((await rs()).status).toBe(200)
    expect((await rs()).status).toBe(409)
  })

  it("receipt verification pins the algorithm and the type", async () => {
    const id = await pending(echo)
    await approve(id)
    const receipt = (await result(id)).body.receipt as string
    const [, payload, sig] = receipt.split(".")
    const header = (h: Record<string, unknown>) => Buffer.from(JSON.stringify(h)).toString("base64url")
    const rs = (r: string) => call(app, "POST", "/rs/grants/consume", { body: { receipt: r, action: { type: "aval_action", ...echo.action } }, token: "gateway-secret", host: INT })
    // validly signed by the receipt key, but not typed as a receipt: refused
    const c = await claims(receipt)
    const other = await new SignJWT(c).setProtectedHeader({ alg: "EdDSA", typ: "JWT", kid: "t1" }).sign(receiptKey)
    const r = await rs(other)
    expect(r.status).toBe(401)
    expect(r.body.error_description).toMatch(/typ/)
    expect((await rs(`${header({ alg: "HS256", typ: "aval-receipt+jwt", kid: "t1" })}.${payload}.${sig}`)).status).toBe(401)
    expect((await rs(receipt)).status).toBe(200)
  })

  it("a resource server consumes a fields receipt with the mapped input (content:<name> keys, approved texts)", async () => {
    const id = await pending({ kind: "action_with_content", title: "send mail", action: { tool: "mail.send", input: { to: "maria" } }, content: { fields: [{ name: "subject", text: "Hi", editable: true, multiline: false }, { name: "text", text: "All good?" }] } })
    await approve(id, { verdict: "approve", edits: { 0: { "content:subject": "Hi, Maria" } } })
    const receipt = (await result(id)).body.receipt as string
    const rs = (input: unknown) => call(app, "POST", "/rs/grants/consume", { body: { receipt, action: { type: "aval_action", tool: "mail.send", input } }, token: "gateway-secret", host: INT })
    expect((await rs({ to: "maria", subject: "Hi, Maria", text: "All good?" })).status).toBe(403) // unmapped names
    expect((await rs({ to: "maria", "content:subject": "Hi", "content:text": "All good?" })).status).toBe(403) // not the approved subject
    const ok = await rs({ to: "maria", "content:subject": "Hi, Maria", "content:text": "All good?" })
    expect(ok.status, JSON.stringify(ok.body)).toBe(200)
  })
})
