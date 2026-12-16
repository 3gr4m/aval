// SPDX-License-Identifier: AGPL-3.0-only
import { generateKeyPair, exportJWK } from "jose"
import { beforeAll, describe, expect, it } from "vitest"
import { batchChallengeB64, buildGranted, grantedHash, requestHash } from "../src/core/aval.js"
import type { DecisionView, Draft, Granted } from "../src/core/types.js"
import { createApp } from "../src/server/app.js"
import { migrate } from "../src/server/db.js"
import { receiptSigner } from "../src/server/receipts.js"
import { Policy } from "../src/server/policy.js"
import { createDeliverer, createEmitter, parseWebhooks, verify, type WebhookConfig } from "../src/server/webhooks.js"
import { IdentityError } from "../src/server/identity.js"
import { createServer, type Server } from "node:http"
import { memoryDb } from "./helpers/pglite.js"
import { SoftAuthenticator } from "./helpers/softauthn.js"
import { insertLegacy, LEGACY_DETAILS } from "./helpers/legacy.js"

const ORIGIN = "https://aval.test"
const RP = "aval.test"
const INT = "aval.internal.test"
const SECRET = "agent-one-secret"
export const SAMPLE_POLICY = '{"default_client":{"can_open":false},"clients":{"agent-one":{"can_open":true,"can_read_all":true,"per_hour":30,"max_pending":50}},"resource_servers":{"gateway":{"types":["aval_action"],"origins":["agent-one"]}}}'

let app: ReturnType<typeof createApp>
let jwks: { keys: unknown[] }
const kicks: number[] = []
const authn = new SoftAuthenticator(RP, ORIGIN)
let deviceToken = ""
let db: Awaited<ReturnType<typeof memoryDb>>
// A real webhook receiver (local HTTP) to check the signature, the events and the retry.
const received: { headers: Record<string, string>; body: string }[] = []
let failNext = 0
let hookServer: Server
const HOOK_SECRET = "whsec_" + Buffer.from("test-webhook-secret-of-32-bytes!").toString("base64")
let deliverer: ReturnType<typeof createDeliverer>

async function call(method: string, path: string, opts: { body?: unknown; host?: string; token?: string } = {}) {
  const res = await app.request(path, {
    method,
    headers: {
      host: opts.host ?? (/^\/(agent|v2|rs)\//.test(path) ? INT : RP),
      "content-type": "application/json",
      ...(opts.token ? { authorization: `Bearer ${opts.token}` } : {}),
    },
    body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
  })
  const text = await res.text()
  let body: Record<string, any> = {}
  try {
    body = JSON.parse(text)
  } catch {
    body = { text }
  }
  return { status: res.status, body }
}
const agent = (method: string, path: string, body?: unknown) => call(method, path, { body, token: SECRET })
const device = (method: string, path: string, body?: unknown) => call(method, path, { body, token: deviceToken })

/** Opens a v2 request without holding (202 pending). */
async function open(extra: Record<string, unknown> = {}) {
  const r = await agent("POST", "/v2/requests", {
    kind: "action",
    title: "test",
    action: { tool: "deploy.run", input: { service: "web" } },
    origin: { daemon: "agent-one", agent_id: "agent-1", agent_title: "Test" },
    wait: 0,
    ...extra,
  })
  expect(r.status, JSON.stringify(r.body)).toBe(202)
  return r.body as { id: string }
}

async function inbox(): Promise<DecisionView[]> {
  const r = await device("GET", "/api/inbox?since=0")
  expect(r.status).toBe(200)
  return r.body.decisions
}

async function sign(decisions: { view: DecisionView; draft: Draft }[], tamper?: (g: Granted) => Granted) {
  const items = []
  const sent = []
  for (const { view, draft } of decisions) {
    expect(await requestHash(view)).toBe(view.request_hash) // the PWA checks before signing
    let g = await buildGranted(view, draft)
    items.push({ id: view.id, request_hash: view.request_hash, decision: g.decision, granted_hash: await grantedHash(g) })
    if (tamper) g = tamper(g)
    sent.push({ id: view.id, granted: g })
  }
  const webauthn = authn.get(await batchChallengeB64(items))
  return device("POST", "/api/batches", { items: sent, webauthn })
}

beforeAll(async () => {
  db = await memoryDb()
  await migrate(db)
  const { privateKey } = await generateKeyPair("EdDSA", { extractable: true })
  const signer = await receiptSigner({ ...(await exportJWK(privateKey)), kid: "t1" }, ORIGIN)
  jwks = await signer.jwks()
  hookServer = createServer((req, res) => {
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
  await new Promise<void>((r) => hookServer.listen(0, "127.0.0.1", r))
  const port = (hookServer.address() as { port: number }).port
  const hooks: WebhookConfig[] = [
    { id: "hook", url: `http://127.0.0.1:${port}/hook`, secret: HOOK_SECRET, events: ["decision.pending", "batch.decided", "decision.executed", "decision.failed", "decision.cancelled", "decision.expired"], origins: ["agent-one"] },
  ]
  deliverer = createDeliverer({ db, hooks })
  app = createApp({
    // a sample policy: one agent that may open requests, one resource server
    policy: Policy.fromEnv(SAMPLE_POLICY),
    emitter: createEmitter(hooks, ORIGIN, { defaultOwner: "approver-sub" }),
    db,
    cfg: { publicOrigin: ORIGIN, rpId: RP, internalHosts: [INT], clients: new Map([["agent-one", SECRET], ["devbox", "other"], ["gateway", "gateway-secret"]]), oidc: { issuer: "https://z", clientId: "c" }, defaultOwner: "approver-sub", vapidPublicKey: null, apns: true, appleAppIds: ["TEAM123.com.example.aval", "TEAM123.com.example.aval.watch"], version: "test" },
    signer,
    identity: { verify: async (t) => { if (t !== "id-token-ok") throw new IdentityError("no"); return { subject: "approver-sub" } } },
    push: { kick: () => void kicks.push(Date.now()), notifyFailed: async () => 0, sendToDevice: async () => 0, allowedEndpoint: () => true },
    pollMs: 50,
  })
})

describe("device enrollment", () => {
  it("refuses an invalid id_token", async () => {
    expect((await call("POST", "/api/enroll/options", { body: { id_token: "x", ticket: (await call("POST", "/api/signin/start", { body: {} })).body.ticket } })).status).toBe(401)
  })
  it("enrolls a passkey and issues a device token", async () => {
    const o = await call("POST", "/api/enroll/options", { body: { id_token: "id-token-ok", ticket: (await call("POST", "/api/signin/start", { body: {} })).body.ticket } })
    expect(o.status).toBe(200)
    const v = await call("POST", "/api/enroll/verify", { body: { ticket: o.body.ticket, response: authn.create(o.body.options.challenge), device_name: "iPhone" } })
    expect(v.status, JSON.stringify(v.body)).toBe(200)
    deviceToken = v.body.device_token
    expect(deviceToken).toMatch(/^avd_/)
    expect((await device("GET", "/api/inbox")).status).toBe(200)
    expect((await call("GET", "/api/inbox", { token: "avd_fake" })).status).toBe(401)
  })
})


describe("v1 API removed", () => {
  it("/agent/* answers 404 on every host, with or without a credential", async () => {
    const routes: [string, string][] = [
      ["POST", "/agent/bc-authorize"], ["POST", "/agent/token"], ["GET", "/agent/decisions"], ["GET", "/agent/decisions/D-1"],
      ["POST", "/agent/decisions/D-1/cancel"], ["POST", "/agent/decisions/D-1/result"], ["POST", "/agent/decisions/D-1/decide"],
      ["GET", "/agent/inbox"], ["GET", "/agent/inbox/summary"], ["GET", "/agent/policy"], ["POST", "/agent/grants/consume"], ["GET", "/agent/jwks"],
    ]
    for (const [method, path] of routes) {
      for (const opts of [{ token: SECRET }, { token: "wrong" }, {}, { host: RP, token: SECRET }]) {
        const r = await call(method, path, { ...opts, body: method === "POST" ? { grant_type: "urn:openid:params:grant-type:ciba" } : undefined })
        expect(r.status, `${method} ${path} ${JSON.stringify(opts)}`).toBe(404)
      }
    }
  })
  it("the receipt keys stay at /.well-known/aval-jwks.json", async () => {
    const r = await call("GET", "/.well-known/aval-jwks.json")
    expect(r.status).toBe(200)
    expect(r.body.keys).toEqual(jwks.keys)
  })
})

describe("policy", () => {
  it("the sample policy loads (v1-only keys are accepted and ignored)", () => {
    const p = Policy.fromEnv(SAMPLE_POLICY)
    expect(p.client("agent-one")).toEqual({ canOpen: true, perHour: 30, maxPending: 50 })
    expect(p.client("other").canOpen).toBe(false)
    expect(p.resourceServers["gateway"]).toEqual({ types: ["aval_action"], origins: ["agent-one"] })
    expect(p.ignored).toEqual([])
    const old = new Policy({
      clients: { a: { can_read_all: true, can_decide_alt: true } },
      risk_patterns: [{ kind: "message", pattern: "x", reason: "y" }],
      alt_decision: { via: ["voice"], max_risk: "medium" },
      executors: { aval_payment: "pay {amount}" },
      action_handlers: {},
      resource_servers: { gw: { types: ["aval_action"], channels: ["sms"] } },
    })
    expect(old.ignored).toEqual(["risk_patterns", "alt_decision", "executors", "action_handlers"])
    expect(old.resourceServers.gw).toEqual({ types: ["aval_action"] })
    expect(() => new Policy({ resource_servers: { gw: { types: [] } } })).toThrow(/types/)
  })
  it("a credential without can_open may not open requests", async () => {
    const r = await call("POST", "/v2/requests", { token: "other", body: { kind: "action", title: "nope", action: { tool: "t" }, wait: 0 } })
    expect(r.status).toBe(403)
    expect(r.body.error).toBe("unauthorized_client")
  })
})

describe("webhooks (Standard Webhooks)", () => {
  it("emits in the transaction, signs, delivers and retries", async () => {
    received.length = 0
    await db.query("UPDATE webhook_deliveries SET status = 'delivered'") // drop what earlier tests queued
    const d = await open()
    failNext = 1
    expect(await deliverer.deliverDue()).toBe(0) // 503 → rescheduled
    const pend = await db.query<{ attempts: number; last_error: string }>("SELECT attempts, last_error FROM webhook_deliveries WHERE decision_id = $1", [d.id])
    expect(pend.rows[0]).toMatchObject({ attempts: 1, last_error: "http 503" })
    await db.query("UPDATE webhook_deliveries SET next_at = now() WHERE status = 'pending'")
    expect(await deliverer.deliverDue()).toBe(1)
    const msg = received[0]!
    expect(verify(HOOK_SECRET, { id: msg.headers["webhook-id"]!, timestamp: msg.headers["webhook-timestamp"]!, signature: msg.headers["webhook-signature"]! }, msg.body)).toBe(true)
    expect(verify(HOOK_SECRET, { id: msg.headers["webhook-id"]!, timestamp: msg.headers["webhook-timestamp"]!, signature: msg.headers["webhook-signature"]! }, msg.body + " ")).toBe(false)
    const ev = JSON.parse(msg.body)
    expect(ev.type).toBe("decision.pending")
    expect(ev.data.decision).toMatchObject({ id: d.id, state: "pending", binding_message: "test", url: `${ORIGIN}/d/${d.id}` })
    expect(ev.data.decision.authorization_details).toBeUndefined() // include_action off by default

    // batch decided + executed
    received.length = 0
    const views = await inbox()
    await sign([{ view: views.find((v) => v.id === d.id)!, draft: { verdict: "approve", comment: "go ahead" } }])
    expect((await agent("POST", `/v2/requests/${d.id}/result`, { status: "ok", exit_code: 0 })).status).toBe(200)
    await deliverer.deliverDue()
    const types = received.map((r) => JSON.parse(r.body))
    const batch = types.find((t) => t.type === "batch.decided")!
    expect(batch.data.items[0]).toMatchObject({ id: d.id, decision: "approved", comment: "go ahead", decided_via: "passkey" })
    expect(types.find((t) => t.type === "decision.executed")!.data.decision.result).toMatchObject({ status: "ok", exit_code: 0 })
  })

  it("the payload carries no risk or urgency (v1 classification is gone)", async () => {
    const row = (await db.query("SELECT * FROM decisions WHERE api_version = 2 LIMIT 1")).rows[0] as never
    const { decisionData } = await import("../src/server/webhooks.js")
    const data = decisionData(row, ORIGIN, false) as Record<string, unknown>
    expect(data.risk).toBeUndefined()
    expect(data.urgency).toBeUndefined()
  })

  it("an old config listing decision.escalated still loads (the event is dropped)", () => {
    const [h] = parseWebhooks(JSON.stringify([{ id: "hook", url: "http://x/", secret: "s", events: ["decision.escalated", "decision.failed"] }]))
    expect(h!.events).toEqual(["decision.failed"])
    expect(parseWebhooks(JSON.stringify([{ id: "all", url: "http://x/", secret: "s" }]))[0]!.events).not.toContain("decision.escalated")
    expect(() => parseWebhooks(JSON.stringify([{ id: "bad", url: "http://x/", secret: "s", events: ["decision.nope"] }]))).toThrow(/unknown event/)
  })

  it("an origin outside the filter queues nothing", async () => {
    const before = await db.query<{ n: string }>("SELECT count(*) AS n FROM webhook_deliveries")
    const emitter = createEmitter([{ id: "x", url: "http://127.0.0.1:1/", secret: "s", events: ["decision.pending"], origins: ["other-origin"] }], ORIGIN)
    const row = (await db.query("SELECT * FROM decisions LIMIT 1")).rows[0] as never
    await emitter.decision(db.query, "decision.pending", row)
    const after = await db.query<{ n: string }>("SELECT count(*) AS n FROM webhook_deliveries")
    expect(after.rows[0]!.n).toBe(before.rows[0]!.n)
  })
})

describe("sign in with a passkey (link opened in the browser) and the decision url", () => {
  it("an enrolled passkey enrolls another context without OIDC", async () => {
    const o = await call("POST", "/api/login/options", { body: {} })
    expect(o.status).toBe(200)
    const v = await call("POST", "/api/login/verify", { body: { ticket: o.body.ticket, response: authn.get(o.body.options.challenge), device_name: "browser" } })
    expect(v.status, JSON.stringify(v.body)).toBe(200)
    expect((await call("GET", "/api/inbox", { token: v.body.device_token })).status).toBe(200)
    // the ticket is single use; an unknown passkey does not get in
    expect((await call("POST", "/api/login/verify", { body: { ticket: o.body.ticket, response: authn.get(o.body.options.challenge) } })).status).toBe(400)
    const o2 = await call("POST", "/api/login/options", { body: {} })
    const stranger = new SoftAuthenticator(RP, ORIGIN)
    expect((await call("POST", "/api/login/verify", { body: { ticket: o2.body.ticket, response: stranger.get(o2.body.options.challenge) } })).status).toBe(401)
  })
})

describe("resource server (/rs/*)", () => {
  it("is not an agent: no /v2 nor /mcp with its credential; agents are not accepted at /rs; /rs only on internal hosts", async () => {
    expect((await call("POST", "/v2/requests", { token: "gateway-secret", body: {} })).status).toBe(403)
    expect((await call("POST", "/rs/grants/consume", { token: SECRET, body: { receipt: "x", action: {} } })).status).toBe(403)
    expect((await call("POST", "/rs/grants/consume", { host: RP, token: "gateway-secret", body: {} })).status).toBe(404)
  })
})

describe("v1 rows in the history", () => {
  it("still list and read via /api/inbox and /api/decisions/:id (typed, envelope, voice, risk)", async () => {
    const ids = [
      await insertLegacy(db, [LEGACY_DETAILS.message]),
      await insertLegacy(db, [LEGACY_DETAILS.email], { state: "edited", decided_via: "passkey" }),
      await insertLegacy(db, [LEGACY_DETAILS.delete], { state: "denied", granted: { decision: "denied", authorization_details: [], comment: "no" } }),
      await insertLegacy(db, [LEGACY_DETAILS.payment], { state: "approved", decided_via: "voice" }),
      await insertLegacy(db, [LEGACY_DETAILS.envelope], { state: "expired" }),
      await insertLegacy(db, [LEGACY_DETAILS.bash], { state: "approved", urgency: "normal" }),
    ]
    // rows from before ownership: the boot migration gives them the default owner
    await migrate(db, { defaultOwner: "approver-sub" })
    const views = await inbox()
    for (const id of ids) {
      const v = views.find((x) => x.id === id)
      expect(v, id).toBeDefined()
      expect(v!.kind).toBeUndefined() // v1 rows have no v2 kind
      expect(await requestHash(v!)).toBe(v!.request_hash) // what the clients check before signing still holds
      const one = await device("GET", `/api/decisions/${id}`)
      expect(one.status).toBe(200)
      expect(one.body.decision.id).toBe(id)
    }
    expect(views.find((x) => x.id === ids[3])!.decided_via).toBe("voice")
    // the watch's open-only listing too
    const open = await device("GET", "/api/inbox?open=1")
    expect(open.status).toBe(200)
    expect(open.body.decisions.map((d: DecisionView) => d.id)).toContain(ids[0])
  })
  it("an open v1 row can still be denied or approved as is (nothing to execute it anymore)", async () => {
    const a = await insertLegacy(db, [LEGACY_DETAILS.message])
    const b = await insertLegacy(db, [LEGACY_DETAILS.delete])
    await migrate(db, { defaultOwner: "approver-sub" })
    expect((await device("POST", `/api/decisions/${a}/deny`, { comment: "obsolete" })).body.results[0]).toMatchObject({ status: "applied", state: "denied" })
    const view = (await inbox()).find((x) => x.id === b)!
    // editing a legacy detail is refused by the server (only aval_action fields are editable)
    const edited = await sign([{ view, draft: { verdict: "approve" } }], (g) => ({ ...g, authorization_details: [{ ...(g.authorization_details[0] as object), target: "other" } as never] }))
    expect(edited.status).toBe(422)
    const ok = await sign([{ view, draft: { verdict: "approve" } }])
    expect(ok.body.results[0]).toMatchObject({ status: "applied", state: "approved" })
  })
})

describe("native app (Universal Links, passkeys and APNs)", () => {
  it("serves the apple-app-site-association from the config", async () => {
    const r = await call("GET", "/.well-known/apple-app-site-association")
    expect(r.status).toBe(200)
    expect(r.body.webcredentials.apps).toEqual(["TEAM123.com.example.aval", "TEAM123.com.example.aval.watch"])
    expect(r.body.applinks.details[0].components).toContainEqual({ "/": "/d/*" })
  })

  it("registers the APNs token of the device and the notifier sends through APNs", async () => {
    expect((await device("POST", "/api/push/apns", { token: "zz", env: "sandbox" })).status).toBe(400)
    expect((await call("POST", "/api/push/apns", { body: { token: "ab".repeat(32), env: "sandbox" } })).status).toBe(401)
    expect((await device("POST", "/api/push/apns", { token: "AB".repeat(32), env: "sandbox" })).status).toBe(200)
    expect((await device("POST", "/api/push/apns", { token: "cd".repeat(32), env: "production" })).status).toBe(200)
    const sent: { token: string; env: string; url: string }[] = []
    const { createNotifier } = await import("../src/server/push.js")
    const notifier = createNotifier({
      db,
      vapid: null,
      apns: {
        send: async (token, env, payload) => {
          sent.push({ token, env, url: payload.url })
          return token.startsWith("cd") ? { ok: false, status: 410, gone: true, reason: "Unregistered" } : { ok: true, status: 200, gone: false }
        },
        close() {},
      },
      emitter: createEmitter([], ORIGIN),
      deliverer: { deliverDue: async () => 0 },
    })
    const devId = (await db.query<{ device_id: string }>("SELECT device_id FROM apns_tokens LIMIT 1")).rows[0]!.device_id
    expect(await notifier.sendToDevice(devId, { title: "Aval", body: "test", url: "/d/D-1", tag: "aval-test" })).toBe(1)
    expect(sent.map((x) => x.env).sort()).toEqual(["production", "sandbox"])
    expect(sent[0]!.url).toBe("/d/D-1")
    // a token that Apple says is dead leaves the table
    const left = await db.query<{ token: string }>("SELECT token FROM apns_tokens ORDER BY token")
    expect(left.rows.map((r) => r.token)).toEqual(["ab".repeat(32)])
  })

  it("the notification body carries the url outside aps (the app opens the decision)", async () => {
    const { apnsBody } = await import("../src/server/apns.js")
    const b = apnsBody({ title: "Aval · 1 decision", body: "delete test", url: "/d/D-9", tag: "aval-inbox", count: 2 }) as { aps: { badge: number; alert: { title: string } }; url: string }
    expect(b.url).toBe("/d/D-9")
    expect(b.aps.badge).toBe(2)
    expect(b.aps.alert.title).toBe("Aval · 1 decision")
  })
})


describe("deny without signature", () => {
  it("the device denies without the passkey; the agent reads denied with the comment", async () => {
    const { id } = await open()
    expect((await call("POST", `/api/decisions/${id}/deny`, { body: { comment: "not now" } })).status).toBe(401) // no device
    const r = await device("POST", `/api/decisions/${id}/deny`, { comment: "not now" })
    expect(r.status).toBe(200)
    expect(r.body.results).toEqual([{ id, status: "applied", state: "denied" }])
    const t = await agent("GET", `/v2/requests/${id}`)
    expect(t.body).toMatchObject({ state: "denied", decided_via: "device", comment: "not now" })
    expect(t.body.receipt).toBeUndefined()
    const view = (await inbox()).find((d) => d.id === id)!
    expect(view.decided_via).toBe("device")
    // again: late, nothing changes
    const again = await device("POST", `/api/decisions/${id}/deny`, {})
    expect(again.body.results[0]).toMatchObject({ status: "late", state: "denied" })
  })
})
