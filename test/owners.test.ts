// SPDX-License-Identifier: AGPL-3.0-only
// Ownership: one instance, several people. Each request belongs to one person (an OIDC subject); a
// device sees and acts on its subject's requests only; agent credentials belong to one person (env
// credentials to the default owner, PWA-created keys to their creator). Same harness as server.test.ts.
import { createPublicKey, generateKeyPairSync, sign as nodeSign, type KeyObject } from "node:crypto"
import { createServer, type Server } from "node:http"
import { decodeJwt, exportJWK, generateKeyPair, SignJWT } from "jose"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { b64url, fromB64url } from "../src/core/b64.js"
import { batchChallengeB64, buildGranted, grantedHash, WATCH_POLL_PREFIX, watchEnrollChallengeB64 } from "../src/core/aval.js"
import type { DecisionView } from "../src/core/types.js"
import { createApp, type AppConfig, type Deps } from "../src/server/app.js"
import type { ApnsSender } from "../src/server/apns.js"
import { migrate } from "../src/server/db.js"
import { IdentityError, oidcVerifier } from "../src/server/identity.js"
import { Policy } from "../src/server/policy.js"
import { createNotifier, type PushPayload } from "../src/server/push.js"
import { createCallbackDeliverer } from "../src/server/callbacks.js"
import { createReceipts, receiptSigner } from "../src/server/receipts.js"
import { createEmitter, parseWebhooks, verify } from "../src/server/webhooks.js"
import { insertLegacy, LEGACY_DETAILS } from "./helpers/legacy.js"
import { memoryDb } from "./helpers/pglite.js"
import { SoftAuthenticator } from "./helpers/softauthn.js"

const ORIGIN = "https://aval.test"
const RP = "aval.test"
const INT = "aval.internal.test"
const SECRET = "agent-one-secret"
const GW = "gateway-secret"

type App = ReturnType<typeof createApp>
type Db = Awaited<ReturnType<typeof memoryDb>>
interface Person { sub: string; authn: SoftAuthenticator; token: string; deviceId: string }

async function call(app: App, method: string, path: string, opts: { body?: unknown; token?: string; host?: string } = {}) {
  const res = await app.request(path, {
    method,
    headers: {
      host: opts.host ?? (/^\/(v2|rs)\/|^\/mcp$/.test(path) ? INT : RP),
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

async function enroll(app: App, sub: string, authn = new SoftAuthenticator(RP, ORIGIN)): Promise<Person> {
  const o = await call(app, "POST", "/api/enroll/options", { body: { id_token: `id:${sub}`, ticket: (await call(app, "POST", "/api/signin/start", { body: {} })).body.ticket } })
  expect(o.status, JSON.stringify(o.body)).toBe(200)
  const v = await call(app, "POST", "/api/enroll/verify", { body: { ticket: o.body.ticket, response: authn.create(o.body.options.challenge), device_name: sub } })
  expect(v.status, JSON.stringify(v.body)).toBe(200)
  return { sub, authn, token: v.body.device_token, deviceId: v.body.device_id }
}

/** A fresh instance (own database) with alice and bob enrolled; env credentials belong to alice. */
async function world(cfg: Partial<AppConfig> = {}, extra: Partial<Deps> = {}) {
  const db = await memoryDb()
  await migrate(db)
  const { privateKey } = await generateKeyPair("EdDSA", { extractable: true })
  const deps: Omit<Deps, "cfg"> = {
    db,
    signer: await receiptSigner({ ...(await exportJWK(privateKey)), kid: "t1" }, ORIGIN),
    policy: new Policy({ default_client: { per_hour: 1000, max_pending: 1000 }, resource_servers: { gw: { types: ["aval_action"] } } }),
    identity: { verify: async (t: string) => { if (!t.startsWith("id:")) throw new IdentityError("no"); return { subject: t.slice(3) } } },
    push: { kick() {}, notifyFailed: async () => 0, sendToDevice: async () => 0, allowedEndpoint: () => true },
    pollMs: 20,
    ...extra,
  }
  const base: AppConfig = { publicOrigin: ORIGIN, rpId: RP, internalHosts: [INT], clients: new Map([["agent-one", SECRET], ["gw", GW]]), defaultOwner: "alice", oidc: { issuer: "https://z", clientId: "c" }, vapidPublicKey: null, version: "test" }
  const appWith = (over: Partial<AppConfig> = {}) => createApp({ ...deps, cfg: { ...base, ...cfg, ...over } })
  const app = appWith()
  const alice = await enroll(app, "alice")
  const bob = await enroll(app, "bob")
  const as = (p: Person | string) => (method: string, path: string, body?: unknown) => call(app, method, path, { body, token: typeof p === "string" ? p : p.token })
  return { db, app, appWith, alice, bob, as, env: as(SECRET) }
}
type World = Awaited<ReturnType<typeof world>>

const job = (title = "Restart web", input: Record<string, unknown> = { service: "web" }) => ({ kind: "action", title, action: { tool: "deploy.run", input }, wait: 0 })

async function open(w: World, secret: string, body: Record<string, unknown> = job()): Promise<string> {
  const r = await w.as(secret)("POST", "/v2/requests", body)
  expect(r.status, JSON.stringify(r.body)).toBe(202)
  return r.body.id
}

async function inbox(w: World, p: Person): Promise<DecisionView[]> {
  const r = await w.as(p)("GET", "/api/inbox?since=0")
  expect(r.status).toBe(200)
  return r.body.decisions
}

async function newKey(w: World, p: Person, name: string): Promise<{ id: string; secret: string }> {
  const r = await w.as(p)("POST", "/api/agent-keys", { name })
  expect(r.status, JSON.stringify(r.body)).toBe(201)
  return r.body as { id: string; secret: string }
}

/** Approves `ids` (as seen in `p`'s inbox) with `p`'s passkey in one signed batch. */
async function approve(w: World, p: Person, ids: string[], signer: Person = p) {
  const views = (await inbox(w, p)).filter((v) => ids.includes(v.id))
  const items = []
  const sent = []
  for (const view of views) {
    const g = await buildGranted(view, { verdict: "approve" })
    items.push({ id: view.id, request_hash: view.request_hash, decision: g.decision, granted_hash: await grantedHash(g) })
    sent.push({ id: view.id, granted: g })
  }
  return w.as(p)("POST", "/api/batches", { items: sent, webauthn: signer.authn.get(await batchChallengeB64(items)) })
}

describe("ownership: requests", () => {
  let w: World
  let aliceReq: string
  let bobReq: string
  let bobKey: { id: string; secret: string }
  beforeAll(async () => {
    w = await world()
    bobKey = await newKey(w, w.bob, "laptop")
    aliceReq = await open(w, SECRET, job("Alice's deploy"))
    bobReq = await open(w, bobKey.secret, job("Bob's deploy"))
  })

  it("an env credential opens requests for the default owner; a person's key for that person", async () => {
    expect((await inbox(w, w.alice)).map((d) => d.id)).toEqual([aliceReq])
    expect((await inbox(w, w.bob)).map((d) => d.id)).toEqual([bobReq])
    expect((await inbox(w, w.bob))[0]!.origin.client).toBe("laptop")
    expect((await w.db.query("SELECT owner_subject FROM decisions WHERE id = $1", [bobReq])).rows[0]).toEqual({ owner_subject: "bob" })
  })

  it("a device cannot read, deny, nudge or sign another person's request", async () => {
    const bob = w.as(w.bob)
    expect((await bob("GET", `/api/decisions/${aliceReq}`)).status).toBe(404)
    expect((await bob("POST", `/api/decisions/${aliceReq}/deny`, { comment: "no" })).status).toBe(404)
    expect((await bob("POST", `/api/decisions/${aliceReq}/nudge`, {})).status).toBe(404)
    // a batch naming alice's request: it does not exist for bob
    const view = (await inbox(w, w.alice)).find((d) => d.id === aliceReq)!
    const g = await buildGranted(view, { verdict: "approve" })
    const items = [{ id: view.id, request_hash: view.request_hash, decision: g.decision, granted_hash: await grantedHash(g) }]
    const r = await bob("POST", "/api/batches", { items: [{ id: view.id, granted: g }], webauthn: w.bob.authn.get(await batchChallengeB64(items)) })
    expect(r.status).toBe(409)
    expect(r.body.error).toBe("batch_changed")
    expect((await w.as(w.alice)("GET", `/api/decisions/${aliceReq}`)).body.decision.state).toBe("delivered")
  })

  it("an agent only sees its owner's requests (on top of per-credential scoping)", async () => {
    const bobAgent = w.as(bobKey.secret)
    expect((await bobAgent("GET", `/v2/requests/${aliceReq}`)).status).toBe(404)
    expect((await bobAgent("POST", `/v2/requests/${aliceReq}/cancel`)).status).toBe(404)
    expect((await w.env("GET", `/v2/requests/${bobReq}`)).status).toBe(404)
    expect((await bobAgent("GET", "/v2/requests")).body.requests.map((r: { id: string }) => r.id)).toEqual([bobReq])
    expect((await w.env("GET", "/v2/requests")).body.requests.map((r: { id: string }) => r.id)).toEqual([aliceReq])
    // MCP: same service, same scoping
    const mcp = await w.app.request("/mcp", {
      method: "POST",
      headers: { host: INT, authorization: `Bearer ${bobKey.secret}`, "content-type": "application/json", accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "get_request", arguments: { id: aliceReq, wait: 0 } } }),
    })
    expect(await mcp.text()).toMatch(/unknown request/)
  })

  it("receipts carry the owner; a resource server only consumes its owner's receipts", async () => {
    expect((await approve(w, w.bob, [bobReq])).status).toBe(200)
    expect((await approve(w, w.alice, [aliceReq])).status).toBe(200)
    const bobDone = await w.as(bobKey.secret)("GET", `/v2/requests/${bobReq}`)
    const aliceDone = await w.env("GET", `/v2/requests/${aliceReq}`)
    expect(decodeJwt(bobDone.body.receipt)).toMatchObject({ sub: "bob", owner: "bob", aud: "bob/laptop" }) // agent keys: unique per person
    expect(decodeJwt(aliceDone.body.receipt)).toMatchObject({ sub: "alice", owner: "alice", aud: "agent-one" })
    const action = { type: "aval_action", tool: "deploy.run", input: { service: "web" } }
    // the env resource server acts for the default owner (alice)
    const no = await call(w.app, "POST", "/rs/grants/consume", { token: GW, body: { receipt: bobDone.body.receipt, action } })
    expect(no.status).toBe(404)
    const ok = await call(w.app, "POST", "/rs/grants/consume", { token: GW, body: { receipt: aliceDone.body.receipt, action } })
    expect(ok.status, JSON.stringify(ok.body)).toBe(200)
    expect((await call(w.app, "POST", `/rs/decisions/${bobReq}/result`, { token: GW, body: { status: "ok" } })).status).toBe(409)
  })

  it("a webhook payload names the owner", async () => {
    const { decisionData } = await import("../src/server/webhooks.js")
    const row = (await w.db.query("SELECT * FROM decisions WHERE id = $1", [bobReq])).rows[0] as never
    expect(decisionData(row, ORIGIN, false).owner).toBe("bob")
  })
})

describe("ownership: devices, standing approvals, keys", () => {
  let w: World
  beforeAll(async () => {
    w = await world()
  })

  it("each person lists and revokes only their own devices", async () => {
    const mine = await w.as(w.bob)("GET", "/api/devices")
    expect(mine.body.devices.map((d: { id: string }) => d.id)).toEqual([w.bob.deviceId])
    expect((await w.as(w.bob)("POST", `/api/devices/${w.alice.deviceId}/revoke`, {})).status).toBe(404)
    expect((await w.as(w.alice)("GET", "/api/inbox")).status).toBe(200)
  })

  it("standing approvals follow the decision's owner", async () => {
    const id = await open(w, SECRET, { ...job("Rotate logs", { name: "logs" }), standing: { uses: 3 } })
    expect((await approve(w, w.alice, [id])).status).toBe(200)
    const aliceList = (await w.as(w.alice)("GET", "/api/standing")).body.standing
    expect(aliceList).toHaveLength(1)
    expect((await w.as(w.bob)("GET", "/api/standing")).body.standing).toEqual([])
    expect((await w.as(w.bob)("POST", `/api/standing/${aliceList[0].id}/revoke`, {})).status).toBe(404)
    // alice's agent: approved at once; bob's agent asking the very same thing: goes to bob
    const again = await w.env("POST", "/v2/requests", job("Rotate logs", { name: "logs" }))
    expect(again.body).toMatchObject({ state: "approved", decided_via: "standing" })
    expect(decodeJwt(again.body.receipt)).toMatchObject({ owner: "alice" })
    const bobKey = await newKey(w, w.bob, "cron")
    expect((await w.as(bobKey.secret)("POST", "/v2/requests", job("Rotate logs", { name: "logs" }))).status).toBe(202)
    expect((await w.db.query("SELECT owner_subject FROM standing_approvals")).rows).toEqual([{ owner_subject: "alice" }])
  })

  it("agent keys: create (secret once), use, list, revoke, per person", async () => {
    const k = await newKey(w, w.bob, "claude-code")
    expect(k.secret).toMatch(/^avk_/)
    const list = await w.as(w.bob)("GET", "/api/agent-keys")
    expect(list.body.keys.map((x: { name: string }) => x.name)).toContain("claude-code")
    expect(JSON.stringify(list.body)).not.toContain(k.secret)
    expect(list.body.mcp_url).toBe(`https://${INT}/mcp`)
    expect((await w.as(w.alice)("GET", "/api/agent-keys")).body.keys).toEqual([])
    expect((await w.as(w.alice)("POST", `/api/agent-keys/${k.id}/revoke`, {})).status).toBe(404)
    expect((await w.as(w.bob)("POST", "/api/agent-keys", { name: "claude-code" })).status).toBe(409)
    expect((await w.as(w.bob)("POST", "/api/agent-keys", { name: "agent-one" })).status).toBe(400) // env credential name
    expect((await w.as(w.bob)("POST", "/api/agent-keys", { name: "gw" })).status).toBe(400) // resource server name
    expect((await w.as(w.bob)("POST", "/api/agent-keys", { name: "Bad Name!" })).status).toBe(400)
    expect((await w.as(w.alice)("POST", "/api/agent-keys", { name: "claude-code" })).status).toBe(201) // names are per person
    // stored hashed only
    expect((await w.db.query("SELECT 1 FROM agent_credentials WHERE secret_sha256 = $1", [k.secret])).rows).toHaveLength(0)
    expect((await w.as(k.secret)("GET", "/v2/requests")).status).toBe(200)
    expect((await w.db.query("SELECT last_used_at FROM agent_credentials WHERE id = $1", [k.id])).rows[0]!.last_used_at).not.toBeNull()
    expect((await w.as(w.bob)("POST", `/api/agent-keys/${k.id}/revoke`, {})).status).toBe(200)
    expect((await w.as(k.secret)("GET", "/v2/requests")).status).toBe(401)
    expect((await w.as("avk_unknown")("GET", "/v2/requests")).status).toBe(401)
  })

  it("a push endpoint or APNs token of another person's live device is not taken over", async () => {
    const token = "a".repeat(64)
    expect((await w.as(w.alice)("POST", "/api/push/apns", { token, env: "sandbox" })).status).toBe(200)
    const steal = await w.as(w.bob)("POST", "/api/push/apns", { token, env: "sandbox" })
    expect(steal.status).toBe(409)
    expect((await w.db.query("SELECT device_id FROM apns_tokens WHERE token = $1", [token])).rows[0]).toEqual({ device_id: w.alice.deviceId })
    const endpoint = "https://web.push.apple.com/abc"
    expect((await w.as(w.alice)("POST", "/api/push/subscribe", { endpoint, keys: { p256dh: "p", auth: "a" } })).status).toBe(200)
    expect((await w.as(w.bob)("POST", "/api/push/subscribe", { endpoint, keys: { p256dh: "p", auth: "a" } })).status).toBe(409)
    // the same person's other device may take it (same browser, enrolled again)
    const alice2 = await enroll(w.app, "alice")
    expect((await w.as(alice2)("POST", "/api/push/subscribe", { endpoint, keys: { p256dh: "p", auth: "a" } })).status).toBe(200)
  })
})

/** A watch key as the Secure Enclave holds it (raw X9.63 public key, ES256 raw r||s signatures). */
class SoftWatch {
  private key: KeyObject = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey
  get publicKey(): string {
    const jwk = createPublicKey(this.key).export({ format: "jwk" }) as { x: string; y: string }
    return b64url(new Uint8Array([4, ...fromB64url(jwk.x), ...fromB64url(jwk.y)]))
  }
  sign(msg: string): string {
    return b64url(new Uint8Array(nodeSign("sha256", Buffer.from(msg), { key: this.key, dsaEncoding: "ieee-p1363" })))
  }
}

describe("ownership: watch enrollment", () => {
  it("the watch belongs to whoever approved its code; nobody else sees it or its code afterwards", async () => {
    const w = await world()
    const aliceReq = await open(w, SECRET, job("Alice's"))
    const bobKey = await newKey(w, w.bob, "laptop")
    await open(w, bobKey.secret, job("Bob's"))
    const watch = new SoftWatch()
    const s = await call(w.app, "POST", "/api/watch/enroll/start", { body: { public_key: watch.publicKey, name: "Alice's watch" } })
    expect(s.status).toBe(200)
    const l = await w.as(w.alice)("POST", "/api/watch/enroll/lookup", { code: s.body.code })
    const challenge = await watchEnrollChallengeB64(s.body.code, l.body.public_key_sha256)
    // bob's passkey cannot approve on alice's device token
    expect((await w.as(w.alice)("POST", "/api/watch/enroll/approve", { code: s.body.code, webauthn: w.bob.authn.get(challenge) })).status).toBe(401)
    expect((await w.as(w.alice)("POST", "/api/watch/enroll/approve", { code: s.body.code, webauthn: w.alice.authn.get(challenge) })).status).toBe(200)
    expect((await w.as(w.bob)("POST", "/api/watch/enroll/lookup", { code: s.body.code })).status).toBe(404)
    expect((await w.as(w.bob)("POST", "/api/watch/enroll/approve", { code: s.body.code, webauthn: w.bob.authn.get(challenge) })).status).toBe(404)
    const p = await call(w.app, "POST", "/api/watch/enroll/poll", { body: { ticket: s.body.ticket, sig: watch.sign(WATCH_POLL_PREFIX + s.body.ticket) } })
    expect(p.body.status).toBe("approved")
    const watchInbox = await w.as(p.body.device_token)("GET", "/api/inbox?open=1")
    expect(watchInbox.body.decisions.map((d: { id: string }) => d.id)).toEqual([aliceReq])
    expect((await w.as(p.body.device_token)("GET", "/api/agent-keys")).status).toBe(403) // a watch does not manage keys
    expect((await w.as(w.bob)("GET", "/api/devices")).body.devices.map((d: { id: string }) => d.id)).toEqual([w.bob.deviceId])
    expect((await w.as(w.alice)("GET", "/api/devices")).body.devices.map((d: { kind: string }) => d.kind).sort()).toEqual(["watch", "web"])
  })
})

describe("ownership: notifications", () => {
  it("each owner's requests push to that owner's devices only, summarized per owner", async () => {
    const sent: { token: string; payload: PushPayload }[] = []
    const apns: ApnsSender = { send: async (token, _env, payload) => (sent.push({ token, payload }), { ok: true, status: 200, gone: false }), close() {} }
    const w = await world()
    const notifier = createNotifier({ db: w.db, vapid: null, apns, emitter: { decision: async () => {}, batch: async () => {}, person: async () => {} }, deliverer: { deliverDue: async () => 0 }, cfg: { tz: "UTC", digestHours: [], showTitle: true } })
    const aliceTok = "a".repeat(64)
    const bobTok = "b".repeat(64)
    expect((await w.as(w.alice)("POST", "/api/push/apns", { token: aliceTok, env: "production" })).status).toBe(200)
    expect((await w.as(w.bob)("POST", "/api/push/apns", { token: bobTok, env: "production" })).status).toBe(200)
    const bobKey = await newKey(w, w.bob, "laptop")
    const a1 = await open(w, SECRET, job("Alice one"))
    await open(w, SECRET, job("Alice two"))
    const b1 = await open(w, bobKey.secret, job("Bob one"))
    await notifier.tick()
    const toAlice = sent.filter((s) => s.token === aliceTok)
    const toBob = sent.filter((s) => s.token === bobTok)
    expect(toAlice).toHaveLength(1)
    expect(toBob).toHaveLength(1)
    expect(toAlice[0]!.payload).toMatchObject({ title: "Aval · 2 decisions", count: 2, url: "/" })
    expect(toBob[0]!.payload).toMatchObject({ body: "Bob one", count: 1, url: `/d/${b1}` })
    expect(JSON.stringify(toAlice)).not.toContain("Bob")
    // nudge: only the caller's own devices, only for their own request
    expect((await w.as(w.bob)("POST", `/api/decisions/${a1}/nudge`, {})).status).toBe(404)
  })
})

describe("ownership: failed execution", () => {
  /** A world whose app pushes failures through a real notifier (APNs recorded), under a path prefix. */
  async function failWorld(showTitle = true) {
    const sent: { token: string; payload: PushPayload; urgent: boolean }[] = []
    const apns: ApnsSender = { send: async (token, _env, payload, urgent) => (sent.push({ token, payload, urgent }), { ok: true, status: 200, gone: false }), close() {} }
    const holder: { n?: ReturnType<typeof createNotifier> } = {}
    const pending: Promise<number>[] = []
    const w = await world({}, {
      push: {
        kick() {},
        sendToDevice: async () => 0,
        notifyFailed: (row) => {
          const p = holder.n!.notifyFailed(row)
          pending.push(p)
          return p
        },
        allowedEndpoint: () => true,
      },
    })
    holder.n = createNotifier({ db: w.db, vapid: null, apns, emitter: { decision: async () => {}, batch: async () => {}, person: async () => {} }, deliverer: { deliverDue: async () => 0 }, cfg: { tz: "UTC", digestHours: [], showTitle }, basePath: "/a" })
    const aliceTok = "a".repeat(64)
    const bobTok = "b".repeat(64)
    expect((await w.as(w.alice)("POST", "/api/push/apns", { token: aliceTok, env: "production" })).status).toBe(200)
    expect((await w.as(w.bob)("POST", "/api/push/apns", { token: bobTok, env: "production" })).status).toBe(200)
    const settle = () => Promise.all(pending.splice(0))
    return { w, sent, aliceTok, bobTok, settle }
  }

  it("a failed result pushes to the owner's devices only; an ok result pushes nothing", async () => {
    const { w, sent, aliceTok, bobTok, settle } = await failWorld()
    const bobKey = await newKey(w, w.bob, "laptop")
    const a1 = await open(w, SECRET, job("Alice deploy"))
    const a2 = await open(w, SECRET, job("Alice restart"))
    const b1 = await open(w, bobKey.secret, job("Bob deploy"))
    expect((await approve(w, w.alice, [a1, a2])).status).toBe(200)
    expect((await approve(w, w.bob, [b1])).status).toBe(200)

    const ok = await w.as(SECRET)("POST", `/v2/requests/${a2}/result`, { status: "ok", summary: "restarted" })
    expect(ok.status, JSON.stringify(ok.body)).toBe(200)
    await settle()
    expect(sent).toHaveLength(0)

    const failed = await w.as(SECRET)("POST", `/v2/requests/${a1}/result`, { status: "failed", exit_code: 2, summary: "disk full" })
    expect(failed.status, JSON.stringify(failed.body)).toBe(200)
    await settle()
    expect(sent).toHaveLength(1)
    expect(sent[0]!.token).toBe(aliceTok)
    expect(sent[0]!.urgent).toBe(false)
    expect(sent[0]!.payload).toEqual({ title: "Failed: Alice deploy", body: "disk full", url: `/a/d/${a1}`, tag: `aval-failed-${a1}` })
    expect(JSON.stringify(sent)).not.toContain(bobTok)

    // bob's own failure reaches bob only, with a generic body when the agent sent no summary
    expect((await w.as(bobKey.secret)("POST", `/v2/requests/${b1}/result`, { status: "failed" })).status).toBe(200)
    await settle()
    expect(sent).toHaveLength(2)
    expect(sent[1]!.token).toBe(bobTok)
    expect(sent[1]!.payload).toMatchObject({ title: "Failed: Bob deploy", body: "laptop reported that the approved action failed.", url: `/a/d/${b1}` })
    expect(JSON.stringify(sent[1])).not.toContain("Alice")
    const ev = await w.db.query<{ data: { sent: number; reason: string } }>("SELECT data FROM events WHERE decision_id = $1 AND kind = 'push'", [b1])
    expect(ev.rows.map((r) => r.data)).toEqual([{ sent: 1, reason: "failed" }])
  })

  it("hides the title and the summary when push titles are off; skips rows without an owner", async () => {
    const { w, sent, settle } = await failWorld(false)
    const a1 = await open(w, SECRET, job("Alice deploy"))
    expect((await approve(w, w.alice, [a1])).status).toBe(200)
    expect((await w.as(SECRET)("POST", `/v2/requests/${a1}/result`, { status: "failed", summary: "secret detail" })).status).toBe(200)
    await settle()
    expect(sent).toHaveLength(1)
    expect(sent[0]!.payload).toEqual({ title: "Aval", body: "An approved request failed to run.", url: `/a/d/${a1}`, tag: `aval-failed-${a1}` })
    const notifier = createNotifier({ db: w.db, vapid: null, apns: null, emitter: { decision: async () => {}, batch: async () => {}, person: async () => {} }, deliverer: { deliverDue: async () => 0 } })
    expect(await notifier.notifyFailed({ id: a1, client: "agent-one", owner_subject: null, binding_message: "x", result: { status: "failed", at: new Date().toISOString() } })).toBe(0)
  })
})

describe("ownership: after a failed execution (dismiss, retry)", () => {
  const CB = "https://callbacks.example.test/aval"
  /** Open sign-up, an instance webhook without origins (owner guard), callbacks captured, failure pushes counted. */
  async function retryWorld() {
    const pushed: string[] = []
    const hooks = parseWebhooks(JSON.stringify([{ id: "all", url: "https://hooks.example.test/all", secret: "s" }]))
    const w = await world({ openSignup: true, callbackAllowPrivate: true }, {
      emitter: createEmitter(hooks, ORIGIN, { defaultOwner: "alice", openSignup: true }),
      push: { kick() {}, sendToDevice: async () => 0, notifyFailed: async (row) => (pushed.push(row.id), 1), allowedEndpoint: () => true },
    })
    const received: { headers: Record<string, string>; body: string }[] = []
    const fetchImpl = (async (_url: string, init?: RequestInit) => {
      received.push({ headers: Object.fromEntries(new Headers(init?.headers).entries()), body: String(init?.body) })
      return new Response("ok", { status: 200 })
    }) as typeof fetch
    const { privateKey } = await generateKeyPair("EdDSA", { extractable: true })
    const callbacks = createCallbackDeliverer({ db: w.db, receipts: createReceipts(w.db, await receiptSigner({ ...(await exportJWK(privateKey)), kid: "t9" }, ORIGIN)), allowPrivate: true, publicOrigin: ORIGIN, fetchImpl })
    /** Opens, approves and reports a failed run; returns the id and the callback secret. */
    const failed = async (secret: string, p: Person, title: string) => {
      const r = await w.as(secret)("POST", "/v2/requests", { ...job(title), callback: { url: CB } })
      expect(r.status, JSON.stringify(r.body)).toBe(202)
      expect((await approve(w, p, [r.body.id])).status).toBe(200)
      expect((await w.as(secret)("POST", `/v2/requests/${r.body.id}/result`, { status: "failed", exit_code: 3, summary: "disk full" })).status).toBe(200)
      return { id: r.body.id as string, cbSecret: r.body.callback_secret as string }
    }
    const view = async (p: Person, id: string) => (await inbox(w, p)).find((d) => d.id === id)!
    return { w, pushed, received, callbacks, failed, view }
  }

  it("dismiss: owner only, leaves the inbox section, history keeps the failure; a new failure comes back", async () => {
    const { w, failed, view } = await retryWorld()
    const { id } = await failed(SECRET, w.alice, "Alice deploy")
    expect(await view(w.alice, id)).toMatchObject({ result: { status: "failed" }, failure_dismissed_at: null, retry_requested_at: null })
    expect((await w.as(w.bob)("POST", `/api/decisions/${id}/dismiss`, {})).status).toBe(404)
    const before = await w.as(w.alice)("GET", "/api/inbox?since=0")
    const d = await w.as(w.alice)("POST", `/api/decisions/${id}/dismiss`, {})
    expect(d.status, JSON.stringify(d.body)).toBe(200)
    expect(d.body.decision.failure_dismissed_at).toEqual(expect.any(String))
    // the device's incremental sync sees the change; the failure itself stays (history badge)
    const after = await w.as(w.alice)("GET", `/api/inbox?since=${before.body.cursor}`)
    expect(after.body.decisions.map((x: DecisionView) => x.id)).toEqual([id])
    expect(after.body.decisions[0]).toMatchObject({ result: { status: "failed", summary: "disk full" }, failure_dismissed_at: d.body.decision.failure_dismissed_at })
    // again: same answer, no new event
    expect((await w.as(w.alice)("POST", `/api/decisions/${id}/dismiss`, {})).body.decision.failure_dismissed_at).toBe(d.body.decision.failure_dismissed_at)
    const ev = await w.db.query<{ kind: string; data: { by: string } }>("SELECT kind, data FROM events WHERE decision_id = $1 AND kind = 'failure_dismissed'", [id])
    expect(ev.rows).toEqual([{ kind: "failure_dismissed", data: { by: w.alice.deviceId } }])
    // the agent reports again and fails again: back in the section
    expect((await w.env("POST", `/v2/requests/${id}/result`, { status: "failed", summary: "still full" })).status).toBe(200)
    expect(await view(w.alice, id)).toMatchObject({ result: { summary: "still full" }, failure_dismissed_at: null })
    // nothing to dismiss on a pending request or a successful run
    const open1 = await open(w, SECRET, job("Pending one"))
    expect((await w.as(w.alice)("POST", `/api/decisions/${open1}/dismiss`, {})).body.error).toBe("not_failed")
    expect((await w.env("POST", `/v2/requests/${id}/result`, { status: "ok" })).status).toBe(200)
    const ok = await w.as(w.alice)("POST", `/api/decisions/${id}/dismiss`, {})
    expect([ok.status, ok.body.error]).toEqual([409, "not_failed"])
  })

  it("retry: recorded, signed callback signal, webhook, GET and filter; one pending at a time; a new result answers it", async () => {
    const { w, pushed, received, callbacks, failed, view } = await retryWorld()
    const { id, cbSecret } = await failed(SECRET, w.alice, "Alice deploy")
    expect(pushed).toEqual([id])
    expect(await callbacks.deliverDue()).toBe(1) // the final callback (approved)
    received.length = 0
    await w.db.query("DELETE FROM webhook_deliveries")

    // not this person's request; not failed
    expect((await w.as(w.bob)("POST", `/api/decisions/${id}/retry`, {})).status).toBe(404)
    const open1 = await open(w, SECRET, job("Pending one"))
    const notFailed = await w.as(w.alice)("POST", `/api/decisions/${open1}/retry`, {})
    expect([notFailed.status, notFailed.body.error]).toEqual([409, "not_failed"])
    expect((await w.db.query("SELECT 1 FROM webhook_deliveries WHERE event_type = 'decision.retry_requested'")).rowCount).toBe(0)

    const r = await w.as(w.alice)("POST", `/api/decisions/${id}/retry`, {})
    expect(r.status, JSON.stringify(r.body)).toBe(200)
    const at = r.body.decision.retry_requested_at as string
    expect(at).toEqual(expect.any(String))
    expect(await view(w.alice, id)).toMatchObject({ retry_requested_at: at, result: { status: "failed" } })
    const again = await w.as(w.alice)("POST", `/api/decisions/${id}/retry`, {})
    expect([again.status, again.body.error, again.body.retry_requested_at]).toEqual([409, "retry_pending", at])
    const ev = await w.db.query<{ data: { by: string } }>("SELECT data FROM events WHERE decision_id = $1 AND kind = 'retry_requested'", [id])
    expect(ev.rows.map((x) => x.data)).toEqual([{ by: w.alice.deviceId }])

    // instance webhook (alice is the default owner)
    const hooks = (await w.db.query<{ event_type: string; body: string }>("SELECT event_type, body FROM webhook_deliveries WHERE decision_id = $1", [id])).rows
    expect(hooks.map((h) => h.event_type)).toEqual(["decision.retry_requested"])
    expect(JSON.parse(hooks[0]!.body).data.decision).toMatchObject({ id, state: "approved", result: { status: "failed" }, retry_requested_at: at })

    // callback signal: Standard Webhooks signature with the request's secret, the result object plus event
    expect(await callbacks.deliverDue()).toBe(1)
    expect(await callbacks.deliverDue()).toBe(0)
    expect(received).toHaveLength(1)
    const msg = received[0]!
    expect(verify(cbSecret, { id: msg.headers["webhook-id"]!, timestamp: msg.headers["webhook-timestamp"]!, signature: msg.headers["webhook-signature"]! }, msg.body)).toBe(true)
    const body = JSON.parse(msg.body)
    expect(body).toMatchObject({ event: "retry_requested", id, state: "approved", retry_requested_at: at, execution: { status: "failed", summary: "disk full" } })
    expect(body.receipt).toEqual(expect.any(String))
    const delivered = await w.db.query<{ data: Record<string, unknown> }>("SELECT data FROM events WHERE decision_id = $1 AND kind = 'callback_delivered' ORDER BY id", [id])
    expect(delivered.rows.map((x) => x.data)).toEqual([{ attempts: 1 }, { event: "retry_requested", attempts: 1 }])

    // the agent sees it in GET and with the filter
    expect((await w.env("GET", `/v2/requests/${id}`)).body).toMatchObject({ retry_requested_at: at })
    expect((await w.env("GET", "/v2/requests?retry_requested=true")).body.requests.map((x: { id: string }) => x.id)).toEqual([id])
    expect((await w.env("GET", "/v2/requests?retry_requested=false")).body.requests.map((x: { id: string }) => x.id)).not.toContain(id)

    // it retries and fails again: pushed again, back in the section, the retry request is answered
    expect((await w.env("POST", `/v2/requests/${id}/result`, { status: "failed", summary: "still full" })).status).toBe(200)
    expect(pushed).toEqual([id, id])
    expect(await view(w.alice, id)).toMatchObject({ retry_requested_at: null, failure_dismissed_at: null, result: { summary: "still full" } })
    expect((await w.env("GET", `/v2/requests/${id}`)).body.retry_requested_at).toBeNull()
    expect((await w.env("GET", "/v2/requests?retry_requested=true")).body.requests).toEqual([])
    // so a new retry request is allowed; then an ok result clears it
    expect((await w.as(w.alice)("POST", `/api/decisions/${id}/retry`, {})).status).toBe(200)
    expect((await w.env("POST", `/v2/requests/${id}/result`, { status: "ok", summary: "done" })).status).toBe(200)
    expect(pushed).toEqual([id, id])
    expect(await view(w.alice, id)).toMatchObject({ result: { status: "ok" } })
    expect((await w.env("GET", `/v2/requests/${id}`)).body).toMatchObject({ retry_requested_at: null, execution: { status: "ok" } })
    expect((await w.as(w.alice)("POST", `/api/decisions/${id}/retry`, {})).body.error).toBe("not_failed")
  })

  it("retry on another person's request (open sign-up): their callback, no instance webhook", async () => {
    const { w, received, callbacks, failed } = await retryWorld()
    const bobKey = await newKey(w, w.bob, "laptop")
    const { id } = await failed(bobKey.secret, w.bob, "Bob deploy")
    expect((await w.as(w.alice)("POST", `/api/decisions/${id}/retry`, {})).status).toBe(404)
    expect((await w.as(w.bob)("POST", `/api/decisions/${id}/retry`, {})).status).toBe(200)
    expect((await w.db.query("SELECT 1 FROM webhook_deliveries")).rowCount).toBe(0)
    await callbacks.deliverDue()
    expect(received.map((m) => JSON.parse(m.body).event ?? "final").sort()).toEqual(["final", "retry_requested"])
    expect((await w.as(bobKey.secret)("GET", "/v2/requests?retry_requested=true")).body.requests.map((x: { id: string }) => x.id)).toEqual([id])
  })
})

describe("people management", () => {
  let server: Server
  let issuer = ""
  let key: CryptoKey
  beforeAll(async () => {
    const pair = await generateKeyPair("RS256", { extractable: true })
    key = pair.privateKey
    const jwk = { ...(await exportJWK(pair.publicKey)), kid: "k1", alg: "RS256", use: "sig" }
    server = createServer((req, res) => {
      res.setHeader("content-type", "application/json")
      if (req.url === "/.well-known/openid-configuration") res.end(JSON.stringify({ issuer, jwks_uri: `${issuer}/jwks` }))
      else if (req.url === "/jwks") res.end(JSON.stringify({ keys: [jwk] }))
      else res.writeHead(404).end("{}")
    })
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r))
    issuer = `http://127.0.0.1:${(server.address() as { port: number }).port}`
  })
  afterAll(() => new Promise<void>((r) => server.close(() => r())))
  const idToken = (sub: string) => new SignJWT({ sub, nonce: "n" }).setProtectedHeader({ alg: "RS256", kid: "k1" }).setIssuer(issuer).setAudience("aval").setIssuedAt().setExpirationTime("5m").sign(key)

  it("open signup off: only listed subjects enroll; on: any subject of the issuer", async () => {
    const closed = oidcVerifier({ issuer, clientId: "aval", allowedSubjects: ["alice"], maxAgeS: 600 })
    expect((await closed.verify(await idToken("alice"), "n")).subject).toBe("alice")
    await expect(closed.verify(await idToken("carol"), "n")).rejects.toThrow(/cannot approve/)
    const openV = oidcVerifier({ issuer, clientId: "aval", allowedSubjects: [], maxAgeS: 600, openSignup: true })
    expect((await openV.verify(await idToken("carol"), "n")).subject).toBe("carol")
  })

  it("open signup also lifts the allow-list check on devices and agent keys", async () => {
    const w = await world()
    const bobKey = await newKey(w, w.bob, "laptop")
    const listed = w.appWith({ allowedSubjects: ["alice"] })
    expect((await call(listed, "GET", "/api/inbox", { token: w.bob.token })).status).toBe(403)
    expect((await call(listed, "GET", "/v2/requests", { token: bobKey.secret })).status).toBe(403)
    const signup = w.appWith({ allowedSubjects: ["alice"], openSignup: true })
    expect((await call(signup, "GET", "/api/inbox", { token: w.bob.token })).status).toBe(200)
    expect((await call(signup, "GET", "/v2/requests", { token: bobKey.secret })).status).toBe(200)
  })

  it("env credentials: AVAL_DEFAULT_OWNER, else the only allowed subject, else refused", async () => {
    const w = await world()
    const onlyBob = w.appWith({ defaultOwner: null, allowedSubjects: ["bob"] })
    const r = await call(onlyBob, "POST", "/v2/requests", { token: SECRET, body: job("For bob") })
    expect(r.status).toBe(202)
    expect((await inbox(w, w.bob)).map((d) => d.id)).toEqual([r.body.id])
    const nobody = w.appWith({ defaultOwner: null, allowedSubjects: ["alice", "bob"] })
    const refused = await call(nobody, "POST", "/v2/requests", { token: SECRET, body: job() })
    expect(refused.status).toBe(401)
    expect(refused.body.error_description).toMatch(/AVAL_DEFAULT_OWNER/)
    expect((await call(nobody, "POST", "/rs/grants/consume", { token: GW, body: {} })).status).toBe(401)
  })

  it("account deletion takes a fresh passkey assertion and removes only that person's data", async () => {
    const w = await world()
    const bobKey = await newKey(w, w.bob, "laptop")
    const bobReq = await open(w, bobKey.secret, { ...job("Bob's"), standing: { uses: 2 } })
    expect((await approve(w, w.bob, [bobReq])).status).toBe(200)
    const aliceReq = await open(w, SECRET, job("Alice's"))
    const bob = w.as(w.bob)
    // wrong person's passkey, missing ticket, ticket of another person
    const o = await bob("POST", "/api/me/delete/options", {})
    expect(o.status).toBe(200)
    expect((await bob("POST", "/api/me/delete", { ticket: o.body.ticket, webauthn: w.alice.authn.get(o.body.options.challenge) })).status).toBe(401)
    expect((await bob("POST", "/api/me/delete", { ticket: "nope", webauthn: w.bob.authn.get("x") })).status).toBe(400)
    const aliceTicket = await w.as(w.alice)("POST", "/api/me/delete/options", {})
    expect((await bob("POST", "/api/me/delete", { ticket: aliceTicket.body.ticket, webauthn: w.bob.authn.get(aliceTicket.body.options.challenge) })).status).toBe(400)
    const o2 = await bob("POST", "/api/me/delete/options", {})
    const d = await bob("POST", "/api/me/delete", { ticket: o2.body.ticket, webauthn: w.bob.authn.get(o2.body.options.challenge) })
    expect(d.status, JSON.stringify(d.body)).toBe(200)
    expect(d.body.deleted).toMatchObject({ decisions: 1, devices: 1, passkeys: 1, agent_keys: 1 })
    expect((await bob("GET", "/api/inbox")).status).toBe(401)
    expect((await w.as(bobKey.secret)("GET", "/v2/requests")).status).toBe(401)
    for (const [table, col] of [["decisions", "owner_subject"], ["standing_approvals", "owner_subject"], ["devices", "subject"], ["credentials", "subject"], ["agent_credentials", "owner_subject"]]) {
      expect((await w.db.query(`SELECT 1 FROM ${table} WHERE ${col} = 'bob'`)).rows, table).toHaveLength(0)
    }
    expect((await w.db.query("SELECT 1 FROM grants WHERE decision_id = $1", [bobReq])).rows).toHaveLength(0)
    expect((await inbox(w, w.alice)).map((x) => x.id)).toEqual([aliceReq])
    expect((await w.db.query("SELECT 1 FROM events WHERE kind = 'account_deleted'")).rows).toHaveLength(1)
  })
})

describe("agent routes exposure", () => {
  it("internal (default): /v2 and /mcp answer 404 on the public host", async () => {
    const w = await world()
    expect((await call(w.app, "GET", "/v2/requests", { token: SECRET, host: RP })).status).toBe(404)
    expect((await call(w.app, "POST", "/mcp", { token: SECRET, host: RP, body: {} })).status).toBe(404)
    expect((await call(w.app, "GET", "/v2/requests", { token: SECRET })).status).toBe(200)
  })

  it("public: served on the public host with per-address and per-credential limits; /rs stays internal", async () => {
    const w = await world({ agentRoutes: "public", agentRateLimit: 3, clientIpHeader: "x-real-ip" })
    const k = await newKey(w, w.alice, "laptop")
    expect((await w.as(w.alice)("GET", "/api/agent-keys")).body.agent_base_url).toBe(ORIGIN)
    const pub = async (token: string, ip: string) =>
      (await w.app.request("/v2/requests", { headers: { host: RP, authorization: `Bearer ${token}`, "x-real-ip": ip } })).status
    expect(await pub(k.secret, "10.0.0.1")).toBe(200)
    expect(await pub(k.secret, "10.0.0.1")).toBe(200)
    expect(await pub(k.secret, "10.0.0.1")).toBe(200)
    expect(await pub(k.secret, "10.0.0.1")).toBe(429) // per address
    expect(await pub(k.secret, "10.0.0.2")).toBe(429) // per credential, from another address
    expect(await pub(SECRET, "10.0.0.3")).toBe(200) // another credential, another address
    // internal host: not limited
    for (let i = 0; i < 5; i++) expect((await call(w.app, "GET", "/v2/requests", { token: k.secret })).status).toBe(200)
    expect((await call(w.app, "POST", "/rs/grants/consume", { token: GW, host: RP, body: {} })).status).toBe(404)
    // body limit still applies
    const big = await w.app.request("/v2/requests", { method: "POST", headers: { host: RP, authorization: `Bearer ${SECRET}`, "content-type": "application/json", "x-real-ip": "10.0.0.9" }, body: JSON.stringify({ x: "a".repeat(300_000) }) })
    expect(big.status).toBe(413)
  })
})

describe("migration", () => {
  it("gives rows from before ownership the default owner, idempotently", async () => {
    const db: Db = await memoryDb()
    await migrate(db)
    const id = await insertLegacy(db, [LEGACY_DETAILS.bash], { state: "approved" })
    await db.query("INSERT INTO standing_approvals (id, client, hash, kind, tool, input, title, decision_id) VALUES ('S-1','agent-one','h','action','t','{}','x',$1)", [id])
    await migrate(db) // no default owner: stays unowned
    expect((await db.query("SELECT owner_subject FROM decisions WHERE id = $1", [id])).rows[0]).toEqual({ owner_subject: null })
    await migrate(db, { defaultOwner: "alice" })
    expect((await db.query("SELECT owner_subject FROM decisions WHERE id = $1", [id])).rows[0]).toEqual({ owner_subject: "alice" })
    expect((await db.query("SELECT owner_subject FROM standing_approvals WHERE id = 'S-1'")).rows[0]).toEqual({ owner_subject: "alice" })
    await migrate(db, { defaultOwner: "bob" }) // already owned: untouched
    expect((await db.query("SELECT owner_subject FROM decisions WHERE id = $1", [id])).rows[0]).toEqual({ owner_subject: "alice" })
  })
})
