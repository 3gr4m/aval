// SPDX-License-Identifier: AGPL-3.0-only
// Guards for an instance open to sign-up: each ticket serves one flow, blocked people, bounded
// delivery (push, callbacks), the rate limiter and client address, MCP batches, account deletion
// completeness and smaller hardening. Same harness as signup.test.ts.
import { exportJWK, generateKeyPair } from "jose"
import { describe, expect, it } from "vitest"
import { batchChallengeB64, buildGranted, grantedHash } from "../src/core/aval.js"
import type { DecisionView } from "../src/core/types.js"
import { createApp, type AppConfig, type Deps } from "../src/server/app.js"
import { migrate } from "../src/server/db.js"
import { IdentityError } from "../src/server/identity.js"
import { addressBucket, RateLimiter } from "../src/server/limits.js"
import { Policy } from "../src/server/policy.js"
import { createNotifier, MAX_PUSH_FAILURES, type PushPayload } from "../src/server/push.js"
import { purgeRetention } from "../src/server/retention.js"
import { createEmitter, parseWebhooks } from "../src/server/webhooks.js"
import { CALLBACK_NO_ANSWER_ATTEMPTS, createCallbackDeliverer } from "../src/server/callbacks.js"
import { createReceipts, receiptSigner } from "../src/server/receipts.js"
import { memoryDb } from "./helpers/pglite.js"
import { SoftAuthenticator } from "./helpers/softauthn.js"
import { confirmWithPasskey, createPasskey, enrollWithPasskey, signIn, type Post } from "./helpers/signin.js"

const ORIGIN = "https://aval.test"
const RP = "aval.test"
const INT = "aval.internal.test"
const SECRET = "agent-one-secret"

type App = ReturnType<typeof createApp>
interface Person { sub: string; authn: SoftAuthenticator; token: string; deviceId: string }

async function call(app: App, method: string, path: string, opts: { body?: unknown; token?: string; ip?: string; host?: string } = {}) {
  const res = await app.request(path, {
    method,
    headers: {
      host: opts.host ?? (/^\/(v2|rs)\/|^\/mcp$/.test(path) ? INT : RP),
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      ...(opts.token ? { authorization: `Bearer ${opts.token}` } : {}),
      ...(opts.ip ? { "x-real-ip": opts.ip } : {}),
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
  return { status: res.status, body, headers: res.headers }
}

const poster = (app: App, ip?: string): Post => (path, body, token) => call(app, "POST", path, { body, token, ip })
/** Sign-in only: answers /api/signin/finish. */
const signin = (app: App, sub: string, ip?: string) => signIn(poster(app, ip), `id:${sub}`)

async function enroll(app: App, sub: string, ip?: string, authn = new SoftAuthenticator(RP, ORIGIN)): Promise<Person> {
  const v = await enrollWithPasskey(poster(app, ip), `id:${sub}`, authn)
  return { sub, authn, token: v.device_token, deviceId: v.device_id }
}

async function world(cfg: Partial<AppConfig> = {}, extra: Partial<Deps> = {}) {
  const db = await memoryDb()
  await migrate(db)
  const { privateKey } = await generateKeyPair("EdDSA", { extractable: true })
  const deps: Omit<Deps, "cfg"> = {
    db,
    signer: await receiptSigner({ ...(await exportJWK(privateKey)), kid: "t1" }, ORIGIN),
    policy: new Policy({ default_client: { per_hour: 1000, max_pending: 1000 } }),
    identity: { verify: async (t: string) => { if (!t.startsWith("id:")) throw new IdentityError("no"); return { subject: t.slice(3) } } },
    push: { kick() {}, notifyFailed: async () => 0, sendToDevice: async () => 0, allowedEndpoint: () => true },
    pollMs: 20,
    ...extra,
  }
  const base: AppConfig = { publicOrigin: ORIGIN, rpId: RP, internalHosts: [INT], clients: new Map([["agent-one", SECRET]]), defaultOwner: "alice", openSignup: true, clientIpHeader: "x-real-ip", oidc: { issuer: "https://z", clientId: "c" }, vapidPublicKey: null, version: "test", agentRoutes: "public" }
  const app = createApp({ ...deps, cfg: { ...base, ...cfg } })
  const as = (p: Person | string) => (method: string, path: string, body?: unknown) => call(app, method, path, { body, token: typeof p === "string" ? p : p.token })
  return { db, app, as }
}
type World = Awaited<ReturnType<typeof world>>

const job = (title = "Restart web", input: Record<string, unknown> = { service: "web" }, extra: Record<string, unknown> = {}) => ({ kind: "action", title, action: { tool: "deploy.run", input }, wait: 0, ...extra })

async function newKey(w: World, p: Person, name: string): Promise<{ id: string; secret: string }> {
  const r = await w.as(p)("POST", "/api/agent-keys", { name, ...(await confirmWithPasskey(poster(w.app), p.token, "agent_key", p.authn)) })
  expect(r.status, JSON.stringify(r.body)).toBe(201)
  return { id: r.body.id, secret: r.body.secret }
}

async function approve(w: World, p: Person, ids: string[]) {
  const views = ((await w.as(p)("GET", "/api/inbox?since=0")).body.decisions as DecisionView[]).filter((v) => ids.includes(v.id))
  const items = []
  const sent = []
  for (const view of views) {
    const g = await buildGranted(view, { verdict: "approve" })
    items.push({ id: view.id, request_hash: view.request_hash, decision: g.decision, granted_hash: await grantedHash(g) })
    sent.push({ id: view.id, granted: g })
  }
  const r = await w.as(p)("POST", "/api/batches", { items: sent, webauthn: p.authn.get(await batchChallengeB64(items)) })
  expect(r.status, JSON.stringify(r.body)).toBe(200)
  return r.body
}

const count = async (w: World, sql: string, params: unknown[] = []) => Number((await w.db.query<{ n: string | number }>(sql, params)).rows[0]!.n)

describe("tickets serve one flow each", () => {
  it("a passkey check of one purpose, a passkey creation or a sign-in nonce cannot stand for another", async () => {
    const w = await world({ maxPeople: 5 })
    const bob = await enroll(w.app, "bob")
    // a sign-in nonce ticket (kind oidc) is not a passkey creation
    const s = (await call(w.app, "POST", "/api/signin/start", { body: {} })).body
    const viaNonce = await w.as(bob)("POST", "/api/passkey/register/verify", { ticket: s.ticket, response: new SoftAuthenticator(RP, ORIGIN).create(s.nonce) })
    expect(viaNonce.status).toBe(400)
    expect(viaNonce.body.error).toBe("invalid_ticket")
    // a deletion check does not create an agent key, revoke a device or create a passkey
    for (const [method, path, extra] of [["POST", "/api/agent-keys", { name: "k1" }], ["POST", `/api/devices/${bob.deviceId}/revoke`, { revoke_passkey: true }]] as const) {
      const del = await confirmWithPasskey(poster(w.app), bob.token, "delete_account", bob.authn)
      const r = await w.as(bob)(method, path, { ...extra, ...del })
      expect(r.status, path).toBe(401)
      expect(r.body.error, path).toBe("passkey_required")
    }
    const del = await w.as(bob)("POST", "/api/passkey/challenge", { purpose: "delete_account" })
    expect((await w.as(bob)("POST", "/api/passkey/register/verify", { ticket: del.body.ticket, response: new SoftAuthenticator(RP, ORIGIN).create(del.body.options.challenge) })).status).toBe(400)
    expect(await count(w, "SELECT count(*) AS n FROM agent_credentials")).toBe(0)
    expect(await count(w, "SELECT count(*) AS n FROM credentials WHERE revoked_at IS NULL")).toBe(1)
  })

  it("a passkey check only serves its own person and device, once", async () => {
    const w = await world()
    const bob = await enroll(w.app, "bob")
    const carol = await enroll(w.app, "carol")
    // carol's check, signed with bob's passkey or with carol's, used from bob's device: refused
    const carolTicket = await w.as(carol)("POST", "/api/passkey/challenge", { purpose: "delete_account" })
    for (const authn of [bob.authn, carol.authn]) {
      const cross = await w.as(bob)("POST", "/api/me/delete", { ticket: carolTicket.body.ticket, webauthn: authn.get(carolTicket.body.options.challenge) })
      expect(cross.status).toBe(401)
    }
    // bob's check signed with carol's passkey: refused (not a passkey of this account)
    const mine = await w.as(bob)("POST", "/api/passkey/challenge", { purpose: "delete_account" })
    const foreign = await w.as(bob)("POST", "/api/me/delete", { ticket: mine.body.ticket, webauthn: carol.authn.get(mine.body.options.challenge) })
    expect(foreign.status).toBe(401)
    expect(foreign.body.error).toBe("unknown_credential")
    // another device of bob cannot use the check issued to this one
    const other = await enroll(w.app, "bob", undefined, bob.authn)
    const theirs = await confirmWithPasskey(poster(w.app), other.token, "delete_account", bob.authn)
    expect((await w.as(bob)("POST", "/api/me/delete", theirs)).status).toBe(401)
    // single use
    const once = await confirmWithPasskey(poster(w.app), bob.token, "agent_key", bob.authn)
    expect((await w.as(bob)("POST", "/api/agent-keys", { name: "k1", ...once })).status).toBe(201)
    expect((await w.as(bob)("POST", "/api/agent-keys", { name: "k2", ...once })).status).toBe(401)
    expect(await count(w, "SELECT count(*) AS n FROM devices WHERE subject = 'bob' AND revoked_at IS NULL")).toBe(2)
  })

  it("reserved subjects (starting with *) never enroll, and anything under one stops working", async () => {
    const w = await world()
    expect((await signin(w.app, "*login*")).status).toBe(403)
    // a row left by an older version
    await w.db.query("INSERT INTO devices (id, token_hash, subject, credential_id) VALUES ('dev_old', encode(sha256('avd_old'::bytea), 'hex'), '*login*', 'c')")
    expect((await call(w.app, "GET", "/api/inbox", { token: "avd_old" })).status).toBe(403)
    await migrate(w.db)
    expect(await count(w, "SELECT count(*) AS n FROM devices WHERE subject = '*login*' AND revoked_at IS NULL")).toBe(0)
  })
})

describe("blocked subjects (AVAL_BLOCKED_SUBJECTS)", () => {
  it("a blocked person cannot sign in, create a passkey, use a device or an agent key, even with open sign-up", async () => {
    const open = await world()
    const bob = await enroll(open.app, "bob")
    const key = await newKey(open, bob, "laptop")
    // the operator restarts the instance with bob blocked (same database)
    const { privateKey } = await generateKeyPair("EdDSA", { extractable: true })
    const app = createApp({
      db: open.db,
      signer: await receiptSigner({ ...(await exportJWK(privateKey)), kid: "t2" }, ORIGIN),
      policy: new Policy({ default_client: { per_hour: 1000, max_pending: 1000 } }),
      identity: { verify: async (t: string) => ({ subject: t.slice(3) }) },
      push: { kick() {}, notifyFailed: async () => 0, sendToDevice: async () => 0, allowedEndpoint: () => true },
      cfg: { publicOrigin: ORIGIN, rpId: RP, internalHosts: [INT], clients: new Map([["agent-one", SECRET]]), defaultOwner: "alice", openSignup: true, blockedSubjects: ["bob"], oidc: { issuer: "https://z", clientId: "c" }, vapidPublicKey: null, version: "test", agentRoutes: "public" },
    })
    expect((await signin(app, "bob")).status).toBe(403)
    expect((await call(app, "GET", "/api/inbox", { token: bob.token })).body.error).toBe("subject_not_allowed")
    expect((await call(app, "POST", "/v2/requests", { token: key.secret, body: job() })).status).toBe(403)
    expect((await call(app, "POST", "/v2/requests", { token: key.secret, body: job(), host: RP })).status).toBe(403)
    // a device signed in before the block cannot create a passkey with it either
    const before = await signin(open.app, "bob")
    expect((await createPasskey(poster(app), before.body.device_token, new SoftAuthenticator(RP, ORIGIN))).status).toBe(403)
    // others are unaffected
    expect((await enroll(app, "carol")).token).toMatch(/^avd_/)
  })

  it("blocking the default owner stops the env credentials too", async () => {
    const w = await world({ blockedSubjects: ["alice"] })
    expect((await call(w.app, "POST", "/v2/requests", { token: SECRET, body: job() })).status).toBe(403)
  })
})

describe("rate limiter and client address", () => {
  it("IPv6 counts per /64, IPv4-mapped as IPv4, anything else as is", () => {
    expect(addressBucket("2001:db8:1:2::1")).toBe("2001:db8:1:2::/64")
    expect(addressBucket("2001:0db8:0001:0002:ffff:ffff:ffff:ffff")).toBe("2001:db8:1:2::/64")
    expect(addressBucket("[2001:db8::1]")).toBe("2001:db8:0:0::/64")
    expect(addressBucket("fe80::1%eth0")).toBe("fe80:0:0:0::/64")
    expect(addressBucket("::ffff:198.51.100.7")).toBe("198.51.100.7")
    expect(addressBucket("64:ff9b::198.51.100.7")).toBe("64:ff9b:0:0::/64")
    expect(addressBucket("198.51.100.7")).toBe("198.51.100.7")
    expect(addressBucket("unknown")).toBe("unknown")
  })

  it("memory stays bounded and a new window drops the old one", () => {
    const rl = new RateLimiter(1, 60_000, 1000)
    for (let i = 0; i < 50_000; i++) rl.hit(`k${i}`, 1_000)
    expect(rl.size).toBeLessThanOrEqual(1000)
    expect(rl.hit("k49999", 1_000)).toBeGreaterThan(0) // the newest keys are still counted
    rl.hit("x", 61_000)
    expect(rl.size).toBe(1)
    const t0 = performance.now()
    const big = new RateLimiter(120)
    for (let i = 0; i < 300_000; i++) big.hit(`2001:db8::${i.toString(16)}`, 5_000)
    expect(performance.now() - t0).toBeLessThan(2_000) // linear, no scan per hit
  })

  it("the per-address sign-up limit and the open routes count an IPv6 /64 as one address", async () => {
    const w = await world({ newPeoplePerIpPerDay: 1 })
    await enroll(w.app, "a1", "2001:db8:1:2::1")
    expect((await signin(w.app, "a2", "2001:db8:1:2::2")).status).toBe(429)
    expect((await signin(w.app, "a3", "2001:db8:1:3::1")).status).toBe(200)
    const lim = await world({ openRateLimit: 2 })
    for (let i = 0; i < 2; i++) expect((await call(lim.app, "POST", "/api/watch/enroll/start", { body: {}, ip: `2001:db8:9:9::${i + 1}` })).status).toBe(400)
    expect((await call(lim.app, "POST", "/api/watch/enroll/start", { body: {}, ip: "2001:db8:9:9::ff" })).status).toBe(429)
  })

  it("the routes that consume tickets are limited per address too", async () => {
    const w = await world({ openRateLimit: 2 })
    const statuses: number[] = []
    for (let i = 0; i < 9; i++) statuses.push((await call(w.app, "POST", "/api/signin/finish", { body: { ticket: `x${i}` }, ip: "198.51.100.1" })).status)
    expect(statuses.slice(0, 8).every((s) => s === 401)).toBe(true)
    expect(statuses[8]).toBe(429)
    for (const path of ["/api/watch/enroll/poll"]) {
      let last = 0
      for (let i = 0; i < 9; i++) last = (await call(w.app, "POST", path, { body: { ticket: `x${i}` }, ip: "198.51.100.2" + path.length })).status
      expect(last, path).toBe(429)
    }
  })

  it("watch pairing codes are limited per address as well as per person", async () => {
    const w = await world({ openRateLimit: 3 })
    const people = [await enroll(w.app, "p1"), await enroll(w.app, "p2")]
    const statuses: number[] = []
    for (let i = 0; i < 4; i++) statuses.push((await call(w.app, "POST", "/api/watch/enroll/lookup", { body: { code: "000000" }, token: people[i % 2]!.token, ip: "198.51.100.3" })).status)
    expect(statuses).toEqual([404, 404, 404, 429])
  })
})

describe("MCP: one message per request", () => {
  it("a JSON-RPC batch is refused before any tool runs; a single message still works", async () => {
    const w = await world()
    const bob = await enroll(w.app, "bob")
    const key = await newKey(w, bob, "k")
    const one = (id: number) => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "request_approval", arguments: { kind: "action", title: `Job ${id}`, action: { tool: "x", input: { i: id } }, wait: 0 } } })
    for (const host of [RP, INT]) {
      const r = await call(w.app, "POST", "/mcp", { token: key.secret, body: [1, 2, 3].map(one), host })
      expect(r.status).toBe(400)
      expect(r.body.error.code).toBe(-32600)
    }
    expect((await call(w.app, "POST", "/mcp", { token: key.secret, body: [one(1)], host: RP })).status).toBe(400)
    expect(await count(w, "SELECT count(*) AS n FROM decisions")).toBe(0)
    const single = await call(w.app, "POST", "/mcp", { token: key.secret, body: one(7), host: RP })
    expect(single.status).toBe(200)
    expect(await count(w, "SELECT count(*) AS n FROM decisions")).toBe(1)
  })
})

describe("push: bounded registrations and rounds", () => {
  const hex = (i: number) => i.toString(16).padStart(64, "0")
  const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))

  it("keeps the newest registrations per device and per person", async () => {
    const w = await world()
    const bob = await enroll(w.app, "bob")
    for (let i = 0; i < 50; i++) expect((await w.as(bob)("POST", "/api/push/subscribe", { endpoint: `https://web.push.apple.com/x${i}`, keys: { p256dh: "a", auth: "b" } })).status).toBe(200)
    for (let i = 0; i < 50; i++) expect((await w.as(bob)("POST", "/api/push/apns", { token: hex(i), env: "production" })).status).toBe(200)
    const subs = (await w.db.query<{ endpoint: string }>("SELECT endpoint FROM push_subscriptions ORDER BY endpoint")).rows.map((r) => r.endpoint)
    expect(subs).toEqual(["https://web.push.apple.com/x48", "https://web.push.apple.com/x49"])
    expect(await count(w, "SELECT count(*) AS n FROM apns_tokens")).toBe(2)
    const more = [bob]
    for (let i = 0; i < 6; i++) more.push(await enroll(w.app, "bob"))
    let k = 100
    for (const d of more) for (let j = 0; j < 2; j++) await w.as(d)("POST", "/api/push/apns", { token: hex(k++), env: "production" })
    expect(await count(w, "SELECT count(*) AS n FROM apns_tokens")).toBe(10)
  })

  it("drops a registration after repeated failures of any kind; a success resets the count", async () => {
    const w = await world()
    const bob = await enroll(w.app, "bob")
    await w.as(bob)("POST", "/api/push/apns", { token: hex(1), env: "production" })
    await w.as(bob)("POST", "/api/push/subscribe", { endpoint: "https://web.push.apple.com/a", keys: { p256dh: "a", auth: "b" } })
    let fail = true
    const n = createNotifier({
      db: w.db, vapid: null, emitter: createEmitter([], ORIGIN), deliverer: { deliverDue: async () => 0 },
      apns: { send: async () => (fail ? { ok: false, gone: false, status: 500, reason: "InternalServerError" } : { ok: true, gone: false, status: 200 }), close: () => {} },
      webPush: async () => { if (fail) throw Object.assign(new Error("timeout"), { statusCode: undefined }) },
    })
    const p: PushPayload = { title: "t", body: "b", url: "/", tag: "x" }
    for (let i = 0; i < MAX_PUSH_FAILURES - 1; i++) await n.sendToDevice(bob.deviceId, p)
    fail = false
    expect(await n.sendToDevice(bob.deviceId, p)).toBe(2)
    expect(await count(w, "SELECT max(failures) AS n FROM apns_tokens")).toBe(0)
    fail = true
    for (let i = 0; i < MAX_PUSH_FAILURES; i++) await n.sendToDevice(bob.deviceId, p)
    expect(await count(w, "SELECT count(*) AS n FROM apns_tokens")).toBe(0)
    expect(await count(w, "SELECT count(*) AS n FROM push_subscriptions")).toBe(0)
  })

  it("people's pushes go out in parallel and rounds never overlap", async () => {
    const w = await world()
    for (let i = 0; i < 10; i++) {
      const p = await enroll(w.app, `p${i}`)
      await w.as(p)("POST", "/api/push/apns", { token: hex(i + 1), env: "production" })
      const key = await newKey(w, p, "k")
      expect((await call(w.app, "POST", "/v2/requests", { token: key.secret, body: job() })).status).toBe(202)
    }
    let sends = 0
    const n = createNotifier({
      db: w.db, vapid: null, emitter: createEmitter([], ORIGIN), deliverer: { deliverDue: async () => 0 },
      apns: { send: async () => { sends++; await sleep(150); return { ok: true, gone: false, status: 200 } }, close: () => {} },
    })
    const t0 = Date.now()
    await Promise.all([n.round(), n.round(), n.round()])
    expect(sends).toBe(10) // one round ran; the overlapping ones were skipped
    expect(Date.now() - t0).toBeLessThan(1000) // serial would take 1.5 s
  })
})

describe("callbacks: bounded, fair delivery", () => {
  const detail = JSON.stringify([{ type: "aval_action", tool: "t", input: {}, actions: ["execute"], locations: ["agent://k"], cwd: null, action_hash: "sha256:x" }])
  async function setup(rows: { owner: string; url: string }[]) {
    const db = await memoryDb()
    await migrate(db)
    const { privateKey } = await generateKeyPair("EdDSA", { extractable: true })
    const signer = await receiptSigner({ ...(await exportJWK(privateKey)), kid: "t1" }, ORIGIN)
    let i = 0
    for (const r of rows) {
      await db.query(
        `INSERT INTO decisions (id, auth_req_id, client, origin, binding_message, authorization_details, urgency, risk, nonce, request_hash, state, expires_at, api_version, kind, callback_url, callback_secret, owner_subject, decided_at, created_at)
         VALUES ($1,$2,'k','{}','t',$3,'normal','{}','n','h','denied', now() + interval '1 day', 2, 'action', $4, 'whsec_AAAA', $5, now(), now())`,
        [`D-${i}`, `a${i}`, detail, r.url, r.owner],
      )
      await db.query("INSERT INTO callback_deliveries (id, decision_id, url, created_at) VALUES ($1,$2,$3, now() + make_interval(secs => $4))", [`m${i}`, `D-${i}`, r.url, i])
      i++
    }
    return { db, receipts: createReceipts(db, signer) }
  }

  it("delivers in parallel and gives every owner a turn before anyone's second", async () => {
    // 20 slow deliveries of one person queued first, then one of another person
    const { db, receipts } = await setup([...Array.from({ length: 20 }, () => ({ owner: "mallory", url: "https://slow.test/cb" })), { owner: "bob", url: "https://bob.test/cb" }])
    const urls: string[] = []
    const slowFetch = (async (u: string) => { urls.push(String(u)); await new Promise((r) => setTimeout(r, 100)); return { ok: true, status: 200 } as Response }) as typeof fetch
    const d = createCallbackDeliverer({ db, receipts, allowPrivate: true, fetchImpl: slowFetch })
    const t0 = Date.now()
    const ok = await d.deliverDue()
    expect(Date.now() - t0).toBeLessThan(1000) // serial would be ≥ 2 s
    expect(urls).toContain("https://bob.test/cb")
    expect(urls.filter((u) => u.includes("slow")).length).toBeLessThanOrEqual(3)
    expect(ok).toBe(urls.length)
    // overlapping calls do nothing
    const both = await Promise.all([d.deliverDue(), d.deliverDue()])
    expect(both.filter((n) => n === 0).length).toBeGreaterThanOrEqual(1)
  })

  it("a destination that never answers is given up after a few attempts; one that answers keeps its retries", async () => {
    const { db, receipts } = await setup([{ owner: "a", url: "https://silent.test/cb" }, { owner: "b", url: "https://busy.test/cb" }])
    const f = (async (u: string) => {
      if (String(u).includes("silent")) throw new Error("The operation was aborted due to timeout")
      return { ok: false, status: 503 } as Response
    }) as typeof fetch
    const d = createCallbackDeliverer({ db, receipts, allowPrivate: true, fetchImpl: f })
    for (let i = 0; i < CALLBACK_NO_ANSWER_ATTEMPTS; i++) {
      await d.deliverDue()
      await db.query("UPDATE callback_deliveries SET next_at = now() WHERE status = 'pending'")
    }
    const rows = (await db.query<{ url: string; status: string; attempts: number }>("SELECT url, status, attempts FROM callback_deliveries ORDER BY url")).rows
    expect(rows).toEqual([
      { url: "https://busy.test/cb", status: "pending", attempts: CALLBACK_NO_ANSWER_ATTEMPTS },
      { url: "https://silent.test/cb", status: "dead", attempts: CALLBACK_NO_ANSWER_ATTEMPTS },
    ])
  })
})

describe("account deletion leaves nothing of the person behind", () => {
  it("webhook deliveries of any status (requests, batches, person events) and events naming the person go", async () => {
    const hooks = parseWebhooks(JSON.stringify([
      { id: "all", url: "https://hook.test/all", secret: "s", include_action: true },
      { id: "people", url: "https://hook.test/people", secret: "s", events: ["person.created", "person.deleted"] },
    ]))
    const w = await world({}, { emitter: createEmitter(hooks, ORIGIN) })
    const bob = await enroll(w.app, "bob")
    const carol = await enroll(w.app, "carol")
    const bk = await newKey(w, bob, "k")
    const ck = await newKey(w, carol, "k")
    const r = await call(w.app, "POST", "/v2/requests", { token: bk.secret, body: job("Bob private title", { secret: "s3cr3t" }) })
    await approve(w, bob, [r.body.id])
    const c = await call(w.app, "POST", "/v2/requests", { token: ck.secret, body: job("Carol title") })
    await approve(w, carol, [c.body.id])
    // a row written before deliveries carried their owner
    await w.db.query("INSERT INTO webhook_deliveries (id, hook_id, event_type, body, status) VALUES ('legacy', 'all', 'batch.decided', $1, 'delivered')", [JSON.stringify({ type: "batch.decided", data: { items: [{ owner: "bob", binding_message: "old" }] } })])
    await w.db.query("UPDATE webhook_deliveries SET status = 'delivered'")
    await w.db.query("UPDATE webhook_deliveries SET status = 'dead' WHERE event_type = 'batch.decided' AND id <> 'legacy'")
    // carol presents bob's passkey id at enrollment: a conflict event naming the passkey
    const forged = new SoftAuthenticator(RP, ORIGIN)
    Object.defineProperty(forged, "credentialId", { value: bob.authn.credentialId })
    const fresh = await signin(w.app, "carol")
    expect((await createPasskey(poster(w.app), fresh.body.device_token, forged)).status).toBe(409)
    expect(JSON.stringify((await w.db.query("SELECT data FROM events WHERE kind = 'credential_conflict'")).rows)).not.toContain('"carol"')

    const d = await w.as(bob)("POST", "/api/passkey/challenge", { purpose: "delete_account" })
    expect((await w.as(bob)("POST", "/api/me/delete", { ticket: d.body.ticket, webauthn: bob.authn.get(d.body.options.challenge) })).status).toBe(200)
    const left = (await w.db.query<{ event_type: string; body: string }>("SELECT event_type, body FROM webhook_deliveries")).rows
    const aboutBob = left.filter((x) => x.body.includes('"bob"') || x.body.includes("Bob private"))
    expect(aboutBob.map((x) => x.event_type)).toEqual(["person.deleted"])
    expect(left.some((x) => x.body.includes("Carol title"))).toBe(true) // others untouched
    expect(left.some((x) => x.body.includes('"carol"'))).toBe(true)
    const events = JSON.stringify((await w.db.query("SELECT data FROM events")).rows)
    expect(events).not.toContain(bob.deviceId)
    expect(events).not.toContain(bob.authn.id)
    expect(events).not.toContain('"bob"')
  })

  it("a long poll in flight when the account is deleted ends with 404, not an error", async () => {
    const w = await world()
    const bob = await enroll(w.app, "bob")
    const key = await newKey(w, bob, "k")
    const r = await call(w.app, "POST", "/v2/requests", { token: key.secret, body: job() })
    const poll = call(w.app, "GET", `/v2/requests/${r.body.id}?wait=2`, { token: key.secret })
    await new Promise((res) => setTimeout(res, 100))
    const d = await w.as(bob)("POST", "/api/passkey/challenge", { purpose: "delete_account" })
    await w.as(bob)("POST", "/api/me/delete", { ticket: d.body.ticket, webauthn: bob.authn.get(d.body.options.challenge) })
    const out = await poll
    expect(out.status).toBe(404)
    expect(out.body.error).toBe("not_found")
  })

  it("retention also purges old instance events not tied to a request", async () => {
    const w = await world()
    await enroll(w.app, "bob")
    expect(await count(w, "SELECT count(*) AS n FROM events WHERE decision_id IS NULL")).toBeGreaterThan(0)
    const n = await purgeRetention(w.db, 30, { now: new Date(Date.now() + 31 * 86_400_000) })
    expect(n!.events).toBeGreaterThan(0)
    expect(await count(w, "SELECT count(*) AS n FROM events WHERE decision_id IS NULL")).toBe(0)
  })
})

describe("smaller hardening", () => {
  it("replaying another person's batch signature does not return their batch", async () => {
    const w = await world()
    const alice = await enroll(w.app, "alice")
    const mallory = await enroll(w.app, "mallory")
    const r = await call(w.app, "POST", "/v2/requests", { token: SECRET, body: job("Alice job") })
    const out = await approve(w, alice, [r.body.id])
    const sig = (await w.db.query<{ assertion: any }>("SELECT assertion FROM batches WHERE id = $1", [out.batch_id])).rows[0]!.assertion.response.signature
    const replay = await w.as(mallory)("POST", "/api/batches", { items: [{ id: r.body.id, granted: {} }], webauthn: { id: "x", response: { signature: sig } } })
    expect(replay.status).not.toBe(200)
    expect(JSON.stringify(replay.body)).not.toContain(out.batch_id)
    // the owner's own replay is still idempotent
    const again = await w.as(alice)("POST", "/api/batches", { items: [{ id: r.body.id, granted: {} }], webauthn: { id: "x", response: { signature: sig } } })
    expect(again.body.batch_id).toBe(out.batch_id)
  })

  it("a key whose name became reserved later stops working; resource-server origins are reserved", async () => {
    const w = await world()
    const bob = await enroll(w.app, "bob")
    const key = await newKey(w, bob, "coordinator")
    expect((await call(w.app, "POST", "/v2/requests", { token: key.secret, body: job() })).status).toBe(202)
    // the operator adds a resource server serving "coordinator" and restarts
    const { privateKey } = await generateKeyPair("EdDSA", { extractable: true })
    const app = createApp({
      db: w.db,
      signer: await receiptSigner({ ...(await exportJWK(privateKey)), kid: "t2" }, ORIGIN),
      policy: new Policy({ default_client: { per_hour: 1000, max_pending: 1000 }, resource_servers: { gateway: { types: ["aval_action"], origins: ["coordinator"] } } }),
      identity: { verify: async (t: string) => ({ subject: t.slice(3) }) },
      push: { kick() {}, notifyFailed: async () => 0, sendToDevice: async () => 0, allowedEndpoint: () => true },
      cfg: { publicOrigin: ORIGIN, rpId: RP, internalHosts: [INT], clients: new Map(), defaultOwner: "alice", openSignup: true, oidc: { issuer: "https://z", clientId: "c" }, vapidPublicKey: null, version: "test", agentRoutes: "public" },
    })
    expect((await call(app, "POST", "/v2/requests", { token: key.secret, body: job() })).status).toBe(401)
    expect((await call(app, "POST", "/api/agent-keys", { token: bob.token, body: { name: "coordinator" } })).status).toBe(400)
  })

  it("a webhook destination filtered by origins only receives the default owner's requests", async () => {
    const hooks = parseWebhooks(JSON.stringify([{ id: "ops", url: "https://hook.test/ops", secret: "s", origins: ["agent-one", "laptop"] }]))
    const w = await world({}, { emitter: createEmitter(hooks, ORIGIN, { defaultOwner: "alice" }) })
    const bob = await enroll(w.app, "bob")
    const key = await newKey(w, bob, "laptop")
    await call(w.app, "POST", "/v2/requests", { token: key.secret, body: job("Bob job") })
    await call(w.app, "POST", "/v2/requests", { token: SECRET, body: job("Alice job") })
    const bodies = (await w.db.query<{ body: string }>("SELECT body FROM webhook_deliveries")).rows.map((r) => r.body)
    expect(bodies.some((b) => b.includes("Alice job"))).toBe(true)
    expect(bodies.some((b) => b.includes("Bob job"))).toBe(false)
  })

  it("open sign-up: a destination without origins only receives the default owner's requests", async () => {
    const hooks = parseWebhooks(JSON.stringify([{ id: "all", url: "https://hook.test/all", secret: "s" }]))
    const w = await world({}, { emitter: createEmitter(hooks, ORIGIN, { defaultOwner: "alice", openSignup: true }) })
    const bob = await enroll(w.app, "bob")
    const key = await newKey(w, bob, "laptop")
    await call(w.app, "POST", "/v2/requests", { token: key.secret, body: job("Bob job") })
    await call(w.app, "POST", "/v2/requests", { token: SECRET, body: job("Alice job") })
    const rows = (await w.db.query<{ body: string; owner_subject: string | null }>("SELECT body, owner_subject FROM webhook_deliveries")).rows
    expect(rows.some((r) => r.body.includes("Alice job"))).toBe(true)
    expect(rows.some((r) => r.body.includes("Bob job"))).toBe(false)
    expect(rows.every((r) => r.owner_subject === "alice")).toBe(true)
  })

  it("open sign-up without a default owner: a destination without origins receives nothing owned by a person", async () => {
    const hooks = parseWebhooks(JSON.stringify([{ id: "all", url: "https://hook.test/all", secret: "s", events: ["decision.failed", "decision.pending"] }]))
    const emitter = createEmitter(hooks, ORIGIN, { openSignup: true })
    const sql: unknown[][] = []
    const q = (async (_text: string, params?: unknown[]) => (sql.push(params ?? []), { rows: [] })) as never
    const row = (owner: string | null) => ({ id: "D-1", client: "agent-one", owner_subject: owner, state: "approved", binding_message: "x", origin: {}, created_at: new Date(), expires_at: new Date() }) as never
    await emitter.decision(q, "decision.failed", row("alice"))
    await emitter.decision(q, "decision.failed", row("bob"))
    expect(sql).toHaveLength(0)
    await emitter.decision(q, "decision.failed", row(null)) // not a person's (legacy, unowned)
    expect(sql).toHaveLength(1)
    // without open sign-up the same destination receives every request (closed instance, the operator's choice)
    const closed = createEmitter(hooks, ORIGIN, {})
    await closed.decision(q, "decision.failed", row("bob"))
    expect(sql).toHaveLength(2)
  })

  it("without a default owner, a destination filtered by origins never receives a person's request filed under a name it lists (F-7e1eb74ef9)", async () => {
    const hooks = parseWebhooks(JSON.stringify([{ id: "ops", url: "https://hook.test/ops", secret: "s", origins: ["agent-one", "laptop"], events: ["decision.failed", "decision.pending"] }]))
    const emitter = createEmitter(hooks, ORIGIN, {})
    const sql: unknown[][] = []
    const q = (async (_text: string, params?: unknown[]) => (sql.push(params ?? []), { rows: [] })) as never
    const row = (client: string, owner: string | null) => ({ id: "D-1", client, owner_subject: owner, state: "approved", binding_message: "x", origin: {}, created_at: new Date(), expires_at: new Date() }) as never
    await emitter.decision(q, "decision.failed", row("laptop", "bob")) // bob's key named "laptop"
    await emitter.decision(q, "decision.failed", row("agent-one", "alice"))
    expect(sql).toHaveLength(0)
    await emitter.decision(q, "decision.failed", row("agent-one", null)) // the env credential's own (unowned)
    expect(sql).toHaveLength(1)
  })

  it("content keys only come from content: kind action and batch refuse content and content:* in an input (X-637200a4e9)", async () => {
    const w = await world()
    for (const input of [{ "content:body": "rm -rf /" }, { content: "hidden" }, { service: "web", "content:": "x" }]) {
      const r = await call(w.app, "POST", "/v2/requests", { token: SECRET, body: job("Looks harmless", input) })
      expect(r.status, JSON.stringify(input)).toBe(400)
      expect(r.body.error_description).toMatch(/reserved for the content/)
      const b = await call(w.app, "POST", "/v2/requests", { token: SECRET, body: { kind: "batch", title: "Clean up", actions: [{ tool: "cache.purge", input: {} }, { tool: "mail.send", input }], wait: 0 } })
      expect(b.status, JSON.stringify(input)).toBe(400)
      expect(b.body.error_description).toMatch(/^actions\[1\]\.input\./)
    }
    // a look-alike key is just input
    expect((await call(w.app, "POST", "/v2/requests", { token: SECRET, body: job("Fine", { contents: "x", "content-type": "y" }) })).status).toBe(202)
  })

  it("concurrent opens of one credential never exceed max_pending or per_hour (F-efe1164177)", async () => {
    for (const [limit, policy] of [["max_pending", { per_hour: 1000, max_pending: 3 }], ["per_hour", { per_hour: 3, max_pending: 1000 }]] as const) {
      const w = await world({}, { policy: new Policy({ default_client: policy }) })
      const results = await Promise.all(Array.from({ length: 10 }, (_, i) => call(w.app, "POST", "/v2/requests", { token: SECRET, body: job(`Concurrent ${i}`) })))
      const statuses = results.map((r) => r.status)
      expect(statuses.filter((s) => s === 202), `${limit}: ${statuses}`).toHaveLength(3)
      expect(statuses.filter((s) => s === 429)).toHaveLength(7)
      expect(await count(w, "SELECT count(*) AS n FROM decisions")).toBe(3)
    }
  })

  it("agent keys record their last use at most once a minute", async () => {
    const w = await world()
    const bob = await enroll(w.app, "bob")
    const key = await newKey(w, bob, "k")
    await call(w.app, "GET", "/v2/requests", { token: key.secret })
    const first = (await w.db.query<{ t: Date }>("SELECT last_used_at AS t FROM agent_credentials WHERE id = $1", [key.id])).rows[0]!.t
    expect(first).toBeTruthy()
    await new Promise((r) => setTimeout(r, 20))
    await call(w.app, "GET", "/v2/requests", { token: key.secret })
    const second = (await w.db.query<{ t: Date }>("SELECT last_used_at AS t FROM agent_credentials WHERE id = $1", [key.id])).rows[0]!.t
    expect(second.getTime()).toBe(first.getTime())
  })
})

describe("internal routes on their own listener (F-224c3644ee)", () => {
  /** A raw call, optionally as the internal listener would mark it. */
  const raw = (app: World["app"], path: string, opts: { host: string; internal?: boolean; method?: string; body?: unknown }) =>
    app.request(
      path,
      { method: opts.method ?? "GET", headers: { host: opts.host, authorization: `Bearer ${SECRET}`, "content-type": "application/json" }, body: opts.body === undefined ? undefined : JSON.stringify(opts.body) },
      opts.internal ? { avalInternal: true } : {},
    )

  it("with AVAL_INTERNAL_PORT a forged internal Host on the public listener gets 404; the internal listener answers whatever the Host", async () => {
    const w = await world({ internalListener: true, agentRoutes: "internal" })
    for (const path of ["/v2/requests", "/rs/grants/consume"]) {
      const method = path === "/rs/grants/consume" ? "POST" : "GET"
      expect((await raw(w.app, path, { host: INT, method, body: method === "POST" ? {} : undefined })).status, path).toBe(404)
    }
    expect((await raw(w.app, "/v2/requests", { host: "aval_aval", internal: true })).status).toBe(200)
    expect((await raw(w.app, "/v2/requests", { host: RP, internal: true })).status).toBe(200)
    expect((await raw(w.app, "/rs/grants/consume", { host: RP, internal: true, method: "POST", body: {} })).status).not.toBe(404)
    // the PWA and health answer on both
    expect((await raw(w.app, "/health", { host: RP })).status).toBe(200)
    expect((await raw(w.app, "/health", { host: "localhost", internal: true })).status).toBe(200)
  })

  it("without it, the Host still decides (unchanged)", async () => {
    const w = await world({ agentRoutes: "internal" })
    expect((await raw(w.app, "/v2/requests", { host: INT })).status).toBe(200)
    expect((await raw(w.app, "/v2/requests", { host: RP })).status).toBe(404)
  })
})

describe("standing approvals and receipts follow the credential, not its name", () => {
  const standingJob = (input: Record<string, unknown>) => job("Deploy", input, { standing: { uses: 5 } })

  it("a revoked key's standing approvals end; a new key with the same name starts fresh", async () => {
    const w = await world()
    const bob = await enroll(w.app, "bob")
    const k1 = await newKey(w, bob, "laptop")
    const first = await call(w.app, "POST", "/v2/requests", { token: k1.secret, body: standingJob({ env: "prod" }) })
    expect(first.status, JSON.stringify(first.body)).toBe(202)
    await approve(w, bob, [first.body.id])
    const st = (await w.as(bob)("GET", "/api/standing")).body.standing
    expect(st).toHaveLength(1)
    expect(st[0].credential_id).toBe(k1.id)
    expect((await call(w.app, "POST", "/v2/requests", { token: k1.secret, body: job("Deploy", { env: "prod" }) })).body.state).toBe("approved")
    expect((await w.as(bob)("POST", `/api/agent-keys/${k1.id}/revoke`, {})).status).toBe(200)
    expect((await w.as(bob)("GET", "/api/standing")).body.standing[0].active).toBe(false)
    const k2 = await newKey(w, bob, "laptop")
    const again = await call(w.app, "POST", "/v2/requests", { token: k2.secret, body: job("Deploy", { env: "prod" }) })
    expect(again.body.state).toBe("pending")
  })

  it("two people's keys with the same name get different receipt audiences", async () => {
    const w = await world()
    const bob = await enroll(w.app, "bob")
    const carol = await enroll(w.app, "carol")
    const out: string[] = []
    for (const p of [bob, carol]) {
      const k = await newKey(w, p, "laptop")
      const r = await call(w.app, "POST", "/v2/requests", { token: k.secret, body: job() })
      await approve(w, p, [r.body.id])
      const done = await call(w.app, "GET", `/v2/requests/${r.body.id}`, { token: k.secret })
      out.push(JSON.parse(Buffer.from(String(done.body.receipt).split(".")[1]!, "base64url").toString()).aud)
    }
    expect(out).toEqual(["bob/laptop", "carol/laptop"])
    // env credentials keep their name as audience
    const e = await call(w.app, "POST", "/v2/requests", { token: SECRET, body: job() })
    const alice = await enroll(w.app, "alice")
    await approve(w, alice, [e.body.id])
    const done = await call(w.app, "GET", `/v2/requests/${e.body.id}`, { token: SECRET })
    expect(JSON.parse(Buffer.from(String(done.body.receipt).split(".")[1]!, "base64url").toString()).aud).toBe("agent-one")
  })
})

describe("upgrade: standing approvals from before credential ids", () => {
  it("get the key live when they were granted, or the env credential of that name", async () => {
    const w = await world()
    await w.db.query("INSERT INTO agent_credentials (id, owner_subject, name, secret_sha256, created_at) VALUES ('ak_old', 'bob', 'laptop', 'h1', now() - interval '2 days')")
    await w.db.query("INSERT INTO agent_credentials (id, owner_subject, name, secret_sha256, created_at, revoked_at) VALUES ('ak_gone', 'bob', 'desk', 'h2', now() - interval '3 days', now() - interval '1 day')")
    await w.db.query("INSERT INTO agent_credentials (id, owner_subject, name, secret_sha256) VALUES ('ak_new', 'bob', 'desk', 'h3')")
    for (const [id, client, owner] of [["S-1", "laptop", "bob"], ["S-2", "desk", "bob"], ["S-3", "agent-one", "alice"]]) {
      await w.db.query("INSERT INTO standing_approvals (id, client, hash, kind, tool, input, title, decision_id, owner_subject, created_at) VALUES ($1,$2,'h','action','t','{}','t','D-0',$3, now() - interval '36 hours')", [id, client, owner])
    }
    await migrate(w.db)
    const rows = (await w.db.query<{ id: string; credential_id: string }>("SELECT id, credential_id FROM standing_approvals ORDER BY id")).rows
    expect(rows).toEqual([{ id: "S-1", credential_id: "ak_old" }, { id: "S-2", credential_id: "ak_gone" }, { id: "S-3", credential_id: "env:agent-one" }])
  })
})

describe("long-poll holds", () => {
  it("a person's agent keys share one hold cap", async () => {
    const w = await world({ maxHoldsPerClient: 2 })
    const bob = await enroll(w.app, "bob")
    const keys = [await newKey(w, bob, "k1"), await newKey(w, bob, "k2"), await newKey(w, bob, "k3")]
    const ids: [string, string][] = []
    for (const k of keys) for (let i = 0; i < 2; i++) ids.push([k.secret, (await call(w.app, "POST", "/v2/requests", { token: k.secret, body: job(`J ${i}`, { i, k: k.id }) })).body.id])
    const t0 = Date.now()
    const polls = ids.map(([secret, id]) => call(w.app, "GET", `/v2/requests/${id}?wait=1`, { token: secret }).then((r) => ({ r, ms: Date.now() - t0 })))
    const out = await Promise.all(polls)
    const held = out.filter((o) => o.ms >= 900).length
    expect(held).toBe(2)
    expect(out.filter((o) => o.r.body.retry_after === 5)).toHaveLength(4)
  })
})

describe("devices per person", () => {
  it("sign-ins keep at most MAX_DEVICES_PER_PERSON live devices; the least recently used go", async () => {
    const { MAX_DEVICES_PER_PERSON } = await import("../src/server/app.js")
    const w = await world()
    const bob = await enroll(w.app, "bob")
    expect((await w.as(bob)("GET", "/api/devices")).status).toBe(200) // bob's first device was just used
    await w.db.query("UPDATE devices SET last_seen_at = now() + interval '1 hour' WHERE id = $1", [bob.deviceId])
    for (let i = 0; i < MAX_DEVICES_PER_PERSON + 5; i++) expect((await signin(w.app, "bob")).status).toBe(200)
    expect(await count(w, "SELECT count(*) AS n FROM devices WHERE subject = 'bob' AND revoked_at IS NULL")).toBe(MAX_DEVICES_PER_PERSON)
    expect((await w.as(bob)("GET", "/api/devices")).status).toBe(200) // the recently used one stays
  })
})

describe("operator pages", () => {
  it("are read and rendered at most once per cache period", async () => {
    const { mkdtempSync, writeFileSync } = await import("node:fs")
    const { join } = await import("node:path")
    const { tmpdir } = await import("node:os")
    const { Hono } = await import("hono")
    const { mountPages } = await import("../src/server/pages.js")
    const dir = mkdtempSync(join(tmpdir(), "aval-pages-"))
    writeFileSync(join(dir, "terms.md"), "# One")
    const app = new Hono()
    mountPages(app, { pagesDir: dir, basePath: "", cacheMs: 60_000 })
    expect(await (await app.request("/terms")).text()).toContain("One")
    writeFileSync(join(dir, "terms.md"), "# Two")
    expect(await (await app.request("/terms")).text()).toContain("One")
    const fresh = new Hono()
    mountPages(fresh, { pagesDir: dir, basePath: "", cacheMs: 0 })
    expect(await (await fresh.request("/terms")).text()).toContain("Two")
  })
})
