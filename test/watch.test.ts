// SPDX-License-Identifier: AGPL-3.0-only
// Watch ("approve on the wrist"): enrollment with a pairing code approved by the passkey, decisions
// signed by the watch key (ES256 over the batch challenge), receipts that chain passkey → watch key →
// batch, "open on the iPhone" nudges. Same harness as server.test.ts (PGlite + soft WebAuthn).
import { createPublicKey, generateKeyPairSync, sign as nodeSign, verify as nodeVerify, createHash, type KeyObject } from "node:crypto"
import { exportJWK, generateKeyPair } from "jose"
import { beforeAll, describe, expect, it } from "vitest"
import { b64url, fromB64url } from "../src/core/b64.js"
import { batchChallenge, batchChallengeB64, buildGranted, grantedHash, keyFingerprint, requestHash, WATCH_POLL_PREFIX, watchEnrollChallengeB64 } from "../src/core/aval.js"
import type { BatchItem, DecisionView, Draft } from "../src/core/types.js"
import { createApp } from "../src/server/app.js"
import { migrate } from "../src/server/db.js"
import { IdentityError } from "../src/server/identity.js"
import { Policy } from "../src/server/policy.js"
import { receiptSigner } from "../src/server/receipts.js"
import { memoryDb } from "./helpers/pglite.js"
import { SoftAuthenticator } from "./helpers/softauthn.js"
import { confirmWithPasskey, enrollWithPasskey } from "./helpers/signin.js"

const ORIGIN = "https://aval.test"
const RP = "aval.test"
const INT = "aval.internal.test"
const SECRET = "agent-secret"

/** A watch key as the Secure Enclave would hold it: raw X9.63 public key, ES256 raw r||s signatures. */
class SoftWatch {
  private key: KeyObject
  constructor() {
    this.key = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey
  }
  get publicKey(): string {
    const jwk = createPublicKey(this.key).export({ format: "jwk" }) as { x: string; y: string }
    return b64url(new Uint8Array([4, ...fromB64url(jwk.x), ...fromB64url(jwk.y)]))
  }
  sign(message: Uint8Array | string): string {
    const bytes = typeof message === "string" ? new TextEncoder().encode(message) : message
    return b64url(new Uint8Array(nodeSign("sha256", bytes, { key: this.key, dsaEncoding: "ieee-p1363" })))
  }
}

let app: ReturnType<typeof createApp>
let db: Awaited<ReturnType<typeof memoryDb>>
const authn = new SoftAuthenticator(RP, ORIGIN)
let phoneToken = ""
let phoneId = ""
const pushes: { deviceId: string; url: string; body: string }[] = []

async function call(method: string, path: string, opts: { body?: unknown; token?: string } = {}) {
  const res = await app.request(path, {
    method,
    headers: { host: path.startsWith("/v2/") ? INT : RP, "content-type": "application/json", ...(opts.token ? { authorization: `Bearer ${opts.token}` } : {}) },
    body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
  })
  return { status: res.status, body: (await res.json()) as Record<string, any> }
}
const agent = (method: string, path: string, body?: unknown) => call(method, path, { body, token: SECRET })
const phone = (method: string, path: string, body?: unknown) => call(method, path, { body, token: phoneToken })

/** Opens a v2 request without holding (202 pending). */
async function open(body: Record<string, unknown>, title = "test") {
  const r = await agent("POST", "/v2/requests", { title, origin: { daemon: "d", agent_id: "a1" }, wait: 0, ...body })
  expect(r.status, JSON.stringify(r.body)).toBe(202)
  return r.body as { id: string }
}
const action = (tool: string, input: Record<string, unknown> = {}) => ({ kind: "action", action: { tool, input } })

/** Enrolls a watch end to end and returns its key and device token. */
async function enrollWatch(name = "Apple Watch"): Promise<{ watch: SoftWatch; token: string; deviceId: string; code: string }> {
  const watch = new SoftWatch()
  const s = await call("POST", "/api/watch/enroll/start", { body: { public_key: watch.publicKey, name } })
  expect(s.status, JSON.stringify(s.body)).toBe(200)
  const l = await phone("POST", "/api/watch/enroll/lookup", { code: s.body.code })
  const challenge = await watchEnrollChallengeB64(s.body.code, l.body.public_key_sha256)
  const a = await phone("POST", "/api/watch/enroll/approve", { code: s.body.code, webauthn: authn.get(challenge) })
  expect(a.status, JSON.stringify(a.body)).toBe(200)
  const p = await call("POST", "/api/watch/enroll/poll", { body: { ticket: s.body.ticket, sig: watch.sign(WATCH_POLL_PREFIX + s.body.ticket) } })
  expect(p.body.status).toBe("approved")
  return { watch, token: p.body.device_token, deviceId: p.body.device_id, code: s.body.code }
}

/** What the watch does: check the request hash, build the granted, sign the batch challenge with its key. */
async function watchDecide(token: string, watch: SoftWatch, entries: { view: DecisionView; draft: Draft }[], tamper = false) {
  const items: BatchItem[] = []
  const sent = []
  for (const { view, draft } of entries) {
    expect(await requestHash(view)).toBe(view.request_hash)
    const g = await buildGranted(view, draft)
    items.push({ id: view.id, request_hash: view.request_hash, decision: g.decision, granted_hash: await grantedHash(g) })
    sent.push({ id: view.id, granted: g })
  }
  const challenge = await batchChallenge(items)
  if (tamper) challenge[0] = challenge[0]! ^ 1
  return call("POST", "/api/batches", { token, body: { items: sent, watch_sig: watch.sign(challenge) } })
}

async function watchInbox(token: string): Promise<DecisionView[]> {
  const r = await call("GET", "/api/inbox?open=1", { token })
  expect(r.status, JSON.stringify(r.body)).toBe(200)
  return r.body.decisions
}

beforeAll(async () => {
  db = await memoryDb()
  await migrate(db)
  const { privateKey } = await generateKeyPair("EdDSA", { extractable: true })
  const signer = await receiptSigner({ ...(await exportJWK(privateKey)), kid: "t1" }, ORIGIN)
  app = createApp({
    db,
    policy: new Policy({}),
    cfg: { publicOrigin: ORIGIN, rpId: RP, internalHosts: [INT], clients: new Map([["agent", SECRET]]), oidc: { issuer: "https://z", clientId: "c" }, defaultOwner: "owner", vapidPublicKey: null, version: "test" },
    signer,
    identity: { verify: async (t) => { if (t !== "ok") throw new IdentityError("no"); return { subject: "owner" } } },
    push: { kick() {}, notifyFailed: async () => 0, sendToDevice: async (deviceId, p) => { pushes.push({ deviceId, url: p.url, body: p.body }); return 1 }, allowedEndpoint: () => true },
    pollMs: 50,
  })
  const v = await enrollWithPasskey((path, body, token) => call("POST", path, { body, token }), "ok", authn)
  phoneToken = v.device_token
  phoneId = v.device_id
})

describe("watch enrollment (pairing code + passkey)", () => {
  it("start → lookup → approve with the passkey → signed poll issues the token once", async () => {
    expect((await call("POST", "/api/watch/enroll/start", { body: { public_key: "abc" } })).status).toBe(400)
    const watch = new SoftWatch()
    const s = await call("POST", "/api/watch/enroll/start", { body: { public_key: watch.publicKey, name: "My watch" } })
    expect(s.status).toBe(200)
    expect(s.body.code).toMatch(/^\d{6}$/)
    const pkSha = b64url(new Uint8Array(createHash("sha256").update(fromB64url(watch.publicKey)).digest()))
    expect(s.body.fingerprint).toBe(keyFingerprint(pkSha))

    const poll = (sig: string) => call("POST", "/api/watch/enroll/poll", { body: { ticket: s.body.ticket, sig } })
    expect((await poll(watch.sign(WATCH_POLL_PREFIX + s.body.ticket))).body).toEqual({ status: "pending" })
    expect((await poll(watch.sign(s.body.ticket))).status).toBe(401) // no domain prefix
    expect((await poll(new SoftWatch().sign(WATCH_POLL_PREFIX + s.body.ticket))).status).toBe(401) // another key

    // lookup needs a device; shows the name and the same fingerprint the watch shows
    expect((await call("POST", "/api/watch/enroll/lookup", { body: { code: s.body.code } })).status).toBe(401)
    expect((await phone("POST", "/api/watch/enroll/lookup", { code: "000000x" })).status).toBe(404)
    const l = await phone("POST", "/api/watch/enroll/lookup", { code: s.body.code })
    expect(l.body).toMatchObject({ name: "My watch", public_key_sha256: pkSha, fingerprint: s.body.fingerprint })

    // the passkey must sign exactly {purpose, code, public_key_sha256}
    const wrong = await phone("POST", "/api/watch/enroll/approve", { code: s.body.code, webauthn: authn.get(await watchEnrollChallengeB64(s.body.code, b64url(new Uint8Array(32)))) })
    expect(wrong.status).toBe(401)
    const other = new SoftAuthenticator(RP, ORIGIN)
    expect((await phone("POST", "/api/watch/enroll/approve", { code: s.body.code, webauthn: other.get(await watchEnrollChallengeB64(s.body.code, pkSha)) })).status).toBe(401)
    const ok = await phone("POST", "/api/watch/enroll/approve", { code: s.body.code, webauthn: authn.get(await watchEnrollChallengeB64(s.body.code, pkSha)) })
    expect(ok.status, JSON.stringify(ok.body)).toBe(200)
    // the code is spent
    expect((await phone("POST", "/api/watch/enroll/lookup", { code: s.body.code })).status).toBe(404)

    const p = await poll(watch.sign(WATCH_POLL_PREFIX + s.body.ticket))
    expect(p.body).toMatchObject({ status: "approved", device_id: ok.body.device_id })
    expect(p.body.device_token).toMatch(/^avd_/)
    expect((await poll(watch.sign(WATCH_POLL_PREFIX + s.body.ticket))).status).toBe(404) // only once

    // the watch reads the inbox but cannot manage devices or enroll other watches
    expect((await call("GET", "/api/inbox?open=1", { token: p.body.device_token })).status).toBe(200)
    expect((await call("GET", "/api/devices", { token: p.body.device_token })).status).toBe(403)
    expect((await call("POST", "/api/watch/enroll/lookup", { token: p.body.device_token, body: { code: "123456" } })).status).toBe(403)

    const list = await phone("GET", "/api/devices")
    expect(list.body.devices).toContainEqual(expect.objectContaining({ id: ok.body.device_id, kind: "watch", name: "My watch", fingerprint: s.body.fingerprint, current: false }))
    expect(list.body.devices).toContainEqual(expect.objectContaining({ kind: "web", current: true }))
  })

  it("a watch denies without signing", async () => {
    const { token } = await enrollWatch("To deny")
    const d = await open({ kind: "decision", questions: [{ question: "?", options: ["A", "B"] }] })
    const r = await call("POST", `/api/decisions/${d.id}/deny`, { token, body: {} })
    expect(r.status).toBe(200)
    expect(r.body.results[0]).toMatchObject({ id: d.id, status: "applied", state: "denied" })
  })

  it("the owner revokes a watch; a revoked watch can neither read nor decide", async () => {
    const { watch, token, deviceId } = await enrollWatch("To revoke")
    const d = await open({ kind: "decision", questions: [{ question: "?", options: ["A", "B"] }] })
    const view = (await watchInbox(token)).find((x) => x.id === d.id)!
    // Revoking another device takes the passkey.
    expect((await phone("POST", `/api/devices/${deviceId}/revoke`)).status).toBe(401)
    const confirm = await confirmWithPasskey((path, body, token) => call("POST", path, { body, token }), phoneToken, "revoke_device", authn)
    expect((await phone("POST", `/api/devices/${deviceId}/revoke`, confirm)).status).toBe(200)
    expect((await phone("GET", "/api/devices")).body.devices.map((w: { id: string }) => w.id)).not.toContain(deviceId)
    expect((await call("GET", "/api/inbox", { token })).status).toBe(401)
    expect((await watchDecide(token, watch, [{ view, draft: { verdict: "approve", answers: { 0: ["A"] } } }])).status).toBe(401)
  })
})

describe("watch decisions (watch_sig over the batch challenge)", () => {
  let w: Awaited<ReturnType<typeof enrollWatch>>
  beforeAll(async () => {
    w = await enrollWatch()
  })

  it("decides a request; the receipt chains passkey → watch key → batch", async () => {
    const d = await open(action("docker.service.rm", { name: "svc_x" }), "delete svc_x")
    const view = (await watchInbox(w.token)).find((x) => x.id === d.id)!
    const r = await watchDecide(w.token, w.watch, [{ view, draft: { verdict: "approve" } }])
    expect(r.status, JSON.stringify(r.body)).toBe(200)
    expect(r.body.results).toEqual([{ id: d.id, status: "applied", state: "approved" }])
    const ev = await phone("GET", `/api/decisions/${d.id}`)
    expect(ev.body.decision).toMatchObject({ state: "approved", decided_via: "watch" })
    expect(ev.body.events.find((e: { kind: string }) => e.kind === "decided").data).toMatchObject({ via: "watch", device_id: w.deviceId })

    const t = await agent("GET", `/v2/requests/${d.id}`)
    expect(t.status, JSON.stringify(t.body)).toBe(200)
    expect(t.body).toMatchObject({ state: "approved", decided_via: "watch" })
    const claims = JSON.parse(Buffer.from(t.body.receipt.split(".")[1], "base64url").toString())
    expect(claims.sub).toBe("owner")
    expect(claims.webauthn).toBeNull()
    const { watch: proof } = claims
    // 1. the passkey signed {purpose, code, sha256(watch key)}
    const clientData = JSON.parse(Buffer.from(proof.enrollment.client_data_json, "base64url").toString())
    const pkSha = b64url(new Uint8Array(createHash("sha256").update(fromB64url(proof.public_key)).digest()))
    expect(proof.enrollment.public_key_sha256).toBe(pkSha)
    expect(clientData.challenge).toBe(await watchEnrollChallengeB64(proof.enrollment.code, pkSha))
    expect(proof.enrollment.credential_id).toBe(authn.id)
    // 2. the watch key signed the batch challenge of exactly these items
    const key = createPublicKey({ key: { kty: "EC", crv: "P-256", x: b64url(fromB64url(proof.public_key).slice(1, 33)), y: b64url(fromB64url(proof.public_key).slice(33)) }, format: "jwk" })
    expect(nodeVerify("sha256", await batchChallenge(proof.batch_items), { key, dsaEncoding: "ieee-p1363" }, fromB64url(proof.signature))).toBe(true)
    expect(proof.batch_items[0]).toMatchObject({ id: d.id, decision: "approved", request_hash: view.request_hash })
  })

  it("decides several requests (multi-item, answers, deny, comment) in one signature", async () => {
    const a = await open({
      kind: "decision",
      questions: [{ question: "Which?", options: ["A", "B"] }, { question: "Which ones?", multi_select: true, allow_other: true, options: ["X", "Y"] }],
    })
    const b = await open({
      kind: "action_with_content",
      action: { tool: "mail.send", input: { to: "a@x.test", cc: "c@x.test" } },
      content: { fields: [{ name: "subject", text: "Hello", multiline: false }, { name: "body", text: "Body 🙂", editable: true }] },
    })
    const c = await open({ kind: "batch", actions: [{ tool: "kubectl.delete", input: { ns: "x" } }, { tool: "pay", input: { amount: "129.90", currency: "BRL" } }] })
    const views = await watchInbox(w.token)
    const va = views.find((x) => x.id === a.id)!
    const vb = views.find((x) => x.id === b.id)!
    const vc = views.find((x) => x.id === c.id)!
    const r = await watchDecide(w.token, w.watch, [
      { view: va, draft: { verdict: "approve", answers: { 0: ["B", ["X", "something else"]] } } },
      { view: vb, draft: { verdict: "approve", comment: "ok from the watch" } },
      { view: vc, draft: { verdict: "deny" } },
    ])
    expect(r.status, JSON.stringify(r.body)).toBe(200)
    expect(r.body.results.map((x: { state: string }) => x.state)).toEqual(["answered", "approved", "denied"])
    const t = await agent("GET", `/v2/requests/${a.id}`)
    expect(t.body.answers).toEqual(["B", ["X", "something else"]])
    expect((await agent("GET", `/v2/requests/${b.id}`)).body).toMatchObject({ state: "approved", comment: "ok from the watch", content: { edited: false } })
  })

  it("refuses a wrong signature, webauthn from a watch and watch_sig from a passkey device", async () => {
    const d = await open(action("pay", { amount: "10.00", currency: "BRL", payee: "L" }))
    const view = (await watchInbox(w.token)).find((x) => x.id === d.id)!
    expect((await watchDecide(w.token, w.watch, [{ view, draft: { verdict: "approve" } }], true)).status).toBe(401)
    expect((await watchDecide(w.token, new SoftWatch(), [{ view, draft: { verdict: "approve" } }])).status).toBe(401)
    // signed "approve" but sent "deny": the server rebuilds the challenge from what is sent
    const g = await buildGranted(view, { verdict: "approve" })
    const items = [{ id: view.id, request_hash: view.request_hash, decision: g.decision, granted_hash: await grantedHash(g) }]
    const deny = { decision: "denied", authorization_details: [], comment: "" }
    expect((await call("POST", "/api/batches", { token: w.token, body: { items: [{ id: view.id, granted: deny }], watch_sig: w.watch.sign(await batchChallenge(items)) } })).status).toBe(401)
    // a watch does not use WebAuthn
    expect((await call("POST", "/api/batches", { token: w.token, body: { items: [{ id: view.id, granted: g }], webauthn: authn.get(await batchChallengeB64(items)) } })).status).toBe(400)
    // a passkey device cannot use watch_sig (even with a valid watch signature)
    const viaPhone = await phone("POST", "/api/batches", { items: [{ id: view.id, granted: g }], watch_sig: w.watch.sign(await batchChallenge(items)) })
    expect(viaPhone.status).toBe(403)
    expect(viaPhone.body.error).toBe("watch_sig_not_allowed")
    expect((await watchInbox(w.token)).find((x) => x.id === d.id)!.state).toBe("delivered")
  })

  it("'open on the iPhone' pushes the decision to the passkey devices only", async () => {
    const d = await open(action("pay", { amount: "1.00", currency: "BRL", payee: "L" }), "pay 1 dollar")
    pushes.length = 0
    const r = await call("POST", `/api/decisions/${d.id}/nudge`, { token: w.token })
    expect(r.status, JSON.stringify(r.body)).toBe(200)
    expect(pushes.map((p) => p.deviceId)).not.toContain(w.deviceId)
    expect(pushes).toContainEqual({ deviceId: phoneId, url: `/d/${d.id}`, body: "Open to decide: pay 1 dollar" })
    expect(r.body.sent).toBe(pushes.length)
    expect((await call("POST", "/api/decisions/D-999999/nudge", { token: w.token })).status).toBe(404)
    expect((await agent("POST", `/v2/requests/${d.id}/cancel`, {})).status).toBe(200)
    expect((await call("POST", `/api/decisions/${d.id}/nudge`, { token: w.token })).status).toBe(409)
  })

  it("limits pending enrollments (the start route is open)", async () => {
    let last = 200
    for (let i = 0; i < 25 && last === 200; i++) last = (await call("POST", "/api/watch/enroll/start", { body: { public_key: new SoftWatch().publicKey } })).status
    expect(last).toBe(429)
  })

})
