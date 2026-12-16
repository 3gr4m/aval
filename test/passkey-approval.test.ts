// SPDX-License-Identifier: AGPL-3.0-only
// Signing in is the identity provider alone; the passkey is for approving. A signed-in device reads and
// denies; to approve (or to change the account's security) it needs a passkey of the account, which it
// creates on its first approval (only within a while after its sign-in) or uses if this device already
// has one of the account's passkeys. Sensitive actions take a passkey confirmation bound to their
// purpose, person and device, single use.
import { createPublicKey, generateKeyPairSync, type KeyObject } from "node:crypto"
import { exportJWK, generateKeyPair } from "jose"
import { describe, expect, it } from "vitest"
import { b64url, fromB64url } from "../src/core/b64.js"
import { batchChallengeB64, buildGranted, grantedHash, watchEnrollChallengeB64 } from "../src/core/aval.js"
import type { DecisionView } from "../src/core/types.js"
import { createApp, type AppConfig } from "../src/server/app.js"
import { migrate } from "../src/server/db.js"
import { IdentityError } from "../src/server/identity.js"
import { Policy } from "../src/server/policy.js"
import { receiptSigner } from "../src/server/receipts.js"
import { memoryDb } from "./helpers/pglite.js"
import { confirmWithPasskey, createPasskey, signIn, type Post } from "./helpers/signin.js"
import { SoftAuthenticator } from "./helpers/softauthn.js"

const ORIGIN = "https://aval.test"
const RP = "aval.test"
const INT = "aval.internal.test"
const SECRET = "agent-one-secret"

type App = ReturnType<typeof createApp>

/** A watch key as the Secure Enclave holds it (raw X9.63 public key). */
class SoftWatch {
  private key: KeyObject = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey
  get publicKey(): string {
    const jwk = createPublicKey(this.key).export({ format: "jwk" }) as { x: string; y: string }
    return b64url(new Uint8Array([4, ...fromB64url(jwk.x), ...fromB64url(jwk.y)]))
  }
}

async function call(app: App, method: string, path: string, opts: { body?: unknown; token?: string } = {}) {
  const res = await app.request(path, {
    method,
    headers: { host: path.startsWith("/v2/") ? INT : RP, "content-type": "application/json", ...(opts.token ? { authorization: `Bearer ${opts.token}` } : {}) },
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

async function world() {
  const db = await memoryDb()
  await migrate(db)
  const { privateKey } = await generateKeyPair("EdDSA", { extractable: true })
  const cfg: AppConfig = { publicOrigin: ORIGIN, rpId: RP, internalHosts: [INT], clients: new Map([["agent-one", SECRET]]), defaultOwner: "alice", oidc: { issuer: "https://z", clientId: "c" }, vapidPublicKey: null, version: "test" }
  const app = createApp({
    db,
    cfg,
    signer: await receiptSigner({ ...(await exportJWK(privateKey)), kid: "t1" }, ORIGIN),
    policy: new Policy({ default_client: { per_hour: 1000, max_pending: 1000 } }),
    identity: { verify: async (t: string) => { if (!t.startsWith("id:")) throw new IdentityError("no"); return { subject: t.slice(3) } } },
    push: { kick() {}, notifyFailed: async () => 0, sendToDevice: async () => 0, allowedEndpoint: () => true },
    pollMs: 20,
  })
  const post: Post = (path, body, token) => call(app, "POST", path, { body, token })
  const as = (token: string) => (method: string, path: string, body?: unknown) => call(app, method, path, { body, token })
  /** A device of `sub` signed in with the provider (no passkey yet). */
  const device = async (sub: string) => {
    const s = await signIn(post, `id:${sub}`)
    expect(s.status, JSON.stringify(s.body)).toBe(200)
    return { sub, token: s.body.device_token as string, id: s.body.device_id as string }
  }
  const open = async (title = "Restart web") => {
    const r = await call(app, "POST", "/v2/requests", { token: SECRET, body: { kind: "action", title, action: { tool: "deploy.run", input: { service: "web" } }, wait: 0 } })
    expect(r.status, JSON.stringify(r.body)).toBe(202)
    return r.body.id as string
  }
  const inbox = async (token: string) => (await as(token)("GET", "/api/inbox?since=0")).body as { decisions: DecisionView[]; credentials: { id: string }[] }
  /** Approves `ids` from `token`'s device, signing with `authn`. */
  const approve = async (token: string, authn: SoftAuthenticator, ids: string[]) => {
    const views = (await inbox(token)).decisions.filter((v) => ids.includes(v.id))
    const items = []
    const sent = []
    for (const view of views) {
      const g = await buildGranted(view, { verdict: "approve" })
      items.push({ id: view.id, request_hash: view.request_hash, decision: g.decision, granted_hash: await grantedHash(g) })
      sent.push({ id: view.id, granted: g })
    }
    return as(token)("POST", "/api/batches", { items: sent, webauthn: authn.get(await batchChallengeB64(items)) })
  }
  const devices = async (token: string) => (await as(token)("GET", "/api/devices")).body.devices as { id: string; passkey?: boolean }[]
  const count = async (sql: string, params: unknown[] = []) => Number((await db.query<{ n: number }>(`SELECT count(*)::int AS n FROM ${sql}`, params)).rows[0]?.n)
  return { db, app, post, as, device, open, inbox, approve, devices, count }
}
type World = Awaited<ReturnType<typeof world>>
const authn = () => new SoftAuthenticator(RP, ORIGIN)
const confirm = (w: World, token: string, purpose: string, a: SoftAuthenticator) => confirmWithPasskey(w.post, token, purpose, a)

describe("a signed-in device without a passkey", () => {
  it("sign-in creates the device and no passkey", async () => {
    const w = await world()
    const d = await w.device("alice")
    expect(await w.count("credentials")).toBe(0)
    expect(await w.devices(d.token)).toEqual([expect.objectContaining({ id: d.id, passkey: false })])
  })

  it("reads and denies; approving takes a passkey of the account", async () => {
    const w = await world()
    const d = await w.device("alice")
    const [r1, r2] = [await w.open("one"), await w.open("two")]
    const inbox = await w.inbox(d.token)
    expect(inbox.decisions.map((x) => x.id).sort()).toEqual([r1, r2].sort())
    expect(inbox.credentials).toEqual([])
    expect((await w.as(d.token)("GET", `/api/decisions/${r1}`)).status).toBe(200)
    const denied = await w.as(d.token)("POST", `/api/decisions/${r1}/deny`, { comment: "no" })
    expect(denied.status, JSON.stringify(denied.body)).toBe(200)
    expect((await w.db.query<{ state: string }>("SELECT state FROM decisions WHERE id = $1", [r1])).rows[0]?.state).toBe("denied")
    // a passkey the server does not know approves nothing
    const r = await w.approve(d.token, authn(), [r2])
    expect(r.status).toBe(401)
    expect(r.body.error).toBe("unknown_credential")
    expect((await w.as(d.token)("POST", "/api/passkey/challenge", { purpose: "agent_key" })).body.error).toBe("no_passkey")
    expect((await w.as(d.token)("POST", "/api/passkey/challenge", { purpose: "nope" })).status).toBe(400)
  })
})

describe("creating the passkey on the first approval", () => {
  it("within the window after sign-in: created, bound to this device, and it approves", async () => {
    const w = await world()
    const d = await w.device("alice")
    const req = await w.open()
    const a = authn()
    const c = await createPasskey(w.post, d.token, a)
    expect(c.status, JSON.stringify(c.body)).toBe(200)
    expect(await w.devices(d.token)).toEqual([expect.objectContaining({ id: d.id, passkey: true })])
    expect((await w.approve(d.token, a, [req])).status).toBe(200)
    expect((await w.db.query<{ state: string }>("SELECT state FROM decisions WHERE id = $1", [req])).rows[0]?.state).toBe("approved")
    // the window closed with that passkey: the device token alone adds no other
    expect((await createPasskey(w.post, d.token, authn())).body.error).toBe("signin_required")
    expect(await w.count("credentials")).toBe(1)
  })

  it("after the window: the device signs in again first", async () => {
    const w = await world()
    const d = await w.device("alice")
    await w.db.query("UPDATE enroll_tickets SET expires_at = now() - interval '1 second' WHERE kind = 'setup' AND device_id = $1", [d.id])
    const r = await createPasskey(w.post, d.token, authn())
    expect(r.status).toBe(403)
    expect(r.body.error).toBe("signin_required")
    const again = await w.device("alice")
    expect((await createPasskey(w.post, again.token, authn())).status).toBe(200)
  })

  it("the creation ticket belongs to the device that asked for it", async () => {
    const w = await world()
    const mine = await w.device("alice")
    const other = await w.device("alice")
    const o = await w.post("/api/passkey/register/options", {}, mine.token)
    expect(o.status).toBe(200)
    expect(o.body.options.authenticatorSelection).toMatchObject({ authenticatorAttachment: "platform", userVerification: "required" })
    const v = await w.post("/api/passkey/register/verify", { ticket: o.body.ticket, response: authn().create(o.body.options.challenge) }, other.token)
    expect(v.status).toBe(400)
    expect(v.body.error).toBe("invalid_ticket")
    // nor across people
    const bob = await w.device("bob")
    expect((await w.post("/api/passkey/register/verify", { ticket: o.body.ticket, response: authn().create(o.body.options.challenge) }, bob.token)).status).toBe(400)
    expect(await w.count("credentials")).toBe(0)
  })

  it("a revoked device creates nothing", async () => {
    const w = await world()
    const d = await w.device("alice")
    const o = await w.post("/api/passkey/register/options", {}, d.token)
    await w.db.query("UPDATE devices SET revoked_at = now() WHERE id = $1", [d.id])
    expect((await w.post("/api/passkey/register/verify", { ticket: o.body.ticket, response: authn().create(o.body.options.challenge) }, d.token)).status).toBe(401)
    expect(await w.count("credentials")).toBe(0)
  })
})

describe("a device approving with the account's existing passkey", () => {
  it("the inbox lists the account's live passkeys; one approval binds it to the device", async () => {
    const w = await world()
    const first = await w.device("alice")
    const a = authn()
    await createPasskey(w.post, first.token, a)
    const second = await w.device("alice") // the same synced passkey on another device
    expect((await w.inbox(second.token)).credentials.map((c) => c.id)).toEqual([a.id])
    const req = await w.open()
    expect((await w.approve(second.token, a, [req])).status).toBe(200)
    expect((await w.devices(second.token)).find((d) => d.id === second.id)?.passkey).toBe(true)
    expect(await w.count("credentials")).toBe(1)
    // bound: its window to create another closed
    expect((await createPasskey(w.post, second.token, authn())).body.error).toBe("signin_required")
  })

  it("revoked passkeys are not listed and do not approve", async () => {
    const w = await world()
    const d = await w.device("alice")
    const a = authn()
    await createPasskey(w.post, d.token, a)
    await w.db.query("UPDATE credentials SET revoked_at = now()")
    const other = await w.device("alice")
    expect((await w.inbox(other.token)).credentials).toEqual([])
    expect((await w.approve(other.token, a, [await w.open()])).status).toBe(401)
  })

  it("another account's passkey approves nothing", async () => {
    const w = await world()
    const bob = await w.device("bob")
    const b = authn()
    await createPasskey(w.post, bob.token, b)
    const alice = await w.device("alice")
    expect((await w.approve(alice.token, b, [await w.open()])).status).toBe(401)
    expect((await w.devices(alice.token))[0]?.passkey).toBe(false)
  })

  it("pairs a watch with any live passkey of the account, never another account's", async () => {
    const w = await world()
    const a = authn()
    await createPasskey(w.post, (await w.device("alice")).token, a)
    const b = authn()
    await createPasskey(w.post, (await w.device("bob")).token, b)
    const d = await w.device("alice") // signed in, approving with the existing passkey
    const pair = async (signer: SoftAuthenticator) => {
      const watch = new SoftWatch()
      const s = await call(w.app, "POST", "/api/watch/enroll/start", { body: { public_key: watch.publicKey, name: "w" } })
      const l = await w.as(d.token)("POST", "/api/watch/enroll/lookup", { code: s.body.code })
      const challenge = await watchEnrollChallengeB64(s.body.code, l.body.public_key_sha256)
      return w.as(d.token)("POST", "/api/watch/enroll/approve", { code: s.body.code, webauthn: signer.get(challenge) })
    }
    expect((await pair(b)).status).toBe(401)
    const ok = await pair(a)
    expect(ok.status, JSON.stringify(ok.body)).toBe(200)
    expect((await w.devices(d.token)).find((x) => x.id === d.id)?.passkey).toBe(true)
  })
})

describe("sensitive actions take a passkey confirmation", () => {
  async function setup() {
    const w = await world()
    const a = authn()
    const d = await w.device("alice")
    await createPasskey(w.post, d.token, a)
    const other = await w.device("alice")
    return { w, a, d, other }
  }

  it("creating an agent key", async () => {
    const { w, a, d, other } = await setup()
    expect((await w.as(d.token)("POST", "/api/agent-keys", { name: "k" })).body.error).toBe("passkey_required")
    // a confirmation for another purpose, or asked from another device, does not count
    expect((await w.as(d.token)("POST", "/api/agent-keys", { name: "k", ...(await confirm(w, d.token, "delete_account", a)) })).body.error).toBe("passkey_required")
    expect((await w.as(d.token)("POST", "/api/agent-keys", { name: "k", ...(await confirm(w, other.token, "agent_key", a)) })).body.error).toBe("passkey_required")
    // nor an expired one
    const old = await confirm(w, d.token, "agent_key", a)
    await w.db.query("UPDATE enroll_tickets SET expires_at = now() - interval '1 second' WHERE id = $1", [old.ticket])
    expect((await w.as(d.token)("POST", "/api/agent-keys", { name: "k", ...old })).body.error).toBe("passkey_required")
    // signed with a passkey the server does not know
    const c = await w.as(d.token)("POST", "/api/passkey/challenge", { purpose: "agent_key" })
    expect((await w.as(d.token)("POST", "/api/agent-keys", { name: "k", ticket: c.body.ticket, webauthn: authn().get(c.body.options.challenge) })).body.error).toBe("unknown_credential")
    const ok = await confirm(w, d.token, "agent_key", a)
    expect((await w.as(d.token)("POST", "/api/agent-keys", { name: "k", ...ok })).status).toBe(201)
    // single use
    expect((await w.as(d.token)("POST", "/api/agent-keys", { name: "k2", ...ok })).body.error).toBe("passkey_required")
    expect(await w.count("agent_credentials WHERE owner_subject = 'alice'")).toBe(1)
    // and it binds the passkey to the device that confirmed
    expect((await w.as(other.token)("POST", "/api/agent-keys", { name: "k3", ...(await confirm(w, other.token, "agent_key", a)) })).status).toBe(201)
    expect((await w.devices(other.token)).find((x) => x.id === other.id)?.passkey).toBe(true)
  })

  it("revoking another device, or revoking the passkey; signing this device out does not", async () => {
    const { w, a, d, other } = await setup()
    expect((await w.as(d.token)("POST", `/api/devices/${other.id}/revoke`, {})).body.error).toBe("passkey_required")
    expect((await w.as(d.token)("POST", `/api/devices/${d.id}/revoke`, { revoke_passkey: true })).body.error).toBe("passkey_required")
    // a device of another person: not found, before any confirmation
    const bob = await w.device("bob")
    expect((await w.as(d.token)("POST", `/api/devices/${bob.id}/revoke`, {})).status).toBe(404)
    expect((await w.as(d.token)("GET", "/api/inbox")).status).toBe(200)
    expect((await w.as(other.token)("GET", "/api/inbox")).status).toBe(200)
    expect((await w.as(d.token)("POST", `/api/devices/${other.id}/revoke`, await confirm(w, d.token, "revoke_device", a))).status).toBe(200)
    expect((await w.as(other.token)("GET", "/api/inbox")).status).toBe(401)
    // the confirmation of a revoke does not create keys
    const c = await confirm(w, d.token, "revoke_device", a)
    expect((await w.as(d.token)("POST", "/api/agent-keys", { name: "k", ...c })).body.error).toBe("passkey_required")
    expect((await w.as(d.token)("POST", `/api/devices/${d.id}/revoke`, {})).status).toBe(200)
    expect((await w.as(d.token)("GET", "/api/inbox")).status).toBe(401)
  })

  it("deleting the account", async () => {
    const { w, a, d } = await setup()
    expect((await w.as(d.token)("POST", "/api/me/delete", {})).body.error).toBe("passkey_required")
    expect(await w.count("devices WHERE subject = 'alice'")).toBe(2)
    const r = await w.as(d.token)("POST", "/api/me/delete", await confirm(w, d.token, "delete_account", a))
    expect(r.status, JSON.stringify(r.body)).toBe(200)
    expect(await w.count("devices WHERE subject = 'alice'")).toBe(0)
  })

  it("an account without a passkey cannot confirm anything", async () => {
    const w = await world()
    const d = await w.device("carol")
    for (const purpose of ["agent_key", "revoke_device", "delete_account"]) {
      const r = await w.as(d.token)("POST", "/api/passkey/challenge", { purpose })
      expect(r.status).toBe(409)
      expect(r.body.error).toBe("no_passkey")
    }
    expect((await w.as(d.token)("POST", "/api/me/delete", {})).body.error).toBe("passkey_required")
  })
})
