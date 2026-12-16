// SPDX-License-Identifier: AGPL-3.0-only
// Guards around the signing core: credential ownership, the allow-list on every device call, the
// routes anyone can call (rate limits, ticket purge, watch pool per address), body limits, security
// headers, concurrent holds, the OIDC nonce and generic push bodies.
import { createPublicKey, generateKeyPairSync } from "node:crypto"
import { createServer, type Server } from "node:http"
import { exportJWK, generateKeyPair, SignJWT } from "jose"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { b64url, fromB64url } from "../src/core/b64.js"
import { createApp, type AppConfig } from "../src/server/app.js"
import { migrate } from "../src/server/db.js"
import { IdentityError, oidcVerifier } from "../src/server/identity.js"
import { RateLimiter, siteBucket } from "../src/server/limits.js"
import { Policy } from "../src/server/policy.js"
import { summarize } from "../src/server/push.js"
import { receiptSigner } from "../src/server/receipts.js"
import { memoryDb } from "./helpers/pglite.js"
import { SoftAuthenticator } from "./helpers/softauthn.js"
import { confirmWithPasskey, createPasskey, signIn, type Post } from "./helpers/signin.js"

const ORIGIN = "https://aval.test"
const RP = "aval.test"
const INT = "aval.internal.test"
const SECRET = "agent-secret"

type App = ReturnType<typeof createApp>
let db: Awaited<ReturnType<typeof memoryDb>>
let deps: Omit<Parameters<typeof createApp>[0], "cfg">
const baseCfg: AppConfig = {
  publicOrigin: ORIGIN,
  rpId: RP,
  internalHosts: [INT],
  clients: new Map([["agent-one", SECRET]]),
  defaultOwner: "alice",
  oidc: { issuer: "https://login.example.test/realm", clientId: "c" },
  vapidPublicKey: null,
  version: "test",
}
/** Same database, another configuration. */
const appWith = (cfg: Partial<AppConfig> = {}): App => createApp({ ...deps, cfg: { ...baseCfg, ...cfg } })

async function call(a: App, method: string, path: string, opts: { body?: unknown; token?: string; ip?: string; raw?: string; host?: string } = {}) {
  const res = await a.request(path, {
    method,
    headers: {
      host: opts.host ?? (path.startsWith("/v2/") || path === "/mcp" ? INT : RP),
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      ...(opts.token ? { authorization: `Bearer ${opts.token}` } : {}),
      ...(opts.ip ? { "x-real-ip": opts.ip } : {}),
    },
    body: opts.raw ?? (opts.body === undefined ? undefined : JSON.stringify(opts.body)),
  })
  const text = await res.text()
  let body: Record<string, any> = {}
  try {
    body = JSON.parse(text)
  } catch {
    body = { text }
  }
  return { status: res.status, headers: res.headers, body }
}

const poster = (a: App): Post => (path, body, token) => call(a, "POST", path, { body, token })
/** Signs `subject` in (the stub identity takes "id:<subject>" as the id_token). */
const signin = (a: App, subject: string) => signIn(poster(a), `id:${subject}`)
/** Signs `subject` in and creates `authn`'s passkey on that device: the passkey answer, with the device token. */
async function enroll(a: App, authn: SoftAuthenticator, subject: string) {
  const s = await signin(a, subject)
  expect(s.status, JSON.stringify(s.body)).toBe(200)
  const p = await createPasskey(poster(a), s.body.device_token, authn)
  return { status: p.status, body: { ...p.body, device_token: s.body.device_token as string } }
}

function watchKey(): string {
  const jwk = createPublicKey(generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey).export({ format: "jwk" }) as { x: string; y: string }
  return b64url(new Uint8Array([4, ...fromB64url(jwk.x), ...fromB64url(jwk.y)]))
}

beforeAll(async () => {
  db = await memoryDb()
  await migrate(db)
  const { privateKey } = await generateKeyPair("EdDSA", { extractable: true })
  deps = {
    db,
    signer: await receiptSigner({ ...(await exportJWK(privateKey)), kid: "t1" }, ORIGIN),
    policy: new Policy({ default_client: { per_hour: 1000, max_pending: 1000 } }),
    identity: {
      verify: async (t: string) => {
        if (!t.startsWith("id:")) throw new IdentityError("no")
        return { subject: t.slice(3) }
      },
    },
    push: { kick: () => {}, notifyFailed: async () => 0, sendToDevice: async () => 0, allowedEndpoint: () => true },
    pollMs: 30,
  }
})

describe("credentials and the allow-list", () => {
  const alice = new SoftAuthenticator(RP, ORIGIN)
  const bob = new SoftAuthenticator(RP, ORIGIN)

  it("creating a passkey never takes over a credential id of another subject", async () => {
    const app = appWith({ allowedSubjects: ["alice", "bob"] })
    expect((await enroll(app, alice, "alice")).status).toBe(200)
    const before = (await db.query<{ subject: string; public_key: Buffer }>("SELECT subject, public_key FROM credentials WHERE id = $1", [alice.id])).rows[0]!
    // bob's authenticator presents alice's credential id with its own key
    const forged = new SoftAuthenticator(RP, ORIGIN)
    Object.defineProperty(forged, "credentialId", { value: alice.credentialId })
    const r = await enroll(app, forged, "bob")
    expect(r.status).toBe(409)
    expect(r.body.error).toBe("credential_conflict")
    const after = (await db.query<{ subject: string; public_key: Buffer }>("SELECT subject, public_key FROM credentials WHERE id = $1", [alice.id])).rows[0]!
    expect(after.subject).toBe("alice")
    expect(Buffer.compare(after.public_key, before.public_key)).toBe(0)
    // bob's device got no passkey; alice's passkey still confirms, the forged key does not
    expect((await db.query("SELECT 1 FROM devices WHERE subject = 'bob' AND credential_id IS NOT NULL")).rows).toHaveLength(0)
    const aliceDevice = (await enroll(app, alice, "alice")).body.device_token
    const c = await call(app, "POST", "/api/passkey/challenge", { body: { purpose: "agent_key" }, token: aliceDevice })
    expect((await call(app, "POST", "/api/agent-keys", { body: { name: "k1", ticket: c.body.ticket, webauthn: forged.get(c.body.options.challenge) }, token: aliceDevice })).status).toBe(401)
    expect((await call(app, "POST", "/api/agent-keys", { body: { name: "k1", ...(await confirmWithPasskey(poster(app), aliceDevice, "agent_key", alice)) }, token: aliceDevice })).status).toBe(201)
    expect((await db.query("SELECT 1 FROM events WHERE kind = 'credential_conflict'")).rows.length).toBeGreaterThan(0)
    // creating the same passkey again for the same subject still refreshes it
    expect((await enroll(app, alice, "alice")).status).toBe(200)
  })

  it("devices and passkeys of a subject removed from the allow-list stop working", async () => {
    const both = appWith({ allowedSubjects: ["alice", "bob"] })
    const e = await enroll(both, bob, "bob")
    expect(e.status).toBe(200)
    const token = e.body.device_token as string
    expect((await call(both, "GET", "/api/inbox", { token })).status).toBe(200)
    const onlyAlice = appWith({ allowedSubjects: ["alice"] })
    const inbox = await call(onlyAlice, "GET", "/api/inbox", { token })
    expect(inbox.status).toBe(403)
    expect(inbox.body.error).toBe("subject_not_allowed")
    expect((await signin(onlyAlice, "bob")).status).toBe(403)
    expect((await createPasskey(poster(onlyAlice), token, bob)).status).toBe(403)
    expect((await signin(onlyAlice, "alice")).status).toBe(200)
    // no allow-list configured: no check beyond enrollment
    expect((await call(appWith(), "GET", "/api/inbox", { token })).status).toBe(200)
  })
})

describe("routes anyone can call", () => {
  it("expired sign-in and passkey tickets are purged", async () => {
    const app = appWith()
    for (let i = 0; i < 5; i++) await db.query("INSERT INTO enroll_tickets (id, subject, challenge, expires_at) VALUES ($1, '*login*', 'c', now() - interval '1 minute')", [`old-${i}`])
    expect((await call(app, "POST", "/api/signin/start", { body: {} })).status).toBe(200)
    expect((await db.query("SELECT 1 FROM enroll_tickets WHERE expires_at <= now()")).rows).toHaveLength(0)
    expect((await db.query("SELECT 1 FROM enroll_tickets")).rows.length).toBeGreaterThan(0)
  })

  it("the diagnostics route is gone (no unauthenticated writer)", async () => {
    const before = (await db.query("SELECT count(*)::int AS n FROM events")).rows[0] as { n: number }
    const r = await call(appWith(), "POST", "/api/test/result", { body: { x: 1 } })
    expect(r.status).toBe(401)
    expect(((await db.query("SELECT count(*)::int AS n FROM events")).rows[0] as { n: number }).n).toBe(before.n)
  })

  it("rate limit per client address, from the configured header", async () => {
    const app = appWith({ openRateLimit: 3, clientIpHeader: "x-real-ip" })
    for (let i = 0; i < 3; i++) expect((await call(app, "POST", "/api/signin/start", { body: {}, ip: "198.51.100.7" })).status).toBe(200)
    const over = await call(app, "POST", "/api/signin/start", { body: {}, ip: "198.51.100.7" })
    expect(over.status).toBe(429)
    expect(over.body.error).toBe("slow_down")
    expect(Number(over.headers.get("retry-after"))).toBeGreaterThan(0)
    // watch pairing has its own budget at the same address
    for (let i = 0; i < 3; i++) expect((await call(app, "POST", "/api/watch/enroll/start", { body: { public_key: watchKey() }, ip: "198.51.100.7" })).status).toBe(200)
    expect((await call(app, "POST", "/api/watch/enroll/start", { body: { public_key: watchKey() }, ip: "198.51.100.7" })).status).toBe(429)
    // another address is not affected; authenticated routes are not limited
    expect((await call(app, "POST", "/api/signin/start", { body: {}, ip: "203.0.113.9" })).status).toBe(200)
    expect((await call(app, "GET", "/api/config", { ip: "198.51.100.7" })).status).toBe(200)
    const lim = new RateLimiter(1, 1000)
    expect(lim.hit("k", 0)).toBe(0)
    expect(lim.hit("k", 10)).toBe(1)
    expect(lim.hit("k", 1000)).toBe(0) // new window
  })

  it("live watch enrollments are capped per address, not globally", async () => {
    const app = appWith({ clientIpHeader: "x-real-ip" })
    const start = (ip: string) => call(app, "POST", "/api/watch/enroll/start", { body: { public_key: watchKey() }, ip })
    for (let i = 0; i < 3; i++) expect((await start("192.0.2.1")).status).toBe(200)
    expect((await start("192.0.2.1")).status).toBe(429)
    expect((await start("192.0.2.2")).status).toBe(200)
    // expired ones free the address again
    await db.query("UPDATE watch_enrollments SET expires_at = now() - interval '1 second' WHERE source = '192.0.2.1'")
    expect((await start("192.0.2.1")).status).toBe(200)
  })

  it("an IPv6 client counts as its /48 for live watch enrollments, and the overall cap is far above one party (F-25572f0a05)", async () => {
    expect(siteBucket("2001:db8:1:2::/64")).toBe("2001:db8:1::/48")
    expect(siteBucket("198.51.100.7")).toBe("198.51.100.7")
    expect(siteBucket("unknown")).toBe("unknown")
    const app = appWith({ clientIpHeader: "x-real-ip", openRateLimit: 100_000 })
    const start = (ip: string) => call(app, "POST", "/api/watch/enroll/start", { body: { public_key: watchKey() }, ip })
    // three /64s of one site fill its share; a fourth /64 of the same /48 does not get more
    for (let i = 0; i < 3; i++) expect((await start(`2001:db8:77:${i}::1`)).status).toBe(200)
    expect((await start("2001:db8:77:99::1")).status).toBe(429)
    expect((await start("2001:db8:78:0::1")).status).toBe(200)
    // a few hundred addresses (what the old overall cap of 200 took) leave room for everyone else
    for (let i = 0; i < 250; i++) await start(`2001:db8:${(0x1000 + i).toString(16)}::1`)
    expect((await start("203.0.113.77")).status).toBe(200)
  })
})

describe("request bodies and headers", () => {
  it("bodies over the limit are refused before they are read, on every route", async () => {
    const app = appWith()
    const big = JSON.stringify({ pad: "x".repeat(300 * 1024) })
    for (const [path, token] of [["/api/signin/start", undefined], ["/api/signin/finish", undefined], ["/v2/requests", SECRET], ["/mcp", SECRET]] as const) {
      const r = await call(app, "POST", path, { raw: big, token })
      expect(r.status, path).toBe(413)
    }
    expect((await call(app, "POST", "/api/signin/start", { raw: big })).body.error).toBe("payload_too_large")
    // configurable
    const small = appWith({ maxBodyBytes: 100 })
    expect((await call(small, "POST", "/api/signin/start", { raw: JSON.stringify({ pad: "x".repeat(200) }) })).status).toBe(413)
    expect((await call(small, "POST", "/api/signin/start", { body: {} })).status).toBe(200)
  })

  it("security headers on every response: CSP without inline scripts, no framing, no sniffing, no referrer", async () => {
    const app = appWith({ cspConnectSrc: ["https://token.example.test"] })
    for (const path of ["/api/config", "/health", "/nothing-here"]) {
      const r = await call(app, "GET", path)
      const csp = r.headers.get("content-security-policy") ?? ""
      expect(csp, path).toMatch(/frame-ancestors 'none'/)
      expect(csp).toMatch(/script-src 'self'(;|$)/)
      expect(csp).toMatch(/connect-src 'self' https:\/\/login\.example\.test https:\/\/token\.example\.test/)
      expect(csp).toMatch(/object-src 'none'/)
      expect(r.headers.get("x-content-type-options")).toBe("nosniff")
      expect(r.headers.get("referrer-policy")).toBe("no-referrer")
      expect(r.headers.get("x-frame-options")).toBe("DENY")
    }
  })
})

describe("long-poll holds", () => {
  it("a credential holds at most N calls at once; beyond that the call answers at once", async () => {
    const app = appWith({ maxHoldsPerClient: 1 })
    const r = await call(app, "POST", "/v2/requests", { token: SECRET, body: { kind: "action", title: "Hold me", action: { tool: "t", input: {} }, wait: 0 } })
    expect(r.status).toBe(202)
    const id = r.body.id as string
    const t0 = Date.now()
    const first = call(app, "GET", `/v2/requests/${id}?wait=1`, { token: SECRET })
    await new Promise((res) => setTimeout(res, 100))
    const second = await call(app, "GET", `/v2/requests/${id}?wait=1`, { token: SECRET })
    expect(Date.now() - t0).toBeLessThan(800) // not held
    expect(second.status).toBe(202)
    expect(second.body.retry_after).toBe(5)
    const held = await first
    expect(held.body.retry_after).toBe(0) // this one was held
    expect(Date.now() - t0).toBeGreaterThanOrEqual(900)
    // the slot is free again
    const third = await call(app, "GET", `/v2/requests/${id}?wait=0.2`, { token: SECRET })
    expect(third.body.retry_after).toBe(0)
  })
})

describe("OIDC id_token", () => {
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

  const token = (claims: Record<string, unknown>) =>
    new SignJWT({ sub: "alice", ...claims }).setProtectedHeader({ alg: "RS256", kid: "k1" }).setIssuer(issuer).setAudience("aval").setIssuedAt().setExpirationTime("5m").sign(key)

  it("must carry the nonce of this login", async () => {
    const v = oidcVerifier({ issuer, clientId: "aval", allowedSubjects: ["alice"], maxAgeS: 600 })
    const t = await token({ nonce: "n-123" })
    expect(await v.verify(t, "n-123")).toMatchObject({ subject: "alice" })
    await expect(v.verify(t, "other")).rejects.toThrow(/nonce/)
    await expect(v.verify(t, "")).rejects.toThrow(/nonce/)
    await expect(v.verify(await token({}), "n-123")).rejects.toThrow(/nonce/)
    // a shared-secret token is refused even with the right claims
    const hs = await new SignJWT({ sub: "alice", nonce: "n-123" }).setProtectedHeader({ alg: "HS256" }).setIssuer(issuer).setAudience("aval").setIssuedAt().setExpirationTime("5m").sign(new TextEncoder().encode("x".repeat(32)))
    await expect(v.verify(hs, "n-123")).rejects.toThrow(IdentityError)
  })
})

describe("push bodies", () => {
  it("can leave the request titles out (AVAL_PUSH_SHOW_TITLE=0)", () => {
    const rows = [{ client: "agent-one", binding_message: "Transfer R$ 900 to Bob" }]
    expect(summarize(rows).body).toBe("Transfer R$ 900 to Bob")
    expect(summarize(rows, false)).toEqual({ title: "Aval", body: "1 decision is waiting for you." })
    expect(summarize([...rows, ...rows], false).body).toBe("2 decisions are waiting for you.")
  })
})
