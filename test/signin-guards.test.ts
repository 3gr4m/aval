// SPDX-License-Identifier: AGPL-3.0-only
// Sign-in guards before opening sign-up: a verified e-mail at enrollment (AVAL_REQUIRE_VERIFIED_EMAIL,
// from the id_token or, when it lacks the claim, from userinfo) and the extra CSP sources
// (AVAL_CSP_SCRIPT_SRC / AVAL_CSP_CONNECT_SRC). A local provider serves discovery, JWKS and userinfo.
import { createServer, type Server } from "node:http"
import { exportJWK, generateKeyPair, SignJWT } from "jose"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { createApp, type AppConfig } from "../src/server/app.js"
import { cspSources, requireVerifiedEmail } from "../src/server/config.js"
import { migrate } from "../src/server/db.js"
import { oidcVerifier, type OidcConfig } from "../src/server/identity.js"
import { Policy } from "../src/server/policy.js"
import { receiptSigner } from "../src/server/receipts.js"
import { memoryDb } from "./helpers/pglite.js"
import { SoftAuthenticator } from "./helpers/softauthn.js"

const ORIGIN = "https://aval.test"
const RP = "aval.test"
const INT = "aval.internal.test"

let server: Server
let issuer = ""
let key: CryptoKey
/** userinfo answers per access token: `at:<sub>:<true|false|absent>`. */
let userinfoCalls = 0

beforeAll(async () => {
  const pair = await generateKeyPair("RS256", { extractable: true })
  key = pair.privateKey
  const jwk = { ...(await exportJWK(pair.publicKey)), kid: "k1", alg: "RS256", use: "sig" }
  server = createServer((req, res) => {
    res.setHeader("content-type", "application/json")
    if (req.url === "/.well-known/openid-configuration") res.end(JSON.stringify({ issuer, jwks_uri: `${issuer}/jwks`, userinfo_endpoint: `${issuer}/userinfo` }))
    else if (req.url === "/jwks") res.end(JSON.stringify({ keys: [jwk] }))
    else if (req.url === "/userinfo") {
      userinfoCalls++
      const m = /^Bearer at:([^:]+):(true|false|absent)$/.exec(req.headers.authorization ?? "")
      if (!m) return void res.writeHead(401).end("{}")
      res.end(JSON.stringify({ sub: m[1], ...(m[2] === "absent" ? {} : { email_verified: m[2] === "true" }) }))
    } else res.writeHead(404).end("{}")
  })
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r))
  issuer = `http://127.0.0.1:${(server.address() as { port: number }).port}`
})
afterAll(() => new Promise<void>((r) => server.close(() => r())))

const idToken = (sub: string, claims: Record<string, unknown> = {}) =>
  new SignJWT({ sub, nonce: "n", ...claims }).setProtectedHeader({ alg: "RS256", kid: "k1" }).setIssuer(issuer).setAudience("aval").setIssuedAt().setExpirationTime("5m").sign(key)

const verifier = (cfg: Partial<OidcConfig> = {}) => oidcVerifier({ issuer, clientId: "aval", allowedSubjects: [], maxAgeS: 600, openSignup: true, ...cfg })

async function world(oidc: Partial<OidcConfig>, cfg: Partial<AppConfig> = {}) {
  const db = await memoryDb()
  await migrate(db)
  const { privateKey } = await generateKeyPair("EdDSA", { extractable: true })
  const base: AppConfig = { publicOrigin: ORIGIN, rpId: RP, internalHosts: [INT], clients: new Map(), openSignup: true, oidc: { issuer, clientId: "aval" }, vapidPublicKey: null, version: "test" }
  const app = createApp({
    db,
    cfg: { ...base, ...cfg },
    signer: await receiptSigner({ ...(await exportJWK(privateKey)), kid: "t1" }, ORIGIN),
    policy: new Policy({}),
    identity: verifier(oidc),
    push: { kick() {}, notifyFailed: async () => 0, sendToDevice: async () => 0, allowedEndpoint: () => true },
    pollMs: 20,
  })
  const post = async (path: string, body: unknown) => {
    const res = await app.request(path, { method: "POST", headers: { host: RP, "content-type": "application/json" }, body: JSON.stringify(body) })
    return { status: res.status, body: (await res.json()) as Record<string, any> }
  }
  /** The PWA's sign-in: a server nonce ticket, then the id_token minted by the provider with that nonce. */
  const signin = async (sub: string, claims: Record<string, unknown> = {}, extra: Record<string, unknown> = {}) => {
    const s = (await post("/api/signin/start", {})).body
    return post("/api/enroll/options", { id_token: await idToken(sub, { ...claims, nonce: s.nonce }), ticket: s.ticket, ...extra })
  }
  const count = async (table: string) => Number((await db.query(`SELECT count(*)::int AS n FROM ${table}`)).rows[0]?.n)
  return { app, db, post, signin, count }
}

describe("verified e-mail at sign-in", () => {
  it("required: an unverified (or silent) id_token is refused with email_not_verified, and nothing is created", async () => {
    const w = await world({ requireVerifiedEmail: true })
    for (const claims of [{ email_verified: false }, { email_verified: "false" }, {}]) {
      const r = await w.signin("carol", claims)
      expect(r.status, JSON.stringify(r.body)).toBe(403)
      expect(r.body.error).toBe("email_not_verified")
      expect(r.body.error_description).toMatch(/confirm your e-mail/)
    }
    for (const t of ["enroll_tickets", "devices", "credentials", "events", "signups"]) expect(await w.count(t), t).toBe(0)
  })

  it("required: a verified e-mail is accepted and the person enrolls", async () => {
    const w = await world({ requireVerifiedEmail: true })
    const o = await w.signin("carol", { email_verified: true })
    expect(o.status, JSON.stringify(o.body)).toBe(200)
    const authn = new SoftAuthenticator(RP, ORIGIN)
    const v = await w.post("/api/enroll/verify", { ticket: o.body.ticket, response: authn.create(o.body.options.challenge), device_name: "test" })
    expect(v.status, JSON.stringify(v.body)).toBe(200)
    expect(await w.count("devices")).toBe(1)
    // Passkey login of that existing device never asks the provider again.
    const lo = await w.post("/api/login/options", {})
    expect(lo.status, JSON.stringify(lo.body)).toBe(200)
  })

  it("the id_token without the claim falls back to userinfo for the same subject", async () => {
    const v = verifier({ requireVerifiedEmail: true })
    const before = userinfoCalls
    expect((await v.verify(await idToken("dave"), "n", "at:dave:true")).subject).toBe("dave")
    await expect(v.verify(await idToken("dave"), "n", "at:dave:false")).rejects.toThrow(/confirm your e-mail/)
    await expect(v.verify(await idToken("dave"), "n", "at:dave:absent")).rejects.toThrow(/confirm your e-mail/)
    // Another person's verified access token does not count.
    await expect(v.verify(await idToken("dave"), "n", "at:erin:true")).rejects.toThrow(/confirm your e-mail/)
    await expect(v.verify(await idToken("dave"), "n", "bogus")).rejects.toThrow(/confirm your e-mail/)
    expect(userinfoCalls - before).toBe(5)
    // The id_token's own claim wins; userinfo is not asked.
    await expect(v.verify(await idToken("dave", { email_verified: false }), "n", "at:dave:true")).rejects.toThrow(/confirm your e-mail/)
    expect(userinfoCalls - before).toBe(5)
  })

  it("not required: an unverified e-mail signs in, and userinfo is never called", async () => {
    const w = await world({ requireVerifiedEmail: false })
    const before = userinfoCalls
    const r = await w.signin("carol", { email_verified: false }, { access_token: "at:carol:false" })
    expect(r.status, JSON.stringify(r.body)).toBe(200)
    expect(userinfoCalls).toBe(before)
  })

  it("AVAL_REQUIRE_VERIFIED_EMAIL: follows open sign-up by default, explicit true/false overrides", () => {
    expect(requireVerifiedEmail(undefined, true)).toBe(true)
    expect(requireVerifiedEmail("", true)).toBe(true)
    expect(requireVerifiedEmail(undefined, false)).toBe(false)
    expect(requireVerifiedEmail("false", true)).toBe(false)
    expect(requireVerifiedEmail("0", true)).toBe(false)
    expect(requireVerifiedEmail("true", false)).toBe(true)
    expect(requireVerifiedEmail(" TRUE ", false)).toBe(true)
    expect(requireVerifiedEmail("1", false)).toBe(true)
    expect(() => requireVerifiedEmail("yes", false)).toThrow(/true or false/)
  })
})

describe("OIDC nonce issued by the server (F-4dab902a98)", () => {
  it("a nonce the browser picks is not enough: without the server's ticket the id_token is refused", async () => {
    const w = await world({})
    const r = await w.post("/api/enroll/options", { id_token: await idToken("carol"), nonce: "n" })
    expect(r.status, JSON.stringify(r.body)).toBe(401)
    expect(r.body.error_description).toMatch(/sign in again/)
    expect(await w.count("enroll_tickets")).toBe(0)
  })

  it("the id_token must carry the nonce of THIS ticket", async () => {
    const w = await world({})
    const mine = (await w.post("/api/signin/start", {})).body
    const other = (await w.post("/api/signin/start", {})).body
    expect(mine.nonce).not.toBe(other.nonce)
    // A token minted for another sign-in (another nonce) does not open this ticket.
    const r = await w.post("/api/enroll/options", { id_token: await idToken("carol", { nonce: other.nonce }), ticket: mine.ticket })
    expect(r.status, JSON.stringify(r.body)).toBe(401)
    expect(r.body.error_description).toMatch(/nonce/)
  })

  it("a ticket is single use: the same id_token cannot be replayed", async () => {
    const w = await world({})
    const s = (await w.post("/api/signin/start", {})).body
    const token = await idToken("carol", { nonce: s.nonce })
    const first = await w.post("/api/enroll/options", { id_token: token, ticket: s.ticket })
    expect(first.status, JSON.stringify(first.body)).toBe(200)
    const again = await w.post("/api/enroll/options", { id_token: token, ticket: s.ticket })
    expect(again.status, JSON.stringify(again.body)).toBe(401)
    expect(again.body.error_description).toMatch(/already used|expired/)
    // A failed attempt also burns the ticket.
    const t2 = (await w.post("/api/signin/start", {})).body
    expect((await w.post("/api/enroll/options", { id_token: "garbage", ticket: t2.ticket })).status).toBe(401)
    expect((await w.post("/api/enroll/options", { id_token: await idToken("carol", { nonce: t2.nonce }), ticket: t2.ticket })).status).toBe(401)
  })

  it("an expired ticket is refused, and a ticket of another kind does not count", async () => {
    const w = await world({})
    const s = (await w.post("/api/signin/start", {})).body
    await w.db.query("UPDATE enroll_tickets SET expires_at = now() - interval '1 second' WHERE id = $1", [s.ticket])
    expect((await w.post("/api/enroll/options", { id_token: await idToken("carol", { nonce: s.nonce }), ticket: s.ticket })).status).toBe(401)
    const lo = (await w.post("/api/login/options", {})).body
    expect((await w.post("/api/enroll/options", { id_token: await idToken("carol", { nonce: lo.options.challenge }), ticket: lo.ticket })).status).toBe(401)
  })
})

describe("existing signing passkey at sign-in", () => {
  /** Signs `sub` in and enrolls a new passkey with `authn`; returns the enrollment answer. */
  const enroll = async (w: Awaited<ReturnType<typeof world>>, sub: string, authn: SoftAuthenticator) => {
    const o = await w.signin(sub)
    expect(o.status, JSON.stringify(o.body)).toBe(200)
    const v = await w.post("/api/enroll/verify", { ticket: o.body.ticket, response: authn.create(o.body.options.challenge), device_name: "first" })
    expect(v.status, JSON.stringify(v.body)).toBe(200)
    return v.body
  }

  it("a person without a passkey gets no existing option", async () => {
    const w = await world({})
    const o = await w.signin("carol")
    expect(o.status, JSON.stringify(o.body)).toBe(200)
    expect(o.body.existing).toBeNull()
    expect(await w.count("enroll_tickets")).toBe(1)
  })

  it("signing in again offers the account's passkey, and one assertion with it enrolls the device", async () => {
    const w = await world({})
    const authn = new SoftAuthenticator(RP, ORIGIN)
    const first = await enroll(w, "carol", authn)
    const o = await w.signin("carol")
    expect(o.status, JSON.stringify(o.body)).toBe(200)
    expect(o.body.existing.options.allowCredentials.map((c: { id: string }) => c.id)).toEqual([authn.id])
    expect(o.body.existing.options.userVerification).toBe("required")
    const v = await w.post("/api/login/verify", { ticket: o.body.existing.ticket, response: authn.get(o.body.existing.options.challenge), device_name: "second" })
    expect(v.status, JSON.stringify(v.body)).toBe(200)
    expect(v.body.credential_id).toBe(authn.id)
    expect(v.body.device_token).not.toBe(first.device_token)
    const dev = (await w.db.query<{ subject: string; name: string }>("SELECT subject, name FROM devices WHERE id = $1", [v.body.device_id])).rows[0]
    expect(dev).toEqual({ subject: "carol", name: "second" })
    // No new passkey was created.
    expect(await w.count("credentials")).toBe(1)
    // The ticket is single use.
    const again = await w.post("/api/login/verify", { ticket: o.body.existing.ticket, response: authn.get(o.body.existing.options.challenge), device_name: "third" })
    expect(again.status).toBe(400)
    expect(again.body.error).toBe("invalid_ticket")
  })

  it("the sign-in's ticket takes only a passkey of the account that signed in", async () => {
    const w = await world({})
    const carol = new SoftAuthenticator(RP, ORIGIN)
    const mallory = new SoftAuthenticator(RP, ORIGIN)
    await enroll(w, "carol", carol)
    await enroll(w, "mallory", mallory)
    const devices = await w.count("devices")
    const o = await w.signin("carol")
    const v = await w.post("/api/login/verify", { ticket: o.body.existing.ticket, response: mallory.get(o.body.existing.options.challenge), device_name: "x" })
    expect(v.status, JSON.stringify(v.body)).toBe(401)
    expect(v.body.error_description).toMatch(/another account/)
    expect(await w.count("devices")).toBe(devices)
  })

  it("a revoked passkey is neither offered nor accepted", async () => {
    const w = await world({})
    const authn = new SoftAuthenticator(RP, ORIGIN)
    await enroll(w, "carol", authn)
    const before = await w.signin("carol")
    await w.db.query("UPDATE credentials SET revoked_at = now() WHERE id = $1", [authn.id])
    const after = await w.signin("carol")
    expect(after.status, JSON.stringify(after.body)).toBe(200)
    expect(after.body.existing).toBeNull()
    // An option issued before the revocation does not bring it back.
    const v = await w.post("/api/login/verify", { ticket: before.body.existing.ticket, response: authn.get(before.body.existing.options.challenge), device_name: "x" })
    expect(v.status, JSON.stringify(v.body)).toBe(401)
    expect(v.body.error).toBe("unknown_credential")
  })

  it("a refused sign-in offers nothing", async () => {
    const w = await world({ requireVerifiedEmail: true })
    const authn = new SoftAuthenticator(RP, ORIGIN)
    const o = await w.signin("carol", { email_verified: true })
    await w.post("/api/enroll/verify", { ticket: o.body.ticket, response: authn.create(o.body.options.challenge), device_name: "first" })
    const tickets = await w.count("enroll_tickets")
    const r = await w.signin("carol", { email_verified: false })
    expect(r.status).toBe(403)
    expect(r.body.existing).toBeUndefined()
    // Only the sign-in's own nonce ticket came and went.
    expect(await w.count("enroll_tickets")).toBe(tickets)
  })
})

describe("extra CSP sources", () => {
  it("AVAL_CSP_*_SRC accepts https origins only", () => {
    expect(cspSources("X", undefined)).toEqual([])
    expect(cspSources("X", " https://static.example.com  https://*.example.net:8443/,https://static.example.com ")).toEqual(["https://static.example.com", "https://*.example.net:8443"])
    for (const bad of ["'unsafe-inline'", "'self'", "*", "https:", "https://*", "http://example.com", "example.com", "https://ex*.example.com", "https://a.*.example.com", "https://example.com/path", "data:", "https://example.com;script-src", "'nonce-abc'", "https://user@example.com"])
      expect(() => cspSources("AVAL_CSP_SCRIPT_SRC", bad), bad).toThrow(/AVAL_CSP_SCRIPT_SRC/)
  })

  it("composes script-src and connect-src with the extra origins", async () => {
    const plain = (await (await world({})).app.request("/api/config", { headers: { host: RP } })).headers.get("content-security-policy") ?? ""
    expect(plain).toContain("script-src 'self';")
    expect(plain).toContain(`connect-src 'self' ${new URL(issuer).origin};`)
    const w = await world({}, { cspScriptSrc: ["https://static.example.com"], cspConnectSrc: ["https://beacon.example.com", "https://*.example.net"] })
    const csp = (await w.app.request("/api/config", { headers: { host: RP } })).headers.get("content-security-policy") ?? ""
    const directive = (name: string) => csp.split("; ").find((d) => d.startsWith(`${name} `))
    expect(directive("script-src")).toBe("script-src 'self' https://static.example.com")
    expect(directive("connect-src")).toBe(`connect-src 'self' ${new URL(issuer).origin} https://beacon.example.com https://*.example.net`)
    expect(directive("default-src")).toBe("default-src 'self'")
    expect(csp).toContain("object-src 'none'")
  })
})
