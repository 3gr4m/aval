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
  const count = async (table: string) => Number((await db.query(`SELECT count(*)::int AS n FROM ${table}`)).rows[0]?.n)
  return { app, post, count }
}

describe("verified e-mail at sign-in", () => {
  it("required: an unverified (or silent) id_token is refused with email_not_verified, and nothing is created", async () => {
    const w = await world({ requireVerifiedEmail: true })
    for (const claims of [{ email_verified: false }, { email_verified: "false" }, {}]) {
      const r = await w.post("/api/enroll/options", { id_token: await idToken("carol", claims), nonce: "n" })
      expect(r.status, JSON.stringify(r.body)).toBe(403)
      expect(r.body.error).toBe("email_not_verified")
      expect(r.body.error_description).toMatch(/confirm your e-mail/)
    }
    for (const t of ["enroll_tickets", "devices", "credentials", "events", "signups"]) expect(await w.count(t), t).toBe(0)
  })

  it("required: a verified e-mail is accepted and the person enrolls", async () => {
    const w = await world({ requireVerifiedEmail: true })
    const o = await w.post("/api/enroll/options", { id_token: await idToken("carol", { email_verified: true }), nonce: "n" })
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
    const r = await w.post("/api/enroll/options", { id_token: await idToken("carol", { email_verified: false }), nonce: "n", access_token: "at:carol:false" })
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
