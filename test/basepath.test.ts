// SPDX-License-Identifier: AGPL-3.0-only
// Aval under a path prefix (AVAL_PUBLIC_ORIGIN with a path): two instances mounted in one Hono host,
// each with its own database. The whole flow runs under the prefix: PWA serving, enrollment, v2 create
// → approve through the PWA batch path → receipt (iss = origin with the prefix), MCP, JWKS. The two
// instances never see each other's data. Without a prefix, the served files are the ones of before.
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Client } from "@modelcontextprotocol/sdk/client/index.js"
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js"
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js"
import { Hono } from "hono"
import { createLocalJWKSet, exportJWK, generateKeyPair, jwtVerify } from "jose"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { batchChallengeB64, buildGranted, grantedHash, requestHash } from "../src/core/aval.js"
import type { DecisionView } from "../src/core/types.js"
import { createApp } from "../src/server/app.js"
import { migrate } from "../src/server/db.js"
import { IdentityError } from "../src/server/identity.js"
import { Policy } from "../src/server/policy.js"
import { createNotifier, type PushPayload } from "../src/server/push.js"
import { receiptSigner } from "../src/server/receipts.js"
import { createEmitter } from "../src/server/webhooks.js"
import { basePathOf, stripBase } from "../src/server/util.js"
import { renderIndex, renderManifest } from "../src/server/web.js"
import { memoryDb } from "./helpers/pglite.js"
import { SoftAuthenticator } from "./helpers/softauthn.js"

const HOST = "https://aval.test"
const RP = "aval.test"
const INT = "aval.internal.test"
const SECRET = "agent-one-secret"

/** A built-like PWA directory: relative URLs, as `vite build` (base "./") emits them. */
function webFixture(): string {
  const dir = mkdtempSync(join(tmpdir(), "aval-web-"))
  mkdirSync(join(dir, "assets"))
  writeFileSync(join(dir, "index.html"), readFileSync("src/web/index.html", "utf8").replace('src="./main.tsx"', 'src="./assets/main-abc.js"'))
  writeFileSync(join(dir, "manifest.webmanifest"), readFileSync("src/web/public/manifest.webmanifest", "utf8"))
  writeFileSync(join(dir, "sw.js"), "/* sw */")
  writeFileSync(join(dir, "assets", "main-abc.js"), "/* app */")
  return dir
}

interface Instance {
  base: string
  app: ReturnType<typeof createApp>
  jwksPath: string
  authn: SoftAuthenticator
  deviceToken: string
  pushes: PushPayload[]
  db: Awaited<ReturnType<typeof memoryDb>>
}

const host = new Hono()
const webDir = webFixture()
const instances: Record<"acme" | "beta", Instance> = {} as never
const clients: Client[] = []

async function instance(base: string): Promise<Instance> {
  const db = await memoryDb()
  await migrate(db)
  const { privateKey } = await generateKeyPair("EdDSA", { extractable: true })
  const publicOrigin = `${HOST}${base}`
  const pushes: PushPayload[] = []
  const app = createApp({
    db,
    cfg: { publicOrigin, rpId: RP, internalHosts: [INT], clients: new Map([["agent-one", SECRET]]), defaultOwner: "approver", oidc: { issuer: "https://idp.test", clientId: "c" }, vapidPublicKey: null, appleAppIds: ["TEAM.app"], version: "test" },
    signer: await receiptSigner({ ...(await exportJWK(privateKey)), kid: `k${base}` }, publicOrigin),
    identity: { verify: async (t: string) => { if (t !== "id-token-ok") throw new IdentityError("no"); return { subject: "approver" } } },
    push: { kick: () => {}, notifyFailed: async () => 0, sendToDevice: async (_id, p) => { pushes.push(p); return 1 }, allowedEndpoint: () => true },
    policy: new Policy({ default_client: { per_hour: 1000, max_pending: 1000 } }),
    pollMs: 50,
    webDir,
  })
  return { base, app, jwksPath: `${base}/.well-known/aval-jwks.json`, authn: new SoftAuthenticator(RP, HOST), deviceToken: "", pushes, db }
}

async function call(method: string, path: string, opts: { body?: unknown; host?: string; token?: string } = {}) {
  const res = await host.request(path, {
    method,
    headers: { host: opts.host ?? (/\/(v2|mcp)(\/|$)/.test(path) ? INT : RP), "content-type": "application/json", ...(opts.token ? { authorization: `Bearer ${opts.token}` } : {}) },
    body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
  })
  const text = await res.text()
  let body: Record<string, any> = {}
  try {
    body = JSON.parse(text)
  } catch {
    body = { text }
  }
  return { status: res.status, body, headers: res.headers, text }
}

async function enroll(i: Instance) {
  const o = await call("POST", `${i.base}/api/enroll/options`, { body: { id_token: "id-token-ok", ticket: (await call("POST", `${i.base}/api/signin/start`, { body: {} })).body.ticket } })
  expect(o.status, JSON.stringify(o.body)).toBe(200)
  const v = await call("POST", `${i.base}/api/enroll/verify`, { body: { ticket: o.body.ticket, response: i.authn.create(o.body.options.challenge), device_name: "iPhone" } })
  expect(v.status, JSON.stringify(v.body)).toBe(200)
  i.deviceToken = v.body.device_token
}

async function inbox(i: Instance): Promise<DecisionView[]> {
  const r = await call("GET", `${i.base}/api/inbox?since=0`, { token: i.deviceToken })
  expect(r.status, JSON.stringify(r.body)).toBe(200)
  return r.body.decisions
}

/** What the PWA does: check the request hash, build the granted, sign the batch challenge with the passkey. */
async function approve(i: Instance, id: string) {
  const v = (await inbox(i)).find((d) => d.id === id)!
  expect(await requestHash(v)).toBe(v.request_hash)
  const g = await buildGranted(v, { verdict: "approve" })
  const items = [{ id: v.id, request_hash: v.request_hash, decision: g.decision, granted_hash: await grantedHash(g) }]
  const r = await call("POST", `${i.base}/api/batches`, { token: i.deviceToken, body: { items: [{ id: v.id, granted: g }], webauthn: i.authn.get(await batchChallengeB64(items)) } })
  expect(r.status, JSON.stringify(r.body)).toBe(200)
  expect(r.body.results[0].status).toBe("applied")
}

const restart = { kind: "action", title: "Restart the worker", action: { tool: "service.restart", input: { name: "worker" } } }

beforeAll(async () => {
  instances.acme = await instance("/a/acme")
  instances.beta = await instance("/a/beta")
  host.route("/a/acme", instances.acme.app)
  host.route("/a/beta", instances.beta.app)
  await enroll(instances.acme)
  await enroll(instances.beta)
})

afterAll(async () => {
  for (const c of clients) await c.close().catch(() => {})
  for (const i of Object.values(instances)) await i.db.close()
})

describe("base path helpers", () => {
  it("derives the prefix and strips it", () => {
    expect(basePathOf("https://aval.example.com")).toBe("")
    expect(basePathOf("https://aval.example.com/")).toBe("")
    expect(basePathOf("https://aval.example.com/a/acme")).toBe("/a/acme")
    expect(basePathOf("https://aval.example.com/a/acme/")).toBe("/a/acme")
    expect(stripBase("/a/acme/api/inbox", "/a/acme")).toBe("/api/inbox")
    expect(stripBase("/a/acme", "/a/acme")).toBe("/")
    expect(stripBase("/a/acmex/api/inbox", "/a/acme")).toBe("/a/acmex/api/inbox")
    expect(stripBase("/api/inbox", "")).toBe("/api/inbox")
  })

  it("without a prefix, index.html and the manifest come out as the absolute files of before", () => {
    const built = readFileSync(join(webDir, "index.html"), "utf8")
    const html = renderIndex(built, "")
    expect(html).not.toContain('"./')
    expect(html).not.toContain("aval-base")
    expect(html).toContain('<link rel="manifest" href="/manifest.webmanifest" />')
    expect(html).toContain('<script type="module" src="/assets/main-abc.js"></script>')
    expect(html).toBe(built.replaceAll('="./', '="/'))
    const manifest = JSON.parse(renderManifest(readFileSync("src/web/public/manifest.webmanifest", "utf8"), ""))
    expect(manifest).toMatchObject({ start_url: "/", scope: "/" })
    expect(manifest.icons.map((x: { src: string }) => x.src)).toEqual(["/icon-192.png", "/icon-512.png", "/icon-maskable-512.png"])
  })

  it("an app without a prefix serves the PWA at the root, unchanged", async () => {
    const db = await memoryDb()
    await migrate(db)
    const { privateKey } = await generateKeyPair("EdDSA", { extractable: true })
    const app = createApp({
      db,
      cfg: { publicOrigin: HOST, rpId: RP, internalHosts: [INT], clients: new Map(), oidc: { issuer: "https://idp.test", clientId: "c" }, vapidPublicKey: null, appleAppIds: ["TEAM.app"], version: "test" },
      signer: await receiptSigner({ ...(await exportJWK(privateKey)), kid: "root" }, HOST),
      identity: { verify: async () => ({ subject: "x" }) },
      push: { kick: () => {}, notifyFailed: async () => 0, sendToDevice: async () => 0, allowedEndpoint: () => true },
      webDir,
    })
    for (const path of ["/", "/d/A-1", "/settings"]) {
      const r = await app.request(path, { headers: { host: RP } })
      expect(r.status).toBe(200)
      const html = await r.text()
      expect(html).toContain('href="/manifest.webmanifest"')
      expect(html).not.toContain("aval-base")
      expect(r.headers.get("cache-control")).toBe("no-cache")
    }
    expect(await (await app.request("/manifest.webmanifest")).json()).toMatchObject({ start_url: "/", scope: "/" })
    expect((await app.request("/assets/main-abc.js")).headers.get("cache-control")).toContain("immutable")
    expect((await app.request("/assets/missing.js")).status).toBe(404)
    expect((await app.request("/.well-known/apple-app-site-association")).status).toBe(200)
    await db.close()
  })
})

describe("PWA under a prefix", () => {
  it("serves the shell, manifest and assets under the prefix", async () => {
    const redirect = await call("GET", "/a/acme?x=1")
    expect(redirect.status).toBe(301)
    expect(redirect.headers.get("location")).toBe("/a/acme/?x=1")

    for (const path of ["/a/acme/", "/a/acme/index.html", "/a/acme/d/A-1", "/a/acme/settings", "/a/acme/signin"]) {
      const r = await call("GET", path)
      expect(r.status, path).toBe(200)
      expect(r.text).toContain('<meta name="aval-base" content="/a/acme/" />')
      expect(r.text).toContain('href="/a/acme/manifest.webmanifest"')
      expect(r.text).toContain('src="/a/acme/assets/main-abc.js"')
      expect(r.text).not.toContain('"./')
      expect(r.headers.get("content-security-policy")).toContain("default-src 'self'")
    }
    const m = await call("GET", "/a/acme/manifest.webmanifest")
    expect(m.headers.get("content-type")).toContain("application/manifest+json")
    expect(m.body).toMatchObject({ start_url: "/a/acme/", scope: "/a/acme/" })
    expect(m.body.icons[0].src).toBe("/a/acme/icon-192.png")

    const sw = await call("GET", "/a/acme/sw.js")
    expect(sw.status).toBe(200)
    expect(sw.text).toBe("/* sw */")
    const js = await call("GET", "/a/acme/assets/main-abc.js")
    expect(js.status).toBe(200)
    expect(js.headers.get("cache-control")).toContain("immutable")
    expect((await call("GET", "/a/acme/assets/missing.js")).status).toBe(404)
    expect((await call("GET", "/a/acme/api/inbox")).status).toBe(401)

    // Outside the prefixes the host has nothing; the root paths of before are gone.
    expect((await call("GET", "/")).status).toBe(404)
    expect((await call("GET", "/assets/main-abc.js")).status).toBe(404)
    expect((await call("GET", "/api/config")).status).toBe(404)
    expect((await call("GET", "/.well-known/aval-jwks.json")).status).toBe(404)
  })

  it("health, config and the apple-app-site-association (host operator's job under a prefix)", async () => {
    expect((await call("GET", "/a/acme/health")).body).toMatchObject({ ok: true })
    const cfg = await call("GET", "/a/acme/api/config")
    expect(cfg.body).toMatchObject({ rp_id: RP, origin: `${HOST}/a/acme` })
    expect((await call("GET", "/a/acme/.well-known/apple-app-site-association")).status).toBe(404)
  })
})

describe("v2 + MCP under a prefix", () => {
  it("create → approve through the PWA batch path → receipt with the prefixed issuer", async () => {
    const i = instances.acme
    const c = await call("POST", "/a/acme/v2/requests", { token: SECRET, body: { ...restart, wait: 0 } })
    expect(c.status, JSON.stringify(c.body)).toBe(202)
    const id = c.body.id as string
    expect(c.body.url).toBe(`${HOST}/a/acme/d/${id}`)

    const nudge = await call("POST", `/a/acme/api/decisions/${id}/nudge`, { token: i.deviceToken, body: {} })
    expect(nudge.status).toBe(200)
    expect(i.pushes.at(-1)?.url).toBe(`/a/acme/d/${id}`)

    await approve(i, id)
    const r = await call("GET", `/a/acme/v2/requests/${id}`, { token: SECRET })
    expect(r.status).toBe(200)
    expect(r.body).toMatchObject({ state: "approved", url: `${HOST}/a/acme/d/${id}` })

    const jwks = await call("GET", i.jwksPath)
    expect(jwks.status).toBe(200)
    expect(jwks.body.keys[0].kid).toBe("k/a/acme")
    const { payload } = await jwtVerify(r.body.receipt, createLocalJWKSet(jwks.body as never), { issuer: `${HOST}/a/acme` })
    expect(payload.decision_id).toBe(id)

    // The resource-server check accepts the prefixed issuer too (and the internal-host rule holds).
    expect((await call("POST", "/a/acme/v2/requests", { host: RP, token: SECRET, body: { ...restart, wait: 0 } })).status).toBe(404)
  })

  it("MCP at <prefix>/mcp", async () => {
    const transport = new StreamableHTTPClientTransport(new URL(`http://${INT}/a/acme/mcp`), {
      fetch: async (url: string | URL, init?: RequestInit) => host.request(String(url), { ...init, headers: { ...Object.fromEntries(new Headers(init?.headers)), host: INT } }),
      requestInit: { headers: { authorization: `Bearer ${SECRET}` } },
    })
    const client = new Client({ name: "aval-test", version: "1.0.0" })
    await client.connect(transport)
    clients.push(client)
    const opened = (await client.callTool({ name: "request_approval", arguments: { ...restart, wait: 0 } })) as CallToolResult & { structuredContent: Record<string, any> }
    expect(opened.structuredContent).toMatchObject({ state: "pending" })
    const id = opened.structuredContent.id as string
    expect(opened.structuredContent.url).toBe(`${HOST}/a/acme/d/${id}`)
    await approve(instances.acme, id)
    const got = (await client.callTool({ name: "get_request", arguments: { id } })) as CallToolResult & { structuredContent: Record<string, any> }
    expect(got.structuredContent).toMatchObject({ id, state: "approved" })
    const jwks = createLocalJWKSet((await call("GET", instances.acme.jwksPath)).body as never)
    await jwtVerify(got.structuredContent.receipt, jwks, { issuer: `${HOST}/a/acme` })
  })
})

describe("two instances in one host", () => {
  it("never see each other's data", async () => {
    const a = instances.acme
    const b = instances.beta
    const c = await call("POST", "/a/acme/v2/requests", { token: SECRET, body: { ...restart, title: "Only on acme", wait: 0 } })
    expect(c.status).toBe(202)
    const id = c.body.id as string

    expect((await inbox(a)).map((d) => d.id)).toContain(id)
    expect((await inbox(b)).map((d) => d.id)).not.toContain(id)
    expect((await call("GET", `/a/beta/v2/requests/${id}`, { token: SECRET })).status).toBe(404)
    const list = await call("GET", "/a/beta/v2/requests", { token: SECRET })
    expect(list.status).toBe(200)
    expect(JSON.stringify(list.body)).not.toContain(id)

    // Devices, keys and receipts belong to their instance.
    expect((await call("GET", "/a/beta/api/inbox?since=0", { token: a.deviceToken })).status).toBe(401)
    const ka = (await call("GET", a.jwksPath)).body.keys[0]
    const kb = (await call("GET", b.jwksPath)).body.keys[0]
    expect(ka.x).not.toBe(kb.x)
    const shell = await call("GET", "/a/beta/")
    expect(shell.text).toContain('<meta name="aval-base" content="/a/beta/" />')
  })
})

describe("push targets under a prefix", () => {
  it("the notifier points the notification at <prefix>/d/<id>", async () => {
    const b = instances.beta
    const c = await call("POST", "/a/beta/v2/requests", { token: SECRET, body: { ...restart, title: "Push me", wait: 0 } })
    expect(c.status).toBe(202)
    expect((await call("POST", "/a/beta/api/push/apns", { token: b.deviceToken, body: { token: "ab".repeat(32), env: "sandbox" } })).status).toBe(200)
    const sent: PushPayload[] = []
    const notifier = createNotifier({
      db: b.db,
      vapid: null,
      apns: { send: async (_t, _e, p) => { sent.push(p); return { ok: true, gone: false, status: 200 } }, close: () => {} },
      emitter: createEmitter([], `${HOST}/a/beta`),
      deliverer: { deliverDue: async () => 0 },
      basePath: "/a/beta",
    })
    await notifier.tick()
    expect(sent.map((p) => p.url)).toEqual([`/a/beta/d/${c.body.id}`])
  })
})
