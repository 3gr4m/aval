// SPDX-License-Identifier: AGPL-3.0-only
// Opening sign-up to anyone: limits on new people and on requests per person, agent keys per person,
// retention of finished requests, the operator's Terms/Privacy pages and the person webhook events.
// Same harness as owners.test.ts.
import { mkdtempSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { exportJWK, generateKeyPair } from "jose"
import { describe, expect, it } from "vitest"
import { batchChallengeB64, buildGranted, grantedHash } from "../src/core/aval.js"
import type { DecisionView } from "../src/core/types.js"
import { createApp, type AppConfig, type Deps } from "../src/server/app.js"
import { extraScopes } from "../src/server/config.js"
import { migrate } from "../src/server/db.js"
import { IdentityError } from "../src/server/identity.js"
import { renderInline, renderMarkdown, safeHref } from "../src/server/pages.js"
import { Policy } from "../src/server/policy.js"
import { createNotifier } from "../src/server/push.js"
import { receiptSigner } from "../src/server/receipts.js"
import { purgeRetention } from "../src/server/retention.js"
import { createEmitter, parseWebhooks } from "../src/server/webhooks.js"
import { memoryDb } from "./helpers/pglite.js"
import { SoftAuthenticator } from "./helpers/softauthn.js"

const ORIGIN = "https://aval.test"
const RP = "aval.test"
const INT = "aval.internal.test"
const SECRET = "agent-one-secret"

type App = ReturnType<typeof createApp>
interface Person { sub: string; authn: SoftAuthenticator; token: string; deviceId: string }

async function call(app: App, method: string, path: string, opts: { body?: unknown; token?: string; ip?: string } = {}) {
  const res = await app.request(path, {
    method,
    headers: {
      host: /^\/(v2|rs)\/|^\/mcp$/.test(path) ? INT : RP,
      "content-type": "application/json",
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

const enrollOptions = async (app: App, sub: string, ip?: string) => call(app, "POST", "/api/enroll/options", { body: { id_token: `id:${sub}`, ticket: (await call(app, "POST", "/api/signin/start", { body: {}, ip })).body.ticket }, ip })
const enrollVerify = (app: App, ticket: string, challenge: string, authn: SoftAuthenticator, ip?: string) =>
  call(app, "POST", "/api/enroll/verify", { body: { ticket, response: authn.create(challenge), device_name: "test" }, ip })

async function enroll(app: App, sub: string, ip?: string): Promise<Person> {
  const authn = new SoftAuthenticator(RP, ORIGIN)
  const o = await enrollOptions(app, sub, ip)
  expect(o.status, JSON.stringify(o.body)).toBe(200)
  const v = await enrollVerify(app, o.body.ticket, o.body.options.challenge, authn, ip)
  expect(v.status, JSON.stringify(v.body)).toBe(200)
  return { sub, authn, token: v.body.device_token, deviceId: v.body.device_id }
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
  const base: AppConfig = { publicOrigin: ORIGIN, rpId: RP, internalHosts: [INT], clients: new Map([["agent-one", SECRET]]), defaultOwner: "alice", openSignup: true, clientIpHeader: "x-real-ip", oidc: { issuer: "https://z", clientId: "c" }, vapidPublicKey: null, version: "test" }
  const app = createApp({ ...deps, cfg: { ...base, ...cfg } })
  const as = (p: Person | string) => (method: string, path: string, body?: unknown) => call(app, method, path, { body, token: typeof p === "string" ? p : p.token })
  return { db, app, as }
}
type World = Awaited<ReturnType<typeof world>>

const job = (title = "Restart web", input: Record<string, unknown> = { service: "web" }) => ({ kind: "action", title, action: { tool: "deploy.run", input }, wait: 0 })

async function newKey(w: World, p: Person, name: string): Promise<string> {
  const r = await w.as(p)("POST", "/api/agent-keys", { name })
  expect(r.status, JSON.stringify(r.body)).toBe(201)
  return r.body.secret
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
}

describe("open sign-up limits", () => {
  it("no limits configured: anyone enrolls, as before", async () => {
    const w = await world()
    for (const sub of ["a", "b", "c", "d"]) await enroll(w.app, sub, "10.0.0.1")
    expect((await w.db.query("SELECT count(*)::int AS n FROM signups")).rows[0]).toEqual({ n: 0 }) // nothing recorded without a limit
  })

  it("AVAL_MAX_PEOPLE: refuses a new person once full; existing people still add devices", async () => {
    const w = await world({ maxPeople: 2 })
    const alice = await enroll(w.app, "alice")
    await enroll(w.app, "bob")
    const refused = await enrollOptions(w.app, "carol")
    expect(refused.status).toBe(403)
    expect(refused.body).toEqual({ error: "signup_closed", error_description: "Sign-up is temporarily closed" })
    // a second device of an existing person, and after revoking every device the person still counts
    await enroll(w.app, "alice")
    expect((await w.as(alice)("POST", "/api/device/forget", {})).status).toBe(200)
    await enroll(w.app, "alice")
  })

  it("AVAL_NEW_PEOPLE_PER_DAY: counts first enrollments in the UTC day, enforced again at verify", async () => {
    const w = await world({ newPeoplePerDay: 2 })
    await enroll(w.app, "alice")
    // carol and dave both get options while there is room for one more; only the first to finish gets in
    const oc = await enrollOptions(w.app, "carol")
    const od = await enrollOptions(w.app, "dave")
    expect([oc.status, od.status]).toEqual([200, 200])
    expect((await enrollVerify(w.app, oc.body.ticket, oc.body.options.challenge, new SoftAuthenticator(RP, ORIGIN))).status).toBe(200)
    const late = await enrollVerify(w.app, od.body.ticket, od.body.options.challenge, new SoftAuthenticator(RP, ORIGIN))
    expect(late.status).toBe(429)
    expect(late.body.error_description).toBe("Sign-up is temporarily closed")
    expect(Number(late.headers.get("retry-after"))).toBeGreaterThan(0)
    expect((await w.db.query("SELECT count(*)::int AS n FROM devices WHERE subject = 'dave'")).rows[0]).toEqual({ n: 0 })
    expect((await enrollOptions(w.app, "erin")).status).toBe(429)
    await enroll(w.app, "alice") // not a new person
    // yesterday's sign-ups do not count
    await w.db.query("UPDATE signups SET at = now() - interval '1 day' - interval '1 hour'")
    await enroll(w.app, "erin")
  })

  it("AVAL_NEW_PEOPLE_PER_IP_PER_DAY: per client address", async () => {
    const w = await world({ newPeoplePerIpPerDay: 1 })
    await enroll(w.app, "alice", "10.0.0.1")
    const refused = await enrollOptions(w.app, "bob", "10.0.0.1")
    expect(refused.status).toBe(429)
    expect(refused.body).toEqual({ error: "signup_limited", error_description: "Too many new accounts from this network today" })
    await enroll(w.app, "bob", "10.0.0.2")
    await enroll(w.app, "alice", "10.0.0.1") // an existing person from the same address
    const stored = (await w.db.query<{ source_sha256: string }>("SELECT source_sha256 FROM signups")).rows
    expect(stored).toHaveLength(2)
    expect(JSON.stringify(stored)).not.toContain("10.0.0") // only a hash of the address
  })
})

describe("requests per person", () => {
  it("AVAL_PERSON_REQUESTS_PER_HOUR: across all the person's keys; standing approvals neither count nor get refused", async () => {
    const w = await world({ personRequestsPerHour: 2 })
    const bob = await enroll(w.app, "bob")
    const k1 = await newKey(w, bob, "one")
    const k2 = await newKey(w, bob, "two")
    const first = await w.as(k1)("POST", "/v2/requests", { ...job("Rotate", { name: "logs" }), standing: { uses: 5 } })
    expect(first.status).toBe(202)
    await approve(w, bob, [first.body.id])
    expect((await w.as(k2)("POST", "/v2/requests", job("Other"))).status).toBe(202)
    const over = await w.as(k1)("POST", "/v2/requests", job("Third"))
    expect(over.status).toBe(429)
    expect(over.body.error).toBe("slow_down")
    expect(over.body.retry_after).toBeGreaterThan(3500)
    expect(over.headers.get("retry-after")).toBe(String(over.body.retry_after))
    // the standing approval still answers at once, and does not use up the budget
    const standing = await w.as(k1)("POST", "/v2/requests", job("Rotate", { name: "logs" }))
    expect(standing.status).toBe(200)
    expect(standing.body).toMatchObject({ state: "approved", decided_via: "standing" })
    // another person has their own budget (the env credential belongs to alice)
    await enroll(w.app, "alice")
    expect((await w.as(SECRET)("POST", "/v2/requests", job())).status).toBe(202)
    // the window rolls: requests older than an hour no longer count
    await w.db.query("UPDATE decisions SET created_at = now() - interval '61 minutes' WHERE owner_subject = 'bob'")
    expect((await w.as(k2)("POST", "/v2/requests", job("Later"))).status).toBe(202)
  })

  it("AVAL_MAX_KEYS_PER_PERSON (default 20)", async () => {
    const w = await world({ maxKeysPerPerson: 2 })
    const bob = await enroll(w.app, "bob")
    await newKey(w, bob, "one")
    await newKey(w, bob, "two")
    const third = await w.as(bob)("POST", "/api/agent-keys", { name: "three" })
    expect(third.status).toBe(429)
    expect(third.body.error_description).toMatch(/at most 2 agent keys/)
  })
})

describe("retention", () => {
  it("deletes old finished requests (with events, receipts, deliveries); keeps open, recent and standing-backed ones", async () => {
    const w = await world({}, { emitter: createEmitter(parseWebhooks(JSON.stringify([{ id: "h", url: "https://hook.test/", secret: "s" }])), ORIGIN) })
    const alice = await enroll(w.app, "alice")
    const open = async (body: Record<string, unknown> = job()) => (await w.as(SECRET)("POST", "/v2/requests", body)).body.id as string
    const oldDone = await open(job("old approved"))
    const oldDenied = await open(job("old denied"))
    const recentDone = await open(job("recent"))
    const stillOpen = await open(job("open"))
    const standingSrc = await open({ ...job("standing", { name: "s" }), standing: { uses: 3 } })
    const revokedSrc = await open({ ...job("revoked", { name: "r" }), standing: { uses: 3 } })
    await approve(w, alice, [oldDone, recentDone, standingSrc, revokedSrc])
    expect((await w.as(alice)("POST", `/api/decisions/${oldDenied}/deny`, { comment: "no" })).status).toBe(200)
    const revoke = (await w.as(alice)("GET", "/api/standing")).body.standing.find((s: { title: string }) => s.title === "revoked")
    expect((await w.as(alice)("POST", `/api/standing/${revoke.id}/revoke`, {})).status).toBe(200)
    expect((await w.db.query("SELECT count(*)::int AS n FROM grants WHERE decision_id = $1", [oldDone])).rows[0]).toEqual({ n: 1 })
    // age everything except the recent one; the open one is old too, but still open
    const old = "now() - interval '40 days'"
    await w.db.query(`UPDATE decisions SET created_at = ${old}, decided_at = CASE WHEN decided_at IS NULL THEN NULL ELSE ${old} END, expires_at = CASE WHEN state IN ('pending','delivered') THEN expires_at ELSE ${old} END WHERE id <> $1`, [recentDone])
    await w.db.query(`UPDATE standing_approvals SET created_at = ${old}, revoked_at = CASE WHEN revoked_at IS NULL THEN NULL ELSE ${old} END`)
    await w.db.query(`UPDATE webhook_deliveries SET status = 'delivered', created_at = ${old}`)
    await w.db.query(`UPDATE batches SET received_at = ${old}`)
    await w.db.query("INSERT INTO callback_signals (id, decision_id, event, url, status) VALUES ('msg_old', $1, 'retry_requested', 'https://cb.example.test', 'delivered')", [oldDone])

    const n = await purgeRetention(w.db, 30, { batchSize: 1 }) // batches of one: the loop goes round
    expect(n).toMatchObject({ decisions: 3, standing: 1 })
    const left = (await w.db.query<{ id: string }>("SELECT id FROM decisions ORDER BY id")).rows.map((r) => r.id).sort()
    expect(left).toEqual([recentDone, stillOpen, standingSrc].sort())
    for (const table of ["events", "grants", "callback_deliveries", "callback_signals", "webhook_deliveries"]) {
      expect((await w.db.query(`SELECT count(*)::int AS n FROM ${table} WHERE decision_id = ANY($1)`, [[oldDone, oldDenied, revokedSrc]])).rows[0], table).toEqual({ n: 0 })
    }
    expect((await w.db.query("SELECT count(*)::int AS n FROM grant_uses")).rows[0]).toEqual({ n: 0 })
    expect((await w.db.query("SELECT title FROM standing_approvals")).rows).toEqual([{ title: "standing" }])
    // the batch that still has live requests (recentDone, standingSrc) stays; the deny-only one goes
    expect((await w.db.query("SELECT count(*)::int AS n FROM batches")).rows[0]).toEqual({ n: 1 })
    expect((await w.db.query("SELECT count(*)::int AS n FROM webhook_deliveries WHERE decision_id IS NULL")).rows[0]).toEqual({ n: 0 })
    // the standing approval still works (its original decision is kept)
    expect((await w.as(SECRET)("POST", "/v2/requests", job("standing", { name: "s" }))).body).toMatchObject({ decided_via: "standing" })
    // idempotent; nothing more to delete
    expect(await purgeRetention(w.db, 30)).toMatchObject({ decisions: 0, standing: 0 })
  })

  it("runs from the notifier round when AVAL_RETENTION_DAYS is set, and not otherwise", async () => {
    const w = await world()
    const alice = await enroll(w.app, "alice")
    const id = (await w.as(SECRET)("POST", "/v2/requests", job())).body.id
    expect((await w.as(alice)("POST", `/api/decisions/${id}/deny`, {})).status).toBe(200)
    await w.db.query("UPDATE decisions SET created_at = now() - interval '9 days', decided_at = now() - interval '9 days', expires_at = now() - interval '9 days'")
    const notifier = (days?: number) => createNotifier({ db: w.db, vapid: null, emitter: createEmitter([], ORIGIN), deliverer: { deliverDue: async () => 0 }, retentionDays: days })
    await notifier().tick()
    expect((await w.db.query("SELECT count(*)::int AS n FROM decisions")).rows[0]).toEqual({ n: 1 })
    await notifier(10).tick()
    expect((await w.db.query("SELECT count(*)::int AS n FROM decisions")).rows[0]).toEqual({ n: 1 })
    await notifier(7).tick()
    expect((await w.db.query("SELECT count(*)::int AS n FROM decisions")).rows[0]).toEqual({ n: 0 })
  })
})

describe("terms and privacy pages", () => {
  const dir = mkdtempSync(join(tmpdir(), "aval-pages-"))
  writeFileSync(
    join(dir, "terms.md"),
    "# Terms of *Service*\n\nUse it <script>alert(1)</script> & be nice.\nSecond line.\n\n## Rules\n\n- one **bold**\n- two [link](https://example.com/a?b=1&c=2)\n- [bad](javascript:evil)\n\n1. first\n2. `<b>code</b>`\n\n---\n\n<img src=x onerror=alert(1)>\n",
  )

  it("serves terms.md as escaped HTML; an absent page or directory is a 404", async () => {
    const w = await world({ pagesDir: dir })
    const r = await w.app.request("/terms", { headers: { host: RP } })
    expect(r.status).toBe(200)
    expect(r.headers.get("content-type")).toMatch(/text\/html/)
    expect(r.headers.get("content-security-policy")).toMatch(/script-src 'self'/)
    const html = await r.text()
    expect(html).toContain("<title>Terms of Service · Aval</title>")
    expect(html).toContain("<h1>Terms of <em>Service</em></h1>")
    expect(html).toContain("<p>Use it &lt;script&gt;alert(1)&lt;/script&gt; &amp; be nice. Second line.</p>")
    expect(html).toContain("<li>one <strong>bold</strong></li>")
    expect(html).toContain('<a href="https://example.com/a?b=1&amp;c=2" rel="noopener noreferrer">link</a>')
    expect(html).toContain("<li>bad</li>")
    expect(html).toContain("<ol><li>first</li><li><code>&lt;b&gt;code&lt;/b&gt;</code></li></ol>")
    expect(html).toContain("<p>&lt;img src=x onerror=alert(1)&gt;</p>")
    expect(html).not.toMatch(/<script|<img|javascript:|onerror=alert\(1\)>/)
    expect(html).toContain('<a href="/">← Aval</a>')
    expect((await w.app.request("/privacy", { headers: { host: RP } })).status).toBe(404)
    const cfg = await call(w.app, "GET", "/api/config")
    expect(cfg.body.pages).toEqual({ terms: `${ORIGIN}/terms`, privacy: null })

    const none = await world()
    expect((await none.app.request("/terms", { headers: { host: RP } })).status).toBe(404)
    expect((await call(none.app, "GET", "/api/config")).body.pages).toEqual({ terms: null, privacy: null })
  })

  it("the Markdown subset keeps only safe links", () => {
    expect(safeHref("https://a.test")).toBe("https://a.test")
    expect(safeHref("mailto:x@a.test")).toBe("mailto:x@a.test")
    expect(safeHref("/privacy")).toBe("/privacy")
    expect(safeHref("privacy")).toBe("privacy")
    for (const bad of ["javascript:alert(1)", "JAVASCRIPT:x", "data:text/html,x", "java\tscript:x", "vbscript:x", "\\\\evil"]) expect(safeHref(bad), bad).toBeNull()
    expect(renderInline('[x](https://a.test/"onmouseover=1)')).toContain('href="https://a.test/&quot;onmouseover=1"')
    expect(renderMarkdown("a\n  continued\n\n- item\n  more")).toBe("<p>a continued</p>\n<ul><li>item more</li></ul>")
  })
})

describe("person webhook events", () => {
  it("person.created on the first enrollment and person.deleted on account deletion, to destinations that list them", async () => {
    const hooks = parseWebhooks(JSON.stringify([
      { id: "people", url: "https://hook.test/people", secret: "s", events: ["person.created", "person.deleted"] },
      { id: "default", url: "https://hook.test/all", secret: "s" },
    ]))
    expect(hooks[1]!.events).not.toContain("person.deleted") // not part of the default
    const w = await world({}, { emitter: createEmitter(hooks, ORIGIN) })
    const bob = await enroll(w.app, "bob")
    await enroll(w.app, "bob") // a second device: not a new person
    const before = (await w.db.query<{ hook_id: string; event_type: string; body: string }>("SELECT hook_id, event_type, body FROM webhook_deliveries")).rows
    expect(before.map((r) => [r.hook_id, r.event_type])).toEqual([["people", "person.created"]])
    const created = JSON.parse(before[0]!.body)
    expect(created).toMatchObject({ type: "person.created", data: { subject: "bob" } })
    expect(Object.keys(created.data).sort()).toEqual(["created_at", "subject"])
    const o = await w.as(bob)("POST", "/api/me/delete/options", {})
    expect((await w.as(bob)("POST", "/api/me/delete", { ticket: o.body.ticket, webauthn: bob.authn.get(o.body.options.challenge) })).status).toBe(200)
    const rows = (await w.db.query<{ hook_id: string; event_type: string; body: string }>("SELECT hook_id, event_type, body FROM webhook_deliveries ORDER BY created_at")).rows
    // the person.created delivery carried the subject: deleting the account removed it
    expect(rows.map((r) => [r.hook_id, r.event_type])).toEqual([["people", "person.deleted"]])
    const deleted = JSON.parse(rows[0]!.body)
    expect(deleted).toMatchObject({ type: "person.deleted", data: { subject: "bob" } })
    expect(Object.keys(deleted.data).sort()).toEqual(["deleted_at", "subject"])
    expect(new Date(deleted.data.deleted_at).getTime()).toBeGreaterThan(Date.now() - 60_000)
  })
})

describe("extra OIDC scopes", () => {
  it("AVAL_OIDC_EXTRA_SCOPES is parsed, validated and served in /api/config", async () => {
    expect(extraScopes(undefined)).toEqual([])
    expect(extraScopes("  urn:example:org:id:123   email openid profile offline_access ")).toEqual(["urn:example:org:id:123", "offline_access"])
    expect(() => extraScopes('a"b')).toThrow(/invalid scope/)
    expect(() => extraScopes("a\\b")).toThrow(/invalid scope/)
    const w = await world({ oidc: { issuer: "https://z", clientId: "c", extraScopes: ["urn:example:org:id:123"] } })
    expect((await call(w.app, "GET", "/api/config")).body.oidc).toEqual({ issuer: "https://z", client_id: "c", extra_scopes: ["urn:example:org:id:123"] })
    expect((await call((await world()).app, "GET", "/api/config")).body.oidc.extra_scopes).toEqual([])
  })
})
