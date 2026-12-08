// SPDX-License-Identifier: AGPL-3.0-only
import { serve } from "@hono/node-server"
import { serveStatic } from "@hono/node-server/serve-static"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { createApp } from "./app.js"
import { loadConfig, readVersion } from "./config.js"
import { migrate, pgDb } from "./db.js"
import { createApns } from "./apns.js"
import { createNotifier } from "./push.js"
import { createReceipts, receiptSigner } from "./receipts.js"
import { createCallbackDeliverer } from "./callbacks.js"
import { oidcVerifier } from "./identity.js"
import { purgeExpired } from "./limits.js"
import { createDeliverer, createEmitter } from "./webhooks.js"

const cfg = loadConfig()
const db = pgDb(cfg.databaseUrl)
await migrate(db)
const emitter = createEmitter(cfg.webhooks, cfg.publicOrigin)
const signer = await receiptSigner(cfg.receiptKeyJwk, cfg.publicOrigin)
const hooks = createDeliverer({ db, hooks: cfg.webhooks })
const callbacks = createCallbackDeliverer({ db, receipts: createReceipts(db, signer), allowPrivate: cfg.callbackAllowPrivate, publicOrigin: cfg.publicOrigin })
// One delivery round for both outboxes: instance webhooks and v2 per-request callbacks.
const deliverer = { deliverDue: async () => (await hooks.deliverDue()) + (await callbacks.deliverDue()) }
const notifier = createNotifier({ db, vapid: cfg.vapid, apns: cfg.apns ? createApns(cfg.apns) : null, emitter, deliverer, cfg: cfg.notify })
const app = createApp({
  db,
  cfg: {
    publicOrigin: cfg.publicOrigin,
    rpId: cfg.rpId,
    internalHosts: cfg.internalHosts,
    clients: cfg.clients,
    oidc: { issuer: cfg.oidc.issuer, clientId: cfg.oidc.clientId },
    vapidPublicKey: cfg.vapid?.publicKey ?? null,
    apns: cfg.apns !== null,
    appleAppIds: cfg.appleAppIds,
    callbackAllowPrivate: cfg.callbackAllowPrivate,
    allowedSubjects: cfg.oidc.allowedSubjects,
    clientIpHeader: cfg.clientIpHeader,
    openRateLimit: cfg.openRateLimit,
    maxBodyBytes: cfg.maxBodyBytes,
    cspConnectSrc: cfg.cspConnectSrc,
    pushShowTitle: cfg.pushShowTitle,
    version: readVersion(),
  },
  signer,
  identity: oidcVerifier(cfg.oidc),
  policy: cfg.policy,
  emitter,
  push: notifier,
})

// Static PWA. index.html and sw.js are not cached (the SW handles offline); hashed assets are immutable.
const index = readFileSync(join(cfg.webDir, "index.html"), "utf8")
app.use("/assets/*", async (c, next) => {
  await next()
  c.header("cache-control", "public, max-age=31536000, immutable")
})
app.use("/*", serveStatic({ root: cfg.webDir, onFound: (path, c) => {
  if (path.endsWith("sw.js") || path.endsWith(".html") || path.endsWith(".webmanifest")) c.header("cache-control", "no-cache")
} }))
app.get("*", (c) => {
  // Only app routes fall back to index.html; a file that does not exist is a 404 (otherwise the immutable cache would store HTML in place of JS).
  if (/^\/(api|agent|v2|rs|assets)\//.test(c.req.path) || /\.[a-z0-9]+$/i.test(c.req.path)) return c.json({ error: "not_found" }, 404)
  c.header("cache-control", "no-cache")
  return c.html(index)
})

console.log(`webhooks: ${cfg.webhooks.map((h) => `${h.id} (${h.events.join(",")})`).join("; ") || "none"}`)
if (cfg.policy.ignored.length) console.log(`AVAL_POLICY: API v1 keys ignored: ${cfg.policy.ignored.join(", ")}`)
notifier.start()
// Expired login/enrollment tickets and watch enrollments go away even when nobody calls the open routes.
const housekeeping = setInterval(() => void purgeExpired(db.query).catch((err) => console.error("purge:", (err as Error).message)), 10 * 60_000)
housekeeping.unref()
const server = serve({ fetch: app.fetch, port: cfg.port }, (info) => console.log(`aval ${readVersion()} on port ${info.port}`))
for (const sig of ["SIGTERM", "SIGINT"] as const) {
  process.on(sig, () => {
    notifier.stop()
    server.close(() => void db.close().finally(() => process.exit(0)))
    setTimeout(() => process.exit(0), 10_000).unref()
  })
}
