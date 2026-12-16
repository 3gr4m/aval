// SPDX-License-Identifier: AGPL-3.0-only
import { serve } from "@hono/node-server"
import { Hono } from "hono"
import { createApp } from "./app.js"
import { loadConfig, readVersion } from "./config.js"
import { migrate, pgDb } from "./db.js"
import { createApns } from "./apns.js"
import { createNotifier } from "./push.js"
import { createReceipts, receiptSigner } from "./receipts.js"
import { createCallbackDeliverer } from "./callbacks.js"
import { oidcVerifier } from "./identity.js"
import { purgeExpired } from "./limits.js"
import { basePathOf } from "./util.js"
import { createDeliverer, createEmitter } from "./webhooks.js"

const cfg = loadConfig()
const base = basePathOf(cfg.publicOrigin)
const db = pgDb(cfg.databaseUrl)
await migrate(db, { defaultOwner: cfg.defaultOwner })
const emitter = createEmitter(cfg.webhooks, cfg.publicOrigin, { defaultOwner: cfg.defaultOwner, openSignup: cfg.oidc.openSignup })
const signer = await receiptSigner(cfg.receiptKeyJwk, cfg.publicOrigin)
const hooks = createDeliverer({ db, hooks: cfg.webhooks })
const callbacks = createCallbackDeliverer({ db, receipts: createReceipts(db, signer), allowPrivate: cfg.callbackAllowPrivate, publicOrigin: cfg.publicOrigin })
// Each notification round also delivers both outboxes. Callbacks (destinations chosen by people) run
// on their own, not awaited by the round: slow callback URLs never delay notifications or webhooks.
const deliverer = {
  deliverDue: async () => {
    void callbacks.deliverDue().catch((err) => console.error("callbacks:", (err as Error).message))
    return hooks.deliverDue()
  },
}
const notifier = createNotifier({ db, vapid: cfg.vapid, apns: cfg.apns ? createApns(cfg.apns) : null, emitter, deliverer, cfg: cfg.notify, basePath: base, retentionDays: cfg.retentionDays })
const app = createApp({
  db,
  cfg: {
    publicOrigin: cfg.publicOrigin,
    rpId: cfg.rpId,
    internalHosts: cfg.internalHosts,
    internalListener: cfg.internalPort !== null,
    clients: cfg.clients,
    oidc: { issuer: cfg.oidc.issuer, clientId: cfg.oidc.clientId, extraScopes: cfg.oidc.extraScopes },
    vapidPublicKey: cfg.vapid?.publicKey ?? null,
    apns: cfg.apns !== null,
    appleAppIds: cfg.appleAppIds,
    callbackAllowPrivate: cfg.callbackAllowPrivate,
    allowedSubjects: cfg.oidc.allowedSubjects,
    blockedSubjects: cfg.oidc.blockedSubjects,
    clientIpHeader: cfg.clientIpHeader,
    openRateLimit: cfg.openRateLimit,
    maxBodyBytes: cfg.maxBodyBytes,
    cspConnectSrc: cfg.cspConnectSrc,
    cspScriptSrc: cfg.cspScriptSrc,
    pushShowTitle: cfg.pushShowTitle,
    defaultOwner: cfg.defaultOwner,
    openSignup: cfg.oidc.openSignup,
    agentRoutes: cfg.agentRoutes,
    agentRateLimit: cfg.agentRateLimit,
    agentBaseUrl: cfg.agentBaseUrl,
    maxPeople: cfg.maxPeople,
    newPeoplePerDay: cfg.newPeoplePerDay,
    newPeoplePerIpPerDay: cfg.newPeoplePerIpPerDay,
    personRequestsPerHour: cfg.personRequestsPerHour,
    maxKeysPerPerson: cfg.maxKeysPerPerson,
    pagesDir: cfg.pagesDir,
    version: readVersion(),
  },
  reservedClientNames: [...cfg.policy.clientNames, ...cfg.webhooks.flatMap((h) => h.origins ?? [])],
  signer,
  identity: oidcVerifier(cfg.oidc),
  policy: cfg.policy,
  emitter,
  push: notifier,
  webDir: cfg.webDir,
})

// With a path in AVAL_PUBLIC_ORIGIN the whole app lives under it; anything else on the host is a 404.
const root = base ? new Hono().route(base, app) : app

console.log(`owners: env credentials → ${cfg.defaultOwner ?? "(none)"}; ${cfg.oidc.openSignup ? "open signup" : `allowed subjects: ${cfg.oidc.allowedSubjects.length}`}; blocked subjects: ${cfg.oidc.blockedSubjects.length}; verified e-mail ${cfg.oidc.requireVerifiedEmail ? "required" : "not required"}; agent routes ${cfg.agentRoutes}`)
if (cfg.oidc.openSignup) for (const h of cfg.webhooks) if (!h.origins) console.log(`webhooks: ${h.id} has no origins; with open sign-up it only receives ${cfg.defaultOwner ? "the default owner's" : "unowned"} requests`)
const limits = [["max people", cfg.maxPeople], ["new people/day", cfg.newPeoplePerDay], ["new people/address/day", cfg.newPeoplePerIpPerDay], ["requests/person/hour", cfg.personRequestsPerHour], ["retention days", cfg.retentionDays]].filter(([, v]) => v)
if (limits.length) console.log(`limits: ${limits.map(([k, v]) => `${k} ${v}`).join("; ")}`)
console.log(`webhooks: ${cfg.webhooks.map((h) => `${h.id} (${h.events.join(",")})`).join("; ") || "none"}`)
if (cfg.policy.ignored.length) console.log(`AVAL_POLICY: API v1 keys ignored: ${cfg.policy.ignored.join(", ")}`)
notifier.start()
// Expired login/enrollment tickets and watch enrollments go away even when nobody calls the open routes.
const housekeeping = setInterval(() => void purgeExpired(db.query).catch((err) => console.error("purge:", (err as Error).message)), 10 * 60_000)
housekeeping.unref()
const server = serve({ fetch: root.fetch, port: cfg.port }, (info) => console.log(`aval ${readVersion()} on port ${info.port}`))
// The internal routes answer only here: this listener marks its requests (the public one never does).
const internalServer =
  cfg.internalPort === null
    ? null
    : serve({ fetch: (req, env) => root.fetch(req, { ...(env as object), avalInternal: true }), port: cfg.internalPort }, (info) => console.log(`aval internal routes on port ${info.port}`))
for (const sig of ["SIGTERM", "SIGINT"] as const) {
  process.on(sig, () => {
    notifier.stop()
    internalServer?.close()
    server.close(() => void db.close().finally(() => process.exit(0)))
    setTimeout(() => process.exit(0), 10_000).unref()
  })
}
