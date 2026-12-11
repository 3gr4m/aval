// SPDX-License-Identifier: AGPL-3.0-only
// DEVELOPMENT server (not part of the production dist): in-memory Postgres (PGlite), a fake OIDC
// provider (the "login" comes straight back with any id_token) and the PWA from dist/web.
// It lets you run the whole PWA flow in a browser with a virtual authenticator.
//   npx esbuild scripts/dev-server.ts --bundle --platform=node --format=esm --external:@electric-sql/pglite --banner:js="import{createRequire as __cr}from'node:module';const require=__cr(import.meta.url);" --outfile=.dev/aval-dev.mjs && node .dev/aval-dev.mjs
// AVAL_PAGES_DIR (optional) serves terms.md / privacy.md from that directory.
// AVAL_PUBLIC_ORIGIN may carry a path (`http://localhost:8094/a/test`): the app is mounted under it.
import { serve } from "@hono/node-server"
import { Hono } from "hono"
import { generateKeyPair, exportJWK } from "jose"
import { createApp } from "../src/server/app.js"
import { migrate } from "../src/server/db.js"
import { receiptSigner } from "../src/server/receipts.js"
import { basePathOf, originOf } from "../src/server/util.js"
import { memoryDb } from "../test/helpers/pglite.js"

const ORIGIN = (process.env.AVAL_PUBLIC_ORIGIN ?? `http://localhost:${process.env.PORT ?? 8099}`).replace(/\/+$/, "")
const PORT = Number(process.env.PORT ?? (new URL(ORIGIN).port || 8099))
const BASE = basePathOf(ORIGIN)
const HOST = originOf(ORIGIN)
const db = await memoryDb()
await migrate(db)
const { privateKey } = await generateKeyPair("EdDSA", { extractable: true })
const app = createApp({
  db,
  cfg: { publicOrigin: ORIGIN, rpId: "localhost", internalHosts: ["127.0.0.1"], clients: new Map([["agent-dev", "dev"]]), defaultOwner: "approver-dev", agentBaseUrl: `http://127.0.0.1:${PORT}${BASE}`, oidc: { issuer: `${HOST}/fake-oidc`, clientId: "dev" }, vapidPublicKey: null, version: "dev", pagesDir: process.env.AVAL_PAGES_DIR },
  signer: await receiptSigner({ ...(await exportJWK(privateKey)), kid: "dev" }, ORIGIN),
  identity: { verify: async () => ({ subject: "approver-dev", name: "Approver (dev)" }) },
  push: { kick() {}, sendToDevice: async () => 0, notifyFailed: async () => 0, allowedEndpoint: () => true },
  webDir: "dist/web",
})
// The fake OIDC provider lives at the host root, outside the instance (as a real provider would).
const host = new Hono()
host.get("/fake-oidc/.well-known/openid-configuration", (c) => c.json({ issuer: `${HOST}/fake-oidc`, authorization_endpoint: `${HOST}/fake-oidc/authorize`, token_endpoint: `${HOST}/fake-oidc/token` }))
host.get("/fake-oidc/authorize", (c) => c.redirect(`${c.req.query("redirect_uri")}?code=dev&state=${c.req.query("state")}`))
host.post("/fake-oidc/token", (c) => c.json({ id_token: "dev", access_token: "dev", token_type: "Bearer" }))
host.route(BASE || "/", app)
serve({ fetch: host.fetch, port: PORT }, () => console.log(`aval dev at ${ORIGIN}/ (agents: http://127.0.0.1:${PORT}${BASE}, client agent-dev, token "dev")`))
