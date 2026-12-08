// SPDX-License-Identifier: AGPL-3.0-only
// DEVELOPMENT server (not part of the production dist): in-memory Postgres (PGlite), a fake OIDC
// provider (the "login" comes straight back with any id_token) and the PWA from dist/web.
// It lets you run the whole PWA flow in a browser with a virtual authenticator.
//   npx esbuild scripts/dev-server.ts --bundle --platform=node --format=esm --external:@electric-sql/pglite --banner:js="import{createRequire as __cr}from'node:module';const require=__cr(import.meta.url);" --outfile=.dev/aval-dev.mjs && node .dev/aval-dev.mjs
import { serve } from "@hono/node-server"
import { serveStatic } from "@hono/node-server/serve-static"
import { readFileSync } from "node:fs"
import { generateKeyPair, exportJWK } from "jose"
import { createApp } from "../src/server/app.js"
import { migrate } from "../src/server/db.js"
import { receiptSigner } from "../src/server/receipts.js"
import { memoryDb } from "../test/helpers/pglite.js"

const PORT = Number(process.env.PORT ?? 8099)
const ORIGIN = `http://localhost:${PORT}`
const db = await memoryDb()
await migrate(db)
const { privateKey } = await generateKeyPair("EdDSA", { extractable: true })
const app = createApp({
  db,
  cfg: { publicOrigin: ORIGIN, rpId: "localhost", internalHosts: ["127.0.0.1"], clients: new Map([["agent-dev", "dev"]]), oidc: { issuer: `${ORIGIN}/fake-oidc`, clientId: "dev" }, vapidPublicKey: null, version: "dev" },
  signer: await receiptSigner({ ...(await exportJWK(privateKey)), kid: "dev" }, ORIGIN),
  identity: { verify: async () => ({ subject: "approver-dev", name: "Approver (dev)" }) },
  push: { kick() {}, sendToDevice: async () => 0, allowedEndpoint: () => true },
})
app.get("/fake-oidc/.well-known/openid-configuration", (c) => c.json({ issuer: `${ORIGIN}/fake-oidc`, authorization_endpoint: `${ORIGIN}/fake-oidc/authorize`, token_endpoint: `${ORIGIN}/fake-oidc/token` }))
app.get("/fake-oidc/authorize", (c) => c.redirect(`${c.req.query("redirect_uri")}?code=dev&state=${c.req.query("state")}`))
app.post("/fake-oidc/token", (c) => c.json({ id_token: "dev", access_token: "dev", token_type: "Bearer" }))
const index = readFileSync("dist/web/index.html", "utf8")
app.use("/*", serveStatic({ root: "dist/web" }))
app.get("*", (c) => (/^\/(api|agent|v2|assets)\//.test(c.req.path) ? c.json({ error: "not_found" }, 404) : c.html(index)))
serve({ fetch: app.fetch, port: PORT }, () => console.log(`aval dev at ${ORIGIN} (agents: http://127.0.0.1:${PORT}, client agent-dev, token "dev")`))
