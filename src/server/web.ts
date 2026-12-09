// SPDX-License-Identifier: AGPL-3.0-only
// Static PWA (dist/web) under the instance's path prefix. The build is prefix-agnostic: index.html and
// the manifest use relative URLs; here they become absolute under the prefix (without one, the exact
// files the build had before), and index.html gets the prefix in `<meta name="aval-base">`, which the
// app reads for its routes, API calls and service worker.
import { serveStatic } from "@hono/node-server/serve-static"
import type { Context, Hono } from "hono"
import { existsSync, readFileSync } from "node:fs"
import { join } from "node:path"
import { stripBase } from "./util.js"

/** index.html for a prefix: relative `href`/`src` become absolute under it; with a prefix, the base meta. */
export function renderIndex(html: string, base: string): string {
  const out = html.replace(/(\s(?:href|src))="\.\//g, `$1="${base}/`)
  return base ? out.replace("</head>", `  <meta name="aval-base" content="${base}/" />\n  </head>`) : out
}

/** The web manifest for a prefix (`start_url`, `scope`, icons). */
export function renderManifest(json: string, base: string): string {
  return json.replace(/"\.\//g, `"${base}/`)
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function mountWeb(app: Hono<any>, opts: { webDir: string; basePath: string }): void {
  const { webDir, basePath: base } = opts
  const index = renderIndex(readFileSync(join(webDir, "index.html"), "utf8"), base)
  const manifestFile = join(webDir, "manifest.webmanifest")
  const manifest = existsSync(manifestFile) ? renderManifest(readFileSync(manifestFile, "utf8"), base) : null
  const shell = (c: Context) => {
    c.header("cache-control", "no-cache")
    return c.html(index)
  }

  // index.html and sw.js are not cached (the SW handles offline); hashed assets are immutable.
  app.use("/assets/*", async (c, next) => {
    await next()
    c.header("cache-control", "public, max-age=31536000, immutable")
  })
  app.use("*", async (c, next) => {
    if (c.req.method !== "GET" && c.req.method !== "HEAD") return next()
    // `/a/acme` → `/a/acme/`: the app's URLs (and the service worker scope) end in a slash.
    if (base && c.req.path === base) return c.redirect(`${base}/${new URL(c.req.url).search}`, 301)
    const path = stripBase(c.req.path, base)
    if (path === "/" || path === "/index.html") return shell(c)
    if (path === "/manifest.webmanifest" && manifest !== null) {
      c.header("cache-control", "no-cache")
      c.header("content-type", "application/manifest+json")
      return c.body(manifest)
    }
    return next()
  })
  app.use("*", serveStatic({
    root: webDir,
    rewriteRequestPath: (path) => stripBase(path, base),
    onFound: (path, c) => {
      if (path.endsWith("sw.js") || path.endsWith(".html") || path.endsWith(".webmanifest")) c.header("cache-control", "no-cache")
    },
  }))
  app.get("*", (c) => {
    const path = stripBase(c.req.path, base)
    // Only app routes fall back to index.html; a file that does not exist is a 404 (otherwise the immutable cache would store HTML in place of JS).
    if (/^\/(api|agent|v2|rs|assets)\//.test(path) || /\.[a-z0-9]+$/i.test(path)) return c.json({ error: "not_found" }, 404)
    return shell(c)
  })
}
