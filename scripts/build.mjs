// SPDX-License-Identifier: AGPL-3.0-only
// After `vite build`: (1) injects into sw.js the list of files to keep offline (relative to the
// instance prefix, which the SW reads from its own URL), plus the version;
// (2) bundles the server into a single file (no node_modules at runtime: only dist/ is deployed).
import { build } from "esbuild"
import { createHash } from "node:crypto"
import { readdirSync, readFileSync, statSync, writeFileSync, cpSync } from "node:fs"
import { join, relative } from "node:path"

const pkg = JSON.parse(readFileSync("package.json", "utf8"))
const web = "dist/web"
const files = []
const walk = (d) => {
  for (const f of readdirSync(d)) {
    const p = join(d, f)
    if (statSync(p).isDirectory()) walk(p)
    else files.push(relative(web, p))
  }
}
walk(web)
const precache = files.filter((f) => f !== "sw.js" && !f.endsWith(".map")).sort()
const hash = createHash("sha256")
for (const f of precache) hash.update(f + readFileSync(join(web, f)))
hash.update(readFileSync(join(web, "sw.js"))) // a change in the SW alone also changes the cache
const version = `${pkg.version}-${hash.digest("hex").slice(0, 10)}`
const sw = readFileSync(join(web, "sw.js"), "utf8")
writeFileSync(join(web, "sw.js"), `self.__AVAL_PRECACHE__=${JSON.stringify(precache)};self.__AVAL_VERSION__=${JSON.stringify(version)};\n${sw}`)

const banner = { js: "import { createRequire as __cr } from 'node:module'; const require = __cr(import.meta.url);" }
await build({ entryPoints: ["src/server/main.ts"], outfile: "dist/server.mjs", bundle: true, platform: "node", format: "esm", target: "node22", external: ["pg-native"], banner, sourcemap: false, legalComments: "none" })
cpSync("package.json", "dist/package.json")
console.log(`build ok: web ${version} (${precache.length} files), dist/server.mjs`)
