// SPDX-License-Identifier: AGPL-3.0-only
// Operator pages (AVAL_PAGES_DIR): `terms.md` and `privacy.md`, when present, are served as plain
// HTML at `<base>/terms` and `<base>/privacy`. The Markdown is a small safe subset: headings,
// paragraphs, lists, rules, bold, italics, code and links (http, https, mailto or relative). Every
// other character is escaped, so raw HTML shows as text. No scripts: the page fits the CSP.
import { existsSync, readFileSync } from "node:fs"
import { join } from "node:path"
import type { Hono } from "hono"

export const PAGES = { terms: { file: "terms.md", title: "Terms" }, privacy: { file: "privacy.md", title: "Privacy Policy" } } as const
export type PageName = keyof typeof PAGES

const esc = (t: string) => t.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;")

/** A link target the page may carry: http(s), mailto, or a relative path (no other scheme, no whitespace or control characters). */
export function safeHref(url: string): string | null {
  // eslint-disable-next-line no-control-regex
  if (!url || /[\s\x00-\x1f\x7f\\]/.test(url)) return null
  if (/^(https?:\/\/|mailto:)/i.test(url)) return url
  return /^[a-z][a-z0-9+.-]*:/i.test(url) ? null : url
}

/** Bold and italics on already escaped text. */
const emphasis = (t: string) =>
  t.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>").replace(/(^|[^\w*])\*([^*\s][^*]*)\*/g, "$1<em>$2</em>").replace(/(^|[^\w])_([^_\s][^_]*)_(?!\w)/g, "$1<em>$2</em>")

/** One line of inline Markdown → HTML (code spans and links first, then emphasis on the escaped rest). */
export function renderInline(raw: string): string {
  let out = ""
  let last = 0
  const re = /`([^`]+)`|\[([^\]]+)\]\(([^)\s]+)\)/g
  for (let m = re.exec(raw); m; m = re.exec(raw)) {
    out += emphasis(esc(raw.slice(last, m.index)))
    if (m[1] !== undefined) out += `<code>${esc(m[1])}</code>`
    else {
      const href = safeHref(m[3]!)
      const text = emphasis(esc(m[2]!))
      out += href ? `<a href="${esc(href)}" rel="noopener noreferrer">${text}</a>` : text
    }
    last = m.index + m[0].length
  }
  return out + emphasis(esc(raw.slice(last)))
}

/** The safe Markdown subset → HTML body. */
export function renderMarkdown(src: string): string {
  const html: string[] = []
  let para: string[] = []
  let list: { tag: "ul" | "ol"; items: string[] } | null = null
  const flushPara = () => {
    if (para.length) html.push(`<p>${para.map(renderInline).join(" ")}</p>`)
    para = []
  }
  const flushList = () => {
    if (list) html.push(`<${list.tag}>${list.items.map((i) => `<li>${renderInline(i)}</li>`).join("")}</${list.tag}>`)
    list = null
  }
  for (const line of src.replace(/\r\n?/g, "\n").split("\n")) {
    const heading = /^(#{1,3})\s+(.+?)\s*#*\s*$/.exec(line)
    const bullet = /^\s*[-*+]\s+(.*)$/.exec(line)
    const numbered = /^\s*\d+[.)]\s+(.*)$/.exec(line)
    if (!line.trim()) {
      flushPara()
      flushList()
    } else if (heading) {
      flushPara()
      flushList()
      const n = heading[1]!.length
      html.push(`<h${n}>${renderInline(heading[2]!)}</h${n}>`)
    } else if (/^\s*([-*_])(\s*\1){2,}\s*$/.test(line)) {
      flushPara()
      flushList()
      html.push("<hr />")
    } else if (bullet || numbered) {
      flushPara()
      const tag = bullet ? "ul" : "ol"
      if (list && list.tag !== tag) flushList()
      list ??= { tag, items: [] }
      list.items.push((bullet ?? numbered)![1]!)
    } else if (list && /^\s+/.test(line)) {
      list.items[list.items.length - 1] += ` ${line.trim()}`
    } else {
      flushList()
      para.push(line.trim())
    }
  }
  flushPara()
  flushList()
  return html.join("\n")
}

const STYLE = `:root{color-scheme:dark}*{box-sizing:border-box}html,body{margin:0;background:#14161a;color:#e9ebef;font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;-webkit-text-size-adjust:100%}
body{padding:env(safe-area-inset-top) env(safe-area-inset-right) env(safe-area-inset-bottom) env(safe-area-inset-left)}main{max-width:720px;margin:0 auto;padding:12px 16px 48px}
a{color:#0a84ff;text-decoration:none}h1{font-size:1.35rem;margin:.4rem 0 .8rem}h2{font-size:1.1rem;margin:1.4rem 0 .4rem}h3{font-size:1rem;margin:1.2rem 0 .3rem;color:#9aa0aa}
p,li{color:#cfd3da}code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.88em;background:#1d2026;padding:1px 5px;border-radius:5px}hr{border:0;border-top:1px solid #2c3038;margin:20px 0}.back{font-size:.9rem}`

/** Full HTML page around a rendered body. */
export function renderPage(name: PageName, markdown: string, base: string): string {
  const firstHeading = /^#\s+(.+?)\s*#*\s*$/m.exec(markdown)?.[1]
  const title = firstHeading ? firstHeading.replace(/\[([^\]]*)\]\([^)]*\)/g, "$1").replace(/[`*_]/g, "") : PAGES[name].title
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
<meta name="theme-color" content="#14161a" />
<meta name="robots" content="noindex" />
<link rel="icon" type="image/png" sizes="32x32" href="${esc(base)}/favicon-32.png" />
<title>${esc(title)} · Aval</title>
<style>${STYLE}</style>
</head>
<body>
<main>
<p class="back"><a href="${esc(base)}/">← Aval</a></p>
${renderMarkdown(markdown)}
</main>
</body>
</html>
`
}

function readPage(dir: string | undefined, name: PageName): string | null {
  if (!dir) return null
  const file = join(dir, PAGES[name].file)
  try {
    return existsSync(file) ? readFileSync(file, "utf8") : null
  } catch {
    return null
  }
}

/** Absolute URLs of the pages that exist (null = absent), for /api/config. */
export function pagesPresent(dir: string | undefined, publicOrigin: string): Record<PageName, string | null> {
  const url = (name: PageName) => (dir && existsSync(join(dir, PAGES[name].file)) ? `${publicOrigin}/${name}` : null)
  return { terms: url("terms"), privacy: url("privacy") }
}

/**
 * `GET /terms` and `GET /privacy`: the page, or 404 when the file (or AVAL_PAGES_DIR) is absent. The
 * file is read and rendered at most once per `cacheMs` (an edit shows up within that).
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function mountPages(app: Hono<any>, opts: { pagesDir: string | undefined; basePath: string; cacheMs?: number }): void {
  const cache = new Map<PageName, { html: string | null; until: number }>()
  for (const name of Object.keys(PAGES) as PageName[]) {
    app.get(`/${name}`, (c) => {
      const now = Date.now()
      let hit = cache.get(name)
      if (!hit || hit.until <= now) {
        const md = readPage(opts.pagesDir, name)
        hit = { html: md === null ? null : renderPage(name, md, opts.basePath), until: now + (opts.cacheMs ?? 60_000) }
        cache.set(name, hit)
      }
      if (hit.html === null) return c.json({ error: "not_found" }, 404)
      c.header("cache-control", "no-cache")
      return c.html(hit.html)
    })
  }
}
