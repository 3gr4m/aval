// SPDX-License-Identifier: AGPL-3.0-only
// Path prefix the server serves the PWA under: "/" or "/a/acme/" (from `<meta name="aval-base">`,
// which the server adds to index.html when the instance has a prefix). Routes, API calls, the service
// worker and local storage names derive from it, so two instances on one host stay apart.

function readBase(): string {
  const raw = typeof document === "undefined" ? null : document.querySelector<HTMLMetaElement>('meta[name="aval-base"]')?.content
  return raw && raw.startsWith("/") ? (raw.endsWith("/") ? raw : `${raw}/`) : "/"
}

export const BASE = readBase()

/** App path (`/d/<id>`, `/api/inbox`) → URL path under the prefix. */
export const href = (path: string): string => BASE + path.replace(/^\//, "")

/** URL path → app path (`/a/acme/d/<id>` → `/d/<id>`). */
export function appPath(pathname: string): string {
  if (pathname.startsWith(BASE)) return `/${pathname.slice(BASE.length)}`
  return pathname === BASE.slice(0, -1) ? "/" : pathname
}

/** Name for per-instance browser storage (unchanged without a prefix). */
export const scoped = (name: string): string => (BASE === "/" ? name : `${name}:${BASE}`)
