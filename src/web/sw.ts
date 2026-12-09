// SPDX-License-Identifier: AGPL-3.0-only
/// <reference lib="webworker" />
// Service worker: caches the app (shell + assets) so it opens offline, and shows notifications.
// The API never goes through the cache: stale decision data is worse than an error.
declare const __AVAL_PRECACHE__: string[]
declare const __AVAL_VERSION__: string

const sw = globalThis as unknown as ServiceWorkerGlobalScope
// Path prefix of the instance ("/" or "/a/acme/"): the directory sw.js is served from, also its scope.
const BASE = new URL("./", location.href).pathname
const at = (file: string) => BASE + file.replace(/^\//, "")
// Under a prefix the cache names carry it, so instances sharing a host never drop each other's cache.
const SUFFIX = BASE === "/" ? "" : `:${BASE}`
const CACHE = `aval-${__AVAL_VERSION__}${SUFFIX}`
const ours = (k: string) => k.startsWith("aval-") && (SUFFIX ? k.endsWith(SUFFIX) : !k.includes(":"))
const PRECACHE = [BASE, ...__AVAL_PRECACHE__.map(at)]

sw.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(PRECACHE)).then(() => sw.skipWaiting()))
})

sw.addEventListener("activate", (e) => {
  e.waitUntil(
    caches.keys().then((keys) => Promise.all(keys.filter((k) => ours(k) && k !== CACHE).map((k) => caches.delete(k)))).then(() => sw.clients.claim()),
  )
})

sw.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url)
  if (e.request.method !== "GET" || url.origin !== location.origin || !url.pathname.startsWith(BASE)) return
  const path = `/${url.pathname.slice(BASE.length)}`
  if (path.startsWith("/api/") || path.startsWith("/v2/") || path === "/health") return
  // Only the app's routes get the shell; everything else (/.well-known, OIDC, etc.) goes straight to the network.
  if (e.request.mode === "navigate" && /^\/(d\/[\w-]+|review|history|settings|signin)?$/.test(path)) {
    // App shell: served from cache immediately (a bad network does not block opening); refreshed in the background.
    e.respondWith(
      caches.open(CACHE).then(async (c) => {
        const cached = await c.match(BASE)
        const fresh = fetch(BASE, { cache: "no-store" }).then((r) => { if (r.ok) void c.put(BASE, r.clone()); return r }).catch(() => null)
        return cached ?? (await fresh) ?? new Response("offline", { status: 503 })
      }),
    )
    return
  }
  e.respondWith(caches.match(e.request).then((hit) => hit ?? fetch(e.request)))
})

sw.addEventListener("push", (e) => {
  let p: { title?: string; body?: string; url?: string; tag?: string; count?: number } = {}
  try {
    p = e.data?.json() ?? {}
  } catch {
    p = { body: e.data?.text() }
  }
  e.waitUntil(
    Promise.all([
      sw.registration.showNotification(p.title ?? "Aval", { body: p.body ?? "Decisions are waiting for you.", tag: p.tag ?? "aval-inbox", data: { url: p.url ?? BASE }, icon: at("icon-192.png"), badge: at("icon-192.png") }),
      typeof p.count === "number" ? (sw.navigator as unknown as { setAppBadge?: (n: number) => Promise<void> }).setAppBadge?.(p.count) : undefined,
    ]),
  )
})

sw.addEventListener("notificationclick", (e) => {
  e.notification.close()
  const target = (e.notification.data?.url as string) ?? BASE
  e.waitUntil(
    sw.clients.matchAll({ type: "window", includeUncontrolled: true }).then((list) => {
      const win = list.find((c) => "focus" in c) as WindowClient | undefined
      if (win) return win.navigate(target).then((w) => w?.focus())
      return sw.clients.openWindow(target)
    }),
  )
})
