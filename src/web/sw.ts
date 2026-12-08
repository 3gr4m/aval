// SPDX-License-Identifier: AGPL-3.0-only
/// <reference lib="webworker" />
// Service worker: caches the app (shell + assets) so it opens offline, and shows notifications.
// The API never goes through the cache: stale decision data is worse than an error.
declare const __AVAL_PRECACHE__: string[]
declare const __AVAL_VERSION__: string

const sw = globalThis as unknown as ServiceWorkerGlobalScope
const CACHE = `aval-${__AVAL_VERSION__}`
const PRECACHE = ["/", ...__AVAL_PRECACHE__]

sw.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(PRECACHE)).then(() => sw.skipWaiting()))
})

sw.addEventListener("activate", (e) => {
  e.waitUntil(
    caches.keys().then((keys) => Promise.all(keys.filter((k) => k.startsWith("aval-") && k !== CACHE).map((k) => caches.delete(k)))).then(() => sw.clients.claim()),
  )
})

sw.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url)
  if (e.request.method !== "GET" || url.origin !== location.origin) return
  if (url.pathname.startsWith("/api/") || url.pathname.startsWith("/v2/") || url.pathname === "/health") return
  // Only the app's routes get the shell; everything else (/.well-known, OIDC, etc.) goes straight to the network.
  if (e.request.mode === "navigate" && /^\/(d\/[\w-]+|review|history|settings|signin)?$/.test(url.pathname)) {
    // App shell: served from cache immediately (a bad network does not block opening); refreshed in the background.
    e.respondWith(
      caches.open(CACHE).then(async (c) => {
        const cached = await c.match("/")
        const fresh = fetch("/", { cache: "no-store" }).then((r) => { if (r.ok) void c.put("/", r.clone()); return r }).catch(() => null)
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
      sw.registration.showNotification(p.title ?? "Aval", { body: p.body ?? "Decisions are waiting for you.", tag: p.tag ?? "aval-inbox", data: { url: p.url ?? "/" }, icon: "/icon-192.png", badge: "/icon-192.png" }),
      typeof p.count === "number" ? (sw.navigator as unknown as { setAppBadge?: (n: number) => Promise<void> }).setAppBadge?.(p.count) : undefined,
    ]),
  )
})

sw.addEventListener("notificationclick", (e) => {
  e.notification.close()
  const target = (e.notification.data?.url as string) ?? "/"
  e.waitUntil(
    sw.clients.matchAll({ type: "window", includeUncontrolled: true }).then((list) => {
      const win = list.find((c) => "focus" in c) as WindowClient | undefined
      if (win) return win.navigate(target).then((w) => w?.focus())
      return sw.clients.openWindow(target)
    }),
  )
})
