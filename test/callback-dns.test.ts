// SPDX-License-Identifier: AGPL-3.0-only
// Callback hosts are resolved with DNS queries that time out, never with getaddrinfo on the libuv
// thread pool (X-086e6c8bd8, X-4406f0b2c2, F-24a1318877).
import { pbkdf2 } from "node:crypto"
import { createSocket, type Socket } from "node:dgram"
import { Resolver } from "node:dns/promises"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { callbackResolver, checkCallbackUrl, pinnedLookup, resolveHost } from "../src/server/callbacks.js"

/** A name server that never answers. */
let silent: Socket
let silentAddr = ""
beforeAll(async () => {
  silent = createSocket("udp4")
  silent.on("message", () => {})
  await new Promise<void>((ok) => silent.bind(0, "127.0.0.1", ok))
  silentAddr = `127.0.0.1:${silent.address().port}`
})
afterAll(() => silent.close())

/** Time of one thread-pool job (pbkdf2 runs there, like getaddrinfo, fs and zlib). */
const poolJob = () =>
  new Promise<number>((ok, fail) => {
    const t0 = performance.now()
    pbkdf2("x", "y", 1000, 32, "sha256", (err) => (err ? fail(err) : ok(performance.now() - t0)))
  })

describe("callback DNS", () => {
  it("a name server that never answers fails the query on time and keeps the thread pool free", async () => {
    const r = new Resolver({ timeout: 100, tries: 1 })
    r.setServers([silentAddr])
    const t0 = performance.now()
    const slow = Array.from({ length: 16 }, (_, i) => resolveHost(`slow-${i}.example`, r).then(() => "resolved", (e: NodeJS.ErrnoException) => e.code))
    // 16 hung resolutions would take every thread of the pool (4 by default) with getaddrinfo
    expect(await poolJob()).toBeLessThan(1_000)
    const codes = await Promise.all(slow)
    expect(codes.every((c) => c === "ETIMEOUT"), codes.join()).toBe(true)
    expect(performance.now() - t0).toBeLessThan(3_000)
  })

  it("the default resolver used for callbacks has a timeout too", async () => {
    const before = callbackResolver.getServers()
    callbackResolver.setServers([silentAddr])
    try {
      const t0 = performance.now()
      const checks = Array.from({ length: 8 }, (_, i) => checkCallbackUrl(`https://cb-${i}.example/hook`, { allowPrivate: false }).then(() => "ok", (e: Error) => e.message))
      expect(await poolJob()).toBeLessThan(1_000)
      const out = await Promise.all(checks)
      expect(out.every((m) => /does not resolve/.test(m)), out.join()).toBe(true)
      expect(performance.now() - t0).toBeLessThan(15_000)
      // the connection's lookup goes through the same resolver
      const err = await new Promise<Error | null>((ok) => pinnedLookup(false)("cb.example", { all: true }, (e) => ok(e)))
      expect((err as NodeJS.ErrnoException)?.code).toBe("ETIMEOUT")
    } finally {
      callbackResolver.setServers(before)
    }
  })

  it("the connection lookup answers one address or all of them, and refuses private ones", async () => {
    const fake = async (host: string) =>
      host === "pub.example" ? [{ address: "93.184.216.34", family: 4 }, { address: "2606:2800:220:1::1", family: 6 }]
      : host === "mixed.example" ? [{ address: "93.184.216.34", family: 4 }, { address: "10.0.0.5", family: 4 }]
      : []
    const run = (allowPrivate: boolean, host: string, options: Record<string, unknown>) =>
      new Promise<{ err: Error | null; address: unknown; family?: number }>((ok) => pinnedLookup(allowPrivate, fake)(host, options, (err, address, family) => ok({ err, address, family })))
    expect(await run(false, "pub.example", { all: true })).toMatchObject({ err: null, address: [{ address: "93.184.216.34", family: 4 }, { address: "2606:2800:220:1::1", family: 6 }] })
    expect(await run(false, "pub.example", {})).toMatchObject({ err: null, address: "93.184.216.34", family: 4 })
    expect(await run(false, "pub.example", { family: 6 })).toMatchObject({ err: null, address: "2606:2800:220:1::1", family: 6 })
    expect((await run(false, "mixed.example", { all: true })).err?.message).toMatch(/private address \(10\.0\.0\.5\)/)
    expect((await run(true, "mixed.example", { all: true })).err).toBeNull()
    expect((await run(false, "none.example", {})).err).toBeTruthy()
  })
})
