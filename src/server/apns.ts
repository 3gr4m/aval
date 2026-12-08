// SPDX-License-Identifier: AGPL-3.0-only
// Native push (APNs) for the iOS app and the watch, next to Web Push. HTTP/2 with a JWT token (ES256,
// .p8 key of the Apple team); each device token says whether it belongs to the sandbox or production.
import { connect, type ClientHttp2Session } from "node:http2"
import { importPKCS8, SignJWT } from "jose"
import type { PushPayload } from "./push.js"

export interface ApnsConfig {
  /** Contents of the .p8 key (PEM, PKCS#8). */
  key: string
  keyId: string
  teamId: string
  /** Bundle ID of the iOS app (the notification topic). */
  topic: string
}

export type ApnsEnv = "sandbox" | "production"

export interface ApnsResult {
  ok: boolean
  status: number
  /** The token is no longer valid (app deleted, wrong environment): the caller deletes it. */
  gone: boolean
  reason?: string
}

export interface ApnsSender {
  send(token: string, env: ApnsEnv, payload: PushPayload, urgent: boolean): Promise<ApnsResult>
  close(): void
}

const HOSTS: Record<ApnsEnv, string> = { sandbox: "https://api.sandbox.push.apple.com", production: "https://api.push.apple.com" }
const JWT_TTL_MS = 50 * 60_000 // Apple refuses a token older than 1 h and limits renewal to once per 20 min

export function apnsBody(payload: PushPayload): Record<string, unknown> {
  return {
    aps: { alert: { title: payload.title, body: payload.body }, sound: "default", "thread-id": payload.tag, ...(payload.count !== undefined ? { badge: payload.count } : {}) },
    url: payload.url,
  }
}

export function createApns(cfg: ApnsConfig): ApnsSender {
  let jwt: { value: string; at: number } | null = null
  const sessions = new Map<ApnsEnv, ClientHttp2Session>()

  async function bearer(): Promise<string> {
    if (jwt && Date.now() - jwt.at < JWT_TTL_MS) return jwt.value
    const key = await importPKCS8(cfg.key, "ES256")
    const value = await new SignJWT({}).setProtectedHeader({ alg: "ES256", kid: cfg.keyId }).setIssuer(cfg.teamId).setIssuedAt().sign(key)
    jwt = { value, at: Date.now() }
    return value
  }

  function session(env: ApnsEnv): ClientHttp2Session {
    const cur = sessions.get(env)
    if (cur && !cur.closed && !cur.destroyed) return cur
    const s = connect(HOSTS[env])
    s.on("error", () => sessions.delete(env))
    s.on("close", () => sessions.delete(env))
    s.unref()
    sessions.set(env, s)
    return s
  }

  return {
    async send(token, env, payload, urgent) {
      const auth = await bearer()
      const body = JSON.stringify(apnsBody(payload))
      return new Promise<ApnsResult>((resolve) => {
        const req = session(env).request({
          ":method": "POST",
          ":path": `/3/device/${token}`,
          authorization: `bearer ${auth}`,
          "apns-topic": cfg.topic,
          "apns-push-type": "alert",
          "apns-priority": urgent ? "10" : "5",
          "apns-expiration": String(Math.floor(Date.now() / 1000) + 86_400),
          "apns-collapse-id": payload.tag.slice(0, 64),
          "content-type": "application/json",
        })
        let status = 0
        let data = ""
        req.setTimeout(10_000, () => req.close())
        req.on("response", (h) => (status = Number(h[":status"] ?? 0)))
        req.on("data", (chunk) => (data += chunk))
        req.on("error", (e) => resolve({ ok: false, status: 0, gone: false, reason: e.message }))
        req.on("close", () => {
          let reason: string | undefined
          try {
            reason = data ? (JSON.parse(data) as { reason?: string }).reason : undefined
          } catch {
            /* body is not JSON */
          }
          const gone = status === 410 || reason === "BadDeviceToken" || reason === "Unregistered" || reason === "DeviceTokenNotForTopic"
          resolve({ ok: status === 200, status, gone, reason })
        })
        req.end(body)
      })
    },
    close() {
      for (const s of sessions.values()) s.close()
      sessions.clear()
    },
  }
}
