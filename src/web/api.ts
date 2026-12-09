// SPDX-License-Identifier: AGPL-3.0-only
// Server calls with a short timeout: mobile networks drop often, and the app must never hang
// waiting. A network error becomes `Offline`, which the UI treats as "stays in the queue".
import { href } from "./base"
import { kv } from "./store"

export class Offline extends Error {}
export class ApiError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) {
    super(message)
  }
}

export async function api<T>(path: string, opts: { method?: string; body?: unknown; timeoutMs?: number; auth?: boolean } = {}): Promise<T> {
  const headers: Record<string, string> = { "content-type": "application/json" }
  if (opts.auth !== false) {
    const token = await kv.get<string>("device_token")
    if (token) headers.authorization = `Bearer ${token}`
  }
  let res: Response
  try {
    res = await fetch(href(path), {
      method: opts.method ?? (opts.body === undefined ? "GET" : "POST"),
      headers,
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
      signal: AbortSignal.timeout(opts.timeoutMs ?? 8000),
      cache: "no-store",
    })
  } catch {
    throw new Offline("no network")
  }
  let data: any = null
  try {
    data = await res.json()
  } catch {
    data = null
  }
  if (!res.ok) throw new ApiError(res.status, data?.error ?? `http_${res.status}`, data?.error_description ?? data?.error ?? `error ${res.status}`)
  return data as T
}
