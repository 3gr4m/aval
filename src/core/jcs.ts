// SPDX-License-Identifier: Apache-2.0
// RFC 8785 (JSON Canonicalization Scheme). It guarantees that the PWA, the API and the watch compute
// the SAME hash for the same request: keys sorted by UTF-16 code unit, numbers in ECMAScript
// format and strings escaped as JSON.stringify does (which is already the RFC's escaping).
export type Json = null | boolean | number | string | Json[] | { [key: string]: Json }

export function canonicalize(value: unknown): string {
  if (value === null) return "null"
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false"
    case "number":
      if (!Number.isFinite(value)) throw new Error("JCS: non-finite number")
      return JSON.stringify(value)
    case "string":
      return JSON.stringify(value)
    case "object": {
      if (Array.isArray(value)) return "[" + value.map((v) => canonicalize(v)).join(",") + "]"
      const obj = value as Record<string, unknown>
      const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort()
      return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalize(obj[k])).join(",") + "}"
    }
    default:
      throw new Error(`JCS: type not serializable (${typeof value})`)
  }
}
