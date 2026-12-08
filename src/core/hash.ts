// SPDX-License-Identifier: Apache-2.0
import { b64url } from "./b64.js"
import { canonicalize } from "./jcs.js"

const enc = new TextEncoder()

export async function sha256(data: string | Uint8Array): Promise<Uint8Array> {
  const bytes = typeof data === "string" ? enc.encode(data) : data
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes as BufferSource))
}

/** "sha256:<base64url>" of the value's JCS. */
export async function digest(value: unknown): Promise<string> {
  return "sha256:" + b64url(await sha256(canonicalize(value)))
}
