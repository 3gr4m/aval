// SPDX-License-Identifier: AGPL-3.0-only
// Watch keys: P-256 keys created in the watch's Secure Enclave. The watch sends the raw X9.63 public
// key (0x04 || X || Y, 65 bytes) and signs with ES256 (ECDSA P-256 over SHA-256, signature as raw
// r || s, 64 bytes), the format CryptoKit gives (`rawRepresentation`).
import { createHash, createPublicKey, verify, type KeyObject } from "node:crypto"
import { b64url, fromB64url } from "../core/b64.js"

export class WatchKeyError extends Error {}

/** Parses and validates a base64url raw X9.63 P-256 public key (the point must be on the curve). */
export function parseWatchKey(text: unknown): { raw: Buffer; key: KeyObject; sha256: string } {
  let raw: Uint8Array
  try {
    raw = fromB64url(String(text ?? ""))
  } catch {
    throw new WatchKeyError("public_key: invalid base64url")
  }
  if (raw.length !== 65 || raw[0] !== 4) throw new WatchKeyError("public_key: P-256 X9.63 key (65 bytes, 0x04…)")
  let key: KeyObject
  try {
    key = createPublicKey({ key: { kty: "EC", crv: "P-256", x: b64url(raw.slice(1, 33)), y: b64url(raw.slice(33)) }, format: "jwk" })
  } catch {
    throw new WatchKeyError("public_key: point not on the P-256 curve")
  }
  return { raw: Buffer.from(raw), key, sha256: publicKeySha256(raw) }
}

/** base64url sha256 of the raw public key (enters the enrollment challenge; the fingerprint comes from it). */
export function publicKeySha256(raw: Uint8Array): string {
  return b64url(new Uint8Array(createHash("sha256").update(raw).digest()))
}

/** Verifies an ES256 signature (base64url raw r||s) over `message` with a stored raw public key. */
export function verifyWatchSig(raw: Uint8Array, message: Uint8Array, sig: unknown): boolean {
  let sigBytes: Uint8Array
  try {
    sigBytes = fromB64url(String(sig ?? ""))
  } catch {
    return false
  }
  if (sigBytes.length !== 64) return false
  try {
    const { key } = parseWatchKey(b64url(raw))
    return verify("sha256", message, { key, dsaEncoding: "ieee-p1363" }, sigBytes)
  } catch {
    return false
  }
}
