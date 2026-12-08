// SPDX-License-Identifier: AGPL-3.0-only
// Software WebAuthn authenticator (ES256, attestation "none") to test the real enrollment and
// batch signing path against the verification of @simplewebauthn/server.
import { createHash, generateKeyPairSync, sign, type KeyObject } from "node:crypto"
import { b64url, fromB64url } from "../../src/core/b64.js"

function cborHead(major: number, n: number): number[] {
  if (n < 24) return [(major << 5) | n]
  if (n < 256) return [(major << 5) | 24, n]
  if (n < 65536) return [(major << 5) | 25, n >> 8, n & 255]
  return [(major << 5) | 26, (n >>> 24) & 255, (n >> 16) & 255, (n >> 8) & 255, n & 255]
}
type Cbor = number | string | Uint8Array | Map<Cbor, Cbor>
function cbor(v: Cbor): number[] {
  if (typeof v === "number") return v >= 0 ? cborHead(0, v) : cborHead(1, -1 - v)
  if (typeof v === "string") {
    const b = new TextEncoder().encode(v)
    return [...cborHead(3, b.length), ...b]
  }
  if (v instanceof Uint8Array) return [...cborHead(2, v.length), ...v]
  const out = cborHead(5, v.size)
  for (const [k, val] of v) out.push(...cbor(k), ...cbor(val))
  return out
}

const sha = (b: Uint8Array | string) => new Uint8Array(createHash("sha256").update(b).digest())

export class SoftAuthenticator {
  private key: KeyObject
  readonly credentialId = crypto.getRandomValues(new Uint8Array(16))
  private count = 0
  constructor(private rpId: string, private origin: string) {
    this.key = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey
  }
  get id(): string {
    return b64url(this.credentialId)
  }

  create(challenge: string) {
    const jwk = this.key.export({ format: "jwk" }) as { x: string; y: string }
    const cose = new Map<Cbor, Cbor>([[1, 2], [3, -7], [-1, 1], [-2, fromB64url(jwk.x)], [-3, fromB64url(jwk.y)]])
    const authData = new Uint8Array([
      ...sha(this.rpId), 0x45, 0, 0, 0, 0, ...new Uint8Array(16),
      this.credentialId.length >> 8, this.credentialId.length & 255, ...this.credentialId, ...cbor(cose),
    ])
    const att = new Map<Cbor, Cbor>([["fmt", "none"], ["attStmt", new Map()], ["authData", authData]])
    const clientData = JSON.stringify({ type: "webauthn.create", challenge, origin: this.origin, crossOrigin: false })
    return {
      id: this.id, rawId: this.id, type: "public-key" as const, clientExtensionResults: {}, authenticatorAttachment: "platform" as const,
      response: { clientDataJSON: b64url(new TextEncoder().encode(clientData)), attestationObject: b64url(new Uint8Array(cbor(att))), transports: ["internal" as const] },
    }
  }

  get(challenge: string, opts: { origin?: string } = {}) {
    // iCloud passkeys always send counter 0; so does this one (the server has to accept it).
    const authData = new Uint8Array([...sha(this.rpId), 0x05, 0, 0, 0, this.count])
    const clientData = new TextEncoder().encode(JSON.stringify({ type: "webauthn.get", challenge, origin: opts.origin ?? this.origin, crossOrigin: false }))
    const sig = sign("sha256", new Uint8Array([...authData, ...sha(clientData)]), this.key)
    return {
      id: this.id, rawId: this.id, type: "public-key" as const, clientExtensionResults: {}, authenticatorAttachment: "platform" as const,
      response: { clientDataJSON: b64url(clientData), authenticatorData: b64url(authData), signature: b64url(new Uint8Array(sig)) },
    }
  }
}
