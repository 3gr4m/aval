// SPDX-License-Identifier: AGPL-3.0-only
// Identity of the approver: any OIDC provider. It only authorizes device ENROLLMENT (day to day, the
// device token + the Aval passkey are what count). The id_token is checked locally against the
// provider's JWKS (signature, issuer, audience, age) and the subject against the list of who may
// approve (unless AVAL_OPEN_SIGNUP lets any subject of the issuer in). It never calls the provider's API with the token.
import { createRemoteJWKSet, jwtVerify } from "jose"

export interface IdentityVerifier {
  /** `nonce`: the one the PWA sent to the provider with this login; the id_token must carry it. */
  verify(idToken: string, nonce: string): Promise<{ subject: string; name?: string }>
}

/** Asymmetric algorithms only (the provider's JWKS); never `none` or a shared-secret HMAC. */
const ID_TOKEN_ALGS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"]

export class IdentityError extends Error {}

export interface OidcConfig {
  issuer: string
  clientId: string
  allowedSubjects: string[]
  maxAgeS: number
  /** AVAL_OPEN_SIGNUP: any subject of the issuer may enroll (the allow-list is not checked). */
  openSignup?: boolean
  /** AVAL_BLOCKED_SUBJECTS: refused even with open sign-up. */
  blockedSubjects?: string[]
}

export function oidcVerifier(cfg: OidcConfig): IdentityVerifier {
  let jwks: ReturnType<typeof createRemoteJWKSet> | null = null
  async function keys() {
    if (jwks) return jwks
    const res = await fetch(`${cfg.issuer}/.well-known/openid-configuration`, { signal: AbortSignal.timeout(10_000) })
    if (!res.ok) throw new IdentityError(`provider discovery failed (${res.status})`)
    const doc = (await res.json()) as { issuer?: string; jwks_uri?: string }
    if ((doc.issuer ?? "").replace(/\/$/, "") !== cfg.issuer) throw new IdentityError("the discovery document is not from this issuer")
    if (!doc.jwks_uri) throw new IdentityError("discovery without jwks_uri")
    jwks = createRemoteJWKSet(new URL(doc.jwks_uri), { cooldownDuration: 60_000 })
    return jwks
  }
  return {
    async verify(idToken, nonce) {
      if (idToken.length > 8192) throw new IdentityError("token too large")
      if (!nonce) throw new IdentityError("login without a nonce; sign in again")
      let payload
      try {
        ;({ payload } = await jwtVerify(idToken, await keys(), { issuer: cfg.issuer, audience: cfg.clientId, maxTokenAge: cfg.maxAgeS, clockTolerance: 60, algorithms: ID_TOKEN_ALGS }))
      } catch (err) {
        if (err instanceof IdentityError) throw err
        throw new IdentityError(`id_token refused: ${(err as Error).message}`)
      }
      // The token answers THIS login of this browser (a token captured elsewhere does not carry its nonce).
      if (payload.nonce !== nonce) throw new IdentityError("id_token refused: nonce does not match; sign in again")
      const subject = String(payload.sub ?? "")
      if (!subject) throw new IdentityError("id_token refused: no subject")
      if ((!cfg.openSignup && !cfg.allowedSubjects.includes(subject)) || cfg.blockedSubjects?.includes(subject)) throw new IdentityError("this account cannot approve on this instance")
      return { subject, name: typeof payload.name === "string" ? payload.name : undefined }
    },
  }
}
