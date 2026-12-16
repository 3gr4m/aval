// SPDX-License-Identifier: AGPL-3.0-only
// Identity of the approver: any OIDC provider. It only authorizes device ENROLLMENT (day to day, the
// device token + the Aval passkey are what count). The id_token is checked locally against the
// provider's JWKS (signature, issuer, audience, age) and the subject against the list of who may
// approve (unless AVAL_OPEN_SIGNUP lets any subject of the issuer in). With AVAL_REQUIRE_VERIFIED_EMAIL
// the person's e-mail must be verified: the id_token's `email_verified` claim, or (when the provider
// leaves it out of the id_token) its userinfo endpoint, called once with the access token of the same
// sign-in. Nothing else of the provider's API is called.
import { createRemoteJWKSet, jwtVerify } from "jose"

export interface IdentityVerifier {
  /**
   * `nonce`: the one the server issued for this sign-in (POST /api/signin/start, single use); the id_token must carry it.
   * `accessToken`: from the same token response, used only to read `email_verified` from userinfo
   * when the id_token does not carry it and a verified e-mail is required.
   */
  verify(idToken: string, nonce: string, accessToken?: string): Promise<{ subject: string; name?: string }>
}

/** Asymmetric algorithms only (the provider's JWKS); never `none` or a shared-secret HMAC. */
const ID_TOKEN_ALGS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"]

export class IdentityError extends Error {}

/** The provider says the e-mail is not verified (or does not say): refused while AVAL_REQUIRE_VERIFIED_EMAIL is on. */
export class EmailNotVerifiedError extends IdentityError {
  constructor() {
    super("confirm your e-mail with the link or code the sign-in provider sent you, then sign in again")
  }
}

/** `email_verified` as the provider sent it: a boolean, or the string "true"/"false" some providers use. */
function emailVerifiedClaim(v: unknown): boolean | undefined {
  if (v === true || v === "true") return true
  if (v === false || v === "false") return false
  return undefined
}

export interface OidcConfig {
  issuer: string
  clientId: string
  allowedSubjects: string[]
  maxAgeS: number
  /** AVAL_OPEN_SIGNUP: any subject of the issuer may enroll (the allow-list is not checked). */
  openSignup?: boolean
  /** AVAL_BLOCKED_SUBJECTS: refused even with open sign-up. */
  blockedSubjects?: string[]
  /** AVAL_REQUIRE_VERIFIED_EMAIL: refuse a sign-in whose e-mail the provider does not report as verified. */
  requireVerifiedEmail?: boolean
}

export function oidcVerifier(cfg: OidcConfig): IdentityVerifier {
  let jwks: ReturnType<typeof createRemoteJWKSet> | null = null
  let userinfoEndpoint: string | undefined
  async function keys() {
    if (jwks) return jwks
    const res = await fetch(`${cfg.issuer}/.well-known/openid-configuration`, { signal: AbortSignal.timeout(10_000) })
    if (!res.ok) throw new IdentityError(`provider discovery failed (${res.status})`)
    const doc = (await res.json()) as { issuer?: string; jwks_uri?: string; userinfo_endpoint?: string }
    if ((doc.issuer ?? "").replace(/\/$/, "") !== cfg.issuer) throw new IdentityError("the discovery document is not from this issuer")
    if (!doc.jwks_uri) throw new IdentityError("discovery without jwks_uri")
    userinfoEndpoint = typeof doc.userinfo_endpoint === "string" ? doc.userinfo_endpoint : undefined
    jwks = createRemoteJWKSet(new URL(doc.jwks_uri), { cooldownDuration: 60_000 })
    return jwks
  }
  /** `email_verified` from userinfo, only for this subject (another person's access token does not count). */
  async function userinfoEmailVerified(accessToken: string, subject: string): Promise<boolean | undefined> {
    if (!userinfoEndpoint || !accessToken || accessToken.length > 8192) return undefined
    let res: Response
    try {
      res = await fetch(userinfoEndpoint, { headers: { authorization: `Bearer ${accessToken}`, accept: "application/json" }, signal: AbortSignal.timeout(10_000) })
    } catch {
      return undefined
    }
    if (!res.ok || !(res.headers.get("content-type") ?? "").includes("json")) return undefined
    const info = (await res.json().catch(() => null)) as { sub?: unknown; email_verified?: unknown } | null
    if (!info || String(info.sub ?? "") !== subject) return undefined
    return emailVerifiedClaim(info.email_verified)
  }
  return {
    async verify(idToken, nonce, accessToken) {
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
      if (cfg.requireVerifiedEmail) {
        let verified = emailVerifiedClaim(payload.email_verified)
        if (verified === undefined && accessToken) verified = await userinfoEmailVerified(accessToken, subject)
        if (verified !== true) throw new EmailNotVerifiedError()
      }
      return { subject, name: typeof payload.name === "string" ? payload.name : undefined }
    },
  }
}
