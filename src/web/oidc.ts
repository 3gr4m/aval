// SPDX-License-Identifier: AGPL-3.0-only
// Sign-in at the instance's OIDC provider (authorization code + PKCE, in the browser), only to
// authorize device enrollment. Returns to /signin with the code.
import { b64url } from "../core/b64"
import { sha256 } from "../core/hash"
import { href, scoped } from "./base"

const OIDC_KEY = scoped("aval.oidc")

interface Pending {
  state: string
  verifier: string
  /** The server's ticket for this sign-in: it holds the nonce and is handed back with the id_token. */
  ticket: string
  createdAt: number
}

/**
 * `signin`: from POST /api/signin/start; the nonce is the server's, so an id_token is only accepted for
 * a sign-in the server started, once. `extraScopes`: the instance's AVAL_OIDC_EXTRA_SCOPES, added to
 * `openid profile email` (`email` brings `email_verified`).
 */
export async function startLogin(issuer: string, clientId: string, signin: { ticket: string; nonce: string }, extraScopes: string[] = []): Promise<never> {
  const doc = await (await fetch(`${issuer}/.well-known/openid-configuration`, { signal: AbortSignal.timeout(10_000) })).json()
  const p: Pending = {
    state: b64url(crypto.getRandomValues(new Uint8Array(24))),
    verifier: b64url(crypto.getRandomValues(new Uint8Array(32))),
    ticket: signin.ticket,
    createdAt: Date.now(),
  }
  sessionStorage.setItem(OIDC_KEY, JSON.stringify({ ...p, token_endpoint: doc.token_endpoint }))
  const q = new URLSearchParams({
    client_id: clientId,
    redirect_uri: `${location.origin}${href("/signin")}`,
    response_type: "code",
    scope: [...new Set(["openid", "profile", "email", ...extraScopes])].join(" "),
    state: p.state,
    nonce: signin.nonce,
    code_challenge: b64url(await sha256(p.verifier)),
    code_challenge_method: "S256",
    prompt: "login",
  })
  location.assign(`${doc.authorization_endpoint}?${q}`)
  return new Promise<never>(() => {})
}

/**
 * Exchanges the code for the id_token (the server checks it carries the nonce of this sign-in's ticket). The access
 * token goes along only so the server can read `email_verified` from userinfo when the id_token lacks it.
 * Throws with a readable message if anything does not match.
 */
export async function finishLogin(clientId: string): Promise<{ idToken: string; ticket: string; accessToken?: string }> {
  const params = new URLSearchParams(location.search)
  const raw = sessionStorage.getItem(OIDC_KEY)
  sessionStorage.removeItem(OIDC_KEY)
  if (params.get("error")) throw new Error(`sign-in declined: ${params.get("error")}`)
  if (!raw) throw new Error("sign-in was not started on this device; try again")
  const p = JSON.parse(raw) as Pending & { token_endpoint: string }
  if (params.get("state") !== p.state || Date.now() - p.createdAt > 10 * 60_000) throw new Error("sign-in expired or does not match; try again")
  const res = await fetch(p.token_endpoint, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "authorization_code", code: params.get("code") ?? "", redirect_uri: `${location.origin}${href("/signin")}`, client_id: clientId, code_verifier: p.verifier }),
    signal: AbortSignal.timeout(15_000),
  })
  const data = await res.json()
  if (!res.ok || !data.id_token) throw new Error(`the sign-in provider did not return an id_token (${data.error ?? res.status})`)
  return { idToken: data.id_token as string, ticket: p.ticket, accessToken: typeof data.access_token === "string" ? data.access_token : undefined }
}
