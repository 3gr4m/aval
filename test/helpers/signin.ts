// SPDX-License-Identifier: AGPL-3.0-only
// What the PWA does to sign in and to get a passkey, over any test `post` (each test file calls the
// app its own way). Signing in is the identity provider alone; the passkey comes after, with the
// device token, on the device's first approval.
import { SoftAuthenticator } from "./softauthn.js"

export type Reply = { status: number; body: any; headers?: Headers }
/** POST `path` with `body`; `token` = the device token (none for the open routes). */
export type Post = (path: string, body: unknown, token?: string) => Promise<Reply>

/** The id_token the test identity accepts for this nonce (a fixed string when the test identity ignores the nonce). */
export type IdToken = string | ((nonce: string) => string | Promise<string>)

/** Sign-in: a server nonce ticket, then the id_token for that nonce. Answers /api/signin/finish. */
export async function signIn(post: Post, idToken: IdToken, extra: Record<string, unknown> = {}): Promise<Reply> {
  const s = (await post("/api/signin/start", {})).body
  const token = typeof idToken === "string" ? idToken : await idToken(s.nonce)
  return post("/api/signin/finish", { id_token: token, ticket: s.ticket, device_name: "iPhone", ...extra })
}

/** Creates `authn`'s passkey through the signed-in device `token`. Answers the register verify (or the refused options). */
export async function createPasskey(post: Post, token: string, authn: SoftAuthenticator): Promise<Reply> {
  const o = await post("/api/passkey/register/options", {}, token)
  if (o.status !== 200) return o
  return post("/api/passkey/register/verify", { ticket: o.body.ticket, response: authn.create(o.body.options.challenge) }, token)
}

export interface Enrolled {
  device_token: string
  device_id: string
  credential_id: string
}

/** Signs in and creates the passkey on that device (what a person has after a first approval). */
export async function enrollWithPasskey(post: Post, idToken: IdToken, authn: SoftAuthenticator, extra: Record<string, unknown> = {}): Promise<Enrolled> {
  const s = await signIn(post, idToken, extra)
  if (s.status !== 200) throw new Error(`sign-in: ${s.status} ${JSON.stringify(s.body)}`)
  const p = await createPasskey(post, s.body.device_token, authn)
  if (p.status !== 200) throw new Error(`passkey: ${p.status} ${JSON.stringify(p.body)}`)
  return { device_token: s.body.device_token, device_id: s.body.device_id, credential_id: p.body.credential_id }
}

/** A passkey confirmation for one sensitive action: the fields to add to the action's body. */
export async function confirmWithPasskey(post: Post, token: string, purpose: string, authn: SoftAuthenticator): Promise<{ ticket: string; webauthn: unknown }> {
  const c = await post("/api/passkey/challenge", { purpose }, token)
  if (c.status !== 200) throw new Error(`challenge: ${c.status} ${JSON.stringify(c.body)}`)
  return { ticket: c.body.ticket, webauthn: authn.get(c.body.options.challenge) }
}
