// SPDX-License-Identifier: AGPL-3.0-only
// The passkey is for approving, never for signing in. A signed-in device approves with a passkey of
// the account that is ON THIS DEVICE (never a phone nearby through a QR code): the one it used before,
// or any live passkey of the account (a synced one). Without one, the first approval creates it here.
import { startAuthentication } from "@simplewebauthn/browser"
import { api, ApiError } from "./api"
import { kv } from "./store"

export interface Allowed { id: string; transports: string[] }

/** Raised before (or instead of) the biometric prompt when this device has no passkey of the account to use. */
export class NeedPasskey extends Error {
  /** `none`: the account has no passkey yet; `not_here`: none was used on this device (or the prompt was cancelled). */
  constructor(readonly reason: "none" | "not_here") {
    super(reason === "none" ? "Create a passkey on this device to approve." : "No passkey of your account was used on this device.")
  }
}

/** The account's live passkeys (from the inbox), this device's first, as passkeys of THIS device only. */
export async function allowList(): Promise<Allowed[]> {
  const mine = await kv.get<string>("credential_id")
  const all = (await kv.get<Allowed[]>("credentials")) ?? []
  const ids = all.length ? all.map((c) => c.id) : mine ? [mine] : []
  ids.sort((a, b) => (a === mine ? -1 : b === mine ? 1 : 0))
  return ids.map((id) => ({ id, transports: ["internal"] }))
}

/** WebAuthn request options that only take a passkey on this device. */
export function onThisDevice<T extends { allowCredentials?: { id: string; type?: string; transports?: string[] }[] }>(o: T): T & { hints: ["client-device"] } {
  return { ...o, allowCredentials: o.allowCredentials?.map((c) => ({ ...c, type: "public-key", transports: ["internal"] })), hints: ["client-device"] }
}

/** After a signature made here: this device has that passkey (the server binds it on use). */
export const rememberPasskey = (id: string) => kv.set("credential_id", id)

/** Asks the app to show the passkey creation (see PasskeySetup in main.tsx). */
export function requestPasskeySetup(reason: NeedPasskey["reason"]): void {
  dispatchEvent(new CustomEvent("aval-need-passkey", { detail: { reason } }))
}

type Options = { ticket: string; options: any }
export type StepUpPurpose = "agent_key" | "revoke_device" | "delete_account"

/**
 * A passkey confirmation for one sensitive action, fetched BEFORE the confirming tap (WebAuthn must be
 * called right from the gesture). Null when the account has no passkey yet (the creation is offered).
 */
export async function stepUpOptions(purpose: StepUpPurpose): Promise<Options | null> {
  try {
    const o = await api<Options>("/api/passkey/challenge", { body: { purpose } })
    return { ...o, options: onThisDevice(o.options) }
  } catch (e) {
    if (e instanceof ApiError && e.code === "no_passkey") {
      requestPasskeySetup("none")
      return null
    }
    throw e
  }
}

/** The confirming tap: the FIRST thing is the biometric prompt. Returns the fields for the action's body. */
export async function stepUpSign(o: Options): Promise<{ ticket: string; webauthn: unknown }> {
  let webauthn
  try {
    webauthn = await startAuthentication({ optionsJSON: o.options })
  } catch (e) {
    if ((e as Error).name === "NotAllowedError" && !(await kv.get<string>("credential_id"))) requestPasskeySetup("not_here")
    throw e
  }
  await rememberPasskey(webauthn.id)
  return { ticket: o.ticket, webauthn }
}
