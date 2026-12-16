// SPDX-License-Identifier: AGPL-3.0-only
// Settings → Watch: enroll a watch (the code it shows + a passkey of the account on this device). Listing and revoking
// live in the generic device list (Settings → Devices).
// The passkey signs sha256(JCS({purpose, code, public_key_sha256})), i.e. exactly the key whose
// fingerprint is on screen (and on the watch).
import { useEffect, useState } from "preact/hooks"
import { startAuthentication } from "@simplewebauthn/browser"
import { watchEnrollChallengeB64 } from "../core/aval"
import { usePasskeyEpoch } from "./cards"
import { api, ApiError } from "./api"
import { allowList, rememberPasskey, requestPasskeySetup } from "./passkey"
import { kv } from "./store"

interface Lookup { name: string; public_key_sha256: string; fingerprint: string }

const errText = (e: unknown) => ((e as Error).name === "NotAllowedError" ? "Face ID cancelled." : e instanceof ApiError ? e.message : String((e as Error).message ?? e))

export function WatchSettings({ onMsg, onEnrolled }: { onMsg: (m: string) => void; onEnrolled: () => void }) {
  const [step, setStep] = useState<"idle" | "code" | "confirm">("idle")
  const [code, setCode] = useState("")
  const [found, setFound] = useState<Lookup | null>(null)
  // WebAuthn options ready before the tap: in the iOS app, an await before Face ID invalidates the gesture.
  const [opts, setOpts] = useState<any>(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const epoch = usePasskeyEpoch()

  const reset = () => { setStep("idle"); setCode(""); setFound(null); setErr(null) }

  useEffect(() => {
    setOpts(null)
    setErr(null)
    if (!found) return
    void (async () => {
      // Any live passkey of the account on this device (never a phone nearby); none yet: create it first.
      const allow = await allowList()
      if (!allow.length) {
        requestPasskeySetup("none")
        throw new Error("Pairing a watch takes a passkey on this device: create it, then confirm again.")
      }
      setOpts({
        challenge: await watchEnrollChallengeB64(code, found.public_key_sha256),
        rpId: (await kv.get<{ rp_id: string }>("config"))?.rp_id ?? location.hostname,
        allowCredentials: allow.map((c) => ({ id: c.id, type: "public-key", transports: c.transports as AuthenticatorTransport[] })),
        userVerification: "required",
        timeout: 120_000,
        hints: ["client-device"],
      })
    })().catch((e) => setErr(errText(e)))
  }, [found, epoch])

  const lookup = async () => {
    setBusy(true)
    setErr(null)
    try {
      setFound(await api<Lookup>("/api/watch/enroll/lookup", { body: { code } }))
      setStep("confirm")
    } catch (e) {
      setErr(errText(e))
    } finally {
      setBusy(false)
    }
  }

  const approve = async () => {
    if (!found || !opts) return
    setBusy(true)
    setErr(null)
    try {
      let webauthn
      try {
        webauthn = await startAuthentication({ optionsJSON: opts })
      } catch (e) {
        if ((e as Error).name === "NotAllowedError" && !(await kv.get<string>("credential_id"))) requestPasskeySetup("not_here")
        throw e
      }
      await rememberPasskey(webauthn.id)
      await api("/api/watch/enroll/approve", { body: { code, webauthn } })
      onMsg(`Watch enrolled: ${found.name}.`)
      reset()
      onEnrolled()
    } catch (e) {
      setErr(errText(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <h2>Watch</h2>
      {step === "idle" && <div class="actions"><button onClick={() => setStep("code")}>Enroll watch</button></div>}
      {step === "code" && (
        <>
          <p class="small">Open Aval on the watch and enter the 6-digit code it shows.</p>
          <input class="other" inputMode="numeric" autoComplete="one-time-code" maxLength={6} placeholder="Watch code" value={code} onInput={(e) => setCode((e.currentTarget as HTMLInputElement).value.replace(/\D/g, ""))} />
          <div class="actions">
            <button onClick={reset}>Cancel</button>
            <button class="primary" disabled={busy || code.length !== 6} onClick={lookup}>Continue</button>
          </div>
        </>
      )}
      {step === "confirm" && found && (
        <>
          <p>Watch: <b>{found.name}</b></p>
          <p class="hint">Check that the watch shows the key <b class="mono">{found.fingerprint}</b>. If it does not, cancel.</p>
          <div class="actions">
            <button onClick={reset}>Cancel</button>
            <button class="primary" disabled={busy || !opts} onClick={approve}>Confirm with Face ID</button>
          </div>
        </>
      )}
      {err && <p class="error">{err}</p>}
    </>
  )
}
