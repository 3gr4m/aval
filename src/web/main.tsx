// SPDX-License-Identifier: AGPL-3.0-only
import { render } from "preact"
import { useCallback, useEffect, useMemo, useState } from "preact/hooks"
import { startAuthentication, startRegistration } from "@simplewebauthn/browser"
import { b64url } from "../core/b64"
import { buildGranted, grantedHash } from "../core/aval"
import type { DecisionView, Draft } from "../core/types"
import { Card, decidedViaText, DetailView, FailedActions, onlyQuestions, relTime, ResultNote, type FollowUpFn, type SignedFn } from "./cards"
import { api, ApiError, Offline } from "./api"
import { appPath, href } from "./base"
import { finishLogin, startLogin } from "./oidc"
import { flushOutbox, prepareBatch, queueDenials, queueFollowUp, signPrepared, type Prepared } from "./sign"
import { allDecisions, delOutbox, getDraft, idb, kv, outbox, putDraft, saveDecisions, type OutboxBatch } from "./store"
import { WatchSettings } from "./watch"
import "./styles.css"

interface Config {
  version: string
  rp_id: string
  origin: string
  oidc: { issuer: string; client_id: string; extra_scopes?: string[] }
  vapid_public_key: string | null
  /** Operator pages (AVAL_PAGES_DIR): absolute URL, or null when absent. */
  pages?: { terms: string | null; privacy: string | null }
}

const OPEN = ["pending", "delivered"]
const isOpen = (d: DecisionView) => OPEN.includes(d.state)
/** Native app (iOS shell) wrapping this PWA; it injects `window.avalNative`. */
interface AvalNative { platform: string; version: string; pushEnv: "sandbox" | "production" }
const native = (): AvalNative | undefined => (window as { avalNative?: AvalNative }).avalNative
const standalone = () =>
  !!native() || matchMedia("(display-mode: standalone)").matches || (navigator as { standalone?: boolean }).standalone === true

function go(path: string) {
  history.pushState(null, "", href(path))
  dispatchEvent(new PopStateEvent("popstate"))
}

function replace(path: string) {
  history.replaceState(null, "", href(path))
  dispatchEvent(new PopStateEvent("popstate"))
}

function usePath(): string {
  const [path, setPath] = useState(appPath(location.pathname))
  useEffect(() => {
    const on = () => setPath(appPath(location.pathname))
    addEventListener("popstate", on)
    return () => removeEventListener("popstate", on)
  }, [])
  return path
}

const DECISION_LABEL: Record<string, string> = { approved: "approved", edited: "approved with edits", answered: "answered", denied: "denied", expired: "expired", cancelled: "cancelled" }


/** Label for what was chosen: a question shows the answer, not "approve". */
function draftLabel(d: Draft | undefined, v: DecisionView): string | null {
  if (!d) return null
  if (d.verdict === "deny") return onlyQuestions(v) ? "decline" : "deny"
  if (onlyQuestions(v)) {
    const first = Object.values(d.answers ?? {})[0]?.[0]
    const txt = Array.isArray(first) ? first.join(", ") : first
    return txt ? `answer: ${txt}` : "answer"
  }
  return "approve"
}

type Options = { ticket: string; options: any }

/** WebAuthn error message: NotAllowedError also comes from a lost gesture or a provider refusing, not only from "cancel". */
function authnError(e: unknown): string {
  const err = e as Error
  return err.name === "NotAllowedError" ? `Cancelled or refused by the device (${err.message || err.name}).` : String(err.message ?? e)
}

/** Passkey sign-in options fetched BEFORE the tap: WebAuthn must be called directly from the gesture
 *  (in the iOS app/WKWebView, a fetch in between already invalidates the gesture). Renews before the ticket expires (5 min). */
function useLoginOptions(enabled = true): Options | null {
  const [o, setO] = useState<Options | null>(null)
  useEffect(() => {
    if (!enabled) return
    let alive = true
    const load = () => api<Options>("/api/login/options", { body: {}, auth: false }).then((x) => alive && setO(x)).catch(() => {})
    void load()
    const t = setInterval(load, 4 * 60_000)
    return () => { alive = false; clearInterval(t) }
  }, [enabled])
  return o
}

// ───────────────────────────── screens ─────────────────────────────

/** Links to the operator's Terms and Privacy Policy (only the ones the instance has). */
function PageLinks({ config }: { config: Config | null }) {
  const links = [config?.pages?.terms && { url: config.pages.terms, label: "Terms" }, config?.pages?.privacy && { url: config.pages.privacy, label: "Privacy Policy" }].filter(Boolean) as { url: string; label: string }[]
  return <>{links.flatMap((l, i) => [i > 0 ? " and " : null, <a key={l.label} href={l.url} target="_blank" rel="noopener">{l.label}</a>])}</>
}
const hasPages = (config: Config | null) => !!(config?.pages?.terms || config?.pages?.privacy)

function Enroll({ config, error }: { config: Config | null; error: string | null }) {
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(error)
  return (
    <main class="pad">
      <img class="logo-big" src={href("/logo.png")} alt="" />
      <h1>Aval</h1>
      <p>Decision center for your agents.</p>
      {!standalone() && <p class="hint">On iPhone: Share → <b>Add to Home Screen</b>, then open it from the icon. Notifications only work this way.</p>}
      {err && <p class="error">{err}</p>}
      <button class="primary" disabled={!config || busy} onClick={async () => {
        setBusy(true)
        setErr(null)
        try {
          const s = await api<{ ticket: string; nonce: string }>("/api/signin/start", { body: {}, auth: false })
          await startLogin(config!.oidc.issuer, config!.oidc.client_id, s, config!.oidc.extra_scopes ?? [])
        } catch (e) {
          setErr(e instanceof ApiError ? e.message : String((e as Error).message ?? e))
          setBusy(false)
        }
      }}>Sign in</button>
      <p class="small">Sign in with your account. Aval signs your approvals with a passkey on this device and its biometrics: the one you already have, or a new one the first time.</p>
      {hasPages(config) && <p class="small legal">By continuing you agree to the <PageLinks config={config} />.</p>}
    </main>
  )
}

const EMAIL_NOT_VERIFIED = "Your e-mail is not confirmed yet. Confirm it with the link or code the sign-in provider sent you, then sign in again."

/** Signs a device out by its token (best effort: an already forgotten token is fine). */
const forgetToken = (token: string) =>
  fetch(href("/api/device/forget"), { method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: "{}" }).then(() => {}, () => {})

/** Name of this device in Settings → Devices. */
const deviceName = () => (native() ? "iPhone (app)" : /iPhone/.test(navigator.userAgent) ? "iPhone" : /Mac/.test(navigator.userAgent) ? "Mac" : "device")

type EnrollOptions = Options & { existing: Options | null }

/**
 * The account's passkeys as this device's own: a passkey on a phone nearby (hybrid, the QR code)
 * would sign in, but every approval after it would need that phone again.
 */
function onThisDevice(o: Options): Options {
  const allow = (o.options.allowCredentials ?? []) as { id: string; type: string; transports?: string[] }[]
  const local = (t?: string[]) => (t?.some((x) => x !== "hybrid") ? t.filter((x) => x !== "hybrid") : t)
  return { ...o, options: { ...o.options, allowCredentials: allow.map((c) => ({ ...c, transports: local(c.transports) })) } }
}

function Callback({ config, onDone }: { config: Config; onDone: (msg: string) => void }) {
  const [step, setStep] = useState("Checking the sign-in…")
  const [error, setError] = useState<string | null>(null)
  const [idToken, setIdToken] = useState<{ idToken: string; ticket: string; accessToken?: string } | null>(null)
  const [enrollOpts, setEnrollOpts] = useState<EnrollOptions | null>(null)
  /** Set when the account's existing passkey was not used here: a new one is created instead. */
  const [skipped, setSkipped] = useState<string | null>(null)
  const [created, setCreated] = useState<{ device_token: string; credential_id: string } | null>(null)
  const proofOpts = useLoginOptions(!!created)
  useEffect(() => {
    finishLogin(config.oidc.client_id).then(setIdToken).catch((e) => setError(String(e.message ?? e)))
  }, [])
  useEffect(() => {
    if (!idToken) return
    setStep("Checking your account…")
    api<EnrollOptions>("/api/enroll/options", { body: { id_token: idToken.idToken, ticket: idToken.ticket, access_token: idToken.accessToken }, auth: false })
      .then((o) => { setEnrollOpts(o); setStep("") })
      .catch((e) => setError(e instanceof ApiError && e.code === "email_not_verified" ? EMAIL_NOT_VERIFIED : e instanceof ApiError ? e.message : String(e.message ?? e)))
  }, [idToken])
  const fail = (e: unknown) => {
    console.error("enrollment", e)
    setError(e instanceof ApiError ? e.message : authnError(e))
  }
  /** The account already has a signing passkey: one biometric check with it, and this device is in. */
  const useExisting = async () => {
    if (!enrollOpts?.existing) return
    const o = onThisDevice(enrollOpts.existing)
    try {
      const response = await startAuthentication({ optionsJSON: o.options })
      const r = await api<{ device_token: string; credential_id: string }>("/api/login/verify", { body: { ticket: o.ticket, response, device_name: deviceName() }, auth: false })
      await kv.set("device_token", r.device_token)
      await kv.set("credential_id", r.credential_id)
      onDone("Signed in.")
      replace("/")
    } catch (e) {
      console.error("existing passkey", e)
      // The server took the ticket (single use): only a new passkey is left for this sign-in.
      if (e instanceof ApiError) setEnrollOpts((x) => x && { ...x, existing: null })
      setSkipped(e instanceof ApiError ? e.message : (e as Error).name === "NotAllowedError" ? "No signing passkey of your account was used on this device." : authnError(e))
    }
  }
  const create = async () => {
    if (!enrollOpts) return
    try {
      setStep("Creating the signing passkey…")
      const response = await startRegistration({ optionsJSON: enrollOpts.options })
      const r = await api<{ device_token: string; credential_id: string }>("/api/enroll/verify", { body: { ticket: enrollOpts.ticket, response, device_name: deviceName() }, auth: false })
      setCreated(r)
      setStep("Passkey created. It still needs to be confirmed that it signs correctly.")
    } catch (e) {
      fail(e)
    }
  }
  const prove = async () => {
    if (!created || !proofOpts) return
    let stored = false
    try {
      const proof = await startAuthentication({ optionsJSON: { ...proofOpts.options, allowCredentials: [{ id: created.credential_id, type: "public-key", transports: ["internal"] }] } })
      try {
        const lv = await api<{ device_token: string }>("/api/login/verify", { body: { ticket: proofOpts.ticket, response: proof, device_name: "proof" }, auth: false })
        await forgetToken(lv.device_token)
      } catch (e) {
        throw new Error("This passkey does not sign correctly (the password manager used seems incompatible). Delete the Aval passkey you just created and enroll again, saving it to the system keychain. Detail: " + ((e as Error).message ?? e))
      }
      await kv.set("device_token", created.device_token)
      await kv.set("credential_id", created.credential_id)
      stored = true
      onDone("Device enrolled.")
      replace("/")
    } catch (e) {
      if (!stored) await forgetToken(created.device_token)
      fail(e)
    }
  }
  const reuse = !!enrollOpts?.existing && skipped === null && !created
  return (
    <main class="pad">
      <h1>Signing passkey</h1>
      {error ? <p class="error">{error}</p> : created ? (
        <>
          <p>Signing passkey created. Confirm that it signs correctly (one more Face ID).</p>
          <button class="primary" disabled={!proofOpts} onClick={prove}>Confirm signing passkey</button>
        </>
      ) : reuse ? (
        <>
          <p>You are signed in. Your account already has a signing passkey: confirm with it (Face ID) to use Aval on this device.</p>
          <button class="primary" onClick={useExisting}>Continue with your passkey</button>
          <p class="small">No passkey of yours on this device? <button class="link" onClick={() => setSkipped("")}>Create a new one</button></p>
        </>
      ) : enrollOpts ? (
        <>
          {skipped && <p class="hint">{skipped}</p>}
          <p>{skipped === null ? "You are signed in. Now create your signing passkey on this device (Face ID). Aval uses it only to sign your approvals." : "Create a new signing passkey on this device (Face ID). Aval uses it only to sign your approvals."}</p>
          <button class="primary" onClick={create}>Create signing passkey</button>
          {skipped && enrollOpts.existing && <p class="small"><button class="link" onClick={() => setSkipped(null)}>Try your existing passkey again</button></p>}
          {step && <p class="small">{step}</p>}
        </>
      ) : <p>{step}</p>}
      {error && <button onClick={() => { history.replaceState(null, "", href("/")); location.reload() }}>Back</button>}
    </main>
  )
}

function Inbox(props: { decisions: DecisionView[]; drafts: Record<string, Draft>; queued: Set<string>; select: boolean; onDraft: (id: string, d: Draft | null) => void; onSigned: SignedFn; onFollowUp: FollowUpFn }) {
  const { decisions, drafts, queued } = props
  const open = decisions.filter((d) => isOpen(d) && !queued.has(d.id))
  const groups = new Map<string, DecisionView[]>()
  for (const d of open.sort((a, b) => a.created_at.localeCompare(b.created_at))) {
    // Section heading from the signed origin only (`group` is not part of the request hash).
    const key = `${d.origin.client}${d.origin.agent_title ? ` › ${d.origin.agent_title}` : ""}`
    groups.set(key, [...(groups.get(key) ?? []), d])
  }
  const ready = open.filter((d) => drafts[d.id])
  // Approved requests whose execution failed in the last day: shown above the inbox, so a failure
  // reported while the person was away is seen on the next open. Dismissed ones leave it (History keeps them).
  const since = Date.now() - 86_400_000
  const failed = decisions.filter((d) => d.result?.status === "failed" && !d.failure_dismissed_at && Date.parse(d.result.at) >= since).sort((a, b) => b.result!.at.localeCompare(a.result!.at))
  return (
    <main>
      {failed.length > 0 && (
        <section>
          <h2 class="group">Failed to run <span class="small">({failed.length})</span></h2>
          {failed.map((d) => (
            <div key={d.id} class="card failed">
              <a class="plain" href={href(`/d/${d.id}`)} onClick={(e) => { e.preventDefault(); go(`/d/${d.id}`) }}>
                <div class="row"><span class="id">{d.id}</span><span class="grow" /><span class="small">{d.origin.client}</span></div>
                <div class="binding">{d.binding_message}</div>
                <ResultNote r={d.result!} compact />
              </a>
              <FailedActions d={d} onFollowUp={props.onFollowUp} />
            </div>
          ))}
        </section>
      )}
      {open.length === 0 && <p class="pad empty">Nothing waiting for you.</p>}
      {[...groups].map(([title, list]) => (
        <section key={title}>
          <h2 class="group">{title} <span class="small">({list.length})</span></h2>
          {list.map((d) => (
            <Card key={d.id} d={d} draft={drafts[d.id]} select={props.select} onOpen={() => go(`/d/${d.id}`)} onDraft={(x) => props.onDraft(d.id, x)} onSigned={props.onSigned} />
          ))}
        </section>
      ))}
      {ready.length > 0 && (
        <div class="bar">
          <button class="primary wide" onClick={() => go("/review")}>Review and sign ({ready.length})</button>
        </div>
      )}
    </main>
  )
}

function DetailPage(props: { d: DecisionView; initial?: Draft; select: boolean; onDraft: (d: Draft | null) => void; onSigned: SignedFn; onFollowUp: FollowUpFn }) {
  const [events, setEvents] = useState<{ at: string; kind: string }[] | null>(null)
  useEffect(() => {
    if (!isOpen(props.d)) api<{ events: { at: string; kind: string }[] }>(`/api/decisions/${props.d.id}`).then((r) => setEvents(r.events)).catch(() => setEvents(null))
  }, [props.d.id, props.d.state, props.d.rev])
  return <DetailView {...props} events={events} decisionLabel={DECISION_LABEL} />
}

function Review({ decisions, drafts, onSigned }: { decisions: DecisionView[]; drafts: Record<string, Draft>; onSigned: (msg: string) => void }) {
  const entries = decisions.filter((d) => isOpen(d) && drafts[d.id]).map((view) => ({ view, draft: drafts[view.id]! }))
  const [hashes, setHashes] = useState<Record<string, string>>({})
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // Only approvals are signed; denials go without Face ID. Preparation happens before the tap (WebAuthn directly from the gesture).
  const approvals = entries.filter((e) => e.draft.verdict !== "deny")
  const denials = entries.filter((e) => e.draft.verdict === "deny")
  const [prepared, setPrepared] = useState<Prepared | null>(null)
  useEffect(() => {
    setPrepared(null)
    if (approvals.length) prepareBatch(approvals).then(setPrepared).catch((e) => setError(String(e.message)))
  }, [entries.length])
  useEffect(() => {
    Promise.all(entries.map(async (e) => [e.view.id, (await grantedHash(await buildGranted(e.view, e.draft))).slice(7, 15)] as const))
      .then((l) => setHashes(Object.fromEntries(l)))
      .catch((e) => setError(String(e.message)))
  }, [entries.length])
  if (!entries.length) return <main class="pad"><p>Nothing to sign.</p><button onClick={() => go("/")}>Back</button></main>
  return (
    <main class="pad">
      <button class="link" onClick={() => history.back()}>‹ voltar</button>
      <h1>Sign {entries.length} {entries.length === 1 ? "decision" : "decisions"}</h1>
      <ul class="review">
        {entries.map(({ view, draft }) => (
          <li key={view.id}>
            <span class={`chip ${draft.verdict === "deny" ? "deny" : "ok"}`}>{draftLabel(draft, view)}</span>
            <span class="id">{view.id}</span> {view.binding_message}
            <span class="small mono"> {hashes[view.id] ?? "…"}</span>
          </li>
        ))}
      </ul>
      <p class="small">{approvals.length ? "One Face ID signs the batch's approvals; denials go without a signature." : "Denials go without Face ID."} Offline, it is kept and sent when the connection returns.</p>
      {error && <p class="error">{error}</p>}
      <button class="primary wide" disabled={busy || (approvals.length > 0 && !prepared)} onClick={async () => {
        setBusy(true)
        setError(null)
        try {
          if (approvals.length) await signPrepared(prepared!) // first call: Face ID
          await queueDenials(denials.map((e) => ({ view: e.view, comment: e.draft.comment })))
          const r = await flushOutbox()
          onSigned(r.sent ? (r.late.length ? `Sent. Arrived late: ${r.late.join(", ")}` : "Signed and sent.") : r.errors.length ? `Error sending: ${r.errors[0]}` : "Signed. Will be sent when online.")
          go("/")
        } catch (e) {
          setError((e as Error).name === "NotAllowedError" ? "Face ID cancelled." : String((e as Error).message ?? e))
        } finally {
          setBusy(false)
        }
      }}>{approvals.length ? "Sign with Face ID" : "Send"}</button>
    </main>
  )
}

function History({ decisions }: { decisions: DecisionView[] }) {
  const done = decisions.filter((d) => !isOpen(d)).sort((a, b) => (b.decided_at ?? b.expires_at).localeCompare(a.decided_at ?? a.expires_at)).slice(0, 100)
  return (
    <main>
      {done.length === 0 && <p class="pad empty">No history yet.</p>}
      {done.map((d) => (
        <a key={d.id} class={`card done${d.result?.status === "failed" ? " failed" : ""}`} href={href(`/d/${d.id}`)} onClick={(e) => { e.preventDefault(); go(`/d/${d.id}`) }}>
          <div class="row"><span class="id">{d.id}</span><span class={`chip st-${d.state}`}>{DECISION_LABEL[d.state] ?? d.state}</span>{d.result?.status === "ok" && <span class="chip ok">executed</span>}<span class="grow" /><span class="small">{relTime(d.decided_at ?? d.expires_at)}</span></div>
          <div class="binding">{d.binding_message}</div>
          {(d.decided_via === "watch" || d.decided_via === "standing") && <div class="small">{decidedViaText(d.decided_via)}</div>}
          {d.result?.status === "failed" && <ResultNote r={d.result} compact />}
        </a>
      ))}
    </main>
  )
}

function urlB64ToBytes(s: string): Uint8Array {
  const pad = "=".repeat((4 - (s.length % 4)) % 4)
  const raw = atob((s + pad).replace(/-/g, "+").replace(/_/g, "/"))
  return Uint8Array.from(raw, (c) => c.charCodeAt(0))
}

function Settings({ config, onMsg }: { config: Config | null; onMsg: (m: string) => void }) {
  const [perm, setPerm] = useState(typeof Notification !== "undefined" ? Notification.permission : "unsupported")
  // Bumped when revoking a device also revokes agent keys, so the key list reloads.
  const [keysVersion, setKeysVersion] = useState(0)
  const enablePush = async () => {
    try {
      if (!config?.vapid_public_key) throw new Error("server has no push key")
      const p = await Notification.requestPermission()
      setPerm(p)
      if (p !== "granted") throw new Error("permission denied")
      const reg = await navigator.serviceWorker.ready
      const sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: urlB64ToBytes(config.vapid_public_key) as BufferSource })
      await api("/api/push/subscribe", { body: sub.toJSON() })
      onMsg("Notifications enabled.")
    } catch (e) {
      onMsg(`Notifications: ${(e as Error).message}`)
    }
  }
  return (
    <main class="pad">
      <h1>Settings</h1>
      <h2>Notifications</h2>
      {native() ? <p class="small">App notifications: allow them in iPhone Settings → Notifications → Aval.</p> : <>
      {!standalone() && <p class="hint">On iPhone, notifications only work with Aval installed (Add to Home Screen).</p>}
      <p class="small">Permission: {perm}</p>
      <div class="actions">
        <button onClick={enablePush}>Enable notifications</button>
      </div></>}
      <div class="actions">
        <button onClick={async () => { try { const r = await api<{ sent: number }>("/api/push/test", { body: {} }); onMsg(`Test sent (${r.sent}).`) } catch (e) { onMsg(String((e as Error).message)) } }}>Test notifications</button>
      </div>
      <Devices onMsg={onMsg} onKeysRevoked={() => setKeysVersion((v) => v + 1)} />
      <Standing onMsg={onMsg} />
      <AgentKeys onMsg={onMsg} version={keysVersion} />
      <DeleteAccount onMsg={onMsg} />
      {hasPages(config) && <p class="small legal"><PageLinks config={config} /></p>}
      <p class="small">Aval {config?.version ?? ""}</p>
    </main>
  )
}

// The native app delivers the APNs token on every page load; register it once a device is enrolled
// (and again right after enrollment/sign-in, which does not reload the page).
let nativePush: { token: string; env: string } | null = null
async function registerNativePush(): Promise<void> {
  if (!nativePush || !(await kv.get<string>("device_token"))) return
  if ((await kv.get<string>("apns_token")) === nativePush.token) return
  await api("/api/push/apns", { body: nativePush })
  await kv.set("apns_token", nativePush.token)
}
addEventListener("aval-native-push", (e) => {
  const d = (e as CustomEvent<{ token: string; env: string }>).detail
  if (!d?.token) return
  nativePush = { token: d.token, env: d.env }
  void registerNativePush().catch(() => {})
})

interface DeviceRow { id: string; name: string | null; kind: string; current: boolean; created_at: string; last_seen_at: string | null; push: "apns" | "web" | null; fingerprint?: string }

async function forgetThisDevice(): Promise<void> {
  await api("/api/device/forget", { body: {} }).catch(() => {})
  for (const s of ["kv", "inbox", "drafts", "outbox"] as const) await idb.clear(s)
  location.assign(href("/"))
}

interface StandingRow { id: string; client: string; title: string; tool: string; uses_total: number | null; uses_left: number | null; uses_count: number; expires_at: string | null; created_at: string; active: boolean }

/** Settings → Standing approvals: identical requests from an agent approved without asking; revocable at any time. */
function Standing({ onMsg }: { onMsg: (m: string) => void }) {
  const [list, setList] = useState<StandingRow[] | null>(null)
  const load = () => api<{ standing: StandingRow[] }>("/api/standing").then((r) => setList(r.standing.filter((s) => s.active))).catch(() => setList(null))
  useEffect(() => void load(), [])
  const revoke = async (s: StandingRow) => {
    if (!confirm(`Revoke the standing approval "${s.title}"? Identical future requests will ask for your decision again.`)) return
    try {
      await api(`/api/standing/${s.id}/revoke`, { body: {} })
      onMsg("Standing approval revoked.")
    } catch (e) {
      onMsg(String((e as Error).message ?? e))
    }
    await load()
  }
  return (
    <>
      <h2>Standing approvals</h2>
      {list === null && <p class="small">Offline: the list appears when you are connected.</p>}
      {list?.length === 0 && <p class="small">No active standing approvals.</p>}
      {list?.map((s) => (
        <div key={s.id} class="row device">
          <span class="grow">
            <b>{s.title}</b>
            <br />
            <span class="small">
              {s.client} · {s.tool} · {s.uses_total !== null ? `used ${s.uses_count} of ${s.uses_total}` : `used ${s.uses_count} ${s.uses_count === 1 ? "time" : "times"}`}
              {s.expires_at ? ` · valid until ${new Date(s.expires_at).toLocaleString(undefined)}` : ""}
            </span>
          </span>
          <button class="deny" onClick={() => void revoke(s)}>Revoke</button>
        </div>
      ))}
    </>
  )
}

interface AgentKeyRow { id: string; name: string; created_at: string; last_used_at: string | null; created_by: { device_id: string; name: string | null; revoked: boolean } | null }
interface AgentKeyList { keys: AgentKeyRow[]; agent_base_url: string | null; mcp_url: string | null }
interface NewAgentKey { id: string; name: string; secret: string; agent_base_url: string | null; mcp_url: string | null }

/** Settings → Agent keys: credentials for your agents (requests opened with them come to you). The secret is shown once. */
function AgentKeys({ onMsg, version }: { onMsg: (m: string) => void; version: number }) {
  const [list, setList] = useState<AgentKeyList | null>(null)
  const [name, setName] = useState("")
  const [created, setCreated] = useState<NewAgentKey | null>(null)
  const [busy, setBusy] = useState(false)
  const load = () => api<AgentKeyList>("/api/agent-keys").then(setList).catch(() => setList(null))
  useEffect(() => void load(), [version])
  const create = async () => {
    setBusy(true)
    try {
      setCreated(await api<NewAgentKey>("/api/agent-keys", { body: { name: name.trim().toLowerCase() } }))
      setName("")
      await load()
    } catch (e) {
      onMsg(String((e as Error).message ?? e))
    } finally {
      setBusy(false)
    }
  }
  const revoke = async (k: AgentKeyRow) => {
    if (!confirm(`Revoke the key "${k.name}"? Agents using it stop at once.`)) return
    try {
      await api(`/api/agent-keys/${k.id}/revoke`, { body: {} })
      onMsg("Agent key revoked.")
    } catch (e) {
      onMsg(String((e as Error).message ?? e))
    }
    await load()
  }
  const mcpSnippet = (k: NewAgentKey) =>
    JSON.stringify({ mcpServers: { aval: { type: "http", url: k.mcp_url, headers: { Authorization: `Bearer ${k.secret}` } } } }, null, 2)
  return (
    <>
      <h2>Agent keys</h2>
      <p class="small">Give a key to an agent (MCP or the HTTP API): the requests it opens come to you.</p>
      {list === null && <p class="small">Offline: the list appears when you are connected.</p>}
      {list?.keys.map((k) => (
        <div key={k.id} class="row device">
          <span class="grow">
            <b>{k.name}</b>
            <br />
            <span class="small">since {new Date(k.created_at).toLocaleDateString(undefined)}{k.last_used_at ? ` · used ${relTime(k.last_used_at)}` : " · never used"}</span>
            {k.created_by ? <><br /><span class="small">created on {k.created_by.name ?? "a device"}{k.created_by.revoked ? " (revoked)" : ""}</span></> : null}
          </span>
          <button class="deny" onClick={() => void revoke(k)}>Revoke</button>
        </div>
      ))}
      {created && (
        <div class="key-once">
          <p><b>{created.name}</b>: copy the key now, it is not shown again.</p>
          <textarea readOnly rows={2} value={created.secret} onFocus={(e) => (e.currentTarget as HTMLTextAreaElement).select()} />
          {created.agent_base_url && <p class="small">API: <span class="mono">{created.agent_base_url}/v2/requests</span> with <span class="mono">Authorization: Bearer &lt;key&gt;</span></p>}
          {created.mcp_url && <>
            <p class="small">MCP configuration:</p>
            <textarea readOnly rows={9} value={mcpSnippet(created)} onFocus={(e) => (e.currentTarget as HTMLTextAreaElement).select()} />
          </>}
          <div class="actions"><button onClick={() => setCreated(null)}>Done</button></div>
        </div>
      )}
      <div class="actions">
        <input class="other" placeholder="Key name (e.g. laptop)" maxLength={40} value={name} onInput={(e) => setName((e.currentTarget as HTMLInputElement).value)} />
        <button disabled={busy || !name.trim()} onClick={() => void create()}>Create key</button>
      </div>
    </>
  )
}

/** Settings → Delete account: everything of yours on this Aval (devices, passkeys, keys, requests). One passkey check confirms. */
function DeleteAccount({ onMsg }: { onMsg: (m: string) => void }) {
  // Options are fetched before the confirming tap: WebAuthn must be called right from the gesture.
  const [opts, setOpts] = useState<Options | null>(null)
  const prepare = async () => {
    if (!confirm("Delete your account on this Aval? Your devices, signing passkeys, agent keys and requests are deleted. This cannot be undone.")) return
    try {
      setOpts(await api<Options>("/api/me/delete/options", { body: {} }))
    } catch (e) {
      onMsg(String((e as Error).message ?? e))
    }
  }
  const confirmDelete = async () => {
    try {
      const webauthn = await startAuthentication({ optionsJSON: opts!.options })
      await api("/api/me/delete", { body: { ticket: opts!.ticket, webauthn } })
      for (const s of ["kv", "inbox", "drafts", "outbox"] as const) await idb.clear(s)
      location.assign(href("/"))
    } catch (e) {
      setOpts(null)
      onMsg(e instanceof ApiError ? e.message : authnError(e))
    }
  }
  return (
    <>
      <h2>Account</h2>
      <div class="actions"><button onClick={() => { if (confirm("Forget this device? You will need to sign in again.")) void forgetThisDevice() }}>Sign out</button></div>
      <p class="small">Signs this device out: it stops receiving notifications and forgets what it stored. Your signing passkey and your requests stay.</p>
      {opts ? (
        <div class="actions">
          <button class="deny" onClick={() => void confirmDelete()}>Confirm with your passkey</button>
          <button onClick={() => setOpts(null)}>Cancel</button>
        </div>
      ) : (
        <div class="actions"><button class="deny" onClick={() => void prepare()}>Delete account</button></div>
      )}
      <p class="small">Deletes your data on this Aval. Your sign-in account itself is managed by your identity provider.</p>
    </>
  )
}

/** Settings → Devices: every device that decides for you (passkey and watch); any of them can be revoked. */
function Devices({ onMsg, onKeysRevoked }: { onMsg: (m: string) => void; onKeysRevoked: () => void }) {
  const [list, setList] = useState<DeviceRow[] | null>(null)
  const load = () => api<{ devices: DeviceRow[] }>("/api/devices").then((r) => setList(r.devices)).catch(() => setList(null))
  useEffect(() => void load(), [])
  const revoke = async (d: DeviceRow) => {
    const label = d.name ?? (d.kind === "watch" ? "the watch" : "the device")
    if (d.current) {
      if (confirm("Forget this device? You will need to sign in again.")) await forgetThisDevice()
      return
    }
    if (!confirm(`Revoke ${label}? It will no longer see or decide requests and will stop receiving notifications.`)) return
    // A lost or stolen device: whoever holds it may still have the passkey (it signs in again) and the
    // agent keys made on it. A synced passkey is the same on every device that has it, this one included.
    const lost =
      d.kind !== "watch" &&
      confirm(
        `Was ${label} lost or stolen? OK also revokes its passkey and the agent keys created on it. ` +
          "If the passkey is synced (iCloud Keychain, Google Password Manager), every device with it is signed out, this one too: you enroll again with your account.",
      )
    try {
      const r = await api<{ passkey_revoked?: boolean; agent_keys_revoked?: number }>(`/api/devices/${d.id}/revoke`, { body: lost ? { revoke_passkey: true, revoke_agent_keys: true } : {} })
      onMsg(lost ? `Device revoked, with its passkey${r.agent_keys_revoked ? ` and ${r.agent_keys_revoked} agent key(s)` : ""}.` : "Device revoked.")
      if (r.agent_keys_revoked) onKeysRevoked()
    } catch (e) {
      onMsg(String((e as Error).message ?? e))
    }
    await load()
  }
  return (
    <>
      <h2>Devices</h2>
      {list === null && <p class="small">Offline: the list appears when you are connected.</p>}
      {list?.map((d) => (
        <div key={d.id} class="row device">
          <span class="grow">
            <b>{d.name ?? (d.kind === "watch" ? "Watch" : "Device")}</b>{d.current ? <span class="chip ok"> this device</span> : null}
            {d.fingerprint ? <span class="small mono"> {d.fingerprint}</span> : null}
            <br />
            <span class="small">
              {d.kind === "watch" ? "watch" : "passkey"} · {d.push === "apns" ? "app notifications" : d.push === "web" ? "web notifications" : "no notifications"} · since {new Date(d.created_at).toLocaleDateString(undefined)}
              {d.last_seen_at ? ` · seen ${relTime(d.last_seen_at)}` : ""}
            </span>
          </span>
          <button class="deny" onClick={() => void revoke(d)}>{d.current ? "Forget" : "Revoke"}</button>
        </div>
      ))}
      <WatchSettings onMsg={onMsg} onEnrolled={() => void load()} />
    </>
  )
}

// ───────────────────────────── app ─────────────────────────────

function App() {
  const path = usePath()
  const [config, setConfig] = useState<Config | null>(null)
  const [token, setToken] = useState<string | null | undefined>(undefined)
  const [decisions, setDecisions] = useState<DecisionView[]>([])
  const [drafts, setDrafts] = useState<Record<string, Draft>>({})
  const [queue, setQueue] = useState<OutboxBatch[]>([])
  const [online, setOnline] = useState(navigator.onLine)
  const [msg, setMsg] = useState<string | null>(null)
  const [syncing, setSyncing] = useState(false)
  const [lastSync, setLastSync] = useState<string | null>(null)
  const [select, setSelect] = useState(false)

  useEffect(() => {
    if (token) void registerNativePush().catch(() => {})
  }, [token])
  const reload = useCallback(async () => {
    const list = await allDecisions()
    setDecisions(list)
    const ds: Record<string, Draft> = {}
    for (const d of list) {
      const x = await getDraft(d.id)
      if (x) ds[d.id] = x
    }
    setDrafts(ds)
    setQueue(await outbox())
    setLastSync((await kv.get<string>("last_sync")) ?? null)
    const n = list.filter(isOpen).length
    ;(navigator as { setAppBadge?: (n: number) => Promise<void> }).setAppBadge?.(n).catch(() => {})
  }, [])

  const sync = useCallback(async () => {
    if (!(await kv.get("device_token"))) return
    setSyncing(true)
    try {
      const f = await flushOutbox()
      if (f.late.length) setMsg(`Arrived late: ${f.late.join(", ")}`)
      if (f.errors.length) setMsg(`Error sending batch: ${f.errors[0]}`)
      const since = (await kv.get<number>("cursor")) ?? 0
      const r = await api<{ decisions: DecisionView[]; cursor: number; credentials: { id: string; transports: string[] }[] }>(`/api/inbox?since=${since}`)
      await saveDecisions(r.decisions)
      await kv.set("cursor", r.cursor)
      await kv.set("credentials", r.credentials)
      await kv.set("last_sync", new Date().toISOString())
      setOnline(true)
    } catch (e) {
      if (e instanceof Offline) setOnline(false)
      else if (e instanceof ApiError && e.status === 401) {
        // Device revoked: clean reset (local enrollment, batches, drafts and inbox) and back to enrollment.
        for (const k of ["device_token", "credential_id", "credentials", "cursor", "followups"]) await kv.del(k)
        for (const st of ["outbox", "drafts", "inbox"] as const) await idb.clear(st)
        setMsg("This device was disconnected. Enroll again.")
        setToken(null)
      } else setMsg(String((e as Error).message))
    } finally {
      setSyncing(false)
      await reload()
    }
  }, [reload])

  useEffect(() => {
    ;(async () => {
      const cached = await kv.get<Config>("config")
      if (cached?.oidc) setConfig(cached)
      setToken((await kv.get<string>("device_token")) ?? null)
      await reload()
      api<Config>("/api/config", { auth: false, timeoutMs: 5000 }).then(async (c) => { setConfig(c); await kv.set("config", c) }).catch(() => {})
      void sync()
    })()
    const onUp = () => { setOnline(true); void sync() }
    const onDown = () => setOnline(false)
    const onVis = () => document.visibilityState === "visible" && void sync()
    addEventListener("online", onUp)
    addEventListener("offline", onDown)
    document.addEventListener("visibilitychange", onVis)
    const t = setInterval(() => document.visibilityState === "visible" && void sync(), 30_000)
    return () => { removeEventListener("online", onUp); removeEventListener("offline", onDown); document.removeEventListener("visibilitychange", onVis); clearInterval(t) }
  }, [])

  useEffect(() => {
    if (!msg) return
    const t = setTimeout(() => setMsg(null), 6000)
    return () => clearTimeout(t)
  }, [msg])

  const queued = useMemo(() => new Set(queue.flatMap((b) => b.items.map((i) => i.id))), [queue])
  const onSigned: SignedFn = (m) => {
    setMsg(m)
    void sync()
  }
  const onFollowUp: FollowUpFn = (d, action) => {
    void queueFollowUp(d, action).then(async () => {
      await reload()
      setMsg(action === "retry" ? "Retry requested. The agent is told; it decides whether to run it again." : "Dismissed. It stays in History.")
      await sync()
    }).catch((e) => setMsg(String((e as Error).message ?? e)))
  }
  const setDraft = async (id: string, d: Draft | null) => {
    if (d) await putDraft(id, d)
    else await idb.del("drafts", id)
    await reload()
  }
  const openCount = decisions.filter((d) => isOpen(d) && !queued.has(d.id)).length

  if (path === "/signin" && config) return <Callback config={config} onDone={(m) => { setMsg(m); void kv.get<string>("device_token").then((t) => setToken(t ?? null)).then(sync) }} />
  if (token === undefined) return <main class="pad"><p>…</p></main>
  if (!token) return <Enroll config={config} error={null} />

  const detailId = /^\/d\/(D-\d+)$/.exec(path)?.[1]
  const detail = detailId ? decisions.find((d) => d.id === detailId) : undefined
  return (
    <>
      <header>
        <a class="brand" href={href("/")} onClick={(e) => { e.preventDefault(); go("/") }}><img class="logo" src={href("/logo.png")} alt="" />Aval {openCount > 0 && <span class="badge">{openCount}</span>}</a>
        <span class="grow" />
        {select && path === "/" && <button class="link on" onClick={() => setSelect(false)}>Done</button>}
        <details class="menu" key={path}>
          <summary aria-label="menu">⋯</summary>
          <div class="menu-list" onClick={(e) => { (e.currentTarget.parentElement as HTMLDetailsElement).open = false }}>
            {path === "/" && !select && <button onClick={() => setSelect(true)}>Select multiple</button>}
            <a href={href("/history")} onClick={(e) => { e.preventDefault(); go("/history") }}>History</a>
            <a href={href("/settings")} onClick={(e) => { e.preventDefault(); go("/settings") }}>Settings</a>
            <button disabled={syncing} onClick={() => void sync()}>{syncing ? "Syncing…" : "Sync now"}</button>
          </div>
        </details>
      </header>
      {queue.length > 0 && (
        <div class={`banner ${queue.some((b) => b.status === "error") ? "err" : ""}`}>
          {queue.length} signed {queue.length === 1 ? "batch" : "batches"} waiting to be sent
          {queue.find((b) => b.error) ? ` — ${queue.find((b) => b.error)!.error}` : ""}
          <button class="link" onClick={() => void sync()}>try now</button>
          {queue.some((b) => b.status === "error") && (
            <button class="link" onClick={async () => {
              if (!confirm("Discard the rejected batch? The requests return to the inbox and you approve them again.")) return
              for (const b of queue.filter((x) => x.status === "error")) await delOutbox(b.id)
              setMsg("Batch discarded. Approve again.")
              await reload()
            }}>discard</button>
          )}
        </div>
      )}
      {!online && <div class="banner">Offline. You can decide and sign; it is sent when you are back online.{lastSync ? ` Last sync ${relTime(lastSync)}.` : ""}</div>}
      {path === "/" && <Inbox decisions={decisions} drafts={drafts} queued={queued} select={select} onDraft={setDraft} onSigned={onSigned} onFollowUp={onFollowUp} />}
      {detailId && (detail ? <DetailPage key={detail.id} d={detail} initial={drafts[detail.id]} select={select} onDraft={(x) => { void setDraft(detail.id, x).then(() => history.back()) }} onSigned={(m) => { onSigned(m); history.back() }} onFollowUp={onFollowUp} /> : <main class="pad"><p>{detailId} is not on this device yet. Syncing…</p></main>)}
      {path === "/review" && <Review decisions={decisions} drafts={drafts} onSigned={(m) => { setMsg(m); void reload() }} />}
      {path === "/history" && <History decisions={decisions} />}
      {path === "/settings" && <Settings config={config} onMsg={setMsg} />}
      {msg && <div class="toast" onClick={() => setMsg(null)}>{msg}</div>}
    </>
  )
}

if ("serviceWorker" in navigator) navigator.serviceWorker.register(href("/sw.js")).catch(() => {})
render(<App />, document.getElementById("app")!)

export { b64url }
