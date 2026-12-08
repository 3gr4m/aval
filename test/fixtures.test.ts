// SPDX-License-Identifier: AGPL-3.0-only
// Cross-language test vectors for native clients: the TS core computes canonical JSON,
// hashes, granted objects and batch challenges; the native tests must reproduce them byte for byte.
// The suite only runs where the native client sources are present (the private repository);
// it fails when the committed fixtures are stale. Regenerate with:
//   AVAL_WRITE_FIXTURES=1 npx vitest run test/fixtures.test.ts
import { createPrivateKey, sign, verify, createPublicKey } from "node:crypto"
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { dirname } from "node:path"
import { describe, expect, it } from "vitest"
import { b64url, fromB64url } from "../src/core/b64.js"
import { sha256, digest } from "../src/core/hash.js"
import { canonicalize } from "../src/core/jcs.js"
import { batchChallenge, batchChallengeB64, buildGranted, grantedHash, keyFingerprint, requestHash, WATCH_POLL_PREFIX, watchEnrollChallengeB64 } from "../src/core/aval.js"
import type { BatchItem, DecisionView, Draft } from "../src/core/types.js"
import { chatBubbles } from "../src/core/display.js"
import { parseV2Request } from "../src/server/v2.js"

const NATIVE_DIR = "apple/AvalKit"
const FILE = `${NATIVE_DIR}/Tests/AvalKitTests/Fixtures/core.json`

// Raw JSON texts: native clients parse the same text (number literals, escapes, duplicate keys).
const JCS_CASES = [
  String.raw`{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/","literals":[null,true,false]}`,
  String.raw`[0,-0,1,-1,0.1,0.2,0.30000000000000004,1e21,1e20,123456789012345680000,1e-6,1e-7,1.5e-7,5e-324,1.7976931348623157e308,9007199254740993,4.35,129.9,129.90,100,1E2,2.5e+25,-1.25e-10,0.000001234,1234567.125,999999999999999999999,0.1e1,-0.0]`,
  String.raw`{"b":1,"a":2,"B":3,"\u00e9":4,"e\u0301":5,"\ud83d\ude00":6,"\uffff":7,"\u00ff":8,"":9,"aa":10,"a\u0000":11,"\ud83d\ude01":12,"Z":13}`,
  String.raw`["\u0000\u0001\u001f","\b\f\n\r\t","\"\\\/","\u007f\u0080\u2028\u2029","emoji \ud83d\ude00 \ud83d\udc4d\ud83c\udffd \ud83d\udc68\u200d\ud83d\udc69\u200d\ud83d\udc67","caf\u00e9 \u00e7 \u00f1 \u65e5\u672c\u8a9e \u03a9mega","\u00e9 vs e\u0301","tab\there","\u00a0nbsp\ufeff"]`,
  String.raw`{"z":{"y":[{"b":[],"a":{}}],"x":null},"a":[true,false,null,"s",1.0,[[[]]]],"m":{"amount":"129.90","value":129.9,"cents":12990,"rate":0.075}}`,
  String.raw`{"a":1,"a":2,"b":{"c":1,"c":[3]}}`,
  String.raw`  { "spaced" : [ 1 , 2 ] , "nl" :
  "x" }  `,
  // the same characters as literal UTF-8 (not escaped) in the JSON text
  "{\"k\u00e9y\":\"\u00e9\ud83d\ude00\u2028 literal\",\"\u00e9\":1,\"e\u0301\":2}",
]

const ORIGIN = { client: "agent-a", daemon: "host-1", agent_id: "ag-7", agent_title: "Agent 🤖" }

/**
 * A request as stored by the removed v1 API (typed details, envelope, Bash actions): history rows
 * still carry these. The details are literal (as the v1 intake produced them), so the hashes below
 * are the ones those rows have in the database.
 */
function legacyView(id: string, body: { binding_message: string; context_md?: string; authorization_details: unknown[]; group?: { id: string; title: string }; refs?: unknown[] }): Promise<DecisionView> {
  const v = {
    id,
    rev: 1,
    nonce: `nonce-${id}`,
    origin: { ...ORIGIN },
    binding_message: body.binding_message,
    context_md: body.context_md ?? "",
    authorization_details: body.authorization_details,
    group: body.group ?? null,
    ...(body.refs ? { refs: body.refs } : {}),
    request_hash: "",
    state: "delivered" as const,
    created_at: "2026-12-02T12:00:00.000Z",
    expires_at: "2026-12-03T12:00:00.000Z",
  } as unknown as DecisionView
  return requestHash(v).then((h) => ({ ...v, request_hash: h }))
}

/** An API v2 request as the clients receive it. */
async function v2view(id: string, body: Record<string, unknown>): Promise<DecisionView> {
  const p = await parseV2Request(body, "agent-a")
  const v = {
    id,
    rev: 1,
    nonce: `nonce-${id}`,
    origin: { ...ORIGIN, ...p.origin },
    binding_message: p.title,
    context_md: p.context,
    authorization_details: p.details,
    group: p.group,
    kind: p.kind,
    request_hash: "",
    state: "delivered" as const,
    created_at: "2026-12-07T12:00:00.000Z",
    expires_at: "2026-12-08T12:00:00.000Z",
  }
  v.request_hash = await requestHash(v)
  return v
}

async function buildFixtures() {
  const jcs = await Promise.all(
    JCS_CASES.map(async (json) => {
      const canonical = canonicalize(JSON.parse(json))
      return { json, canonical, digest: await digest(JSON.parse(json)) }
    }),
  )

  const views: { view: DecisionView; drafts: Draft[] }[] = [
    {
      view: await legacyView("D-9", {
        binding_message: "Message to Ana 💬",
        context_md: "**Context**: reply to yesterday's \"request\".\nLine 2 — açaí",
        authorization_details: [{"type": "aval_message", "actions": ["execute"], "locations": ["agent://unknown"], "channel": "chat", "to": {"id": "+1 555 0199", "name": "Ana Çelik"}, "text": "Hi! It's done ✅\nCheers", "editable": ["text"], "action_hash": "sha256:UoenzT-OjSFEE_2EVB03HYVTCMJFrzrjURmUd0HVDuw", "exec": {"executor": "aval_message:chat", "template": "send-tool --to {to.id} --text {text}", "command": "send-tool --to '+1 555 0199' --text 'Hi! It'\\''s done ✅\nCheers'"}}],
        refs: [{ system: "tasks", id: "T-1", url: "https://tasks.example/T-1", label: "Task 1" }],
      }),
      drafts: [{ verdict: "approve" }, { verdict: "deny", comment: "  not now \u00a0" }, { verdict: "approve", comment: "\ufeff ok \u0085" }],
    },
    {
      view: await legacyView("D-10", { binding_message: "E-mail with attachment", authorization_details: [{"type": "aval_message", "actions": ["execute"], "locations": ["agent://unknown"], "channel": "email", "to": {"id": "a@example.com, b@example.com", "name": "Team"}, "text": "Here is the report.\n\nBest,", "subject": "Report — December", "cc": "c@example.com", "bcc": "d@example.com", "draft_ref": "draft-1", "thread_ref": "thread-2", "attachments": [{"name": "résumé.pdf", "size": 1234567, "sha256": "abababababababababababababababababababababababababababababababab", "mime": "application/pdf"}, {"name": "data.csv", "size": 0, "sha256": "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f"}], "editable": ["text", "subject"], "action_hash": "sha256:_2QxjwOeuL4YEZTqYglc5EPto-oqgW_jf0VT2Vy84K8", "exec": {"executor": "aval_message:email", "http": {"url": "https://gateway.example/email"}}}], group: { id: "Mail", title: "Mail" } }),
      drafts: [{ verdict: "approve" }, { verdict: "deny" }],
    },
    {
      view: await legacyView("D-100", { binding_message: "Delete resources", authorization_details: [{"type": "aval_delete", "actions": ["execute"], "locations": ["agent://unknown"], "resource": "volume", "target": "data_old", "targets": ["data_old", "data_tmp"], "cwd": "/srv", "action_hash": "sha256:CU12IJQr5JCTTHJfGuAqfXo1xumdtpUN1fuRQfm4c-Y", "exec": {"executor": "agent", "command": "tool volume rm data_old data_tmp"}}] }),
      drafts: [{ verdict: "approve" }, { verdict: "deny", comment: "no" }],
    },
    {
      view: await legacyView("D-11", { binding_message: "Payment", authorization_details: [{"type": "aval_payment", "actions": ["execute"], "locations": ["agent://unknown"], "amount": "129.90", "currency": "BRL", "payee": "Ünique Store", "description": "Order nº 42", "action_hash": "sha256:cZZ2H5Zgx3JmXBY5ErcPjVTLluW0aDC5IEeES7eSTy4", "exec": {"executor": "aval_payment", "template": "pay {amount} {currency} {payee}", "command": "pay '129.90' 'BRL' 'Ünique Store'"}}] }),
      drafts: [{ verdict: "approve" }],
    },
    {
      view: await legacyView("D-12", { binding_message: "Run command", authorization_details: [{"type": "aval_action", "actions": ["execute"], "locations": ["agent://unknown"], "tool": "Bash", "input": {"command": "echo 'olé' && ls -la", "timeout": 120000, "ratio": 0.1, "big": 1e+21, "tiny": 1e-07, "neg": -0.5, "nested": {"k": [1, 2.5, "trés"], "ok": true, "none": null}}, "cwd": "/home/u", "kind": "other", "editable": ["command"], "action_hash": "sha256:_BeVJ3F2EPwnHr2ZLOA-mE7LWdZ1nMWWAropbnt7mdg"}] }),
      drafts: [{ verdict: "approve" }, { verdict: "deny" }],
    },
    {
      view: await legacyView("D-13", { binding_message: "Routine envelope", authorization_details: [{"type": "aval_envelope", "actions": ["execute"], "locations": ["agent://unknown"], "allow": [{"tool": "Bash", "pattern": "^git (status|log)\\b"}], "max_uses": 5, "ttl_s": 1800}] }),
      drafts: [{ verdict: "approve" }],
    },
    {
      view: await legacyView("D-14", { binding_message: "Two questions", authorization_details: [{"type": "aval_question", "questions": [{"question": "Which environment?", "header": "Env", "options": [{"label": "Production", "description": "careful"}, {"label": "Staging"}], "multiSelect": false, "allowOther": false}, {"question": "Which notifications?", "options": [{"label": "E-mail"}, {"label": "Chat"}], "multiSelect": true, "allowOther": true}]}] }),
      drafts: [
        { verdict: "approve", answers: { 0: ["Staging", ["E-mail", "Chat"]] } },
        { verdict: "approve", answers: { 0: ["Production", ["SMS 📱"]] }, comment: "another option" },
        { verdict: "approve", answers: { 0: ["Staging", []] } },
        { verdict: "approve", answers: { 0: ["Staging"] } },
        { verdict: "approve", answers: { 0: [["Staging"], ["Chat"]] } },
        { verdict: "approve", answers: { 0: ["Other", ["Chat"]] } },
        { verdict: "approve", answers: { 0: ["Staging", ["  "]] } },
        { verdict: "approve" },
        { verdict: "deny" },
      ],
    },
    {
      view: await legacyView("D-15", { binding_message: "Question + message", authorization_details: [{"type": "aval_question", "questions": [{"question": "Send now?", "options": [{"label": "Yes"}, {"label": "Later"}], "multiSelect": false, "allowOther": false}]}, {"type": "aval_message", "actions": ["execute"], "locations": ["agent://unknown"], "channel": "chat", "to": {"id": "x"}, "text": "text", "action_hash": "sha256:P7_ICLrNj-lQM9pJ16gSEzLnSNwJfnnkib5zAASaY1Y", "exec": {"executor": "aval_message:chat", "template": "send-tool --to {to.id} --text {text}", "command": "send-tool --to 'x' --text 'text'"}}] }),
      drafts: [{ verdict: "approve", answers: { 0: ["Yes"] } }, { verdict: "deny" }],
    },
    {
      // API v2 action_with_content with named fields (the watch approves as is: no edits)
      view: await v2view("D-20", {
        kind: "action_with_content",
        title: "E-mail to Ana",
        action: { tool: "mail.send", input: { to: "ana@example.com" } },
        content: { fields: [{ name: "subject", label: "Subject", text: "Report — December", editable: true, multiline: false }, { name: "text", label: "Message", text: "Hi Ana,\nhere is the report. ✅", editable: true }, { name: "footer", text: "" }] },
        standing: { uses: 3 },
      }),
      drafts: [{ verdict: "approve" }, { verdict: "deny", comment: "later" }],
    },
    {
      // API v2 display hint: chat bubbles (single text split in three)
      view: await v2view("D-21", {
        kind: "action_with_content",
        title: "Chat message to Maria",
        action: { tool: "chat.send", input: { to: "+1 555 0100", to_name: "Maria Souza", channel: "sms" } },
        content: { text: "Hi Maria! 👋\n⸻\nConfirmed for tomorrow at 10 am.\n⸻\nCheers", editable: true },
        display: { as: "chat", title_field: "to_name", subtitle_field: "to", split: "\n⸻\n" },
      }),
      drafts: [{ verdict: "approve" }, { verdict: "deny" }],
    },
    {
      // API v2 display hint: e-mail with subject/text fields and attachments
      view: await v2view("D-22", {
        kind: "action_with_content",
        title: "E-mail to Ana",
        action: { tool: "mail.send", input: { from: "alex@example.com", to: "Ana <ana@example.com>", cc: "team@example.com", attachments: [{ name: "résumé.pdf", size: 1234567, mime: "application/pdf", id: "att-1" }, "data.csv"] } },
        content: { fields: [{ name: "subject", label: "Subject", text: "Report — December", editable: true, multiline: false }, { name: "text", label: "Body", text: "Hi Ana,\nhere is the report.", editable: true }] },
        display: { as: "email", from_field: "from", to_field: "to", cc_field: "cc", attachments_field: "attachments" },
      }),
      drafts: [{ verdict: "approve", comment: "ok" }, { verdict: "deny" }],
    },
  ]

  const decisions = []
  const okItems: BatchItem[] = []
  for (const { view: v, drafts } of views) {
    const out = []
    for (const draft of drafts) {
      try {
        const g = await buildGranted(v, draft)
        const item = { id: v.id, request_hash: v.request_hash, decision: g.decision, granted_hash: await grantedHash(g) }
        if (draft === drafts[0]) okItems.push(item)
        out.push({ draft, granted: canonicalize(g), granted_hash: item.granted_hash, decision: g.decision, error: false })
      } catch {
        out.push({ draft, error: true })
      }
    }
    decisions.push({ view: v, request_hash: v.request_hash, drafts: out })
  }

  const batches = await Promise.all(
    [okItems, okItems.slice(0, 1), [...okItems].reverse().slice(0, 4)].map(async (items) => ({ items, challenge: await batchChallengeB64(items) })),
  )

  // Fixed test key (never used anywhere else). The signature is ES256 raw r||s over the first batch challenge.
  const jwk = { kty: "EC", crv: "P-256", d: "iV2HiXIOcWK3zw_8x2uBUosGXl5uSJmQm46tAILneNo", x: "iwwlJuJsn76gMOES_dBc13NsCXRY9kFJojXAx7bMoDo", y: "2VSblgdL07-TZQmLypzrF1lUP6ANbLdBybIFsnugtPI" } // gitleaks:allow
  const priv = createPrivateKey({ key: jwk, format: "jwk" })
  const pub = createPublicKey(priv).export({ format: "jwk" }) as { x: string; y: string }
  const raw = new Uint8Array([4, ...fromB64url(pub.x), ...fromB64url(pub.y)])
  const pkSha = b64url(await sha256(raw))
  const challenge = await batchChallenge(okItems)
  const ticket = "ticket-ABC_123"
  const key = {
    public_key: b64url(raw),
    public_key_sha256: pkSha,
    fingerprint: keyFingerprint(pkSha),
    enroll_code: "042137",
    enroll_challenge: await watchEnrollChallengeB64("042137", pkSha),
    poll_ticket: ticket,
    poll_message: b64url(new TextEncoder().encode(WATCH_POLL_PREFIX + ticket)),
    signed_challenge: b64url(challenge),
    signature: b64url(new Uint8Array(sign("sha256", challenge, { key: priv, dsaEncoding: "ieee-p1363" }))),
  }
  // Chat bubbles: the watch splits exactly like the PWA (UTF-16, every piece kept).
  const bubbleCases: [string, string][] = [
    ["Hi Maria! 👋\n⸻\nConfirmed for tomorrow at 10 am.\n⸻\nCheers", "\n⸻\n"],
    ["\n⸻\nfirst and last\n⸻\n", "\n⸻\n"],
    ["a\n---\n\n---\nb", "\n---\n"],
    ["one\n\ntwo\n\n\nthrée", "\n\n"],
    ["e\u0301\n\u0301x\n👨\u200d👩", "\n"],
    ["no separator", "***"],
    ["", " "],
  ]
  const bubbles = bubbleCases.map(([text, split]) => ({ text, split, bubbles: chatBubbles(text, split) }))
  return { generated_by: "test/fixtures.test.ts", jcs, decisions, batches, key, bubbles }
}

describe.skipIf(!existsSync(NATIVE_DIR))("native client fixtures", () => {
  it("committed fixtures match the TS core", async () => {
    const fresh = await buildFixtures()
    const write = process.env.AVAL_WRITE_FIXTURES === "1" || !existsSync(FILE)
    if (write) {
      mkdirSync(dirname(FILE), { recursive: true })
      writeFileSync(FILE, JSON.stringify(fresh, null, 2) + "\n")
    }
    const stored = JSON.parse(readFileSync(FILE, "utf8"))
    // ECDSA signatures are randomized: compare everything else, and check the stored one verifies.
    expect({ ...stored, key: { ...stored.key, signature: "" } }).toEqual({ ...fresh, key: { ...fresh.key, signature: "" } })
    const pub = createPublicKey({ key: { kty: "EC", crv: "P-256", x: b64url(fromB64url(stored.key.public_key).slice(1, 33)), y: b64url(fromB64url(stored.key.public_key).slice(33)) }, format: "jwk" })
    expect(verify("sha256", fromB64url(stored.key.signed_challenge), { key: pub, dsaEncoding: "ieee-p1363" }, fromB64url(stored.key.signature))).toBe(true)
  })
})
