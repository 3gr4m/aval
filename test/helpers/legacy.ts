// SPDX-License-Identifier: AGPL-3.0-only
// Rows written by the removed v1 API (`/agent/bc-authorize`): typed details, envelope, risk, urgency,
// decided by voice. They stay in the database, so the server and the clients must keep reading them.
import { randomBytes } from "node:crypto"
import { requestHash } from "../../src/core/aval.js"
import type { Db } from "../../src/server/db.js"

export const LEGACY_DETAILS = {
  message: { type: "aval_message", actions: ["execute"], locations: ["agent://agent-one"], channel: "chat", to: { id: "+1 555 0100", name: "Ana" }, text: "Hi Ana", editable: ["text"], exec: { executor: "aval_message:chat", template: "chat-send {to.id} {text}", command: "chat-send '+1 555 0100' 'Hi Ana'" }, action_hash: "sha256:legacy-message" },
  email: { type: "aval_message", actions: ["execute"], locations: ["agent://agent-one"], channel: "email", to: { id: "a@x.com" }, subject: "Report", text: "Attached.", attachments: [{ name: "r.pdf", size: 10, sha256: "a".repeat(64) }], exec: { executor: "aval_message:email", http: { url: "https://gw.example/email" } }, action_hash: "sha256:legacy-email" },
  delete: { type: "aval_delete", actions: ["execute"], locations: ["agent://agent-one"], resource: "docker service", target: "test_x", cwd: null, exec: { executor: "agent", command: "docker service rm test_x" }, action_hash: "sha256:legacy-delete" },
  payment: { type: "aval_payment", actions: ["execute"], locations: ["agent://agent-one"], amount: "129.90", currency: "BRL", payee: "Shop X", action_hash: "sha256:legacy-payment" },
  envelope: { type: "aval_envelope", actions: ["execute"], locations: ["agent://agent-one"], allow: [{ tool: "Bash", pattern: "^git status" }], max_uses: 5, ttl_s: 1800 },
  bash: { type: "aval_action", actions: ["execute"], locations: ["agent://agent-one"], tool: "Bash", input: { command: "rm -rf /tmp/junk" }, cwd: "/root", kind: "delete", targets: ["/tmp/junk"], action_hash: "sha256:legacy-bash" },
} as const

let seq = 9000

/** Inserts a v1 row (api_version 1) as the old intake stored it. Open by default. */
export async function insertLegacy(
  db: Db,
  details: readonly unknown[],
  opts: { client?: string; state?: string; decision?: string; decided_via?: string; urgency?: string; risk?: unknown; granted?: unknown } = {},
): Promise<string> {
  const id = `D-${++seq}`
  const nonce = randomBytes(8).toString("hex")
  const origin = { client: opts.client ?? "agent-one", agent_id: "ag-1" }
  const binding = `v1 request ${id}`
  const hash = await requestHash({ id, nonce, origin, binding_message: binding, context_md: "", authorization_details: details as never })
  const decided = opts.state && !["pending", "delivered"].includes(opts.state)
  await db.query(
    `INSERT INTO decisions (id, auth_req_id, client, origin, binding_message, context_md, authorization_details, urgency, risk, nonce, request_hash,
                            state, expires_at, decision, granted, decided_at, decided_via, escalated_at)
     VALUES ($1,$2,$3,$4,$5,'',$6,$7,$8,$9,$10,$11, now() + interval '1 day', $12, $13, CASE WHEN $14 THEN now() ELSE NULL END, $15, $16)`,
    [
      id, randomBytes(12).toString("hex"), origin.client, JSON.stringify(origin), binding, JSON.stringify(details), opts.urgency ?? "high",
      JSON.stringify(opts.risk ?? { level: "destructive", reversible: false, reasons: ["deletes a resource"] }), nonce, hash, opts.state ?? "pending",
      decided ? opts.decision ?? opts.state : null, decided ? JSON.stringify(opts.granted ?? { decision: opts.state, authorization_details: details, comment: "" }) : null,
      !!decided, decided ? opts.decided_via ?? "passkey" : null, opts.urgency === "high" ? new Date() : null,
    ],
  )
  return id
}
