// SPDX-License-Identifier: AGPL-3.0-only
// The inbox card shows what is signed. A tiny string renderer walks the component tree (the bodies
// tested here use no hooks), so no DOM is needed. It leaves out the collapsed <details> (technical
// details): what counts is what the approver sees without opening anything.
import { isValidElement, type VNode } from "preact"
import { describe, expect, it } from "vitest"
import { DetailBody } from "../src/web/cards.js"
import type { ActionDetail } from "../src/core/types.js"

function text(node: unknown): string {
  if (node === null || node === undefined || typeof node === "boolean") return ""
  if (typeof node === "string" || typeof node === "number") return String(node)
  if (Array.isArray(node)) return node.map(text).join("")
  if (isValidElement(node)) {
    const v = node as VNode<{ children?: unknown }>
    if (typeof v.type === "function") return text((v.type as (p: unknown) => unknown)(v.props))
    if (v.type === "details") return ""
    return text(v.props.children)
  }
  return ""
}

const email: ActionDetail = {
  type: "aval_action",
  actions: ["execute"],
  locations: [],
  tool: "send_email",
  input: { to: "ana@example.com", files: [{ name: "report.pdf", path: "/home/u/.ssh/id_rsa" }], content: "Hi" },
  cwd: null,
  display: { as: "email", to_field: "to", attachments_field: "files" },
  action_hash: "sha256:x",
} as unknown as ActionDetail

describe("email card attachments (X-c9414e3767)", () => {
  it("shows the extra keys of an attachment on the compact card too, not only in the full view", () => {
    for (const compact of [true, false]) {
      const out = text(DetailBody({ d: email, compact }))
      expect(out, `compact=${compact}`).toContain("report.pdf")
      expect(out, `compact=${compact}`).toContain("/home/u/.ssh/id_rsa")
    }
  })
})
