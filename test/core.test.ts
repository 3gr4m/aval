// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from "vitest"
import { b64url, fromB64url } from "../src/core/b64.js"
import { canonicalize } from "../src/core/jcs.js"
import { actionHash, batchChallengeB64, buildGranted, GrantError, validateGranted } from "../src/core/aval.js"
import { chatBubbles, isAllowedSplit } from "../src/core/display.js"
import { forbiddenChar } from "../src/core/text.js"
import type { ActionDetail, QuestionDetail } from "../src/core/types.js"

describe("JCS (RFC 8785)", () => {
  it("matches the RFC example", () => {
    const input = JSON.parse(
      '{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/","literals":[null,true,false]}',
    )
    expect(canonicalize(input)).toBe('{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}')
  })
  it("sorts keys by UTF-16 unit and ignores undefined", () => {
    expect(canonicalize({ b: 1, a: { d: undefined, c: [true] }, "é": 0, Z: null })).toBe('{"Z":null,"a":{"c":[true]},"b":1,"é":0}')
  })
  it("refuses a non-finite number", () => {
    expect(() => canonicalize({ x: NaN })).toThrow()
  })
})

describe("base64url", () => {
  it("round trips at every length", () => {
    for (let n = 0; n < 40; n++) {
      const b = crypto.getRandomValues(new Uint8Array(n))
      expect(fromB64url(b64url(b))).toEqual(b)
      expect(b64url(b)).toBe(Buffer.from(b).toString("base64url"))
    }
  })
})

const action = async (): Promise<ActionDetail> => {
  const base = { type: "aval_action" as const, actions: ["execute"] as ["execute"], locations: ["agent://agent-one"], tool: "Bash", input: { command: "chat-send 55 'hi'" }, cwd: "/root" }
  return { ...base, editable: ["command"], action_hash: await actionHash(base) }
}
const question: QuestionDetail = { type: "aval_question", questions: [{ question: "Which?", options: [{ label: "A" }, { label: "B" }], multiSelect: false }] }

describe("grant", () => {
  it("approving without edits keeps the hash; editing recomputes it", async () => {
    const a = await action()
    const ok = await buildGranted({ authorization_details: [a] }, { verdict: "approve" })
    expect(ok.decision).toBe("approved")
    expect((ok.authorization_details[0] as ActionDetail).action_hash).toBe(a.action_hash)
    const ed = await buildGranted({ authorization_details: [a] }, { verdict: "approve", edits: { 0: { command: "chat-send 55 'hello'" } } })
    expect(ed.decision).toBe("edited")
    expect((ed.authorization_details[0] as ActionDetail).action_hash).not.toBe(a.action_hash)
    expect(await validateGranted({ authorization_details: [a] }, ed)).toEqual(ed)
  })
  it("the server refuses a tampered grant", async () => {
    const a = { ...(await action()), editable: undefined }
    const g = await buildGranted({ authorization_details: [a] }, { verdict: "approve" })
    const forged = { ...g, authorization_details: [{ ...(g.authorization_details[0] as ActionDetail), input: { command: "rm -rf /" } }] }
    await expect(validateGranted({ authorization_details: [a] }, forged)).rejects.toBeInstanceOf(GrantError)
  })
  it("a question requires a valid answer", async () => {
    await expect(buildGranted({ authorization_details: [question] }, { verdict: "approve" })).rejects.toBeInstanceOf(GrantError)
    await expect(buildGranted({ authorization_details: [question] }, { verdict: "approve", answers: { 0: ["C"] } })).rejects.toBeInstanceOf(GrantError)
    const g = await buildGranted({ authorization_details: [question] }, { verdict: "approve", answers: { 0: ["B"] } })
    expect(g.decision).toBe("answered")
  })
  it("the batch challenge does not depend on the order", async () => {
    const i1 = { id: "D-1", request_hash: "a", decision: "approved" as const, granted_hash: "x" }
    const i2 = { id: "D-2", request_hash: "b", decision: "denied" as const, granted_hash: "y" }
    expect(await batchChallengeB64([i1, i2])).toBe(await batchChallengeB64([i2, i1]))
    expect(await batchChallengeB64([i1, i2])).not.toBe(await batchChallengeB64([i1, { ...i2, decision: "approved" }]))
  })
})

describe("display hints: chat bubbles", () => {
  it("split accepts whitespace plus at most one marker, nothing that could hide text", () => {
    for (const ok of ["\n⸻\n", "\n---\n", "***", "\n\n", " ", "\t", "⸻"]) expect(isAllowedSplit(ok), JSON.stringify(ok)).toBe(true)
    for (const no of ["", "0000", "a", "\n⸻\n⸻\n", "--", "----", "* * *", "\r\n", "x".repeat(21), "\n".repeat(21), " not "]) expect(isAllowedSplit(no), JSON.stringify(no)).toBe(false)
  })

  it("bubbles joined with the separator are exactly the signed text (nothing dropped)", () => {
    const cases: [string, string | undefined][] = [
      ["Hi Maria!\n⸻\nSee you tomorrow.\n⸻\nCheers", "\n⸻\n"],
      ["\n⸻\nstarts and ends with it\n⸻\n", "\n⸻\n"],
      ["a\n⸻\n\n⸻\nb", "\n⸻\n"],
      ["one\n\ntwo\n\n\nthree", "\n\n"],
      ["no separator here", "\n---\n"],
      ["Pay R$100000 now", " "],
      ["kept whole", undefined],
      ["", "\n"],
    ]
    for (const [text, split] of cases) {
      const b = chatBubbles(text, split)
      expect(b.join(split ?? ""), JSON.stringify(text)).toBe(text)
      if (!split) expect(b).toEqual([text])
    }
    expect(chatBubbles("a\n⸻\n\n⸻\nb", "\n⸻\n")).toEqual(["a", "", "b"])
  })
})

describe("text rules", () => {
  it("refuses controls and invisible format characters, keeps emoji sequences", () => {
    const ch = (n: number) => String.fromCodePoint(n)
    expect(forbiddenChar("plain\ttext\nok")).toBeNull()
    expect(forbiddenChar(`👨${ch(0x200d)}👩${ch(0x200d)}👧 ❤${ch(0xfe0f)} 🏴${ch(0xe0067)}${ch(0xe0062)}${ch(0xe0073)}${ch(0xe0063)}${ch(0xe0074)}${ch(0xe007f)}`)).toBeNull()
    for (const [c, code] of [[0, "U+0000"], [0x0d, "U+000D"], [0x1b, "U+001B"], [0x7f, "U+007F"], [0x9b, "U+009B"], [0x200b, "U+200B"], [0x200c, "U+200C"], [0x202e, "U+202E"], [0x2069, "U+2069"], [0x2028, "U+2028"], [0xfeff, "U+FEFF"], [0xfff9, "U+FFF9"], [0xe0041, "U+E0041"], [0x115f, "U+115F"]] as const) {
      expect(forbiddenChar(`a${ch(c)}b`), code).toBe(code)
    }
    // tag characters outside a flag sequence are refused even next to one
    expect(forbiddenChar(`🏴${ch(0xe0067)}${ch(0xe0062)}${ch(0xe007f)} ${ch(0xe0068)}`)).toBe("U+E0068")
    // a flag sequence is 2 to 6 lowercase letter or digit tags: one tag, uppercase or punctuation tags,
    // or a long run (invisible bytes) are refused
    expect(forbiddenChar(`🏴${ch(0xe0067)}${ch(0xe007f)}`)).toBe("U+E0067")
    expect(forbiddenChar(`🏴${ch(0xe0047)}${ch(0xe0042)}${ch(0xe007f)}`)).toBe("U+E0047")
    expect(forbiddenChar(`🏴${"abcdefgh".split("").map((c) => ch(0xe0000 + c.charCodeAt(0))).join("")}${ch(0xe007f)}`)).toBe("U+E0061")
    // one variation selector after a character is fine; a run of them, or one at the start, is not
    expect(forbiddenChar(`❤${ch(0xfe0f)} 葛${ch(0xe0100)}`)).toBeNull()
    expect(forbiddenChar(`a${ch(0xfe0f)}${ch(0xfe0e)}`)).toBe("U+FE0E")
    expect(forbiddenChar(`${ch(0xe0101)}hi`)).toBe("U+E0101")
    expect(forbiddenChar(`x${String.fromCharCode(0xdc00)}`)).toBe("U+DC00")
  })
})
