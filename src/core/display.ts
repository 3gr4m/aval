// SPDX-License-Identifier: Apache-2.0
// Display hints (`display` of an API v2 action), shared by the server (validation) and the PWA
// (rendering); native clients mirror these rules (fixtures cover the bubbles). A hint only changes
// how the action is drawn and can never show something the action does not carry: header rows are
// keys of `input`, the chat separator cannot hide text, and every `input` key the hint does not draw
// is listed next to it.
import type { Json } from "./jcs.js"
import { isContentKey } from "./aval.js"
import type { ActionDetail, DisplayAttachment, DisplayHint } from "./types.js"

/** Visible markers a chat `split` may carry (besides whitespace). */
export const SPLIT_MARKERS = ["⸻", "---", "***"] as const
export const MAX_SPLIT_LENGTH = 20
const SPLIT = /^[ \t\n]*(?:⸻|---|\*\*\*)?[ \t\n]*$/u

/** A chat separator: 1 to 20 characters of space, tab and line feed plus at most one marker. */
export function isAllowedSplit(s: string): boolean {
  return s.length >= 1 && s.length <= MAX_SPLIT_LENGTH && SPLIT.test(s)
}

/**
 * The bubbles of one text: every piece between separators, empty ones included, so that
 * `bubbles.join(split) === text` always holds (nothing is dropped).
 */
export function chatBubbles(text: string, split?: string): string[] {
  return split ? text.split(split) : [text]
}

/** `input` keys a hint draws (header rows, title, attachments). */
export const HINT_INPUT_FIELDS = {
  chat: ["title_field", "subtitle_field"],
  email: ["from_field", "to_field", "cc_field", "bcc_field", "attachments_field"],
} as const

/** Keys of `input` the hint draws in its own place. */
export function hintKeys(d: DisplayHint): string[] {
  const out: string[] = []
  for (const f of HINT_INPUT_FIELDS[d.as]) {
    const k = (d as unknown as Record<string, unknown>)[f]
    if (typeof k === "string") out.push(k)
  }
  return out
}

/** The string an `input` key holds (undefined when absent or not a string). */
export function inputText(a: Pick<ActionDetail, "input">, key: string | undefined): string | undefined {
  if (key === undefined) return undefined
  const v = a.input[key]
  return typeof v === "string" ? v : undefined
}

/** The attachments of an e-mail hint, from the `input` array it names. */
export function hintAttachments(a: Pick<ActionDetail, "input">, field: string | undefined): DisplayAttachment[] {
  const list = field === undefined ? undefined : a.input[field]
  if (!Array.isArray(list)) return []
  return list.map((item) => {
    if (typeof item === "string") return { name: item }
    if (!item || typeof item !== "object" || Array.isArray(item)) return { name: JSON.stringify(item) }
    const { name, size, mime, ...extra } = item as { [k: string]: Json }
    return {
      name: typeof name === "string" ? name : JSON.stringify(name ?? null),
      ...(typeof size === "number" ? { size } : {}),
      ...(typeof mime === "string" ? { mime } : {}),
      ...(Object.keys(extra).length ? { extra } : {}),
    }
  })
}

/** `input` entries a hinted action shows as plain rows: neither content nor drawn by the hint. */
export function otherInput(a: Pick<ActionDetail, "input" | "display">): [string, Json][] {
  const drawn = new Set(a.display ? hintKeys(a.display) : [])
  return Object.entries(a.input).filter(([k]) => !isContentKey(k) && !drawn.has(k))
}
