// SPDX-License-Identifier: Apache-2.0
// Characters that make a string read differently from its bytes: control characters, bidi overrides
// and isolates, zero-width and other invisible format characters, line/paragraph separators, lone
// surrogates and blank "filler" letters. Requester strings (everything displayed or signed) and the
// approver's edits may not contain them. Allowed: tab, line feed, ZWJ (U+200D, emoji sequences),
// variation selectors (they are not format characters) and the tag characters of an emoji flag
// sequence (U+1F3F4 + tags + U+E007F).

/** Emoji tag sequences (subdivision flags): the only place tag characters are allowed. */
const EMOJI_TAG_SEQUENCE = /\u{1F3F4}[\u{E0020}-\u{E007E}]+\u{E007F}/gu

const FORBIDDEN = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u2028\u2029\u115F\u1160\u3164\uFFA0]|\p{Cs}|(?!\u200D)\p{Cf}/u

/** The first forbidden character of `s` as "U+XXXX", or null when the string is clean. */
export function forbiddenChar(s: string): string | null {
  const m = FORBIDDEN.exec(s.includes("\u{1F3F4}") ? s.replace(EMOJI_TAG_SEQUENCE, "") : s)
  if (!m) return null
  return `U+${m[0].codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}`
}
