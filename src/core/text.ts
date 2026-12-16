// SPDX-License-Identifier: Apache-2.0
// Characters that make a string read differently from its bytes: control characters, bidi overrides
// and isolates, zero-width and other invisible format characters, line/paragraph separators, lone
// surrogates and blank "filler" letters. Requester strings (everything displayed or signed) and the
// approver's edits may not contain them. Allowed: tab, line feed, ZWJ (U+200D, emoji sequences),
// a single variation selector right after a character that is not one (emoji and text presentation,
// ideographic variants), and the tag characters of an emoji subdivision flag (U+1F3F4, then 2 to 6
// lowercase letter or digit tags, then U+E007F). Anything longer would let invisible code points carry
// data: a run of variation selectors or of tag characters holds bytes nobody sees.

/** Emoji tag sequences (subdivision flags): the only place tag characters are allowed. */
const EMOJI_TAG_SEQUENCE = /\u{1F3F4}[\u{E0030}-\u{E0039}\u{E0061}-\u{E007A}]{2,6}\u{E007F}/gu

const FORBIDDEN = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u2028\u2029\u115F\u1160\u3164\uFFA0]|\p{Cs}|(?!\u200D)\p{Cf}/u

/** A variation selector at the start of the string or right after another one (the second is reported). */
const SELECTOR_RUN = /(?:^|[\uFE00-\uFE0F\u{E0100}-\u{E01EF}])([\uFE00-\uFE0F\u{E0100}-\u{E01EF}])/u

const hex = (ch: string) => `U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}`

/** The first forbidden character of `s` as "U+XXXX", or null when the string is clean. */
export function forbiddenChar(s: string): string | null {
  const m = FORBIDDEN.exec(s.includes("\u{1F3F4}") ? s.replace(EMOJI_TAG_SEQUENCE, "") : s)
  if (m) return hex(m[0])
  const vs = SELECTOR_RUN.exec(s)
  return vs ? hex(vs[1]!) : null
}
