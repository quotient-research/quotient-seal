// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// Every string the mainframe sends is untrusted. It passes through `clean` before it reaches a terminal or an agent,
// so a Qfolder or person's name can't move the cursor, rewrite the screen, set a link or reorder what is shown.

// ANSI/ECMA-48 sequences: CSI (ESC [ or U+009B), OSC/DCS/SOS/PM/APC strings (ESC ] P X ^ _) ended by BEL or ST, and
// two-character ESC sequences. Any other C1 control is removed on its own below.
const ESCAPES =
  // biome-ignore lint/suspicious/noControlCharactersInRegex: this pattern exists to find escape sequences
  /(?:\u001b\[|\u009b)[0-?]*[ -/]*[@-~]|\u001b[\]PX^_][^\u0007\u001b\u009c]*(?:\u0007|\u001b\\|\u009c)?|\u001b[ -~]?/g;

// C0 and C1 controls, DEL, and the Unicode bidirectional controls (LRE…RLO, LRI…PDI, LRM, RLM, ALM).
// biome-ignore lint/suspicious/noControlCharactersInRegex: this pattern exists to remove control characters
const CONTROLS = /[\u0000-\u001f\u007f-\u009f\u200e\u200f\u061c\u202a-\u202e\u2066-\u2069]/g;

/**
 * The text with escape sequences and control characters removed. Anything that isn't a string becomes ''.
 * @param {unknown} value
 * @returns {string}
 */
export function clean(value) {
  if (typeof value !== 'string') return '';
  return value.replace(ESCAPES, '').replace(CONTROLS, '');
}
