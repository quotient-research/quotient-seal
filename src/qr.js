// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// The QR code for the terminal: Unicode half blocks, two module rows per text line.

import { encode, renderUnicodeCompact } from 'uqr';

/**
 * The code's modules, `true` for dark, without a border.
 * @param {string} text
 * @returns {boolean[][]}
 */
export function qrMatrix(text) {
  return encode(text, { ecc: 'M', border: 0 }).data;
}

/**
 * The code as text. With `color`, it sets black on white itself so it scans on dark and light terminals alike;
 * without, dark modules are drawn as filled blocks (for logs and agents that show text on a light background).
 * @param {string} text
 * @param {{ color: boolean }} options
 */
export function renderTerminal(text, { color }) {
  const code = renderUnicodeCompact(text, { ecc: 'M', border: 4, invert: true });
  return color ? code.replace(/^.*$/gm, '\u001b[30;47m$&\u001b[0m') : code;
}
