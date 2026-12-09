// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// The QR code for the terminal: Unicode half blocks, two module rows per text line.

import { encode } from 'uqr';

const BORDER = 4;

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
 * @param {boolean[][]} matrix
 * @param {{ color: boolean }} options
 */
export function renderTerminal(matrix, { color }) {
  const size = matrix.length + 2 * BORDER;
  const dark = (/** @type {number} */ x, /** @type {number} */ y) => {
    const mx = x - BORDER;
    const my = y - BORDER;
    return my >= 0 && my < matrix.length && mx >= 0 && mx < matrix.length && matrix[my][mx];
  };
  const lines = [];
  for (let y = 0; y < size; y += 2) {
    let line = '';
    for (let x = 0; x < size; x++) {
      const top = dark(x, y);
      const bottom = y + 1 < size && dark(x, y + 1);
      line += top && bottom ? '█' : top ? '▀' : bottom ? '▄' : ' ';
    }
    lines.push(color ? `\u001b[30;47m${line}\u001b[0m` : line);
  }
  return lines.join('\n');
}
