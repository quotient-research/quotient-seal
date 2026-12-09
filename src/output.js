// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// Two ways to talk: plain text for people, or (--json) one JSON object per line on stdout and nothing else.

import { clean } from './text.js';

/** @typedef {{ write(text: string): unknown, isTTY?: boolean }} Stream */

/** Every line passes through `clean`, a last guard for anything that reached a message unfiltered. @param {string} text */
const safe = (text) => text.split('\n').map(clean).join('\n');

/**
 * @param {{ json: boolean, stdout: Stream, stderr: Stream }} options
 */
export function createOutput({ json, stdout, stderr }) {
  return {
    json,
    /** Progress and notes for a person (stderr). Silent with --json. @param {string} text */
    note(text) {
      if (!json) stderr.write(`${safe(text)}\n`);
    },
    /** Text for a person on stdout. Silent with --json. @param {string} text */
    print(text) {
      if (!json) stdout.write(`${safe(text)}\n`);
    },
    /** The QR code, which carries its own colour codes. Silent with --json. @param {string} text */
    printCode(text) {
      if (!json) stdout.write(`${text}\n`);
    },
    /** One JSON event on stdout, with --json only. @param {Record<string, unknown>} event */
    event(event) {
      if (json) stdout.write(`${JSON.stringify(event)}\n`);
    },
    /** @param {string} message */
    error(message) {
      if (json) stdout.write(`${JSON.stringify({ event: 'error', message: safe(message) })}\n`);
      else stderr.write(`quotient-seal: ${safe(message)}\n`);
    },
  };
}

/** @typedef {ReturnType<typeof createOutput>} Output */
