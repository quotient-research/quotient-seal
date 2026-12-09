#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// The command. Ctrl-C stops cleanly: the temporary ciphertext is removed on every way out, a second Ctrl-C included.

import { homedir } from 'node:os';
import { removeAllTempDirsSync } from './body.js';
import { main } from './main.js';

const controller = new AbortController();
let interrupts = 0;

/** @param {NodeJS.Signals} signal */
function onSignal(signal) {
  interrupts++;
  if (interrupts > 1) {
    removeAllTempDirsSync();
    process.exit(signal === 'SIGINT' ? 130 : 1);
  }
  controller.abort();
}

process.on('exit', removeAllTempDirsSync);
for (const signal of /** @type {NodeJS.Signals[]} */ (['SIGINT', 'SIGTERM', 'SIGHUP'])) process.on(signal, onSignal);

const code = await main(process.argv.slice(2), {
  env: process.env,
  home: homedir(),
  stdout: process.stdout,
  stderr: process.stderr,
  signal: controller.signal,
});
removeAllTempDirsSync();
process.exitCode = code;
