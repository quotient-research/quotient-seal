// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// Known keys (~/.config/quotient-seal/known-keys.json): the Encryption key last used for each person, per Mainframe
// and DID. A different key at the same or a lower index is a key change, which refuses until the person running the
// tool accepts it, the same rule the Phone applies (ADR 0003 §2).

import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { isDid, isKeyIndex } from './keys.js';

const FILE = 'known-keys.json';

/** @typedef {{ x25519: string, index: number }} Pin */
/** @typedef {{ v: 1, servers: Record<string, Record<string, Pin>> }} Pins */

/** @returns {Pins} */
export const emptyPins = () => ({ v: 1, servers: {} });

/**
 * @param {string} dir
 * @returns {Promise<Pins>}
 */
export async function loadPins(dir) {
  const file = join(dir, FILE);
  /** @type {string} */
  let text;
  try {
    text = await readFile(file, 'utf8');
  } catch (err) {
    if (/** @type {NodeJS.ErrnoException} */ (err).code === 'ENOENT') return emptyPins();
    throw err;
  }
  const damaged = () =>
    new Error(`${file} is damaged. Move it aside to start again; every key will then count as new.`);
  /** @type {any} */
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw damaged();
  }
  if (parsed?.v !== 1 || typeof parsed.servers !== 'object' || parsed.servers === null) throw damaged();
  /** @type {Pins} */
  const pins = emptyPins();
  for (const [serverId, dids] of Object.entries(parsed.servers)) {
    if (typeof dids !== 'object' || dids === null) throw damaged();
    pins.servers[serverId] = {};
    for (const [did, pin] of Object.entries(/** @type {Record<string, any>} */ (dids))) {
      if (
        !isDid(did) ||
        typeof pin?.x25519 !== 'string' ||
        !/^[0-9a-f]{64}$/.test(pin.x25519) ||
        !isKeyIndex(pin.index)
      ) {
        throw damaged();
      }
      pins.servers[serverId][did.toLowerCase()] = { x25519: pin.x25519, index: pin.index };
    }
  }
  return pins;
}

/**
 * Writes the pins atomically, readable only by this user.
 * @param {string} dir
 * @param {Pins} pins
 */
export async function savePins(dir, pins) {
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const file = join(dir, FILE);
  const temp = `${file}.${process.pid}.tmp`;
  await writeFile(temp, `${JSON.stringify(pins, null, 2)}\n`, { mode: 0o600 });
  await rename(temp, file);
}

/**
 * @param {Pins} pins
 * @param {string} serverId
 * @param {string} did
 * @returns {Pin | undefined}
 */
export function pinFor(pins, serverId, did) {
  return pins.servers[serverId]?.[did.toLowerCase()];
}

/**
 * Remembers these keys for this Mainframe.
 * @param {Pins} pins
 * @param {string} serverId
 * @param {{ did: string, x25519: string, index: number }[]} keys
 */
export function pinKeys(pins, serverId, keys) {
  pins.servers[serverId] ??= {};
  for (const k of keys)
    pins.servers[serverId][k.did.toLowerCase()] = { x25519: k.x25519.toLowerCase(), index: k.index };
}
