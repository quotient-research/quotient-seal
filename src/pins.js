// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// What quotient-seal has seen before (~/.config/quotient-seal/known-keys.json). Nothing the Mainframe says about who is
// who is taken on its word twice: the first answer is remembered and later answers must match it (CONTRACT §5, "Trust
// anchors").
//
// - `mainframes`: per configured address, the serverId it answered with and the Owner's DID, from the first contact.
// - `servers[serverId].keys`: the Encryption key last used for each DID. A different key at the same or a lower index
//   is a key change, which refuses until the person running the tool accepts it (the Phone's rule, ADR 0003 §2).
// - `servers[serverId].userIds` and `.usernames`: the DID behind each user id and name the tool sealed for. Another DID
//   behind a known one refuses until accepted.
//
// The file is private (0600), read without following a link and refused when others could change it, because whoever
// can write it can make the tool trust another Owner.

import { constants } from 'node:fs';
import { lstat, mkdir, open, rename, rm, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { isDeepStrictEqual } from 'node:util';
import { isDid, isKeyIndex } from './keys.js';

export const PINS_FILE = 'known-keys.json';
/** The lock is held for milliseconds, so one this old was left by a run that was killed. */
const LOCK_STALE_MS = 30_000;

/** @typedef {{ x25519: string, index: number }} Pin */
/** @typedef {{ serverId: string, owner: string }} Anchor */
/**
 * @typedef {{
 *   keys: Record<string, Pin>, userIds: Record<string, string>, usernames: Record<string, string>
 * }} ServerPins
 */
/** @typedef {{ v: 2, mainframes: Record<string, Anchor>, servers: Record<string, ServerPins> }} Pins */

/**
 * A record with no prototype, so a key such as `__proto__` from the Mainframe is an ordinary key.
 * @template T
 * @returns {Record<string, T>}
 */
const record = () => Object.create(null);

/** @returns {Pins} */
export const emptyPins = () => ({ v: 2, mainframes: record(), servers: record() });

/** @returns {ServerPins} */
const emptyServer = () => ({ keys: record(), userIds: record(), usernames: record() });

/**
 * @param {string} dir
 * @param {{ platform?: NodeJS.Platform }} [options]
 * @returns {Promise<Pins>}
 */
export async function loadPins(dir, { platform = process.platform } = {}) {
  const file = join(dir, PINS_FILE);
  const damaged = () =>
    new Error(
      `${file} is damaged. Move it aside to start again; every Mainframe, Owner and person will then count as new.`,
    );
  /** @type {import('node:fs/promises').FileHandle} */
  let handle;
  try {
    handle = await open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  } catch (err) {
    const code = /** @type {NodeJS.ErrnoException} */ (err).code;
    if (code === 'ENOENT') return emptyPins();
    if (code === 'ELOOP' || code === 'EMLINK') throw new Error(`${file} is a symbolic link. Make it a plain file.`);
    throw new Error(`Can't read ${file} (${code ?? 'unknown error'}).`);
  }
  /** @type {string} */
  let text;
  try {
    const info = await handle.stat();
    if (!info.isFile()) throw new Error(`${file} is not a plain file.`);
    if (platform !== 'win32' && (info.mode & 0o077) !== 0) {
      throw new Error(
        `${file} can be read or changed by other people on this computer, and it decides which Owner and keys quotient-seal trusts. Fix it with: chmod 600 ${file}`,
      );
    }
    if (platform !== 'win32' && typeof process.getuid === 'function' && info.uid !== process.getuid()) {
      throw new Error(`${file} belongs to another user. It must be yours.`);
    }
    text = await handle.readFile('utf8');
  } finally {
    await handle.close();
  }

  /** @type {any} */
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw damaged();
  }
  const isObject = (/** @type {unknown} */ x) => typeof x === 'object' && x !== null && !Array.isArray(x);
  if (parsed?.v !== 2 || !isObject(parsed.mainframes) || !isObject(parsed.servers)) throw damaged();
  const pins = emptyPins();
  for (const [origin, anchor] of Object.entries(parsed.mainframes)) {
    if (typeof anchor?.serverId !== 'string' || !anchor.serverId || !isDid(anchor.owner)) throw damaged();
    pins.mainframes[origin] = { serverId: anchor.serverId, owner: anchor.owner.toLowerCase() };
  }
  for (const [serverId, server] of Object.entries(parsed.servers)) {
    if (!isObject(server) || !isObject(server.keys) || !isObject(server.userIds) || !isObject(server.usernames)) {
      throw damaged();
    }
    const out = emptyServer();
    for (const [did, pin] of Object.entries(/** @type {Record<string, any>} */ (server.keys))) {
      if (
        !isDid(did) ||
        typeof pin?.x25519 !== 'string' ||
        !/^[0-9a-f]{64}$/.test(pin.x25519) ||
        !isKeyIndex(pin.index)
      ) {
        throw damaged();
      }
      out.keys[did.toLowerCase()] = { x25519: pin.x25519, index: pin.index };
    }
    for (const field of /** @type {const} */ (['userIds', 'usernames'])) {
      for (const [id, did] of Object.entries(/** @type {Record<string, unknown>} */ (server[field]))) {
        if (!isDid(did)) throw damaged();
        out[field][id] = did.toLowerCase();
      }
    }
    pins.servers[serverId] = out;
  }
  return pins;
}

/**
 * Writes the pins atomically, readable only by this user. The temporary file is new (O_EXCL, never through a link)
 * and the rename replaces the file itself, never what a link there points to.
 * @param {string} dir
 * @param {Pins} pins
 */
export async function savePins(dir, pins) {
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const file = join(dir, PINS_FILE);
  const temp = `${file}.${process.pid}.${Date.now()}.tmp`;
  const handle = await open(
    temp,
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0),
    0o600,
  );
  try {
    await handle.writeFile(`${JSON.stringify(pins, null, 2)}\n`);
    await handle.sync();
  } catch (err) {
    await handle.close();
    await unlink(temp).catch(() => {});
    throw err;
  }
  await handle.close();
  await rename(temp, file);
}

/**
 * Loads the pins, lets `change` read and edit them, and saves what it changed. A lock file keeps other runs out
 * meanwhile, so runs at the same time never undo what another recorded. Nothing is saved when `change` throws.
 * @template T
 * @param {string} dir
 * @param {(pins: Pins) => T} change
 * @returns {Promise<T>}
 */
export async function updatePins(dir, change) {
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const lock = join(dir, `${PINS_FILE}.lock`);
  while (!(await takeLock(lock))) await sleep(20);
  try {
    const pins = await loadPins(dir);
    const before = JSON.stringify(pins);
    const result = change(pins);
    if (JSON.stringify(pins) !== before) await savePins(dir, pins);
    return result;
  } finally {
    await rm(lock, { force: true });
  }
}

/** @param {string} lock */
async function takeLock(lock) {
  try {
    await (await open(lock, 'wx', 0o600)).close();
    return true;
  } catch (err) {
    const code = /** @type {NodeJS.ErrnoException} */ (err).code;
    if (code !== 'EEXIST') throw new Error(`Can't write ${lock} (${code ?? 'unknown error'}).`);
  }
  const info = await lstat(lock).catch(() => null);
  if (info && Math.abs(Date.now() - info.mtimeMs) > LOCK_STALE_MS) await rm(lock, { force: true });
  return false;
}

/**
 * @param {Pins} pins
 * @param {string} serverId
 * @returns {ServerPins | undefined}
 */
export const serverPins = (pins, serverId) => pins.servers[serverId];

/**
 * The key last used for `did` on this Mainframe.
 * @param {Pins} pins
 * @param {string} serverId
 * @param {string} did
 * @returns {Pin | undefined}
 */
export function pinFor(pins, serverId, did) {
  return pins.servers[serverId]?.keys[did.toLowerCase()];
}

/**
 * What this configured address answered with the first time, if it has been contacted before.
 * @param {Pins} pins
 * @param {string} origin
 * @returns {Anchor | undefined}
 */
export function anchorFor(pins, origin) {
  return pins.mainframes[origin];
}

/**
 * Remembers which Mainframe and which Owner this address means.
 * @param {Pins} pins
 * @param {string} origin
 * @param {Anchor} anchor
 */
export function setAnchor(pins, origin, anchor) {
  pins.mainframes[origin] = { serverId: anchor.serverId, owner: anchor.owner.toLowerCase() };
}

/**
 * Remembers these keys for this Mainframe.
 * @param {Pins} pins
 * @param {string} serverId
 * @param {{ did: string, x25519: string, index: number }[]} keys
 */
export function pinKeys(pins, serverId, keys) {
  pins.servers[serverId] ??= emptyServer();
  for (const k of keys)
    pins.servers[serverId].keys[k.did.toLowerCase()] = { x25519: k.x25519.toLowerCase(), index: k.index };
}

/**
 * Remembers the DID behind each person's user id and name on this Mainframe.
 * @param {Pins} pins
 * @param {string} serverId
 * @param {{ userId: string, username: string, did: string }[]} people
 */
export function pinPeople(pins, serverId, people) {
  pins.servers[serverId] ??= emptyServer();
  const server = pins.servers[serverId];
  for (const p of people) {
    if (p.userId) server.userIds[p.userId] = p.did.toLowerCase();
    if (p.username) server.usernames[p.username] = p.did.toLowerCase();
  }
}

/**
 * Refuses when another run recorded something else for this address or these people since `seen` was loaded. This run
 * checked them against `seen`, so it must neither seal for them now nor write over what the other run recorded.
 * @param {Pins} pins
 * @param {Pins} seen
 * @param {string} origin
 * @param {string} serverId
 * @param {{ userId: string, username: string, did: string, x25519: string, index: number }[]} recipients
 */
export function refuseChanged(pins, seen, origin, serverId, recipients) {
  const now = pins.servers[serverId] ?? emptyServer();
  const before = seen.servers[serverId] ?? emptyServer();
  const entries = [
    [pins.mainframes[origin], seen.mainframes[origin]],
    ...recipients.flatMap((r) => [
      [now.keys[r.did], before.keys[r.did], { x25519: r.x25519, index: r.index }],
      [now.userIds[r.userId], before.userIds[r.userId], r.did],
      [now.usernames[r.username], before.usernames[r.username], r.did],
    ]),
  ];
  for (const [known, ...fine] of entries) {
    if (known !== undefined && !fine.some((value) => isDeepStrictEqual(value, known))) {
      throw new Error(
        'While this file was uploading, another run of quotient-seal remembered a different Owner, Quotient ID or key ' +
          'for someone it is for. Nothing was sealed. Run it again, so they are checked once more.',
      );
    }
  }
}
