// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// Where the Mainframe is and the access key for it: both from QUOTIENT_MAINFRAME and QUOTIENT_ACCESS_KEY, or both from
// ~/.config/quotient-seal/config.json, never one from each (so the key in the file can't be sent to an address someone
// put in the environment). Never from the command line, where other people on the computer could see it.

import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { join } from 'node:path';
import { isDid } from './keys.js';

export class ConfigError extends Error {
  /** @param {string} message */
  constructor(message) {
    super(message);
    this.name = 'ConfigError';
  }
}

/** @param {string} home */
export const configDir = (home) => join(home, '.config', 'quotient-seal');

/** Access keys are `qat_<publicId>_<random>`; anything else is refused before it goes into a header. */
const ACCESS_KEY = /^qat_[A-Za-z0-9_-]{8,256}$/;

/**
 * The origin (`http(s)://host[:port]`) of a Mainframe address. Refuses credentials, paths, queries and fragments, so
 * the key can only ever go to that origin's `/api`.
 * @param {string} text
 */
export function parseOrigin(text) {
  /** @type {URL} */
  let url;
  try {
    url = new URL(text);
  } catch {
    throw new ConfigError('The Mainframe address must look like http://192.168.1.20 or https://quotient.example.');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new ConfigError('The Mainframe address must start with http:// or https://.');
  }
  if (url.username || url.password)
    throw new ConfigError('The Mainframe address must not contain a user name or password.');
  if (
    (url.pathname !== '/' && url.pathname !== '') ||
    url.search ||
    url.hash ||
    text.includes('?') ||
    text.includes('#')
  ) {
    throw new ConfigError(
      'The Mainframe address must be just the address, such as http://192.168.1.20 (the tool adds /api).',
    );
  }
  return url.origin;
}

/**
 * Reads the config file, refusing one that anyone but its owner could read or change.
 * @param {string} file
 * @param {NodeJS.Platform} platform
 * @returns {Promise<{ mainframe?: unknown, accessKey?: unknown, owner?: unknown } | null>}
 */
async function readConfigFile(file, platform) {
  /** @type {import('node:fs/promises').FileHandle} */
  let handle;
  try {
    handle = await open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  } catch (err) {
    const code = /** @type {NodeJS.ErrnoException} */ (err).code;
    if (code === 'ENOENT') return null;
    if (code === 'ELOOP') throw new ConfigError(`${file} is a symbolic link. Make it a plain file.`);
    throw new ConfigError(`Can't read ${file} (${code ?? 'unknown error'}).`);
  }
  try {
    const info = await handle.stat();
    if (!info.isFile()) throw new ConfigError(`${file} is not a plain file.`);
    // Windows has no Unix modes; there the file's folder permissions are the protection.
    if (platform !== 'win32' && (info.mode & 0o077) !== 0) {
      throw new ConfigError(
        `${file} can be read or changed by other people on this computer, and it holds your access key. Fix it with: chmod 600 ${file}`,
      );
    }
    if (platform !== 'win32' && typeof process.getuid === 'function' && info.uid !== process.getuid()) {
      throw new ConfigError(`${file} belongs to another user. It must be yours.`);
    }
    if (info.size > 64 * 1024) throw new ConfigError(`${file} is too large to be a config file.`);
    const text = await handle.readFile('utf8');
    try {
      const parsed = JSON.parse(text);
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) throw new Error('not an object');
      return parsed;
    } catch {
      throw new ConfigError(
        `${file} is not valid JSON. It should be { "mainframe": "http://…", "accessKey": "qat_…" }.`,
      );
    }
  } finally {
    await handle.close();
  }
}

/**
 * Where the Mainframe is, its access key, and (optionally) the Owner's Quotient ID that anchors who the Owner is
 * (CONTRACT §5). The Owner comes from the same place as the address: QUOTIENT_OWNER with the environment, `"owner"`
 * with the config file.
 * @param {{ env: Record<string, string | undefined>, home: string, platform?: NodeJS.Platform }} options
 * @returns {Promise<{ origin: string, accessKey: string, owner?: string }>}
 */
export async function loadConfig({ env, home, platform = process.platform }) {
  const file = join(configDir(home), 'config.json');
  const setup = () =>
    new ConfigError(
      [
        'Tell quotient-seal which Mainframe to use and give it an access key:',
        '  export QUOTIENT_MAINFRAME=http://192.168.1.20',
        '  export QUOTIENT_ACCESS_KEY=qat_…',
        `or write ${file} (mode 0600) as { "mainframe": "http://…", "accessKey": "qat_…" }.`,
      ].join('\n'),
    );
  const envMainframe = env.QUOTIENT_MAINFRAME || undefined;
  const envAccessKey = env.QUOTIENT_ACCESS_KEY || undefined;
  /** @type {string | undefined} */
  let mainframe;
  /** @type {string | undefined} */
  let accessKey;
  /** @type {string | undefined} */
  let owner;
  if (envMainframe || envAccessKey) {
    // From the environment: both values, and the config file isn't read at all.
    if (!envMainframe || !envAccessKey) {
      const [set, unset] = envMainframe
        ? ['QUOTIENT_MAINFRAME', 'QUOTIENT_ACCESS_KEY']
        : ['QUOTIENT_ACCESS_KEY', 'QUOTIENT_MAINFRAME'];
      throw new ConfigError(
        `${set} is set but ${unset} isn't. The Mainframe's address and its access key must come from the same place, ` +
          `both from the environment or both from ${file}, so a key is only ever sent to the address it was set up ` +
          `with. Set ${unset} too, or unset ${set} to use the config file.`,
      );
    }
    mainframe = envMainframe;
    accessKey = envAccessKey;
    owner = env.QUOTIENT_OWNER || undefined;
  } else {
    const fromFile = await readConfigFile(file, platform);
    if (!fromFile) throw setup();
    if (env.QUOTIENT_OWNER) {
      // Otherwise a QUOTIENT_OWNER slipped into the environment could replace the Owner the config file anchors.
      throw new ConfigError(
        `QUOTIENT_OWNER is set, but the Mainframe's address and key come from ${file}. The Owner comes from the same ` +
          'place as the address: put it in the config file as "owner", or set QUOTIENT_MAINFRAME and ' +
          'QUOTIENT_ACCESS_KEY too.',
      );
    }
    mainframe = typeof fromFile.mainframe === 'string' && fromFile.mainframe ? fromFile.mainframe : undefined;
    accessKey = typeof fromFile.accessKey === 'string' && fromFile.accessKey ? fromFile.accessKey : undefined;
    if (fromFile.owner !== undefined && typeof fromFile.owner !== 'string') {
      throw new ConfigError(`"owner" in ${file} must be the Owner's Quotient ID, 0x followed by 40 hex digits.`);
    }
    owner = /** @type {string | undefined} */ (fromFile.owner) || undefined;
    if (!mainframe || !accessKey) {
      throw new ConfigError(
        `${file} needs both "mainframe" and "accessKey": the address and the key come from the same place.`,
      );
    }
  }
  if (!ACCESS_KEY.test(accessKey)) {
    throw new ConfigError(
      'The access key doesn’t look like a Quotient access key (qat_…). Copy it again from the Terminal app.',
    );
  }
  if (owner !== undefined && !isDid(owner)) {
    throw new ConfigError("The configured Owner must be the Owner's Quotient ID: 0x followed by 40 hex digits.");
  }
  return { origin: parseOrigin(mainframe), accessKey, ...(owner ? { owner: owner.toLowerCase() } : {}) };
}
