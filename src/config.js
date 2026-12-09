// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// Where the Mainframe is and the access key for it: from QUOTIENT_MAINFRAME and QUOTIENT_ACCESS_KEY, or from
// ~/.config/quotient-seal/config.json. Never from the command line, where other people on the computer could see it.

import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { join } from 'node:path';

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
 * @returns {Promise<{ mainframe?: unknown, accessKey?: unknown } | null>}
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
 * @param {{ env: Record<string, string | undefined>, home: string, platform?: NodeJS.Platform }} options
 * @returns {Promise<{ origin: string, accessKey: string }>}
 */
export async function loadConfig({ env, home, platform = process.platform }) {
  const file = join(configDir(home), 'config.json');
  let mainframe = env.QUOTIENT_MAINFRAME || undefined;
  let accessKey = env.QUOTIENT_ACCESS_KEY || undefined;
  if (!mainframe || !accessKey) {
    const fromFile = await readConfigFile(file, platform);
    if (fromFile) {
      if (!mainframe && typeof fromFile.mainframe === 'string') mainframe = fromFile.mainframe;
      if (!accessKey && typeof fromFile.accessKey === 'string') accessKey = fromFile.accessKey;
    }
  }
  if (!mainframe || !accessKey) {
    throw new ConfigError(
      [
        'Tell quotient-seal which Mainframe to use and give it an access key:',
        '  export QUOTIENT_MAINFRAME=http://192.168.1.20',
        '  export QUOTIENT_ACCESS_KEY=qat_…',
        `or write ${file} (mode 0600) as { "mainframe": "http://…", "accessKey": "qat_…" }.`,
      ].join('\n'),
    );
  }
  if (!ACCESS_KEY.test(accessKey)) {
    throw new ConfigError(
      'The access key doesn’t look like a Quotient access key (qat_…). Copy it again from the Terminal app.',
    );
  }
  return { origin: parseOrigin(mainframe), accessKey };
}
