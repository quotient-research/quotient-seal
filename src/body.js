// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// The body: the file encrypted (age v1, X25519) to everyone it is for, streamed to a temporary file and hashed as it
// is written, so a 4 GB file never sits in memory.

import { createHash } from 'node:crypto';
import { constants, mkdtempSync, rmSync } from 'node:fs';
import { chmod, open } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import { Encrypter } from 'age-encryption';
import { ageRecipient } from './bech32.js';

const CHUNK = 64 * 1024;
const TAG = 16;
const NONCE = 16;

/** Temporary directories still on disk, removed by `removeAllTempDirsSync` however the process ends. */
const live = new Set();

/**
 * The size of an age file with a header of `headerLength` bytes and `plainSize` bytes of payload: the size the Phone
 * checks (CONTRACT §4.2 step 8).
 * @param {number} headerLength
 * @param {number} plainSize
 */
export function ciphertextSize(headerLength, plainSize) {
  return headerLength + NONCE + plainSize + TAG * Math.max(1, Math.ceil(plainSize / CHUNK));
}

/**
 * A new private (0700) directory under the system's temporary directory.
 * @returns {Promise<{ dir: string, removeSync: () => void }>}
 */
export async function makeTempDir() {
  const dir = mkdtempSync(join(tmpdir(), 'quotient-seal-'));
  live.add(dir);
  await chmod(dir, 0o700);
  return {
    dir,
    removeSync() {
      rmSync(dir, { recursive: true, force: true });
      live.delete(dir);
    },
  };
}

/** Removes every temporary directory this process made. Safe to call from an exit or signal handler. */
export function removeAllTempDirsSync() {
  for (const dir of live) {
    try {
      rmSync(dir, { recursive: true, force: true });
    } catch {
      // Best effort: nothing else can be done while exiting.
    }
    live.delete(dir);
  }
}

/**
 * The header's length: everything up to and including the line `--- <mac>\n`.
 * @param {Uint8Array} prefix
 */
function headerLengthOf(prefix) {
  const marker = Buffer.from('\n--- ');
  const at = Buffer.from(prefix.buffer, prefix.byteOffset, prefix.length).indexOf(marker);
  if (at < 0) return -1;
  const end = prefix.indexOf(0x0a, at + marker.length);
  return end < 0 ? -1 : end + 1;
}

/**
 * Opens the file to seal, once. The handle is what gets encrypted, so the file checked is the file sent: nothing can
 * swap the path in between. A symbolic link is refused unless `followLinks` (a link in a file tree from someone else
 * could otherwise pass off ~/.ssh/id_ed25519 as "summary.pdf"), and anything but a regular file is refused. The
 * caller closes the handle.
 * @param {string} path
 * @param {{ followLinks?: boolean }} [options]
 * @returns {Promise<{ handle: import('node:fs/promises').FileHandle, size: number }>}
 */
export async function openInput(path, { followLinks = false } = {}) {
  // O_NONBLOCK so a named pipe is refused below instead of blocking the open; regular files ignore it.
  const flags = constants.O_RDONLY | (followLinks ? 0 : (constants.O_NOFOLLOW ?? 0)) | (constants.O_NONBLOCK ?? 0);
  /** @type {import('node:fs/promises').FileHandle} */
  let handle;
  try {
    handle = await open(path, flags);
  } catch (err) {
    const code = /** @type {NodeJS.ErrnoException} */ (err).code;
    // Linux and macOS answer ELOOP for a link opened with O_NOFOLLOW; the BSDs answer EMLINK.
    if (!followLinks && (code === 'ELOOP' || code === 'EMLINK')) {
      throw new Error(
        `${path} is a symbolic link, and quotient-seal doesn't follow links: a link can make another file go out under this name. ` +
          'Seal the file it points to, or add --follow-links if you mean to send what it points to.',
      );
    }
    if (code === 'ENOENT') throw new Error(`${path} doesn't exist.`);
    throw new Error(`Can't read ${path} (${code ?? 'unknown error'}).`);
  }
  try {
    const info = await handle.stat();
    if (!info.isFile()) throw new Error(`${path} is not a regular file.`);
    return { handle, size: info.size };
  } catch (err) {
    await handle.close();
    throw err;
  }
}

/**
 * Encrypts what `source` holds (an open handle, read from the start) to `recipients` (lowercase X25519 hex) into
 * `dest`, a new file. The caller owns and closes `source`.
 * @param {{
 *   source: import('node:fs/promises').FileHandle, dest: string, expectedSize: number, recipients: string[],
 *   signal?: AbortSignal
 * }} options
 * @returns {Promise<{ size: number, sha256: string, plainSize: number, headerLength: number, headerSha256: string }>}
 */
export async function encryptBody({ source, dest, expectedSize, recipients, signal }) {
  const encrypter = new Encrypter();
  for (const hex of recipients) encrypter.addRecipient(ageRecipient(Buffer.from(hex, 'hex')));

  const output = await open(dest, 'wx', 0o600);
  try {
    let plainSize = 0;
    const counted = /** @type {ReadableStream<Uint8Array>} */ (
      Readable.toWeb(source.createReadStream({ autoClose: false, start: 0 }))
    ).pipeThrough(
      new TransformStream({
        transform(chunk, controller) {
          if (signal?.aborted) throw new Error('Stopped.');
          plainSize += chunk.length;
          controller.enqueue(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.length));
        },
      }),
    );
    const encrypted = await encrypter.encrypt(counted);

    const hash = createHash('sha256');
    let size = 0;
    let headerLength = -1;
    /** @type {Buffer} */
    let prefix = Buffer.alloc(0);
    for await (const chunk of /** @type {AsyncIterable<Uint8Array>} */ (/** @type {unknown} */ (encrypted))) {
      if (signal?.aborted) throw new Error('Stopped.');
      if (headerLength < 0 && prefix.length < 1024 * 1024) {
        prefix = Buffer.concat([prefix, chunk]);
        headerLength = headerLengthOf(prefix);
      }
      hash.update(chunk);
      await output.write(chunk);
      size += chunk.length;
    }
    await output.sync();

    if (plainSize !== expectedSize) {
      throw new Error('The file changed while it was being sealed. Try again when nothing is writing to it.');
    }
    if (headerLength < 0 || size !== ciphertextSize(headerLength, plainSize)) {
      throw new Error('The encrypted file came out the wrong size. Nothing was uploaded.');
    }
    // The header's own hash goes into the seal request, so the code the Owner scans covers the header the Phone
    // unwraps the file key from (CONTRACT §1, §4.2 step 8).
    const headerSha256 = createHash('sha256').update(prefix.subarray(0, headerLength)).digest('hex');
    return { size, sha256: hash.digest('hex'), plainSize, headerLength, headerSha256 };
  } finally {
    await output.close();
  }
}
