// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// Sealing a file (CONTRACT §5): check the people, encrypt, write the seal request, upload, show the code, wait.

import { createHash, randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';
import { basename, join, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { ciphertextSize, encryptBody, makeTempDir, openInput } from './body.js';
import { HttpError } from './http.js';
import { sealLink } from './link.js';
import { GUID, requestStatus, resolveFolder, sealedRecipients, serverInfo } from './mainframe.js';
import { pinKeys, pinPeople, refuseChanged, setAnchor, updatePins } from './pins.js';
import { encodePng } from './png.js';
import { qrMatrix, renderTerminal } from './qr.js';
import { chooseRecipients } from './recipients.js';
import { buildSealRequest, cleanFileName, encryptSealRequest, MAX_PLAIN_SIZE, typeFor } from './request.js';

/** The mainframe's cap on a sealed body (`Uploads:SealedMaxBytes`, 4 GiB by default). */
export const MAX_BODY_SIZE = 4 * 1024 ** 3;
/** How long the mainframe keeps a waiting request (`ChunkedUpload:SealRequestHours`, CONTRACT §3.1). */
const REQUEST_HOURS = 24;
const UPLOAD_ATTEMPTS = 4;
const POLL_FAILURES_ALLOWED = 20;

export const EXIT = { sealed: 0, error: 1, declined: 2, expired: 3, failed: 3, stopped: 4, waiting: 4 };

export const INSTRUCTIONS = [
  'Open the Terminal app on your phone and scan this code, or point your camera at it.',
  'Check the file name and the people, then tap Seal.',
];

/**
 * @typedef {{
 *   client: import('./http.js').Client, out: import('./output.js').Output, configDir: string,
 *   origin: string, owner?: string,
 *   file: string, folder: string, to: string[], type?: string, qrPath?: string, noWait: boolean,
 *   waitMinutes?: number, acceptKeyChanges: string[], acceptIdChanges?: string[], acceptOwnerChange?: string,
 *   followLinks?: boolean, color: boolean, signal?: AbortSignal, pollIntervalMs: number, retryDelayMs: number
 * }} SealOptions
 */

/** @param {number} bytes */
function size(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB'];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return `${value.toFixed(value < 10 ? 1 : 0)} ${units[unit]}`;
}

/** @param {AbortSignal | undefined} signal */
function checkStopped(signal) {
  if (signal?.aborted) throw new StoppedError();
}

export class StoppedError extends Error {
  constructor() {
    super('Stopped.');
    this.name = 'StoppedError';
  }
}

/**
 * Seals `options.file` and waits for the Owner. Resolves with the exit code.
 * @param {SealOptions} o
 */
export async function seal(o) {
  // The file is opened once, here, and everything after reads that handle.
  const input = await openInput(o.file, { followLinks: o.followLinks });
  try {
    return await sealOpened(o, input);
  } finally {
    await input.handle.close();
  }
}

/**
 * @param {SealOptions} o
 * @param {{ handle: import('node:fs/promises').FileHandle, size: number }} input
 */
async function sealOpened(o, input) {
  const { client, out, signal } = o;

  // What the file is, before anything is sent.
  const info = { size: input.size };
  if (info.size > MAX_PLAIN_SIZE) throw new Error('Sealed files can be at most 4 GB (less 1 MB).');
  const name = cleanFileName(basename(o.file));
  const type = typeFor(name, o.type);
  // Refuse a --qr path that is taken now, not after the upload; writeQr checks again when it creates the file.
  const qrPng = o.qrPath ? await newQrPath(o.qrPath) : null;

  // Who it is for, checked here and not on the Mainframe's word.
  const { serverId } = await serverInfo(client, signal);
  const folder = await resolveFolder(client, o.folder, signal);
  const candidates = await sealedRecipients(client, folder.id, signal);
  const { pins, chosen } = await updatePins(o.configDir, (pins) => {
    const chosen = chooseRecipients({
      candidates,
      to: o.to,
      serverId,
      pins,
      origin: o.origin,
      configuredOwner: o.owner,
      acceptKeyChanges: o.acceptKeyChanges,
      acceptIdChanges: o.acceptIdChanges,
      acceptOwnerChange: o.acceptOwnerChange,
    });
    // Which Mainframe and which Owner this address means is remembered at once, so every later run is held to it.
    if (chosen.anchor) setAnchor(pins, o.origin, chosen.anchor);
    return { pins, chosen };
  });
  const { owner, recipients, firstContact, ownerChangeAccepted, newPeople } = chosen;
  // An age header is the version line, one 98-byte X25519 stanza per person and the MAC line, so the encrypted size is
  // known before encrypting: refuse a file that would end up over the Mainframe's limit now, not after 4 GB of work.
  if (ciphertextSize(22 + 98 * recipients.length + 48, info.size) > MAX_BODY_SIZE) {
    throw new Error('Encrypted, this file would be over the Mainframe’s 4 GB limit.');
  }
  const others = recipients.slice(1);
  out.note(`Sealing ${name} (${size(info.size)}, ${type}) in ${folder.name || folder.id}`);
  out.note(`for ${others.map((r) => r.username || r.did).join(', ')} and the Owner (${owner.username || owner.did}).`);
  if (firstContact) announceFirstContact(o, serverId, owner);
  if (ownerChangeAccepted) {
    out.note(`Accepted ${owner.username || 'the Owner'} (${owner.did}) as this Mainframe's Owner from now on.`);
  }
  if (newPeople.length) announceNewPeople(out, newPeople);
  checkStopped(signal);

  const fileId = randomUUID();
  /** @type {string | null} */
  let uploadId = null;
  let shown = false;
  const temp = await makeTempDir();
  try {
    out.note('Encrypting…');
    const body = await encryptBody({
      source: input.handle,
      dest: join(temp.dir, 'body.age'),
      expectedSize: info.size,
      recipients: recipients.map((r) => r.x25519),
      signal,
    });
    if (body.size > MAX_BODY_SIZE) throw new Error('Encrypted, this file would be over the Mainframe’s 4 GB limit.');

    const request = await encryptSealRequest(
      buildSealRequest({
        serverId,
        folderId: folder.id,
        fileId,
        sender: owner.did,
        recipients: recipients.map((r) => ({ did: r.did, x25519: r.x25519, index: r.index })),
        name,
        type,
        size: body.plainSize,
        bodySha256: body.sha256,
        headerSha256: body.headerSha256,
        createdAt: Math.floor(Date.now() / 1000),
      }),
      owner.x25519,
    );
    const requestHash = createHash('sha256').update(request).digest();
    checkStopped(signal);

    const init = await client.post(
      '/api/uploads/init',
      {
        fileName: `${fileId}.age`,
        fileSize: body.size,
        mimeType: 'application/octet-stream',
        folderId: folder.id,
        fileType: 8,
        sealed: {
          fileId,
          recipientUserIds: recipients.map((r) => r.userId),
          request: Buffer.from(request).toString('base64'),
          bodySha256: body.sha256,
        },
      },
      { signal },
    );
    const id = typeof init?.uploadId === 'string' ? init.uploadId.toLowerCase() : '';
    if (!GUID.test(id)) throw new Error('The Mainframe answered with an upload id quotient-seal doesn’t recognise.');
    uploadId = id;
    const chunkSize = init.chunkSize;
    const totalChunks = Math.ceil(body.size / chunkSize);
    if (
      !Number.isSafeInteger(chunkSize) ||
      chunkSize < 1 ||
      chunkSize > 64 * 1024 * 1024 ||
      init.totalChunks !== totalChunks
    ) {
      throw new Error('The Mainframe asked for chunks quotient-seal can’t send.');
    }

    await uploadChunks(o, id, join(temp.dir, 'body.age'), body.size, chunkSize, totalChunks);
    temp.removeSync();

    await updatePins(o.configDir, (latest) => {
      refuseChanged(latest, pins, o.origin, serverId, recipients);
      pinKeys(latest, serverId, recipients);
      pinPeople(latest, serverId, recipients);
    });

    const link = sealLink({ serverId, uploadId: id, requestHash });
    const matrix = qrMatrix(link);
    if (qrPng) await writeQr(qrPng, encodePng(matrix));
    shown = true;
    out.event({ event: 'waiting', uploadId: id, link, qrPng });
    out.printCode(renderTerminal(matrix, { color: o.color }));
    out.print('');
    out.print(INSTRUCTIONS.join('\n'));
    out.print('');
    out.print(`Link: ${link}`);
    if (qrPng) out.print(`QR code image: ${qrPng}`);

    if (o.noWait) return stopped(out, id);
    out.note(
      `Waiting for the Owner's phone. Ctrl-C stops waiting; the request stays on the Mainframe for up to ${REQUEST_HOURS} hours.`,
    );
    return await waitForResult(o, id, folder.name || folder.id);
  } catch (err) {
    if (uploadId && !shown) await cancelQuietly(o, uploadId);
    if (err instanceof StoppedError || (signal?.aborted && !shown)) {
      if (shown && uploadId) return stopped(out, uploadId);
      throw new Error(uploadId ? 'Stopped. The upload was cancelled.' : 'Stopped. Nothing was sent.');
    }
    throw err;
  } finally {
    temp.removeSync();
  }
}

/**
 * Says, in text and as a JSON event, that this is the first contact with this address: from now on quotient-seal
 * holds it to this serverId and this Owner.
 * @param {SealOptions} o
 * @param {string} serverId
 * @param {import('./recipients.js').Chosen} owner
 */
function announceFirstContact(o, serverId, owner) {
  o.out.event({ event: 'first-contact', serverId, owner: owner.did });
  const who = `${owner.username || 'the Owner'} (${owner.did})`;
  o.out.note(
    o.owner
      ? `First contact with the Mainframe at ${o.origin} (serverId ${serverId}). Its Owner is ${who}, the Owner you configured.`
      : [
          `First contact with the Mainframe at ${o.origin}: it answers as serverId ${serverId} and lists ${who} as its Owner.`,
          'quotient-seal takes that on trust this once, and from now on refuses another Mainframe or Owner at this address.',
          'To be sure, compare it with the Owner’s Quotient ID in the Terminal app: a Qfolder’s Guests and permissions, on the Owner’s entry, which shows the first and last characters (such as 0x71C7…976F).',
          'Once it matches, set QUOTIENT_OWNER (or "owner" in the config file) to it, so even a first contact is checked.',
        ].join('\n'),
  );
}

/**
 * Says, before anything is encrypted, who quotient-seal is sealing for here for the first time, on the Mainframe's word.
 * @param {import('./output.js').Output} out
 * @param {import('./recipients.js').Chosen[]} people
 */
function announceNewPeople(out, people) {
  out.event({ event: 'first-contact-people', people: people.map((p) => ({ username: p.username, did: p.did })) });
  out.note(
    [
      'First time sealing for these people on this Mainframe. Their Quotient IDs come from the Mainframe’s list,',
      'taken on trust this once and remembered from now on:',
      ...people.map((p) => `  ${p.username || '(no name)'}  ${p.did}`),
      'To be sure, use --to with the Quotient ID (0x…) each person gave you.',
    ].join('\n'),
  );
}

/** @param {string} path */
const qrTaken = (path) =>
  new Error(
    `${path} already exists. quotient-seal writes the QR code only to a new file, so nobody can swap the image or ` +
      'point the path elsewhere. Choose a new path, ideally in a new private directory (mktemp -d).',
  );

/**
 * The absolute --qr path, refused when something (a file, a directory, a link) is already there.
 * @param {string} path
 */
async function newQrPath(path) {
  const full = resolve(path);
  if (await lstat(full).catch(() => null)) throw qrTaken(full);
  return full;
}

/**
 * Writes the PNG to a new file readable only by this user. O_EXCL with O_CREAT refuses anything already at the path,
 * a link included (another user on a shared computer could have planted one), and O_NOFOLLOW says so twice.
 * @param {string} path
 * @param {Uint8Array} png
 */
async function writeQr(path, png) {
  /** @type {import('node:fs/promises').FileHandle} */
  let handle;
  try {
    handle = await open(
      path,
      constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0),
      0o600,
    );
  } catch (err) {
    const code = /** @type {NodeJS.ErrnoException} */ (err).code;
    if (code === 'EEXIST' || code === 'ELOOP') throw qrTaken(path);
    throw new Error(`Can't write the QR code to ${path} (${code ?? 'unknown error'}).`);
  }
  try {
    await handle.writeFile(png);
  } finally {
    await handle.close();
  }
}

/**
 * @param {import('./output.js').Output} out
 * @param {string} uploadId
 */
function stopped(out, uploadId) {
  out.event({ event: 'stopped', uploadId });
  out.note(
    `Stopped waiting. The request stays on the Mainframe until the Owner seals or declines it, or it expires. Check it with: quotient-seal status ${uploadId}`,
  );
  return EXIT.stopped;
}

/**
 * Best effort: a request whose code was never shown can't be approved, so it shouldn't wait for 24 hours.
 * @param {SealOptions} o
 * @param {string} uploadId
 */
async function cancelQuietly(o, uploadId) {
  try {
    await o.client.del(`/api/uploads/${uploadId}`, { timeoutMs: 5000 });
  } catch {
    o.out.note(`Couldn't cancel upload ${uploadId}; it expires on its own.`);
  }
}

/**
 * Runs `request` again, a few times, while the Mainframe is busy or can't be reached.
 * @template T
 * @param {SealOptions} o
 * @param {() => Promise<T>} request
 * @returns {Promise<T>}
 */
async function withRetries(o, request) {
  for (let attempt = 1; ; attempt++) {
    checkStopped(o.signal);
    try {
      return await request();
    } catch (err) {
      checkStopped(o.signal);
      if (!(err instanceof HttpError) || attempt >= UPLOAD_ATTEMPTS) throw err;
      const { status } = err;
      if (status !== undefined && status !== 408 && status !== 429 && status < 500) throw err;
      await sleep(o.retryDelayMs * 2 ** (attempt - 1));
    }
  }
}

/**
 * Sends the body in chunks, then checks the Mainframe has them all. Each request is tried a few times.
 * @param {SealOptions} o
 * @param {string} uploadId
 * @param {string} path
 * @param {number} total
 * @param {number} chunkSize
 * @param {number} count
 */
async function uploadChunks(o, uploadId, path, total, chunkSize, count) {
  const handle = await open(path, 'r');
  try {
    /** @param {number} index */
    const send = async (index) => {
      const length = Math.min(chunkSize, total - index * chunkSize);
      const bytes = Buffer.alloc(length);
      await handle.read(bytes, 0, length, index * chunkSize);
      await withRetries(o, () =>
        o.client.put(`/api/uploads/${uploadId}/chunks/${index}`, bytes, { signal: o.signal, timeoutMs: 10 * 60_000 }),
      );
    };
    const missingChunks = async () => (await withRetries(o, () => requestStatus(o.client, uploadId, o.signal))).missing;
    let reported = 0;
    for (let i = 0; i < count; i++) {
      await send(i);
      const percent = Math.floor(((i + 1) * 100) / count);
      if (percent >= reported + 10 || i === count - 1) {
        o.out.note(`Uploading… ${percent}%`);
        reported = percent;
      }
    }
    const missing = await missingChunks();
    for (const i of missing) {
      if (i < 0 || i >= count) throw new Error('The Mainframe reported a chunk that doesn’t exist.');
      await send(i);
    }
    if (missing.length && (await missingChunks()).length) {
      throw new Error('The Mainframe is still missing part of the upload.');
    }
  } finally {
    await handle.close();
  }
}

/**
 * Polls until the Owner seals or declines, the request ends, or waiting stops.
 * @param {SealOptions} o
 * @param {string} uploadId
 * @param {string} folderName
 */
async function waitForResult(o, uploadId, folderName) {
  const { out } = o;
  const deadline = Date.now() + (o.waitMinutes ?? REQUEST_HOURS * 60 + 5) * 60_000;
  let failures = 0;
  for (;;) {
    if (o.signal?.aborted || Date.now() >= deadline) return stopped(out, uploadId);
    /** @type {Awaited<ReturnType<typeof requestStatus>>} */
    let status;
    try {
      status = await requestStatus(o.client, uploadId, o.signal);
      failures = 0;
    } catch (err) {
      if (o.signal?.aborted) return stopped(out, uploadId);
      const httpStatus = err instanceof HttpError ? err.status : undefined;
      const transient =
        err instanceof HttpError && (httpStatus === undefined || httpStatus === 429 || httpStatus >= 500);
      if (!transient || ++failures > POLL_FAILURES_ALLOWED) throw err;
      status = { state: 'waiting', fileId: null, missing: [] };
    }
    if (status.state !== 'waiting') return report(out, uploadId, status.state, status.fileId, folderName);
    try {
      await sleep(Math.min(o.pollIntervalMs, Math.max(0, deadline - Date.now())), undefined, { signal: o.signal });
    } catch {
      return stopped(out, uploadId);
    }
  }
}

/**
 * Prints the outcome and returns its exit code.
 * @param {import('./output.js').Output} out
 * @param {string} uploadId
 * @param {import('./mainframe.js').State} state
 * @param {string | null} fileId
 * @param {string} [folderName]
 */
export function report(out, uploadId, state, fileId, folderName) {
  if (state === 'sealed') {
    out.event({ event: 'sealed', uploadId, fileId });
    out.print(`Sealed. It's in ${folderName ?? 'the Qfolder'}.${fileId ? ` File id ${fileId}.` : ''}`);
  } else if (state === 'declined') {
    out.event({ event: 'declined', uploadId });
    out.print('Not sealed: the Owner declined it. The upload was deleted.');
  } else if (state === 'expired') {
    out.event({ event: 'expired', uploadId });
    out.print('Not sealed: the request expired before the Owner sealed it. The upload was deleted.');
  } else if (state === 'failed') {
    out.event({ event: 'failed', uploadId });
    out.print('Not sealed: the Mainframe couldn’t complete it, or the upload was cancelled.');
  } else {
    out.event({ event: 'waiting', uploadId });
    out.print('Still waiting for the Owner to seal or decline it.');
  }
  return EXIT[state];
}
