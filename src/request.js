// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// The seal request (CONTRACT §1): what the computer asks the Owner's Phone to seal. It is encrypted to the Owner's
// key alone, so the mainframe never reads the name or type.

import { extname } from 'node:path';
import { Encrypter } from 'age-encryption';
import { ageRecipient } from './bech32.js';
import { isDid, isKeyIndex } from './keys.js';

export const MAX_PLAIN_SIZE = 4 * 1024 ** 3 - 1024 ** 2;
export const MAX_REQUEST_BYTES = 16 * 1024;
export const MAX_RECIPIENTS = 64;

const GUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const HEX64 = /^[0-9a-fA-F]{64}$/;
const NAME_REPLACED =
  // biome-ignore lint/suspicious/noControlCharactersInRegex: the Phone’s name rule replaces control characters
  /[\\/\u0000-\u001f\u007f-\u009f\u061c\u200b\u200e\u200f\u2028\u2029\u202a-\u202e\u2060\u2066-\u2069\ufeff]/g;
const MIME = /^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*$/;

/** A small table for common files; anything else is application/octet-stream unless --type says otherwise. */
const TYPES = /** @type {Record<string, string>} */ ({
  '.7z': 'application/x-7z-compressed',
  '.aac': 'audio/aac',
  '.avi': 'video/x-msvideo',
  '.bmp': 'image/bmp',
  '.csv': 'text/csv',
  '.doc': 'application/msword',
  '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  '.epub': 'application/epub+zip',
  '.flac': 'audio/flac',
  '.gif': 'image/gif',
  '.gz': 'application/gzip',
  '.heic': 'image/heic',
  '.htm': 'text/html',
  '.html': 'text/html',
  '.jpeg': 'image/jpeg',
  '.jpg': 'image/jpeg',
  '.json': 'application/json',
  '.key': 'application/vnd.apple.keynote',
  '.m4a': 'audio/mp4',
  '.md': 'text/markdown',
  '.mkv': 'video/x-matroska',
  '.mov': 'video/quicktime',
  '.mp3': 'audio/mpeg',
  '.mp4': 'video/mp4',
  '.numbers': 'application/vnd.apple.numbers',
  '.odt': 'application/vnd.oasis.opendocument.text',
  '.ogg': 'audio/ogg',
  '.pages': 'application/vnd.apple.pages',
  '.pdf': 'application/pdf',
  '.png': 'image/png',
  '.ppt': 'application/vnd.ms-powerpoint',
  '.pptx': 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  '.rtf': 'application/rtf',
  '.svg': 'image/svg+xml',
  '.tar': 'application/x-tar',
  '.tif': 'image/tiff',
  '.tiff': 'image/tiff',
  '.txt': 'text/plain',
  '.wav': 'audio/wav',
  '.webm': 'video/webm',
  '.webp': 'image/webp',
  '.xls': 'application/vnd.ms-excel',
  '.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  '.xml': 'application/xml',
  '.zip': 'application/zip',
});

/**
 * The name the Phone will show: `/`, `\`, C0 and C1 control characters (U+0000–U+001F, U+007F–U+009F), the
 * Unicode bidirectional controls (U+061C, U+200E, U+200F, U+202A–U+202E, U+2066–U+2069), the line and paragraph
 * separators (U+2028, U+2029) and the invisible U+200B, U+2060 and U+FEFF become `_`, cut to 255 UTF-16 code units
 * without splitting a surrogate pair. A bidirectional control could make "invoice\u202Efdp.exe" read as a PDF on the
 * approval screen, and a separator or an invisible character can push the real extension out of sight; the Phone
 * refuses a request whose name holds one (CONTRACT §1).
 * @param {string} name
 */
export function cleanFileName(name) {
  const replaced = name.replace(NAME_REPLACED, '_');
  let out = '';
  for (const ch of replaced) {
    if (out.length + ch.length > 255) break;
    out += ch;
  }
  if (out.length === 0) throw new Error('The file needs a name.');
  return out;
}

/**
 * The MIME type: `explicit` (lowercased) when given, else from the extension, else application/octet-stream.
 * @param {string} fileName
 * @param {string} [explicit]
 */
export function typeFor(fileName, explicit) {
  if (explicit !== undefined) {
    const type = explicit.toLowerCase();
    if (type.length < 1 || type.length > 100 || !MIME.test(type)) {
      throw new Error('--type must be a plain MIME type such as application/pdf (no parameters).');
    }
    return type;
  }
  return TYPES[extname(fileName).toLowerCase()] ?? 'application/octet-stream';
}

/**
 * @typedef {{ did: string, x25519: string, index: number }} RequestRecipient
 * @typedef {{
 *   serverId: string, folderId: string, fileId: string, sender: string, recipients: RequestRecipient[],
 *   name: string, type: string, size: number, bodySha256: string, headerSha256: string, createdAt: number
 * }} SealRequestFields
 */

/**
 * The seal request's UTF-8 JSON bytes, keys in the contract's order and nothing else. Refuses anything the Phone
 * would refuse.
 * @param {SealRequestFields} f
 * @returns {Uint8Array}
 */
export function buildSealRequest(f) {
  const fail = (/** @type {string} */ what) => {
    throw new Error(`Can't build the seal request: ${what}.`);
  };
  if (typeof f.serverId !== 'string' || f.serverId.length < 1 || f.serverId.length > 100) fail('bad serverId');
  if (!GUID.test(f.folderId)) fail('bad Qfolder id');
  if (!GUID.test(f.fileId)) fail('bad file id');
  if (!isDid(f.sender)) fail('bad sender');
  const sender = f.sender.toLowerCase();
  if (!Array.isArray(f.recipients) || f.recipients.length < 2) fail('it needs the Owner and at least one other person');
  if (f.recipients.length > MAX_RECIPIENTS) fail(`at most ${MAX_RECIPIENTS} people in all`);
  const recipients = f.recipients.map((r) => {
    if (!isDid(r.did) || !HEX64.test(r.x25519) || !isKeyIndex(r.index)) fail('a recipient is malformed');
    return { did: r.did.toLowerCase(), x25519: r.x25519.toLowerCase(), index: r.index };
  });
  if (recipients[0].did !== sender) fail('the Owner must come first');
  if (new Set(recipients.map((r) => r.did)).size !== recipients.length) fail('someone is listed twice');
  if (typeof f.name !== 'string' || f.name.length < 1 || f.name.length > 255 || cleanFileName(f.name) !== f.name) {
    fail('bad name');
  }
  if (typeof f.type !== 'string' || f.type.length > 100 || !MIME.test(f.type)) fail('bad type');
  if (!Number.isSafeInteger(f.size) || f.size < 0 || f.size > MAX_PLAIN_SIZE) fail('bad size');
  if (!HEX64.test(f.bodySha256)) fail('bad body hash');
  if (!HEX64.test(f.headerSha256)) fail('bad header hash');
  if (!Number.isSafeInteger(f.createdAt) || f.createdAt < 0) fail('bad time');

  const request = {
    v: 1,
    kind: 'quotient-seal-request',
    serverId: f.serverId.toLowerCase(),
    folderId: f.folderId.toLowerCase(),
    fileId: f.fileId.toLowerCase(),
    sender,
    recipients,
    name: f.name,
    type: f.type,
    size: f.size,
    bodySha256: f.bodySha256.toLowerCase(),
    headerSha256: f.headerSha256.toLowerCase(),
    createdAt: f.createdAt,
  };
  return new TextEncoder().encode(JSON.stringify(request));
}

/**
 * The request as a binary age file for the Owner's key alone, at most 16 KiB.
 * @param {Uint8Array} requestBytes
 * @param {string} ownerX25519Hex
 */
export async function encryptSealRequest(requestBytes, ownerX25519Hex) {
  const e = new Encrypter();
  e.addRecipient(ageRecipient(Buffer.from(ownerX25519Hex, 'hex')));
  const sealed = await e.encrypt(requestBytes);
  if (sealed.length > MAX_REQUEST_BYTES) {
    throw new Error('The seal request is larger than 16 KiB. Choose fewer people or a shorter file name.');
  }
  return sealed;
}
