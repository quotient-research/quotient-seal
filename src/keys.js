// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// Key statements (ecosystem ADR 0003 §2). The mainframe lists each person's Encryption key with a statement their
// Quotient ID signed. The tool checks every statement itself and never trusts the mainframe's own check.

import { randomBytes } from 'node:crypto';
import { x25519 } from '@noble/curves/ed25519.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';

const HALF_ORDER = BigInt('0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0');
export const MAX_KEY_INDEX = 2 ** 31 - 1;

const DID = /^0x[0-9a-fA-F]{40}$/;
const KEY_HEX = /^[0-9a-fA-F]{64}$/;
const SIGNATURE = /^0x[0-9a-fA-F]{130}$/;

/** @param {unknown} value @returns {value is string} */
export const isDid = (value) => typeof value === 'string' && DID.test(value);

/** @param {unknown} value @returns {value is number} */
export const isKeyIndex = (value) =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= MAX_KEY_INDEX;

/**
 * The exact text a DID signs for its Encryption key.
 * @param {string} did
 * @param {string} publicKeyHex
 * @param {number} index
 * @param {number} signedAt
 */
export function keyStatementText(did, publicKeyHex, index, signedAt) {
  return [
    'quotient-sealed-key:v1',
    `did:${did.toLowerCase()}`,
    `x25519:${publicKeyHex.toLowerCase()}`,
    `index:${index}`,
    `signedAt:${signedAt}`,
  ].join('\n');
}

/**
 * The lowercase address a raw secp256k1 signature over SHA-256 of `text` recovers to, or null when the signature is
 * malformed, not low-s, or doesn't recover. The signature is `0x` + 65 bytes r‖s‖v, v being 0, 1, 27 or 28.
 * @param {string} text
 * @param {unknown} signature
 * @returns {string | null}
 */
export function recoverSigner(text, signature) {
  if (typeof signature !== 'string' || !SIGNATURE.test(signature)) return null;
  const r = BigInt(`0x${signature.slice(2, 66)}`);
  const s = BigInt(`0x${signature.slice(66, 130)}`);
  const v = Number.parseInt(signature.slice(130, 132), 16);
  if (![0, 1, 27, 28].includes(v) || s > HALF_ORDER) return null;
  try {
    const sig = new secp256k1.Signature(r, s, v >= 27 ? v - 27 : v);
    const point = sig.recoverPublicKey(sha256(new TextEncoder().encode(text)));
    const uncompressed = point.toBytes(false);
    return `0x${Buffer.from(keccak_256(uncompressed.subarray(1)).subarray(12)).toString('hex')}`;
  } catch {
    return null;
  }
}

/**
 * False for an all-zero key or any key of small order, which would make the shared secret predictable.
 * @param {Uint8Array} publicKey
 */
export function isUsableX25519(publicKey) {
  if (publicKey.length !== 32 || publicKey.every((b) => b === 0)) return false;
  try {
    // A clamped scalar is a multiple of 8, so any small-order point gives the all-zero result, which noble refuses.
    const shared = x25519.scalarMult(new Uint8Array(randomBytes(32)), publicKey);
    return !shared.every((b) => b === 0);
  } catch {
    return false;
  }
}

/**
 * @typedef {{ publicKey: unknown, keyIndex: unknown, signedAt: unknown, signature: unknown }} KeyStatement
 * @typedef {{ ok: true } | { ok: false, reason: string }} Verdict
 */

/**
 * Checks that `did` signed `statement` and that its key is usable.
 * @param {unknown} statement
 * @param {unknown} did
 * @returns {Verdict}
 */
export function verifyKeyStatement(statement, did) {
  if (!isDid(did)) return { ok: false, reason: 'the Quotient ID is malformed' };
  if (typeof statement !== 'object' || statement === null) return { ok: false, reason: 'there is no key statement' };
  const s = /** @type {KeyStatement} */ (statement);
  if (typeof s.publicKey !== 'string' || !KEY_HEX.test(s.publicKey))
    return { ok: false, reason: 'the key is malformed' };
  if (!isKeyIndex(s.keyIndex)) return { ok: false, reason: 'the key index is malformed' };
  if (typeof s.signedAt !== 'number' || !Number.isSafeInteger(s.signedAt) || s.signedAt < 0) {
    return { ok: false, reason: 'the signing time is malformed' };
  }
  const signer = recoverSigner(keyStatementText(did, s.publicKey, s.keyIndex, s.signedAt), s.signature);
  if (signer === null || signer !== did.toLowerCase()) {
    return { ok: false, reason: 'the key statement doesn’t verify against their Quotient ID' };
  }
  if (!isUsableX25519(Buffer.from(s.publicKey, 'hex'))) return { ok: false, reason: 'the key is not a usable key' };
  return { ok: true };
}
