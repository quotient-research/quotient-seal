// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// Test identities: a Quotient ID (secp256k1) and its Encryption key (X25519), made fresh in every test run.

import { randomBytes } from 'node:crypto';
import { x25519 } from '@noble/curves/ed25519.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { bech32Encode } from '../../src/bech32.js';

/** @param {Uint8Array} bytes */
export const hex = (bytes) => Buffer.from(bytes).toString('hex');

/**
 * Signs `text` the way the Phone signs a key statement: raw secp256k1 over SHA-256, 65 bytes r‖s‖v (v 27/28), low s.
 * @param {Uint8Array} secretKey
 * @param {string} text
 */
export function signRaw(secretKey, text) {
  const digest = sha256(new TextEncoder().encode(text));
  const recovered = secp256k1.sign(digest, secretKey, { prehash: false, lowS: true, format: 'recovered' });
  // noble's "recovered" format puts the recovery byte first.
  const out = new Uint8Array(65);
  out.set(recovered.subarray(1), 0);
  out[64] = 27 + recovered[0];
  return `0x${hex(out)}`;
}

/**
 * @param {string} did
 * @param {string} publicKeyHex
 * @param {number} index
 * @param {number} signedAt
 */
export function statementText(did, publicKeyHex, index, signedAt) {
  return [
    'quotient-sealed-key:v1',
    `did:${did.toLowerCase()}`,
    `x25519:${publicKeyHex.toLowerCase()}`,
    `index:${index}`,
    `signedAt:${signedAt}`,
  ].join('\n');
}

/**
 * A person: a DID, an X25519 identity usable with age-encryption and the age CLI, and a signed key statement.
 * @param {{ index?: number, signedAt?: number }} [options]
 */
export function makePerson(options = {}) {
  const walletKey = secp256k1.utils.randomSecretKey();
  const uncompressed = secp256k1.getPublicKey(walletKey, false);
  const did = `0x${hex(keccak_256(uncompressed.subarray(1)).subarray(12))}`;
  const x25519Secret = new Uint8Array(randomBytes(32));
  const x25519Public = x25519.getPublicKey(x25519Secret);
  const publicKey = hex(x25519Public);
  const index = options.index ?? 0;
  const signedAt = options.signedAt ?? 1765000000;
  const signature = signRaw(walletKey, statementText(did, publicKey, index, signedAt));
  return {
    did,
    walletKey,
    x25519Secret,
    publicKey,
    /** age identity string (AGE-SECRET-KEY-1…) for the age CLI and age-encryption's Decrypter. */
    ageIdentity: bech32Encode('age-secret-key-', x25519Secret).toUpperCase(),
    sealedKey: { publicKey, keyIndex: index, signedAt, signature },
  };
}

/**
 * The sealed-recipients entry the mainframe would list for `person`.
 * @param {ReturnType<typeof makePerson>} person
 * @param {{ userId: string, username: string, isOwner?: boolean, eligible?: boolean, ineligibleReason?: string | null, sealedKey?: unknown }} fields
 */
export function candidate(person, fields) {
  return {
    userId: fields.userId,
    username: fields.username,
    // The mainframe stores DIDs in checksum case; the tool must compare them case-insensitively.
    did: person.did.toUpperCase().replace('0X', '0x'),
    avatarUrl: null,
    isHost: false,
    isOwner: fields.isOwner ?? false,
    eligible: fields.eligible ?? true,
    ineligibleReason: fields.ineligibleReason ?? null,
    sealedKey: fields.sealedKey === undefined ? person.sealedKey : fields.sealedKey,
  };
}
