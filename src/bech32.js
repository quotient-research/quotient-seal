// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// Bech32 (BIP-173) encoding, the text form of age keys (`age1…`). Encoding only: the tool never parses a key from
// text. The tests check the output against age-encryption's own encoder and the age CLI.

const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const GENERATOR = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

/** @param {number[]} values */
function polymod(values) {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= GENERATOR[i];
  }
  return chk;
}

/** @param {string} prefix */
function expandPrefix(prefix) {
  const out = [];
  for (const c of prefix) out.push(c.charCodeAt(0) >>> 5);
  out.push(0);
  for (const c of prefix) out.push(c.charCodeAt(0) & 31);
  return out;
}

/** @param {Uint8Array} bytes */
function toWords(bytes) {
  const words = [];
  let acc = 0;
  let bits = 0;
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      words.push((acc >>> bits) & 31);
    }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0) words.push((acc << (5 - bits)) & 31);
  return words;
}

/**
 * Lowercase bech32 of `bytes` under `prefix` (lowercase). No length limit, as age uses it.
 * @param {string} prefix
 * @param {Uint8Array} bytes
 */
export function bech32Encode(prefix, bytes) {
  if (!/^[\x21-\x7e]+$/.test(prefix) || prefix !== prefix.toLowerCase()) throw new TypeError('Invalid bech32 prefix');
  const words = toWords(bytes);
  const mod = polymod([...expandPrefix(prefix), ...words, 0, 0, 0, 0, 0, 0]) ^ 1;
  const checksum = Array.from({ length: 6 }, (_, i) => (mod >>> (5 * (5 - i))) & 31);
  return `${prefix}1${[...words, ...checksum].map((w) => CHARSET[w]).join('')}`;
}

/**
 * The age recipient string (`age1…`) for a raw 32-byte X25519 public key.
 * @param {Uint8Array} publicKey
 */
export function ageRecipient(publicKey) {
  if (publicKey.length !== 32) throw new TypeError('An X25519 public key is 32 bytes');
  return bech32Encode('age', publicKey);
}
