// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { identityToRecipient } from 'age-encryption';
import { ageRecipient, bech32Encode } from '../src/bech32.js';
import { isUsableX25519, keyStatementText, recoverSigner, verifyKeyStatement } from '../src/keys.js';
import { hex, makePerson, signRaw, statementText } from './helpers/identities.js';

test('the statement text is exactly the ADR 0003 §2 form', () => {
  assert.equal(
    keyStatementText('0xABCdef0000000000000000000000000000000001', 'AB'.repeat(32), 3, 1765000000),
    `quotient-sealed-key:v1\ndid:0xabcdef0000000000000000000000000000000001\nx25519:${'ab'.repeat(32)}\nindex:3\nsignedAt:1765000000`,
  );
});

test('a statement the DID signed verifies, whatever case the mainframe stores the DID in', () => {
  const p = makePerson();
  assert.deepEqual(verifyKeyStatement(p.sealedKey, p.did), { ok: true });
  assert.deepEqual(verifyKeyStatement(p.sealedKey, p.did.toUpperCase().replace('0X', '0x')), { ok: true });
});

test('v as 0/1 is accepted as well as 27/28', () => {
  const p = makePerson();
  const sig = p.sealedKey.signature;
  const v = Number.parseInt(sig.slice(130), 16) - 27;
  const raw = `${sig.slice(0, 130)}${v.toString(16).padStart(2, '0')}`;
  assert.deepEqual(verifyKeyStatement({ ...p.sealedKey, signature: raw }, p.did), { ok: true });
});

test('a statement signed by someone else is refused', () => {
  const p = makePerson();
  const other = makePerson();
  assert.equal(verifyKeyStatement(p.sealedKey, other.did).ok, false);
});

test('a statement with any field changed is refused', () => {
  const p = makePerson();
  assert.equal(verifyKeyStatement({ ...p.sealedKey, keyIndex: 1 }, p.did).ok, false);
  assert.equal(verifyKeyStatement({ ...p.sealedKey, signedAt: p.sealedKey.signedAt + 1 }, p.did).ok, false);
  const otherKey = hex(randomBytes(32));
  assert.equal(verifyKeyStatement({ ...p.sealedKey, publicKey: otherKey }, p.did).ok, false);
});

test('a high-s signature is refused even though it recovers', () => {
  const p = makePerson();
  const sig = p.sealedKey.signature;
  const n = BigInt('0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141');
  const s = BigInt(`0x${sig.slice(66, 130)}`);
  const highS = (n - s).toString(16).padStart(64, '0');
  const v = Number.parseInt(sig.slice(130), 16) === 27 ? '1c' : '1b';
  const flipped = `${sig.slice(0, 66)}${highS}${v}`;
  assert.equal(recoverSigner(statementText(p.did, p.publicKey, 0, p.sealedKey.signedAt), flipped), null);
  assert.equal(verifyKeyStatement({ ...p.sealedKey, signature: flipped }, p.did).ok, false);
});

test('an EIP-191 personal_sign signature over the statement is refused', async () => {
  const { keccak_256 } = await import('@noble/hashes/sha3.js');
  const { secp256k1 } = await import('@noble/curves/secp256k1.js');
  const p = makePerson();
  const text = statementText(p.did, p.publicKey, 0, p.sealedKey.signedAt);
  const msg = new TextEncoder().encode(`\u0019Ethereum Signed Message:\n${text.length}${text}`);
  const rec = secp256k1.sign(keccak_256(msg), p.walletKey, { prehash: false, format: 'recovered' });
  const sig = `0x${hex(rec.subarray(1))}${(27 + rec[0]).toString(16)}`;
  assert.equal(verifyKeyStatement({ ...p.sealedKey, signature: sig }, p.did).ok, false);
});

test('malformed statements are refused, not thrown', () => {
  const p = makePerson();
  for (const bad of [
    { ...p.sealedKey, signature: p.sealedKey.signature.slice(2) },
    { ...p.sealedKey, signature: `${p.sealedKey.signature.slice(0, 130)}05` },
    { ...p.sealedKey, signature: `0x${'00'.repeat(65)}` },
    { ...p.sealedKey, publicKey: 'zz'.repeat(32) },
    { ...p.sealedKey, publicKey: 'ab'.repeat(31) },
    { ...p.sealedKey, keyIndex: -1 },
    { ...p.sealedKey, keyIndex: 2 ** 31 },
    { ...p.sealedKey, keyIndex: '0' },
    { ...p.sealedKey, signedAt: 1.5 },
    null,
    'statement',
  ]) {
    assert.equal(verifyKeyStatement(/** @type {any} */ (bad), p.did).ok, false, JSON.stringify(bad));
  }
  assert.equal(verifyKeyStatement(p.sealedKey, 'not-a-did').ok, false);
});

test('an all-zero or low-order X25519 key is refused, even when properly signed', () => {
  assert.equal(isUsableX25519(new Uint8Array(32)), false);
  // A point of order 8 (from the libsodium blocklist).
  const lowOrder = Buffer.from('e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800', 'hex');
  assert.equal(isUsableX25519(lowOrder), false);
  const one = new Uint8Array(32);
  one[0] = 1;
  assert.equal(isUsableX25519(one), false);
  assert.equal(isUsableX25519(makePersonKey()), true);

  const p = makePerson();
  const zeroKey = '00'.repeat(32);
  const signature = signRaw(p.walletKey, statementText(p.did, zeroKey, 0, 1765000000));
  const result = verifyKeyStatement({ publicKey: zeroKey, keyIndex: 0, signedAt: 1765000000, signature }, p.did);
  assert.equal(result.ok, false);
});

function makePersonKey() {
  return Buffer.from(makePerson().publicKey, 'hex');
}

test('bech32 encoding matches age-encryption for recipients', async () => {
  const p = makePerson();
  assert.equal(ageRecipient(Buffer.from(p.publicKey, 'hex')), await identityToRecipient(p.ageIdentity));
  assert.match(ageRecipient(Buffer.from(p.publicKey, 'hex')), /^age1[02-9ac-hj-np-z]{58}$/);
});

test('bech32 matches the BIP-173 test vector', () => {
  // BIP-173 lists "a12uel5l" as a valid string: prefix "a", no data.
  assert.equal(bech32Encode('a', new Uint8Array(0)), 'a12uel5l');
});
