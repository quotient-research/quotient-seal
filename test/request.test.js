// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Decrypter } from 'age-encryption';
import {
  buildSealRequest,
  cleanFileName,
  encryptSealRequest,
  MAX_PLAIN_SIZE,
  MAX_REQUEST_BYTES,
  typeFor,
} from '../src/request.js';
import { makePerson } from './helpers/identities.js';

test('the name replaces slashes, backslashes and control characters with _ (the Phone’s rule)', () => {
  assert.equal(cleanFileName('report.pdf'), 'report.pdf');
  assert.equal(cleanFileName('a\\b/c\u0000d\u001fe\u007ff.txt'), 'a_b_c_d_e_f.txt');
  assert.equal(cleanFileName('Zoë 写真.jpg'), 'Zoë 写真.jpg');
  // Bidirectional controls could make a name read as another extension; C1 controls go too.
  assert.equal(cleanFileName('invoice\u202Efdp.exe'), 'invoice_fdp.exe');
  assert.equal(cleanFileName('a\u2066b\u2069c\u200Fd\u061Ce\u0085f'), 'a_b_c_d_e_f'); // Line and paragraph separators and invisible characters could hide part of the name or its real extension.
  assert.equal(cleanFileName('a\u2028b\u2029c\u200Bd\u2060e\uFEFFf'), 'a_b_c_d_e_f');
  assert.equal(cleanFileName('report.pdf\u2028\u2028.exe'), 'report.pdf__.exe');
});

test('the name is cut to 255 characters without splitting a surrogate pair', () => {
  assert.equal(cleanFileName('a'.repeat(300)).length, 255);
  const emoji = `${'a'.repeat(254)}🙂🙂`;
  const cut = cleanFileName(emoji);
  assert.equal(cut, 'a'.repeat(254));
  assert.equal(cleanFileName(`${'a'.repeat(253)}🙂🙂`), `${'a'.repeat(253)}🙂`);
});

test('an empty name is refused', () => {
  assert.throws(() => cleanFileName(''));
});

test('the type comes from --type, else the extension, else application/octet-stream', () => {
  assert.equal(typeFor('a.pdf'), 'application/pdf');
  assert.equal(typeFor('A.JPG'), 'image/jpeg');
  assert.equal(typeFor('notes.txt'), 'text/plain');
  assert.equal(typeFor('archive.unknownext'), 'application/octet-stream');
  assert.equal(typeFor('Makefile'), 'application/octet-stream');
  assert.equal(typeFor('a.pdf', 'Text/Markdown'), 'text/markdown');
  assert.equal(typeFor('a.bin', 'application/vnd.example+json'), 'application/vnd.example+json');
});

test('a --type that is not a plain MIME type is refused', () => {
  for (const bad of [
    'text',
    'text/',
    '/plain',
    'text/plain; charset=utf-8',
    'te xt/plain',
    `a/${'b'.repeat(100)}`,
    '',
  ]) {
    assert.throws(() => typeFor('a.txt', bad), /type/i, bad);
  }
});

function sampleFields() {
  const owner = makePerson();
  const alice = makePerson();
  return {
    owner,
    alice,
    fields: {
      serverId: '6F1C1D4E-5B7A-4C1E-9D55-0E3A2B9C8F10',
      folderId: 'A1B2C3D4-0000-4000-8000-000000000001',
      fileId: 'c0ffee00-0000-4000-8000-000000000002',
      sender: owner.did.toUpperCase().replace('0X', '0x'),
      recipients: [
        { did: owner.did, x25519: owner.publicKey, index: 0 },
        { did: alice.did, x25519: alice.publicKey.toUpperCase(), index: 2 },
      ],
      name: 'report.pdf',
      type: 'application/pdf',
      size: 12345,
      bodySha256: 'AB'.repeat(32),
      headerSha256: 'CD'.repeat(32),
      createdAt: 1765300000,
    },
  };
}

test('the seal request is UTF-8 JSON with exactly the contract keys, in order, lowercased', () => {
  const { owner, alice, fields } = sampleFields();
  const text = new TextDecoder().decode(buildSealRequest(fields));
  const parsed = JSON.parse(text);
  assert.deepEqual(Object.keys(parsed), [
    'v',
    'kind',
    'serverId',
    'folderId',
    'fileId',
    'sender',
    'recipients',
    'name',
    'type',
    'size',
    'bodySha256',
    'headerSha256',
    'createdAt',
  ]);
  assert.deepEqual(parsed, {
    v: 1,
    kind: 'quotient-seal-request',
    serverId: '6f1c1d4e-5b7a-4c1e-9d55-0e3a2b9c8f10',
    folderId: 'a1b2c3d4-0000-4000-8000-000000000001',
    fileId: 'c0ffee00-0000-4000-8000-000000000002',
    sender: owner.did,
    recipients: [
      { did: owner.did, x25519: owner.publicKey, index: 0 },
      { did: alice.did, x25519: alice.publicKey, index: 2 },
    ],
    name: 'report.pdf',
    type: 'application/pdf',
    size: 12345,
    bodySha256: 'ab'.repeat(32),
    headerSha256: 'cd'.repeat(32),
    createdAt: 1765300000,
  });
  assert.deepEqual(Object.keys(parsed.recipients[0]), ['did', 'x25519', 'index']);
});

test('the seal request refuses what the Phone would refuse', () => {
  const { alice, fields } = sampleFields();
  const bad = [
    { ...fields, recipients: fields.recipients.slice(0, 1) },
    { ...fields, recipients: [fields.recipients[1], fields.recipients[0]] },
    { ...fields, recipients: [...fields.recipients, { did: alice.did, x25519: alice.publicKey, index: 0 }] },
    {
      ...fields,
      recipients: [
        fields.recipients[0],
        ...Array.from({ length: 64 }, () => {
          const p = makePerson();
          return { did: p.did, x25519: p.publicKey, index: 0 };
        }),
      ],
    },
    { ...fields, size: -1 },
    { ...fields, size: MAX_PLAIN_SIZE + 1 },
    { ...fields, size: 1.5 },
    { ...fields, name: '' },
    { ...fields, name: 'a/b' },
    { ...fields, type: 'text' },
    { ...fields, bodySha256: 'ab' },
    { ...fields, headerSha256: 'cd' },
    /** @type {any} */ ({ ...fields, headerSha256: undefined }),
    { ...fields, fileId: 'not-a-guid' },
  ];
  for (const b of bad) assert.throws(() => buildSealRequest(b));
  assert.doesNotThrow(() => buildSealRequest({ ...fields, size: MAX_PLAIN_SIZE }));
});

test('the seal request is encrypted to the Owner alone, as binary age', async () => {
  const { owner, alice, fields } = sampleFields();
  const plain = buildSealRequest(fields);
  const sealed = await encryptSealRequest(plain, owner.publicKey);
  assert.ok(sealed.length <= MAX_REQUEST_BYTES);
  assert.equal(new TextDecoder().decode(sealed.subarray(0, 22)), 'age-encryption.org/v1\n');
  const header = Buffer.from(sealed).subarray(0, Buffer.from(sealed).indexOf('\n--- ')).toString('utf8');
  assert.equal((header.match(/^-> X25519 /gm) ?? []).length, 1);

  const d = new Decrypter();
  d.addIdentity(owner.ageIdentity);
  assert.deepEqual(await d.decrypt(sealed), plain);

  const other = new Decrypter();
  other.addIdentity(alice.ageIdentity);
  await assert.rejects(other.decrypt(sealed));
});

test('a seal request over 16 KiB once encrypted is refused', async () => {
  const { owner } = sampleFields();
  await assert.rejects(encryptSealRequest(new Uint8Array(MAX_REQUEST_BYTES), owner.publicKey), /16 KiB/);
});
