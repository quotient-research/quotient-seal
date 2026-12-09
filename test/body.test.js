// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { promisify } from 'node:util';
import { Decrypter } from 'age-encryption';
import { ciphertextSize, encryptBody, makeTempDir } from '../src/body.js';
import { makePerson } from './helpers/identities.js';

/** @type {string} */
let work;
before(async () => {
  work = await mkdtemp(join(tmpdir(), 'qs-body-test-'));
});
after(async () => {
  await rm(work, { recursive: true, force: true });
});

const ageCli = await promisify(execFile)('age', ['--version'])
  .then(() => true)
  .catch(() => false);

test('the size the Phone checks follows age’s layout', () => {
  assert.equal(ciphertextSize(100, 0), 100 + 16 + 0 + 16);
  assert.equal(ciphertextSize(100, 1), 100 + 16 + 1 + 16);
  assert.equal(ciphertextSize(100, 65536), 100 + 16 + 65536 + 16);
  assert.equal(ciphertextSize(100, 65537), 100 + 16 + 65537 + 32);
});

test('the temporary directory is new, private (0700) and removed completely', async () => {
  const temp = await makeTempDir();
  assert.ok(temp.dir.startsWith(tmpdir()));
  if (process.platform !== 'win32') assert.equal((await stat(temp.dir)).mode & 0o777, 0o700);
  await writeFile(join(temp.dir, 'x'), 'y');
  temp.removeSync();
  assert.equal(existsSync(temp.dir), false);
  temp.removeSync();
});

/**
 * @param {number} size
 */
async function sealSample(size) {
  const people = [makePerson(), makePerson(), makePerson()];
  const plain = randomBytes(size);
  const source = join(work, `plain-${size}.bin`);
  await writeFile(source, plain);
  const temp = await makeTempDir();
  const dest = join(temp.dir, 'body.age');
  const result = await encryptBody({
    source,
    dest,
    expectedSize: size,
    recipients: people.map((p) => p.publicKey),
  });
  return { people, plain, source, dest, temp, result };
}

test('the body is age v1 for every recipient, hashed as written, with the size the Phone expects', async () => {
  const { people, plain, dest, temp, result } = await sealSample(200_000);
  try {
    const bytes = await readFile(dest);
    assert.equal(result.size, bytes.length);
    assert.equal(result.sha256, createHash('sha256').update(bytes).digest('hex'));
    assert.equal(result.plainSize, plain.length);
    assert.equal(bytes.length, ciphertextSize(result.headerLength, plain.length));
    const header = bytes.subarray(0, result.headerLength).toString('utf8');
    assert.equal(
      result.headerSha256,
      createHash('sha256').update(bytes.subarray(0, result.headerLength)).digest('hex'),
    );
    assert.ok(header.endsWith('\n') && /\n--- [A-Za-z0-9+/]{43}\n$/.test(header), 'the header ends with the MAC line');
    assert.equal((header.match(/^-> X25519 /gm) ?? []).length, 3);
    // seal.js refuses an over-limit file before encrypting by this formula: version line, 98 bytes a person, MAC line.
    assert.equal(result.headerLength, 22 + 98 * 3 + 48);
    if (process.platform !== 'win32') assert.equal((await stat(dest)).mode & 0o777, 0o600);
    for (const p of people) {
      const d = new Decrypter();
      d.addIdentity(p.ageIdentity);
      assert.ok(Buffer.from(await d.decrypt(bytes)).equals(plain));
    }
  } finally {
    temp.removeSync();
  }
});

test('an empty file seals too', async () => {
  const { people, dest, temp, result } = await sealSample(0);
  try {
    const d = new Decrypter();
    d.addIdentity(people[0].ageIdentity);
    assert.equal((await d.decrypt(await readFile(dest))).length, 0);
    assert.equal(result.size, ciphertextSize(result.headerLength, 0));
  } finally {
    temp.removeSync();
  }
});

test('a file whose size changed since it was measured is refused', async () => {
  const source = join(work, 'changing.bin');
  await writeFile(source, randomBytes(1000));
  const temp = await makeTempDir();
  try {
    await assert.rejects(
      encryptBody({ source, dest: join(temp.dir, 'b.age'), expectedSize: 999, recipients: [makePerson().publicKey] }),
      /changed/,
    );
  } finally {
    temp.removeSync();
  }
});

test('the age CLI decrypts the body to the same bytes', {
  skip: ageCli ? false : 'the age CLI is not installed',
}, async () => {
  const { people, plain, dest, temp } = await sealSample(150_001);
  try {
    const identityFile = join(temp.dir, 'identity.txt');
    await writeFile(identityFile, `${people[1].ageIdentity}\n`, { mode: 0o600 });
    const out = join(temp.dir, 'out.bin');
    await promisify(execFile)('age', ['--decrypt', '-i', identityFile, '-o', out, dest]);
    assert.ok((await readFile(out)).equals(plain));
  } finally {
    temp.removeSync();
  }
});
