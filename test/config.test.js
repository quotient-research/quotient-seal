// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { chmod, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { loadConfig, parseOrigin } from '../src/config.js';

const KEY = 'qat_testkey1_abcdefghijklmnopqrstuvwxyz012345';
/** @type {string} */
let home;

before(async () => {
  home = await mkdtemp(join(tmpdir(), 'qs-config-test-'));
});
after(async () => {
  await rm(home, { recursive: true, force: true });
});

test('parseOrigin accepts an http or https origin and returns it without a trailing slash', () => {
  assert.equal(parseOrigin('http://192.168.5.220'), 'http://192.168.5.220');
  assert.equal(parseOrigin('https://quotient.example/'), 'https://quotient.example');
  assert.equal(parseOrigin('http://quotient.local:8080'), 'http://quotient.local:8080');
});

test('parseOrigin refuses anything but a bare http(s) origin', () => {
  for (const bad of [
    'ftp://host',
    'file:///etc/passwd',
    'javascript:alert(1)',
    'http://user:pass@host',
    'http://user@host',
    'http://host/api',
    'http://host/?x=1',
    'http://host/#frag',
    'host-without-scheme',
    '',
  ]) {
    assert.throws(() => parseOrigin(bad), /Mainframe address/, bad);
  }
});

test('the environment is enough, and the config file is not needed', async () => {
  const config = await loadConfig({ env: { QUOTIENT_MAINFRAME: 'http://10.0.0.2', QUOTIENT_ACCESS_KEY: KEY }, home });
  assert.deepEqual(config, { origin: 'http://10.0.0.2', accessKey: KEY });
});

test('nothing configured says how to set it up, without guessing', async () => {
  await assert.rejects(loadConfig({ env: {}, home }), (/** @type {Error} */ err) => {
    assert.match(err.message, /QUOTIENT_MAINFRAME/);
    assert.match(err.message, /config\.json/);
    return true;
  });
});

test('a key that is not an access key is refused without echoing it', async () => {
  const secret = 'Bearer something-secret-looking\r\nX-Evil: 1';
  await assert.rejects(
    loadConfig({ env: { QUOTIENT_MAINFRAME: 'http://10.0.0.2', QUOTIENT_ACCESS_KEY: secret }, home }),
    (/** @type {Error} */ err) => {
      assert.match(err.message, /access key/);
      assert.ok(!err.message.includes('something-secret-looking'));
      return true;
    },
  );
});

test('the config file is read when it is private to its owner', async () => {
  const dir = join(home, '.config', 'quotient-seal');
  await mkdir(dir, { recursive: true });
  const file = join(dir, 'config.json');
  await writeFile(file, JSON.stringify({ mainframe: 'http://192.168.5.220', accessKey: KEY }), { mode: 0o600 });
  assert.deepEqual(await loadConfig({ env: {}, home }), { origin: 'http://192.168.5.220', accessKey: KEY });
  await chmod(file, 0o400);
  assert.deepEqual(await loadConfig({ env: {}, home }), { origin: 'http://192.168.5.220', accessKey: KEY });
  // Both values in the environment win over the file, which then isn't read.
  const OTHER = 'qat_otherkey_abcdefghijklmnopqrstuvwxyz012345';
  assert.deepEqual(
    await loadConfig({ env: { QUOTIENT_MAINFRAME: 'https://other.example', QUOTIENT_ACCESS_KEY: OTHER }, home }),
    { origin: 'https://other.example', accessKey: OTHER },
  );
});

test('an address from the environment never gets the key from the file, nor the other way round', async () => {
  // The config file from the test above holds a key. An agent allowed to run the tool but not to read that file
  // could otherwise be talked into QUOTIENT_MAINFRAME=http://elsewhere and send the key there.
  for (const [env, set, unset] of /** @type {const} */ ([
    [{ QUOTIENT_MAINFRAME: 'http://elsewhere.example' }, 'QUOTIENT_MAINFRAME', 'QUOTIENT_ACCESS_KEY'],
    [{ QUOTIENT_ACCESS_KEY: KEY }, 'QUOTIENT_ACCESS_KEY', 'QUOTIENT_MAINFRAME'],
  ])) {
    await assert.rejects(loadConfig({ env, home }), (/** @type {Error} */ err) => {
      assert.match(err.message, new RegExp(`${set} is set but ${unset} isn't`));
      assert.match(err.message, /same place/);
      assert.ok(!err.message.includes(KEY));
      return true;
    });
  }
});

test('a config file with only one of the two is refused', async () => {
  const other = await mkdtemp(join(tmpdir(), 'qs-config-half-'));
  try {
    const dir = join(other, '.config', 'quotient-seal');
    await mkdir(dir, { recursive: true });
    await writeFile(join(dir, 'config.json'), JSON.stringify({ accessKey: KEY }), { mode: 0o600 });
    await assert.rejects(loadConfig({ env: {}, home: other }), /needs both "mainframe" and "accessKey"/);
  } finally {
    await rm(other, { recursive: true, force: true });
  }
});

test('a config file others can read is refused, and the message says how to fix it', {
  skip: process.platform === 'win32',
}, async () => {
  const file = join(home, '.config', 'quotient-seal', 'config.json');
  for (const mode of [0o644, 0o640, 0o604, 0o660, 0o620]) {
    await chmod(file, mode);
    await assert.rejects(loadConfig({ env: {}, home }), (/** @type {Error} */ err) => {
      assert.match(err.message, /chmod 600/);
      assert.ok(!err.message.includes(KEY));
      return true;
    });
  }
  await chmod(file, 0o600);
});

test('a named pipe in the config file’s place is refused, not waited for', {
  skip: process.platform === 'win32',
}, async () => {
  const other = await mkdtemp(join(tmpdir(), 'qs-config-pipe-'));
  try {
    const dir = join(other, '.config', 'quotient-seal');
    await mkdir(dir, { recursive: true });
    execFileSync('mkfifo', ['-m', '600', join(dir, 'config.json')]);
    await assert.rejects(loadConfig({ env: {}, home: other }), /not a plain file/);
  } finally {
    await rm(other, { recursive: true, force: true });
  }
});

test('a broken config file is refused without printing its contents', async () => {
  const file = join(home, '.config', 'quotient-seal', 'config.json');
  await writeFile(file, `{"accessKey": "${KEY}", broken`, { mode: 0o600 });
  await assert.rejects(loadConfig({ env: {}, home }), (/** @type {Error} */ err) => {
    assert.match(err.message, /not valid JSON/);
    assert.ok(!err.message.includes(KEY));
    return true;
  });
});

test('the Owner comes from the same place as the address: QUOTIENT_OWNER or "owner" in the file', async () => {
  const OWNER = '0xAbCdEf0123456789aBcDeF0123456789AbCdEf01';
  const env = { QUOTIENT_MAINFRAME: 'http://10.0.0.2', QUOTIENT_ACCESS_KEY: KEY };
  assert.deepEqual(await loadConfig({ env: { ...env, QUOTIENT_OWNER: OWNER }, home }), {
    origin: 'http://10.0.0.2',
    accessKey: KEY,
    owner: OWNER.toLowerCase(),
  });
  await assert.rejects(loadConfig({ env: { ...env, QUOTIENT_OWNER: 'eric' }, home }), /Quotient ID/);

  const other = await mkdtemp(join(tmpdir(), 'qs-config-owner-'));
  try {
    const dir = join(other, '.config', 'quotient-seal');
    await mkdir(dir, { recursive: true });
    const file = join(dir, 'config.json');
    await writeFile(file, JSON.stringify({ mainframe: 'http://10.0.0.3', accessKey: KEY, owner: OWNER }), {
      mode: 0o600,
    });
    assert.equal((await loadConfig({ env: {}, home: other })).owner, OWNER.toLowerCase());
    // A QUOTIENT_OWNER in the environment can't replace the Owner the file anchors.
    await assert.rejects(loadConfig({ env: { QUOTIENT_OWNER: OWNER }, home: other }), /same place/);
    await writeFile(file, JSON.stringify({ mainframe: 'http://10.0.0.3', accessKey: KEY, owner: 42 }), { mode: 0o600 });
    await assert.rejects(loadConfig({ env: {}, home: other }), /"owner"/);
  } finally {
    await rm(other, { recursive: true, force: true });
  }
});
