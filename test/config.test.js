// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
import assert from 'node:assert/strict';
import { chmod, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { ConfigError, loadConfig, parseOrigin } from '../src/config.js';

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
    assert.throws(() => parseOrigin(bad), ConfigError, bad);
  }
});

test('the environment is enough, and the config file is not needed', async () => {
  const config = await loadConfig({ env: { QUOTIENT_MAINFRAME: 'http://10.0.0.2', QUOTIENT_ACCESS_KEY: KEY }, home });
  assert.deepEqual(config, { origin: 'http://10.0.0.2', accessKey: KEY });
});

test('nothing configured says how to set it up, without guessing', async () => {
  await assert.rejects(loadConfig({ env: {}, home }), (err) => {
    assert.ok(err instanceof ConfigError);
    assert.match(err.message, /QUOTIENT_MAINFRAME/);
    assert.match(err.message, /config\.json/);
    return true;
  });
});

test('a key that is not an access key is refused without echoing it', async () => {
  const secret = 'Bearer something-secret-looking\r\nX-Evil: 1';
  await assert.rejects(
    loadConfig({ env: { QUOTIENT_MAINFRAME: 'http://10.0.0.2', QUOTIENT_ACCESS_KEY: secret }, home }),
    (err) => {
      assert.ok(err instanceof ConfigError);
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
  await chmod(file, 0o600);
  assert.deepEqual(await loadConfig({ env: {}, home }), { origin: 'http://192.168.5.220', accessKey: KEY });
  await chmod(file, 0o400);
  assert.deepEqual(await loadConfig({ env: {}, home }), { origin: 'http://192.168.5.220', accessKey: KEY });
  // The environment wins over the file, value by value.
  assert.deepEqual(await loadConfig({ env: { QUOTIENT_MAINFRAME: 'https://other.example' }, home }), {
    origin: 'https://other.example',
    accessKey: KEY,
  });
});

test('a config file others can read is refused, and the message says how to fix it', {
  skip: process.platform === 'win32',
}, async () => {
  const file = join(home, '.config', 'quotient-seal', 'config.json');
  for (const mode of [0o644, 0o640, 0o604, 0o660, 0o620]) {
    await chmod(file, mode);
    await assert.rejects(loadConfig({ env: {}, home }), (err) => {
      assert.ok(err instanceof ConfigError);
      assert.match(err.message, /chmod 600/);
      assert.ok(!err.message.includes(KEY));
      return true;
    });
  }
  await chmod(file, 0o600);
});

test('a broken config file is refused without printing its contents', async () => {
  const file = join(home, '.config', 'quotient-seal', 'config.json');
  await writeFile(file, `{"accessKey": "${KEY}", broken`, { mode: 0o600 });
  await assert.rejects(loadConfig({ env: {}, home }), (err) => {
    assert.ok(err instanceof ConfigError);
    assert.ok(!err.message.includes(KEY));
    return true;
  });
});
