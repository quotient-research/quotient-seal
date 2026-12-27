// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// The real command in a child process: signals, exit codes and the config file.

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmod, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, afterEach, before, beforeEach, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { startFakeMainframe } from './helpers/fake-mainframe.js';
import { candidate, makePerson } from './helpers/identities.js';

const CLI = fileURLToPath(new URL('../src/cli.js', import.meta.url));
const KEY = 'qat_clitest1_abcdefghijklmnopqrstuvwxyz012345';
const FOLDER = 'a1b2c3d4-0000-4000-8000-000000000001';

/** @type {string} */
let work;
/** @type {string} */
let home;
/** @type {string} */
let temp;
/** @type {string} */
let file;
/** @type {Awaited<ReturnType<typeof startFakeMainframe>>} */
let mf;
/** The people in the Qfolder; a test can add more. @type {any[]} */
let members;

before(async () => {
  work = await mkdtemp(join(tmpdir(), 'qs-cli-'));
  file = join(work, 'notes.txt');
  await writeFile(file, randomBytes(2_000_000));
});
after(async () => {
  await rm(work, { recursive: true, force: true });
});
beforeEach(async () => {
  home = join(work, `home-${randomBytes(4).toString('hex')}`);
  temp = join(work, `tmp-${randomBytes(4).toString('hex')}`);
  await mkdir(home);
  await mkdir(temp);
  const owner = makePerson();
  const bob = makePerson();
  members = [
    candidate(owner, { userId: '11111111-0000-4000-8000-000000000000', username: 'eric', isOwner: true }),
    candidate(bob, { userId: '33333333-0000-4000-8000-000000000000', username: 'bob' }),
  ];
  mf = await startFakeMainframe({
    accessKey: KEY,
    serverId: '6f1c1d4e-5b7a-4c1e-9d55-0e3a2b9c8f10',
    folders: [{ id: FOLDER, name: 'Family' }],
    recipients: { [FOLDER]: members },
  });
});
afterEach(async () => {
  await mf.close();
});

/**
 * @param {string[]} args
 * @param {Record<string, string>} [env]
 */
function start(args, env = { QUOTIENT_MAINFRAME: mf.origin, QUOTIENT_ACCESS_KEY: KEY }) {
  const child = spawn(process.execPath, [CLI, ...args], {
    env: { PATH: process.env.PATH ?? '', HOME: home, TMPDIR: temp, ...env },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const result = { stdout: '', stderr: '', code: /** @type {number | null} */ (null) };
  child.stdout.on('data', (d) => {
    result.stdout += d;
  });
  child.stderr.on('data', (d) => {
    result.stderr += d;
  });
  const done = new Promise((resolve) =>
    child.on('close', (code) => {
      result.code = code;
      resolve(result);
    }),
  );
  return { child, result, done };
}

/** @param {() => boolean} condition */
async function until(condition) {
  for (let i = 0; i < 1000 && !condition(); i++) await sleep(10);
  assert.ok(condition(), 'timed out waiting');
}

test('Ctrl-C while waiting exits 4 and leaves the request waiting', async () => {
  const run = start([file, '--folder', 'Family', '--to', 'bob', '--json']);
  await until(() => run.result.stdout.includes('"event":"waiting"'));
  run.child.kill('SIGINT');
  await run.done;
  assert.equal(run.result.code, 4);
  const events = run.result.stdout
    .trim()
    .split('\n')
    .map((l) => JSON.parse(l));
  assert.deepEqual(
    events.map((e) => e.event),
    ['first-contact', 'first-contact-people', 'waiting', 'stopped'],
  );
  assert.deepEqual(await readdir(temp), []);
  assert.ok(!run.result.stdout.includes(KEY) && !run.result.stderr.includes(KEY));
});

test('Ctrl-C while the Mainframe is slow removes the temporary ciphertext', async () => {
  mf.control.hangInit = true;
  const run = start([file, '--folder', FOLDER, '--to', 'bob']);
  await until(() => mf.log.some((r) => r.url === '/api/uploads/init'));
  // The encrypted body is on disk, in a private directory, while init is pending.
  const dirs = await readdir(temp);
  assert.equal(dirs.length, 1);
  assert.deepEqual(await readdir(join(temp, dirs[0])), ['body.age']);
  run.child.kill('SIGINT');
  await run.done;
  assert.equal(run.result.code, 1);
  assert.match(run.result.stderr, /Stopped/);
  assert.deepEqual(await readdir(temp), []);
});

test('SIGTERM is handled the same way', async () => {
  mf.control.hangInit = true;
  const run = start([file, '--folder', FOLDER, '--to', 'bob']);
  await until(() => mf.log.some((r) => r.url === '/api/uploads/init'));
  run.child.kill('SIGTERM');
  await run.done;
  assert.equal(run.result.code, 1);
  assert.deepEqual(await readdir(temp), []);
});

test('runs at the same time all keep what they remembered', async () => {
  const people = Array.from({ length: 8 }, (_, i) => ({ name: `person${i}`, person: makePerson() }));
  for (const [i, { name, person }] of people.entries()) {
    members.push(candidate(person, { userId: `4444444${i}-0000-4000-8000-000000000000`, username: name }));
  }
  const runs = people.map(({ name }) => start([file, '--folder', FOLDER, '--to', name, '--no-wait']));
  await Promise.all(runs.map((run) => run.done));
  for (const run of runs) assert.equal(run.result.code, 4, run.result.stderr);

  const dir = join(home, '.config', 'quotient-seal');
  const { servers } = JSON.parse(await readFile(join(dir, 'known-keys.json'), 'utf8'));
  const [server] = Object.values(servers);
  for (const { name, person } of people) {
    assert.equal(server.keys[person.did]?.x25519, person.publicKey, name);
    assert.equal(server.usernames[name], person.did);
  }
  assert.deepEqual(await readdir(dir), ['known-keys.json'], 'no lock or temporary file is left');
});

test('a config file others can read is refused, with the fix', { skip: process.platform === 'win32' }, async () => {
  const dir = join(home, '.config', 'quotient-seal');
  await mkdir(dir, { recursive: true });
  const config = join(dir, 'config.json');
  await writeFile(config, JSON.stringify({ mainframe: mf.origin, accessKey: KEY }));
  await chmod(config, 0o644);
  const refused = start(['folders'], {});
  await refused.done;
  assert.equal(refused.result.code, 1);
  assert.match(refused.result.stderr, /chmod 600/);
  assert.ok(!refused.result.stderr.includes(KEY));
  assert.equal(mf.log.length, 0);

  await chmod(config, 0o600);
  const ok = start(['folders'], {});
  await ok.done;
  assert.equal(ok.result.code, 0, ok.result.stderr);
  assert.match(ok.result.stdout, /Family/);
});

test('the key in the config file is never sent to an address from the environment', async () => {
  const dir = join(home, '.config', 'quotient-seal');
  await mkdir(dir, { recursive: true });
  const config = join(dir, 'config.json');
  await writeFile(config, JSON.stringify({ mainframe: 'http://127.0.0.1:9', accessKey: KEY }), { mode: 0o600 });
  await chmod(config, 0o600);
  const run = start(['folders'], { QUOTIENT_MAINFRAME: mf.origin });
  await run.done;
  assert.equal(run.result.code, 1);
  assert.match(run.result.stderr, /QUOTIENT_MAINFRAME is set but QUOTIENT_ACCESS_KEY isn't/);
  assert.equal(mf.log.length, 0, 'nothing reached the address from the environment');
});

test('--help works without any setup', async () => {
  const run = start(['--help'], {});
  await run.done;
  assert.equal(run.result.code, 0);
  assert.match(run.result.stdout, /Exit codes/);
});
