// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// The whole flow against a fake mainframe, playing the Owner's Phone the way CONTRACT §4.2 does.

import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, symlinkSync, truncateSync, writeFileSync } from 'node:fs';
import { mkdir, mkdtemp, readdir, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, afterEach, before, beforeEach, test } from 'node:test';
import { Decrypter } from 'age-encryption';
import { ciphertextSize } from '../src/body.js';
import { main } from '../src/main.js';
import { startFakeMainframe } from './helpers/fake-mainframe.js';
import { candidate, makePerson } from './helpers/identities.js';

const KEY = 'qat_e2etest1_abcdefghijklmnopqrstuvwxyz012345';
const SERVER_ID = '6f1c1d4e-5b7a-4c1e-9d55-0e3a2b9c8f10';
const FOLDER = 'a1b2c3d4-0000-4000-8000-000000000001';
const OTHER_FOLDER = 'a1b2c3d4-0000-4000-8000-000000000002';

const owner = makePerson();
const alice = makePerson();
const bob = makePerson();
const ids = {
  owner: '11111111-0000-4000-8000-000000000000',
  alice: '22222222-0000-4000-8000-000000000000',
  bob: '33333333-0000-4000-8000-000000000000',
  noKey: '44444444-0000-4000-8000-000000000000',
};

/** @type {Awaited<ReturnType<typeof startFakeMainframe>>} */
let mf;
/** What the fake Mainframe answers with; tests change it between runs. @type {any} */
let mfOptions;
/** @type {string} */
let work;
/** @type {string} */
let home;
/** @type {string} */
let temp;
/** @type {string} */
let file;
const plain = randomBytes(300_000);
const savedTmp = process.env.TMPDIR;

before(async () => {
  work = await mkdtemp(join(tmpdir(), 'qs-e2e-'));
  file = join(work, 'Quarterly report.pdf');
  await writeFile(file, plain);
});

after(async () => {
  await rm(work, { recursive: true, force: true });
});

beforeEach(async () => {
  home = join(work, `home-${randomBytes(4).toString('hex')}`);
  temp = join(work, `tmp-${randomBytes(4).toString('hex')}`);
  await mkdir(home);
  await mkdir(temp);
  process.env.TMPDIR = temp;
  mfOptions = {
    accessKey: KEY,
    serverId: SERVER_ID,
    folders: [
      { id: FOLDER, name: 'Family \u001b]8;;http://x\u0007photos\u001b]8;;\u0007' },
      { id: OTHER_FOLDER, name: 'Work' },
    ],
    recipients: {
      [FOLDER]: [
        candidate(owner, { userId: ids.owner, username: 'eric', isOwner: true }),
        candidate(alice, { userId: ids.alice, username: 'alice\u001b[2J' }),
        candidate(bob, { userId: ids.bob, username: 'bob' }),
        candidate(makePerson(), {
          userId: ids.noKey,
          username: 'carol',
          eligible: false,
          ineligibleReason: 'no-key',
          sealedKey: null,
        }),
      ],
    },
  };
  mf = await startFakeMainframe(mfOptions);
});

afterEach(async () => {
  await mf.close();
  if (savedTmp === undefined) delete process.env.TMPDIR;
  else process.env.TMPDIR = savedTmp;
});

/**
 * Runs the tool in-process.
 * @param {string[]} argv
 * @param {{ signal?: AbortSignal, env?: Record<string, string> }} [options]
 */
async function run(argv, options = {}) {
  let stdout = '';
  let stderr = '';
  const code = await main(argv, {
    env: { QUOTIENT_MAINFRAME: mf.origin, QUOTIENT_ACCESS_KEY: KEY, ...options.env },
    home,
    stdout: {
      write: (s) => {
        stdout += s;
      },
      isTTY: false,
    },
    stderr: {
      write: (s) => {
        stderr += s;
      },
    },
    signal: options.signal,
    pollIntervalMs: 10,
    retryDelayMs: 1,
  });
  return { code, stdout, stderr };
}

/** @param {string} text */
function linkIn(text) {
  const m = text.match(/quotient:\/\/seal\?v=1&sid=([0-9a-f-]+)&id=([0-9a-f-]+)&h=([A-Za-z0-9_-]+)/);
  assert.ok(m, 'the output has the link');
  return { link: m[0], sid: m[1], id: m[2], h: m[3] };
}

/** @param {string} jsonLines @returns {any[]} */
const eventsIn = (jsonLines) =>
  jsonLines
    .trim()
    .split('\n')
    .map((line) => JSON.parse(line));

/**
 * What the Phone checks before it shows the request (CONTRACT §4.2 steps 3–8, without the UI). The request's keys and
 * their order are pinned in request.test.js.
 * @param {import('./helpers/fake-mainframe.js').Session} s
 * @param {string} h
 */
async function phoneChecks(s, h) {
  assert.equal(createHash('sha256').update(s.request).digest('base64url'), h, 'step 3: the hash matches the code');
  const d = new Decrypter();
  d.addIdentity(owner.ageIdentity);
  const request = JSON.parse(new TextDecoder().decode(await d.decrypt(s.request)));
  assert.equal(request.serverId, SERVER_ID);
  assert.equal(request.folderId, s.folderId);
  assert.equal(request.fileId, s.fileId);
  assert.equal(request.bodySha256, s.bodySha256);
  assert.equal(request.sender, owner.did);
  assert.ok(Math.abs(request.createdAt - Date.now() / 1000) < 60);
  assert.equal(request.recipients.length, s.recipientUserIds.length);

  const body = mf.body(s);
  assert.equal(createHash('sha256').update(body).digest('hex'), s.bodySha256);
  const headerLength = body.indexOf('\n', body.indexOf('\n--- ') + 1) + 1;
  const header = body.subarray(0, headerLength).toString('utf8');
  assert.equal(
    createHash('sha256').update(body.subarray(0, headerLength)).digest('hex'),
    request.headerSha256,
    'step 8: the header is the one the request names',
  );
  assert.equal((header.match(/^-> /gm) ?? []).length, request.recipients.length, 'step 8: one stanza per person');
  assert.equal((header.match(/^-> X25519 /gm) ?? []).length, request.recipients.length);
  assert.equal(s.fileSize, ciphertextSize(headerLength, request.size), 'step 8: the sizes agree');
  assert.equal(body.length, s.fileSize);
  return { request, body };
}

test('seals a file: the Phone finds exactly what it checks, and the tool reports Sealed', async () => {
  const png = join(work, 'code.png');
  /** @type {any} */
  let seen = null;
  mf.control.onStatus = (s) => {
    seen ??= s;
    if (s.state === 'waiting' && s.chunks.size === s.totalChunks) mf.approve(s);
  };
  const out = await run([file, '--folder', FOLDER, '--to', 'alice\u001b[2J', '--to', bob.did, '--qr', png]);
  assert.equal(out.code, 0, out.stderr);

  const { h, sid, id } = linkIn(out.stdout);
  assert.equal(sid, SERVER_ID);
  assert.equal(id, seen.uploadId);
  const { request, body } = await phoneChecks(seen, h);
  assert.deepEqual(
    request.recipients,
    [owner, alice, bob].map((p) => ({ did: p.did, x25519: p.publicKey, index: 0 })),
  );
  assert.deepEqual(seen.recipientUserIds, [ids.owner, ids.alice, ids.bob]);
  assert.equal(request.name, 'Quarterly report.pdf');
  assert.equal(request.type, 'application/pdf');
  assert.equal(request.size, plain.length);

  // Every recipient opens the body.
  for (const p of [owner, alice, bob]) {
    const d = new Decrypter();
    d.addIdentity(p.ageIdentity);
    assert.ok(Buffer.from(await d.decrypt(body)).equals(plain));
  }

  assert.match(out.stdout, /Open the Terminal app on your phone and scan this code, or point your camera at it\./);
  assert.match(out.stdout, /Check the file name and the people, then tap Seal\./);
  assert.match(out.stdout, /[▀▄█]/u);
  assert.match(out.stdout, /Sealed/);
  assert.deepEqual([...(await readFile(png)).subarray(0, 4)], [137, 80, 78, 71]);
  if (process.platform !== 'win32') assert.equal((await stat(png)).mode & 0o777, 0o600, 'the PNG is private');

  // Nothing secret or hostile reaches the terminal.
  assert.ok(!out.stdout.includes(KEY) && !out.stderr.includes(KEY));
  // biome-ignore lint/suspicious/noControlCharactersInRegex: checks no escape sequence got through
  assert.ok(!/\u001b\]|\u001b\[2J/.test(out.stdout + out.stderr));
  // The temporary ciphertext is gone.
  assert.deepEqual(await readdir(temp), []);
  // The keys used are remembered.
  const pins = JSON.parse(await readFile(join(home, '.config', 'quotient-seal', 'known-keys.json'), 'utf8'));
  assert.deepEqual(Object.keys(pins.servers[SERVER_ID].keys).sort(), [owner.did, alice.did, bob.did].sort());
  // So are the Mainframe and Owner this address means, and the Quotient ID behind each person.
  assert.deepEqual(pins.mainframes[mf.origin], { serverId: SERVER_ID, owner: owner.did });
  assert.deepEqual(pins.servers[SERVER_ID].userIds, {
    [ids.owner]: owner.did,
    [ids.alice]: alice.did,
    [ids.bob]: bob.did,
  });
  assert.deepEqual(pins.servers[SERVER_ID].usernames, { eric: owner.did, alice: alice.did, bob: bob.did });
  // The first contact was announced, before anything was encrypted.
  assert.match(out.stderr, new RegExp(`First contact with the Mainframe at ${mf.origin}`));
  assert.ok(out.stderr.includes(SERVER_ID) && out.stderr.includes(owner.did));
  assert.match(out.stderr, /QUOTIENT_OWNER/);
  assert.match(out.stderr, /First time sealing for these people/);
  assert.ok(out.stderr.indexOf('First time sealing') < out.stderr.indexOf('Encrypting'));
  assert.ok(out.stderr.includes(alice.did) && out.stderr.includes(bob.did));
  // The key went only in the Authorization header, and only to the fake mainframe.
  for (const r of mf.log) {
    assert.equal(r.authorization, `Bearer ${KEY}`);
    assert.ok(!r.url.includes(KEY) && !r.rest.includes(KEY), `${r.method} ${r.url} has the key outside its header`);
  }
});

test('--json prints one JSON object per event and nothing else', async () => {
  mf.control.onStatus = (s, polls) => {
    if (polls >= 3 && s.chunks.size === s.totalChunks) mf.approve(s);
  };
  // The Qfolder by the name `folders` shows (cleaned).
  const out = await run([file, '--folder', 'Family photos', '--to', 'bob', '--json']);
  assert.equal(out.code, 0, out.stderr);
  const events = eventsIn(out.stdout);
  assert.deepEqual(
    events.map((e) => e.event),
    ['first-contact', 'first-contact-people', 'waiting', 'sealed'],
  );
  const [firstContact, firstPeople, waiting, sealed] = events;
  assert.deepEqual(firstContact, { event: 'first-contact', serverId: SERVER_ID, owner: owner.did });
  assert.deepEqual(firstPeople, { event: 'first-contact-people', people: [{ username: 'bob', did: bob.did }] });
  assert.deepEqual(Object.keys(waiting).sort(), ['event', 'link', 'qrPng', 'uploadId']);
  assert.equal(waiting.qrPng, null);
  assert.equal(waiting.link, linkIn(waiting.link).link);
  assert.equal(sealed.fileId, mf.sessions.get(waiting.uploadId)?.fileId);
  assert.equal(out.stderr, '');
});

for (const [state, code, words] of /** @type {const} */ ([
  ['declined', 2, /declined/i],
  ['expired', 3, /expired/i],
  ['failed', 3, /couldn.t|failed/i],
])) {
  test(`a ${state} request exits ${code}`, async () => {
    mf.control.onStatus = (s) => {
      s.state = state;
    };
    const out = await run([file, '--folder', FOLDER, '--to', 'bob']);
    assert.equal(out.code, code);
    assert.match(out.stdout + out.stderr, words);
    const json = await run([file, '--folder', FOLDER, '--to', 'bob', '--json']);
    assert.equal(json.code, code);
    assert.equal(JSON.parse(json.stdout.trim().split('\n').at(-1) ?? '').event, state);
  });
}

test('--no-wait shows the code and exits 4, leaving the request waiting', async () => {
  const out = await run([file, '--folder', FOLDER, '--to', 'bob', '--no-wait', '--json']);
  assert.equal(out.code, 4);
  const events = eventsIn(out.stdout);
  assert.deepEqual(
    events.map((e) => e.event),
    ['first-contact', 'first-contact-people', 'waiting', 'stopped'],
  );
  assert.equal(mf.sessions.get(events[2].uploadId)?.state, 'waiting');

  // The second time, nothing is new.
  const again = await run([file, '--folder', FOLDER, '--to', 'bob', '--no-wait', '--json']);
  assert.deepEqual(
    eventsIn(again.stdout).map((e) => e.event),
    ['waiting', 'stopped'],
  );
});

test('--wait gives up after that many minutes with exit 4', async () => {
  const started = Date.now();
  const out = await run([file, '--folder', FOLDER, '--to', 'bob', '--wait', '0.003']);
  assert.equal(out.code, 4);
  assert.ok(Date.now() - started < 5000);
  assert.match(out.stdout + out.stderr, /quotient-seal status [0-9a-f-]{36}/);
});

test('stopping while it waits (Ctrl-C) exits 4 and leaves nothing behind', async () => {
  const controller = new AbortController();
  // The first status call checks the upload; the second is the first wait.
  mf.control.onStatus = (_s, polls) => {
    if (polls >= 2) controller.abort();
  };
  const out = await run([file, '--folder', FOLDER, '--to', 'bob'], { signal: controller.signal });
  assert.equal(out.code, 4);
  assert.deepEqual(await readdir(temp), []);
});

test('stopping before the code is shown cancels the upload and removes the temporary file', async () => {
  const controller = new AbortController();
  mf.control.onChunk = () => controller.abort();
  const out = await run([file, '--folder', FOLDER, '--to', 'bob'], { signal: controller.signal });
  assert.equal(out.code, 1);
  assert.match(out.stderr, /Stopped\. The upload was cancelled/);
  assert.deepEqual(await readdir(temp), []);
  const [session] = mf.sessions.values();
  assert.ok(mf.log.some((r) => r.method === 'DELETE' && r.url === `/api/uploads/${session.uploadId}`));
  assert.equal(session.state, 'failed');
  assert.doesNotMatch(out.stdout, /quotient:\/\/seal/);
});

test('a chunk that fails is sent again', async () => {
  mf.control.failChunks = 2;
  mf.control.onStatus = (s) => mf.approve(s);
  const out = await run([file, '--folder', FOLDER, '--to', 'bob']);
  assert.equal(out.code, 0, out.stderr);
});

test('a status check that fails right after the upload is tried again', async () => {
  mf.control.failStatus = 2;
  const out = await run([file, '--folder', FOLDER, '--to', 'bob', '--no-wait']);
  assert.equal(out.code, 4, out.stderr);
});

test('a connection that drops in the middle of an answer ends neither the upload nor the wait', async () => {
  mf.control.dropStatus = 2;
  mf.control.onStatus = (s, polls) => {
    if (polls === 1) mf.control.dropStatus = 2;
    else mf.approve(s);
  };
  const out = await run([file, '--folder', FOLDER, '--to', 'bob']);
  assert.equal(out.code, 0, out.stderr);
});

test('a temporary encrypted copy that lost its end is not uploaded', async () => {
  mf.control.onChunk = () => {
    const [dir] = readdirSync(temp);
    truncateSync(join(temp, dir, 'body.age'), 100_000);
  };
  const out = await run([file, '--folder', FOLDER, '--to', 'bob', '--no-wait']);
  assert.equal(out.code, 1);
  assert.match(out.stderr, /temporary encrypted copy/);
  assert.doesNotMatch(out.stdout, /quotient:\/\/seal/);
  const [session] = mf.sessions.values();
  assert.equal(session.state, 'failed', 'the upload was cancelled');
});

test('an upload id that is not a GUID is refused', async () => {
  mf.control.uploadId = '../../folders';
  const out = await run([file, '--folder', FOLDER, '--to', 'bob', '--no-wait']);
  assert.equal(out.code, 1);
  assert.match(out.stderr, /upload id/);
  assert.ok(!mf.log.some((r) => r.method === 'PUT' || r.method === 'DELETE'));
});

test('a Mainframe without seal requests is refused before anything is encrypted', async () => {
  mf.control.sealRequests = false;
  const out = await run([file, '--folder', FOLDER, '--to', 'bob']);
  assert.equal(out.code, 1);
  assert.match(out.stderr, /Update the Mainframe/);
  assert.equal(mf.sessions.size, 0);
  assert.deepEqual(await readdir(temp), []);
});

test('the key is never shown, not even when the Mainframe refuses it', async () => {
  const out = await run([file, '--folder', FOLDER, '--to', 'bob', '--json'], {
    env: { QUOTIENT_ACCESS_KEY: 'qat_wrongkey_zzzzzzzzzzzzzzzzzzzzzzzzzzzz' },
  });
  assert.equal(out.code, 1);
  assert.ok(!out.stdout.includes('qat_wrongkey'));
  const event = JSON.parse(out.stdout.trim());
  assert.equal(event.event, 'error');
  assert.match(event.message, /401/);
});

test('the access key is never taken from the command line', async () => {
  const out = await run([file, '--folder', FOLDER, '--to', 'bob', '--access-key', KEY]);
  assert.equal(out.code, 1);
  assert.match(out.stderr, /QUOTIENT_ACCESS_KEY/);
  assert.ok(!out.stderr.includes(KEY));
  assert.equal(mf.log.length, 0);
});

test('a changed key refuses until --accept-key-change names it', async () => {
  const dir = join(home, '.config', 'quotient-seal');
  await mkdir(dir, { recursive: true });
  const pins = {
    v: 2,
    mainframes: {},
    servers: {
      [SERVER_ID]: { keys: { [bob.did]: { x25519: makePerson().publicKey, index: 0 } }, userIds: {}, usernames: {} },
    },
  };
  await writeFile(join(dir, 'known-keys.json'), JSON.stringify(pins), { mode: 0o600 });
  const refused = await run([file, '--folder', FOLDER, '--to', 'bob']);
  assert.equal(refused.code, 1);
  assert.match(refused.stderr, /--accept-key-change/);
  assert.equal(mf.sessions.size, 0);

  mf.control.onStatus = (s) => mf.approve(s);
  const accepted = await run([file, '--folder', FOLDER, '--to', 'bob', '--accept-key-change', bob.did]);
  assert.equal(accepted.code, 0, accepted.stderr);
  const after = JSON.parse(await readFile(join(dir, 'known-keys.json'), 'utf8'));
  assert.equal(after.servers[SERVER_ID].keys[bob.did].x25519, bob.publicKey);
});

test('what another run remembers during the upload is kept', async () => {
  const pinFile = join(home, '.config', 'quotient-seal', 'known-keys.json');
  assert.equal((await run([file, '--folder', FOLDER, '--to', 'bob', '--no-wait'])).code, 4);
  const bobsNewKey = makePerson().publicKey;
  mf.control.onChunk = () => {
    const pins = JSON.parse(readFileSync(pinFile, 'utf8'));
    pins.servers[SERVER_ID].keys[bob.did] = { x25519: bobsNewKey, index: 0 };
    writeFileSync(pinFile, JSON.stringify(pins));
  };
  const out = await run([file, '--folder', FOLDER, '--to', 'alice', '--no-wait']);
  assert.equal(out.code, 4, out.stderr);
  const { keys } = JSON.parse(await readFile(pinFile, 'utf8')).servers[SERVER_ID];
  assert.equal(keys[bob.did].x25519, bobsNewKey);
  assert.equal(keys[alice.did].x25519, alice.publicKey);
});

test('a run stops when another one remembered someone else behind the same name during the upload', async () => {
  const pinFile = join(home, '.config', 'quotient-seal', 'known-keys.json');
  const other = makePerson().did;
  mf.control.onChunk = () => {
    const pins = JSON.parse(readFileSync(pinFile, 'utf8'));
    pins.servers[SERVER_ID] = { keys: {}, userIds: {}, usernames: { bob: other } };
    writeFileSync(pinFile, JSON.stringify(pins));
  };
  const out = await run([file, '--folder', FOLDER, '--to', 'bob', '--no-wait']);
  assert.equal(out.code, 1);
  assert.match(out.stderr, /another run/i);
  assert.doesNotMatch(out.stdout, /quotient:\/\/seal/);
  assert.equal([...mf.sessions.values()][0].state, 'failed', 'the upload is cancelled');
  assert.equal(JSON.parse(await readFile(pinFile, 'utf8')).servers[SERVER_ID].usernames.bob, other);
});

test('after first contact, a Mainframe that flags another Owner is refused before anything is sent', async () => {
  const first = await run([file, '--folder', FOLDER, '--to', 'bob', '--no-wait']);
  assert.equal(first.code, 4, first.stderr);
  const sent = mf.sessions.size;

  // The reviewer's attack: the Mainframe clears the real Owner's flag and flags an attacker under the same name.
  const attacker = makePerson();
  const members = mfOptions.recipients[FOLDER];
  members[0] = { ...members[0], isOwner: false };
  members.push(
    candidate(attacker, { userId: '55555555-0000-4000-8000-000000000000', username: 'eric', isOwner: true }),
  );
  const refused = await run([file, '--folder', FOLDER, '--to', bob.did, '--json']);
  assert.equal(refused.code, 1);
  const event = JSON.parse(refused.stdout.trim());
  assert.equal(event.event, 'error');
  assert.ok(event.message.includes(attacker.did) && event.message.includes(owner.did));
  assert.match(event.message, /--accept-owner-change/);
  assert.equal(mf.sessions.size, sent, 'nothing was uploaded');
  assert.deepEqual(await readdir(temp), [], 'nothing was even encrypted');

  // Naming another Quotient ID doesn't help; naming the new Owner does (a real change of Owner).
  const wrong = await run([file, '--folder', FOLDER, '--to', 'bob', '--accept-owner-change', makePerson().did]);
  assert.equal(wrong.code, 1);
  const accepted = await run([
    file,
    '--folder',
    FOLDER,
    '--to',
    'bob',
    '--no-wait',
    '--accept-owner-change',
    attacker.did,
  ]);
  assert.equal(accepted.code, 4, accepted.stderr);
  assert.match(accepted.stderr, /Accepted eric/);
});

test('a known address answering with another serverId is refused', async () => {
  assert.equal((await run([file, '--folder', FOLDER, '--to', 'bob', '--no-wait'])).code, 4);
  mfOptions.serverId = '0b1c1d4e-5b7a-4c1e-9d55-0e3a2b9c8f11';
  const refused = await run([file, '--folder', FOLDER, '--to', 'bob']);
  assert.equal(refused.code, 1);
  assert.match(refused.stderr, /another Mainframe.*0b1c1d4e.*--accept-owner-change/s);
  assert.equal(mf.sessions.size, 1);
});

test('an attacker behind a name sealed for before is refused until --accept-id-change names it', async () => {
  assert.equal((await run([file, '--folder', FOLDER, '--to', 'bob', '--no-wait'])).code, 4);
  const attacker = makePerson();
  const members = mfOptions.recipients[FOLDER];
  const at = members.findIndex((/** @type {any} */ c) => c.username === 'bob');
  members[at] = candidate(attacker, { userId: '66666666-0000-4000-8000-000000000000', username: 'bob' });
  const refused = await run([file, '--folder', FOLDER, '--to', 'bob']);
  assert.equal(refused.code, 1);
  assert.match(refused.stderr, /another Quotient ID/);
  assert.ok(refused.stderr.includes(bob.did));
  assert.equal(mf.sessions.size, 1);
  const accepted = await run([
    file,
    '--folder',
    FOLDER,
    '--to',
    'bob',
    '--no-wait',
    '--accept-id-change',
    attacker.did,
  ]);
  assert.equal(accepted.code, 4, accepted.stderr);
});

test('QUOTIENT_OWNER refuses another Owner at once, even on first contact', async () => {
  const other = makePerson();
  const refused = await run([file, '--folder', FOLDER, '--to', 'bob'], { env: { QUOTIENT_OWNER: other.did } });
  assert.equal(refused.code, 1);
  assert.match(refused.stderr, /the Owner you configured/);
  assert.equal(mf.sessions.size, 0);
  assert.ok(!existsSync(join(home, '.config', 'quotient-seal', 'known-keys.json')), 'nothing was remembered');

  const ok = await run([file, '--folder', FOLDER, '--to', 'bob', '--no-wait'], { env: { QUOTIENT_OWNER: owner.did } });
  assert.equal(ok.code, 4, ok.stderr);
  assert.match(ok.stderr, /the Owner you configured/);
});

test('the --accept-…-change flags take only a Quotient ID', async () => {
  for (const flag of ['--accept-key-change', '--accept-id-change', '--accept-owner-change']) {
    const out = await run([file, '--folder', FOLDER, '--to', 'bob', flag, 'bob']);
    assert.equal(out.code, 1);
    assert.match(out.stderr, new RegExp(`${flag} takes a Quotient ID`));
  }
  assert.equal(mf.log.length, 0);
});

test('a Qfolder is found by name or id; an unknown one is refused', async () => {
  const unknown = await run([file, '--folder', 'Nope', '--to', 'bob']);
  assert.equal(unknown.code, 1);
  assert.match(unknown.stderr, /quotient-seal folders/);
});

test('a symbolic link is refused before anything is sent, unless --follow-links', {
  skip: process.platform === 'win32' ? 'symbolic links need privileges on Windows' : false,
}, async () => {
  const link = join(work, 'summary.pdf');
  await symlink(file, link);
  try {
    const refused = await run([link, '--folder', FOLDER, '--to', 'bob']);
    assert.equal(refused.code, 1);
    assert.match(refused.stderr, /symbolic link.*--follow-links/s);
    assert.equal(mf.log.length, 0);
    assert.equal(mf.sessions.size, 0);

    const followed = await run([link, '--folder', FOLDER, '--to', 'bob', '--follow-links', '--no-wait']);
    assert.equal(followed.code, 4, followed.stderr);
    const [session] = mf.sessions.values();
    const d = new Decrypter();
    d.addIdentity(owner.ageIdentity);
    const request = JSON.parse(new TextDecoder().decode(await d.decrypt(session.request)));
    // The name is the link's, as the person typed it; the contents are what it points to.
    assert.equal(request.name, 'summary.pdf');
    assert.equal(request.size, plain.length);
  } finally {
    await rm(link);
  }
});

test('folders lists id and name, cleaned', async () => {
  const out = await run(['folders']);
  assert.equal(out.code, 0, out.stderr);
  assert.match(out.stdout, new RegExp(`${FOLDER}\\s+Family photos`));
  assert.ok(!out.stdout.includes('\u001b'));
  const json = await run(['folders', '--json']);
  assert.deepEqual(JSON.parse(json.stdout).folders, [
    { id: FOLDER, name: 'Family photos' },
    { id: OTHER_FOLDER, name: 'Work' },
  ]);
});

test('people lists who can receive and why not', async () => {
  const out = await run(['people', '--folder', FOLDER]);
  assert.equal(out.code, 0, out.stderr);
  assert.match(out.stdout, /eric.*Owner/);
  assert.match(out.stdout, /alice/);
  assert.match(out.stdout, /carol.*latest Terminal app/);
  assert.ok(!out.stdout.includes('\u001b'));
  const json = JSON.parse((await run(['people', '--folder', FOLDER, '--json'])).stdout);
  assert.equal(json.event, 'people');
  const carol = json.people.find((/** @type {any} */ p) => p.username === 'carol');
  assert.equal(carol.canReceive, false);
  const eric = json.people.find((/** @type {any} */ p) => p.username === 'eric');
  assert.equal(eric.isOwner, true);
  assert.equal(eric.did, owner.did);
});

test('status reports a request and exits with its code; cancel cancels it', async () => {
  const first = await run([file, '--folder', FOLDER, '--to', 'bob', '--no-wait', '--json']);
  const { uploadId } = eventsIn(first.stdout).find((e) => e.event === 'waiting');
  const waiting = await run(['status', uploadId, '--json']);
  assert.equal(waiting.code, 4);
  assert.equal(JSON.parse(waiting.stdout).event, 'waiting');

  const cancelled = await run(['cancel', uploadId]);
  assert.equal(cancelled.code, 0, cancelled.stderr);
  assert.equal(mf.sessions.get(uploadId)?.state, 'failed');
  const failed = await run(['status', uploadId]);
  assert.equal(failed.code, 3);

  const session = /** @type {any} */ (mf.sessions.get(uploadId));
  session.state = 'sealed';
  session.resultFileId = session.fileId;
  const sealed = await run(['status', uploadId, '--json']);
  assert.equal(sealed.code, 0);
  assert.deepEqual(JSON.parse(sealed.stdout), { event: 'sealed', uploadId, fileId: session.fileId });

  assert.equal((await run(['status', 'not-a-guid'])).code, 1);
});

test('version and usage errors', async () => {
  const version = await run(['--version']);
  assert.equal(version.code, 0);
  assert.match(version.stdout, /^\d+\.\d+\.\d+\n$/);
  assert.equal((await run([])).code, 1);
  assert.equal((await run(['--bogus'])).code, 1);
});

test('--qr refuses a path that is already taken, a planted link included, before anything is sent', {
  skip: process.platform === 'win32' ? 'symbolic links need privileges on Windows' : false,
}, async () => {
  const taken = join(work, 'taken.png');
  await writeFile(taken, 'someone else’s image');
  const target = join(work, 'victim.txt');
  await writeFile(target, 'keep me');
  const planted = join(work, 'planted.png');
  await symlink(target, planted);
  try {
    for (const path of [taken, planted]) {
      const out = await run([file, '--folder', FOLDER, '--to', 'bob', '--qr', path]);
      assert.equal(out.code, 1);
      assert.match(out.stderr, /already exists.*mktemp -d/s);
    }
    assert.equal(mf.sessions.size, 0);
    assert.equal(await readFile(taken, 'utf8'), 'someone else’s image');
    assert.equal(await readFile(target, 'utf8'), 'keep me');
  } finally {
    await rm(taken);
    await rm(planted);
    await rm(target);
  }
});

test('--qr refuses a link planted after the check, and the upload is cancelled', {
  skip: process.platform === 'win32' ? 'symbolic links need privileges on Windows' : false,
}, async () => {
  const target = join(work, 'victim2.txt');
  await writeFile(target, 'keep me');
  const late = join(work, 'late.png');
  // Plant the link while the body uploads: after the early check, before the PNG is written.
  mf.control.onChunk = () => {
    mf.control.onChunk = null;
    symlinkSync(target, late);
  };
  try {
    const out = await run([file, '--folder', FOLDER, '--to', 'bob', '--qr', late]);
    assert.equal(out.code, 1);
    assert.match(out.stderr, /already exists/);
    assert.equal(await readFile(target, 'utf8'), 'keep me');
    const [session] = mf.sessions.values();
    assert.equal(session.state, 'failed', 'the request whose code was never shown is cancelled');
    assert.doesNotMatch(out.stdout, /quotient:\/\/seal/);
  } finally {
    await rm(late, { force: true });
    await rm(target);
  }
});

test('the PNG is written only when asked', async () => {
  const before = (await readdir(work)).sort();
  const out = await run([file, '--folder', FOLDER, '--to', 'bob', '--no-wait']);
  assert.equal(out.code, 4);
  assert.deepEqual((await readdir(work)).sort(), before);
  assert.deepEqual(await readdir(temp), []);
  assert.ok(!existsSync(join(process.cwd(), 'quotient-seal.png')));
});
