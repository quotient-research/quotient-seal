// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
import assert from 'node:assert/strict';
import { chmod, mkdtemp, readdir, readFile, rm, stat, symlink, utimes, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { keyStatementText } from '../src/keys.js';
import { emptyPins, loadPins, pinKeys, pinPeople, savePins, setAnchor, updatePins } from '../src/pins.js';
import { chooseRecipients, evaluateCandidate } from '../src/recipients.js';
import { candidate, makePerson, signRaw } from './helpers/identities.js';

const SERVER = '6f1c1d4e-5b7a-4c1e-9d55-0e3a2b9c8f10';
const ORIGIN = 'http://192.168.1.20';

/** @type {string} */
let dir;
before(async () => {
  dir = await mkdtemp(join(tmpdir(), 'qs-pins-test-'));
});
after(async () => {
  await rm(dir, { recursive: true, force: true });
});

function folder() {
  const owner = makePerson();
  const alice = makePerson();
  const bob = makePerson();
  const bob2 = makePerson();
  const noKey = makePerson();
  const held = makePerson();
  const forged = makePerson();
  const candidates = [
    candidate(alice, { userId: 'u-alice', username: 'alice' }),
    candidate(owner, { userId: 'u-owner', username: 'owner', isOwner: true }),
    candidate(bob, { userId: 'u-bob', username: 'bob' }),
    candidate(bob2, { userId: 'u-bob2', username: 'bob' }),
    candidate(noKey, {
      userId: 'u-nokey',
      username: 'carol',
      eligible: false,
      ineligibleReason: 'no-key',
      sealedKey: null,
    }),
    candidate(held, { userId: 'u-held', username: 'dave', eligible: false, ineligibleReason: 'held-identity' }),
    // Eve's entry carries Alice's statement: it doesn't verify against Eve's DID.
    candidate(forged, { userId: 'u-eve', username: 'eve\u001b[2J', sealedKey: alice.sealedKey }),
  ];
  return { owner, alice, bob, bob2, candidates };
}

test('the Owner comes first, then the people chosen, in the order given', () => {
  const { owner, alice, bob, candidates } = folder();
  const result = chooseRecipients({
    candidates,
    to: [bob.did.toUpperCase().replace('0X', '0x'), 'alice'],
    serverId: SERVER,
    origin: ORIGIN,
    pins: emptyPins(),
  });
  assert.deepEqual(
    result.recipients.map((r) => r.did),
    [owner.did, bob.did, alice.did],
  );
  assert.deepEqual(
    result.recipients.map((r) => r.userId),
    ['u-owner', 'u-bob', 'u-alice'],
  );
  assert.equal(result.owner.x25519, owner.publicKey);
  assert.deepEqual(result.recipients[1], {
    userId: 'u-bob',
    username: 'bob',
    did: bob.did,
    x25519: bob.publicKey,
    index: 0,
    status: 'new',
  });
});

test('a username two people share is refused, listing their DIDs', () => {
  const { bob, bob2, candidates } = folder();
  assert.throws(
    () => chooseRecipients({ candidates, to: ['bob'], serverId: SERVER, origin: ORIGIN, pins: emptyPins() }),
    (/** @type {Error} */ err) => {
      assert.match(err.message, /more than one/i);
      assert.ok(err.message.includes(bob.did) && err.message.includes(bob2.did));
      return true;
    },
  );
});

test('someone not in the Qfolder is refused', () => {
  const { candidates } = folder();
  assert.throws(
    () => chooseRecipients({ candidates, to: ['mallory'], serverId: SERVER, origin: ORIGIN, pins: emptyPins() }),
    /mallory/,
  );
});

test('an empty name is refused, even when one person in the Qfolder has no name', () => {
  const { alice, bob } = folder();
  const candidates = [
    candidate(alice, { userId: 'u-owner', username: 'owner', isOwner: true }),
    candidate(bob, { userId: 'u-bob', username: '\u0000' }),
  ];
  const base = { candidates, serverId: SERVER, origin: ORIGIN, pins: emptyPins() };
  for (const blank of ['', '\u001b[0m']) {
    assert.throws(() => chooseRecipients({ ...base, to: [blank] }), /Say who it is for with --to/);
    assert.throws(() => chooseRecipients({ ...base, to: [bob.did, blank] }), /Say who it is for with --to/);
  }
  // Their Quotient ID still names them.
  assert.equal(chooseRecipients({ ...base, to: [bob.did] }).recipients[1].did, bob.did);
});

test('people who cannot receive sealed files are refused, saying why', () => {
  const { candidates } = folder();
  assert.throws(
    () => chooseRecipients({ candidates, to: ['carol'], serverId: SERVER, origin: ORIGIN, pins: emptyPins() }),
    /carol.*(key|latest)/i,
  );
  assert.throws(
    () => chooseRecipients({ candidates, to: ['dave'], serverId: SERVER, origin: ORIGIN, pins: emptyPins() }),
    /dave.*held/i,
  );
});

test('a key statement that does not verify is refused, and the name is cleaned before it is shown', () => {
  const { candidates } = folder();
  assert.throws(
    () => chooseRecipients({ candidates, to: ['eve\u001b[2J'], serverId: SERVER, origin: ORIGIN, pins: emptyPins() }),
    (/** @type {Error} */ err) => {
      assert.match(err.message, /doesn.t verify/);
      assert.ok(!err.message.includes('\u001b'));
      return true;
    },
  );
});

test('the Owner alone is not enough', () => {
  const { candidates } = folder();
  assert.throws(
    () => chooseRecipients({ candidates, to: [], serverId: SERVER, origin: ORIGIN, pins: emptyPins() }),
    /at least one/i,
  );
  assert.throws(
    () => chooseRecipients({ candidates, to: ['owner'], serverId: SERVER, origin: ORIGIN, pins: emptyPins() }),
    /at least one/i,
  );
});

test('naming someone twice counts once', () => {
  const { alice, candidates } = folder();
  const result = chooseRecipients({
    candidates,
    to: ['alice', alice.did],
    serverId: SERVER,
    origin: ORIGIN,
    pins: emptyPins(),
  });
  assert.equal(result.recipients.length, 2);
});

test('a missing, ineligible or unverifiable Owner is refused', () => {
  const { candidates } = folder();
  const noOwner = candidates.filter((c) => !c.isOwner);
  assert.throws(
    () => chooseRecipients({ candidates: noOwner, to: ['alice'], serverId: SERVER, origin: ORIGIN, pins: emptyPins() }),
    /Owner/,
  );
  const badOwner = candidates.map((c) => (c.isOwner ? { ...c, sealedKey: candidates[0].sealedKey } : c));
  assert.throws(
    () =>
      chooseRecipients({ candidates: badOwner, to: ['alice'], serverId: SERVER, origin: ORIGIN, pins: emptyPins() }),
    /Owner/,
  );
  const twoOwners = candidates.map((c) => (c.username === 'alice' ? { ...c, isOwner: true } : c));
  assert.throws(
    () => chooseRecipients({ candidates: twoOwners, to: ['bob'], serverId: SERVER, origin: ORIGIN, pins: emptyPins() }),
    /Owner/,
  );
});

test('more than 64 people in all is refused', () => {
  const owner = makePerson();
  const many = Array.from({ length: 64 }, (_, i) => candidate(makePerson(), { userId: `u${i}`, username: `p${i}` }));
  const candidates = [candidate(owner, { userId: 'o', username: 'owner', isOwner: true }), ...many];
  assert.throws(
    () =>
      chooseRecipients({
        candidates,
        to: many.map((m) => m.username),
        serverId: SERVER,
        origin: ORIGIN,
        pins: emptyPins(),
      }),
    /64/,
  );
  assert.doesNotThrow(() =>
    chooseRecipients({
      candidates,
      to: many.slice(0, 63).map((m) => m.username),
      serverId: SERVER,
      origin: ORIGIN,
      pins: emptyPins(),
    }),
  );
});

test('pins: a key seen before is verified, a higher index is a rotation, anything else is a key change', () => {
  const alice = makePerson();
  const pins = emptyPins();
  const c = candidate(alice, { userId: 'u', username: 'alice' });
  assert.equal(evaluateCandidate(c, SERVER, pins).status, 'new');
  pinKeys(pins, SERVER, [{ did: alice.did, x25519: alice.publicKey, index: 0 }]);
  assert.equal(evaluateCandidate(c, SERVER, pins).status, 'verified');
  // Pins are per mainframe.
  assert.equal(evaluateCandidate(c, 'another-server', pins).status, 'new');

  // The same DID with another key at the same index: a key change.
  const swapped = makePerson();
  const rotated = makePerson();
  // Re-sign a new key for Alice's DID at index 0 and at index 1.
  const sameIndex = resign(alice, swapped.publicKey, 0);
  const higher = resign(alice, rotated.publicKey, 1);
  assert.equal(
    evaluateCandidate(candidate(alice, { userId: 'u', username: 'alice', sealedKey: sameIndex }), SERVER, pins).status,
    'key-changed',
  );
  assert.equal(
    evaluateCandidate(candidate(alice, { userId: 'u', username: 'alice', sealedKey: higher }), SERVER, pins).status,
    'verified',
  );
});

test('a changed key refuses unless --accept-key-change names that DID', () => {
  const { owner, alice, candidates } = folder();
  const pins = emptyPins();
  pinKeys(pins, SERVER, [
    { did: owner.did, x25519: owner.publicKey, index: 0 },
    { did: alice.did, x25519: makePerson().publicKey, index: 0 },
  ]);
  assert.throws(
    () => chooseRecipients({ candidates, to: ['alice'], serverId: SERVER, origin: ORIGIN, pins }),
    (/** @type {Error} */ err) => {
      assert.match(err.message, /changed/);
      assert.match(err.message, /--accept-key-change/);
      assert.ok(err.message.includes(alice.did));
      return true;
    },
  );
  const ok = chooseRecipients({
    candidates,
    to: ['alice'],
    serverId: SERVER,
    origin: ORIGIN,
    pins,
    acceptKeyChanges: [alice.did.toUpperCase().replace('0X', '0x')],
  });
  assert.equal(ok.recipients[1].did, alice.did);
});

test('a changed Owner key refuses too', () => {
  const { owner, candidates } = folder();
  const pins = emptyPins();
  pinKeys(pins, SERVER, [{ did: owner.did, x25519: makePerson().publicKey, index: 0 }]);
  assert.throws(
    () => chooseRecipients({ candidates, to: ['alice'], serverId: SERVER, origin: ORIGIN, pins }),
    /Owner.*changed|changed.*Owner/s,
  );
});

test('pins are saved privately and read back', async () => {
  const alice = makePerson();
  const pins = emptyPins();
  pinKeys(pins, SERVER, [{ did: alice.did, x25519: alice.publicKey, index: 0 }]);
  await savePins(dir, pins);
  const file = join(dir, 'known-keys.json');
  if (process.platform !== 'win32') assert.equal((await stat(file)).mode & 0o777, 0o600);
  assert.deepEqual(await loadPins(dir), pins);
  assert.ok(JSON.parse(await readFile(file, 'utf8')).servers[SERVER].keys[alice.did]);
  assert.deepEqual(await loadPins(join(dir, 'missing')), emptyPins());
});

/**
 * A statement by `person`'s DID over another key.
 * @param {ReturnType<typeof makePerson>} person
 * @param {string} publicKey
 * @param {number} index
 */
function resign(person, publicKey, index) {
  const signedAt = 1765000001;
  return {
    publicKey,
    keyIndex: index,
    signedAt,
    signature: signRaw(person.walletKey, keyStatementText(person.did, publicKey, index, signedAt)),
  };
}

test('--to matches the cleaned name `people` prints, as well as the name as the Mainframe sent it', () => {
  const owner = makePerson();
  const r1 = makePerson();
  const candidates = [
    candidate(owner, { userId: 'u-owner', username: 'owner', isOwner: true }),
    candidate(r1, { userId: 'u-r1', username: 'R1\u001b[31m\u202e\nEvil' }),
  ];
  for (const to of ['R1Evil', 'R1\u001b[31m\u202e\nEvil']) {
    const result = chooseRecipients({ candidates, to: [to], serverId: SERVER, origin: ORIGIN, pins: emptyPins() });
    assert.deepEqual(
      result.recipients.map((r) => r.did),
      [owner.did, r1.did],
    );
  }
});

// Trust anchors (CONTRACT §5; security review finding 1). The Mainframe decides who its list flags as the Owner and
// which Quotient ID a name has, so neither is taken on its word twice.

/**
 * The reviewer's attack: the real Owner and alice are known, and a hostile Mainframe answers with an attacker.
 */
function hostile() {
  const realOwner = makePerson();
  const alice = makePerson();
  const attacker = makePerson();
  const honest = [
    candidate(realOwner, { userId: 'u-owner', username: 'eric', isOwner: true }),
    candidate(alice, { userId: 'u-alice', username: 'alice' }),
  ];
  // What sealing for alice once left behind: the address's anchor, the keys, and who "alice" and u-alice are.
  const known = () => {
    const pins = emptyPins();
    setAnchor(pins, ORIGIN, { serverId: SERVER, owner: realOwner.did });
    const people = [
      { userId: 'u-owner', username: 'eric', did: realOwner.did, x25519: realOwner.publicKey, index: 0 },
      { userId: 'u-alice', username: 'alice', did: alice.did, x25519: alice.publicKey, index: 0 },
    ];
    pinKeys(pins, SERVER, people);
    pinPeople(pins, SERVER, people);
    return pins;
  };
  return { realOwner, alice, attacker, honest, known };
}

test('the first contact with an address is announced and remembered; the same answer later is quiet', () => {
  const { realOwner, alice, honest } = hostile();
  const pins = emptyPins();
  const first = chooseRecipients({ candidates: honest, to: ['alice'], serverId: SERVER, origin: ORIGIN, pins });
  assert.equal(first.firstContact, true);
  assert.deepEqual(first.anchor, { serverId: SERVER, owner: realOwner.did });
  assert.deepEqual(
    first.newPeople.map((p) => p.did),
    [alice.did],
  );
  setAnchor(pins, ORIGIN, /** @type {any} */ (first.anchor));
  pinKeys(pins, SERVER, first.recipients);
  pinPeople(pins, SERVER, first.recipients);
  const again = chooseRecipients({ candidates: honest, to: ['alice'], serverId: SERVER, origin: ORIGIN, pins });
  assert.equal(again.firstContact, false);
  assert.equal(again.anchor, null);
  assert.deepEqual(again.newPeople, []);
});

test('an attacker flagged as the Owner is refused after first contact, whatever name it takes', () => {
  const { realOwner, alice, attacker, honest, known } = hostile();
  // The real Owner's flag is cleared and the attacker, under the Owner's name, is flagged instead.
  const lied = [
    { ...honest[0], isOwner: false, username: 'eric (old phone)' },
    candidate(attacker, { userId: 'u-attacker', username: 'eric', isOwner: true }),
    honest[1],
  ];
  assert.throws(
    () => chooseRecipients({ candidates: lied, to: [alice.did], serverId: SERVER, origin: ORIGIN, pins: known() }),
    (/** @type {Error} */ err) => {
      assert.ok(err.message.includes(attacker.did));
      assert.ok(err.message.includes(realOwner.did), 'says who the Owner was');
      assert.match(err.message, /--accept-owner-change/);
      assert.match(err.message, /Terminal app/);
      return true;
    },
  );
  // Without the real Owner in the list at all, the same.
  assert.throws(
    () =>
      chooseRecipients({ candidates: lied.slice(1), to: ['alice'], serverId: SERVER, origin: ORIGIN, pins: known() }),
    /--accept-owner-change/,
  );
});

test('with the Owner configured, an attacker flagged as the Owner is refused at once, even on first contact', () => {
  const { realOwner, alice, attacker, honest } = hostile();
  const lied = [
    { ...honest[0], isOwner: false },
    candidate(attacker, { userId: 'u-attacker', username: 'eric', isOwner: true }),
    honest[1],
  ];
  for (const configuredOwner of [realOwner.did, realOwner.did.toUpperCase().replace('0X', '0x')]) {
    assert.throws(
      () =>
        chooseRecipients({
          candidates: lied,
          to: [alice.did],
          serverId: SERVER,
          origin: ORIGIN,
          pins: emptyPins(),
          configuredOwner,
          // The flag for a changed Owner doesn't override the configured one.
          acceptOwnerChange: attacker.did,
        }),
      (/** @type {Error} */ err) => {
        assert.ok(err.message.includes(attacker.did) && err.message.includes(realOwner.did));
        assert.match(err.message, /QUOTIENT_OWNER/);
        return true;
      },
    );
  }
  // The honest list passes on first contact, with the Owner configured.
  const ok = chooseRecipients({
    candidates: honest,
    to: ['alice'],
    serverId: SERVER,
    origin: ORIGIN,
    pins: emptyPins(),
    configuredOwner: realOwner.did,
  });
  assert.equal(ok.owner.did, realOwner.did);
  assert.equal(ok.firstContact, true);
});

test('a configured Owner still has to match what this address answered before', () => {
  const { realOwner, attacker, honest, known } = hostile();
  // QUOTIENT_OWNER slipped in pointing at the attacker, who the Mainframe now flags: the anchor still refuses.
  const lied = [{ ...honest[0], isOwner: false }, candidate(attacker, { userId: 'u-x', username: 'x', isOwner: true })];
  assert.throws(
    () =>
      chooseRecipients({
        candidates: [...lied, honest[1]],
        to: ['alice'],
        serverId: SERVER,
        origin: ORIGIN,
        pins: known(),
        configuredOwner: attacker.did,
      }),
    (/** @type {Error} */ err) => {
      assert.ok(err.message.includes(realOwner.did));
      assert.match(err.message, /--accept-owner-change/);
      return true;
    },
  );
});

test('an attacker’s Quotient ID behind a known name or user id is refused, with or without a configured Owner', () => {
  const { realOwner, alice, attacker, honest, known } = hostile();
  const variants = [
    // The attacker takes alice's name; the real alice is gone from the list.
    [honest[0], candidate(attacker, { userId: 'u-new', username: 'alice' })],
    // The attacker sits behind alice's user id, under another name.
    [honest[0], candidate(attacker, { userId: 'u-alice', username: 'alice2' })],
  ];
  for (const [i, candidates] of variants.entries()) {
    for (const configuredOwner of [undefined, realOwner.did]) {
      const to = i === 0 ? 'alice' : 'alice2';
      assert.throws(
        () =>
          chooseRecipients({ candidates, to: [to], serverId: SERVER, origin: ORIGIN, pins: known(), configuredOwner }),
        (/** @type {Error} */ err) => {
          assert.match(err.message, /another Quotient ID/);
          assert.ok(err.message.includes(alice.did), 'says which Quotient ID it was');
          assert.match(err.message, new RegExp(`--accept-id-change ${attacker.did}`));
          return true;
        },
      );
    }
  }
});

test('--accept-id-change accepts exactly the Quotient ID it names', () => {
  const { alice, attacker, honest, known } = hostile();
  const candidates = [honest[0], candidate(attacker, { userId: 'u-new', username: 'alice' })];
  const base = { candidates, to: ['alice'], serverId: SERVER, origin: ORIGIN };
  assert.throws(
    () => chooseRecipients({ ...base, pins: known(), acceptIdChanges: [alice.did, makePerson().did] }),
    /--accept-id-change/,
  );
  // Accepting a changed key is not accepting a changed Quotient ID.
  assert.throws(
    () => chooseRecipients({ ...base, pins: known(), acceptKeyChanges: [attacker.did] }),
    /accept-id-change/,
  );
  const ok = chooseRecipients({
    ...base,
    pins: known(),
    acceptIdChanges: [attacker.did.toUpperCase().replace('0X', '0x')],
  });
  assert.equal(ok.recipients[1].did, attacker.did);
  // A new Quotient ID is still announced as a first contact.
  assert.deepEqual(
    ok.newPeople.map((p) => p.did),
    [attacker.did],
  );
});

test('another serverId at a known address is refused; --accept-owner-change accepts exactly the Owner it names', () => {
  const { realOwner, honest, known } = hostile();
  const other = '0b1c1d4e-5b7a-4c1e-9d55-0e3a2b9c8f11';
  const base = { candidates: honest, to: ['alice'], serverId: other, origin: ORIGIN };
  assert.throws(
    () => chooseRecipients({ ...base, pins: known() }),
    (/** @type {Error} */ err) => {
      assert.ok(err.message.includes(other) && err.message.includes(SERVER));
      assert.match(err.message, new RegExp(`--accept-owner-change ${realOwner.did}`));
      return true;
    },
  );
  assert.throws(
    () => chooseRecipients({ ...base, pins: known(), acceptOwnerChange: makePerson().did }),
    /--accept-owner-change/,
  );
  const ok = chooseRecipients({ ...base, pins: known(), acceptOwnerChange: realOwner.did });
  assert.equal(ok.ownerChangeAccepted, true);
  assert.deepEqual(ok.anchor, { serverId: other, owner: realOwner.did });
});

test('--accept-owner-change accepts a new Owner only when it names that Owner', () => {
  const { alice, honest, known } = hostile();
  const newOwner = makePerson();
  const candidates = [
    { ...honest[0], isOwner: false },
    candidate(newOwner, { userId: 'u-new-owner', username: 'eric', isOwner: true }),
    honest[1],
  ];
  const base = { candidates, to: [alice.did], serverId: SERVER, origin: ORIGIN };
  assert.throws(
    () => chooseRecipients({ ...base, pins: known(), acceptOwnerChange: alice.did }),
    /accept-owner-change/,
  );
  const ok = chooseRecipients({ ...base, pins: known(), acceptOwnerChange: newOwner.did });
  assert.equal(ok.owner.did, newOwner.did);
  assert.deepEqual(ok.anchor, { serverId: SERVER, owner: newOwner.did });
});

test('a new address for a known Mainframe is held to the Owner seen at the other address', () => {
  const { realOwner, attacker, honest, known } = hostile();
  const lied = [{ ...honest[0], isOwner: false }, candidate(attacker, { userId: 'u-x', username: 'x', isOwner: true })];
  assert.throws(
    () =>
      chooseRecipients({
        candidates: [...lied, honest[1]],
        to: ['alice'],
        serverId: SERVER,
        origin: 'https://tunnel.example',
        pins: known(),
      }),
    (/** @type {Error} */ err) => err.message.includes(realOwner.did),
  );
  const ok = chooseRecipients({
    candidates: honest,
    to: ['alice'],
    serverId: SERVER,
    origin: 'https://tunnel.example',
    pins: known(),
  });
  assert.equal(ok.firstContact, true);
  assert.deepEqual(ok.anchor, { serverId: SERVER, owner: realOwner.did });
});

test('a name such as __proto__ is an ordinary name in the pin file', async () => {
  const pins = emptyPins();
  const p = makePerson();
  pinPeople(pins, SERVER, [{ userId: 'u-p', username: '__proto__', did: p.did }]);
  const sub = await mkdtemp(join(dir, 'proto-'));
  await savePins(sub, pins);
  const back = await loadPins(sub);
  assert.equal(Object.getOwnPropertyDescriptor(back.servers[SERVER].usernames, '__proto__')?.value, p.did);
  assert.equal(Object.getPrototypeOf(back.servers[SERVER].usernames), null);
});

test('the pin file is refused when it is a link or others could change it', {
  skip: process.platform === 'win32',
}, async () => {
  const sub = await mkdtemp(join(dir, 'guard-'));
  await savePins(sub, emptyPins());
  const file = join(sub, 'known-keys.json');
  await chmod(file, 0o664);
  await assert.rejects(loadPins(sub), /chmod 600/);
  await chmod(file, 0o600);

  const linked = await mkdtemp(join(dir, 'link-'));
  await symlink(file, join(linked, 'known-keys.json'));
  await assert.rejects(loadPins(linked), /symbolic link/);
  // Saving replaces the link itself, never what it points to.
  await savePins(linked, emptyPins());
  assert.equal((await stat(join(linked, 'known-keys.json'))).isFile(), true);

  // A file from before the trust anchors (v1) counts as damaged: nothing was released with it.
  const old = await mkdtemp(join(dir, 'old-'));
  await writeFile(join(old, 'known-keys.json'), JSON.stringify({ v: 1, servers: {} }), { mode: 0o600 });
  await assert.rejects(loadPins(old), /damaged/);
});

test('a lock left by a run that was killed does not block the next one', async () => {
  const sub = await mkdtemp(join(dir, 'lock-'));
  const lock = join(sub, 'known-keys.json.lock');
  await writeFile(lock, '');
  await utimes(lock, new Date(), new Date(Date.now() - 60_000));
  const p = makePerson();
  await updatePins(sub, (pins) => pinPeople(pins, SERVER, [{ userId: 'u-p', username: 'p', did: p.did }]));
  assert.equal((await loadPins(sub)).servers[SERVER].usernames.p, p.did);
  assert.deepEqual(await readdir(sub), ['known-keys.json']);
});
