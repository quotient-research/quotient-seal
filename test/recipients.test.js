// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { emptyPins, loadPins, pinKeys, savePins } from '../src/pins.js';
import { chooseRecipients, evaluateCandidate } from '../src/recipients.js';
import { candidate, makePerson, signRaw, statementText } from './helpers/identities.js';

const SERVER = '6f1c1d4e-5b7a-4c1e-9d55-0e3a2b9c8f10';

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
    () => chooseRecipients({ candidates, to: ['bob'], serverId: SERVER, pins: emptyPins() }),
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
    () => chooseRecipients({ candidates, to: ['mallory'], serverId: SERVER, pins: emptyPins() }),
    /mallory/,
  );
});

test('people who cannot receive sealed files are refused, saying why', () => {
  const { candidates } = folder();
  assert.throws(
    () => chooseRecipients({ candidates, to: ['carol'], serverId: SERVER, pins: emptyPins() }),
    /carol.*(key|latest)/i,
  );
  assert.throws(
    () => chooseRecipients({ candidates, to: ['dave'], serverId: SERVER, pins: emptyPins() }),
    /dave.*held/i,
  );
});

test('a key statement that does not verify is refused, and the name is cleaned before it is shown', () => {
  const { candidates } = folder();
  assert.throws(
    () => chooseRecipients({ candidates, to: ['eve\u001b[2J'], serverId: SERVER, pins: emptyPins() }),
    (/** @type {Error} */ err) => {
      assert.match(err.message, /doesn.t verify/);
      assert.ok(!err.message.includes('\u001b'));
      return true;
    },
  );
});

test('the Owner alone is not enough', () => {
  const { candidates } = folder();
  assert.throws(() => chooseRecipients({ candidates, to: [], serverId: SERVER, pins: emptyPins() }), /at least one/i);
  assert.throws(
    () => chooseRecipients({ candidates, to: ['owner'], serverId: SERVER, pins: emptyPins() }),
    /at least one/i,
  );
});

test('naming someone twice counts once', () => {
  const { alice, candidates } = folder();
  const result = chooseRecipients({ candidates, to: ['alice', alice.did], serverId: SERVER, pins: emptyPins() });
  assert.equal(result.recipients.length, 2);
});

test('a missing, ineligible or unverifiable Owner is refused', () => {
  const { candidates } = folder();
  const noOwner = candidates.filter((c) => !c.isOwner);
  assert.throws(
    () => chooseRecipients({ candidates: noOwner, to: ['alice'], serverId: SERVER, pins: emptyPins() }),
    /Owner/,
  );
  const badOwner = candidates.map((c) => (c.isOwner ? { ...c, sealedKey: candidates[0].sealedKey } : c));
  assert.throws(
    () => chooseRecipients({ candidates: badOwner, to: ['alice'], serverId: SERVER, pins: emptyPins() }),
    /Owner/,
  );
  const twoOwners = candidates.map((c) => (c.username === 'alice' ? { ...c, isOwner: true } : c));
  assert.throws(
    () => chooseRecipients({ candidates: twoOwners, to: ['bob'], serverId: SERVER, pins: emptyPins() }),
    /Owner/,
  );
});

test('more than 64 people in all is refused', () => {
  const owner = makePerson();
  const many = Array.from({ length: 64 }, (_, i) => candidate(makePerson(), { userId: `u${i}`, username: `p${i}` }));
  const candidates = [candidate(owner, { userId: 'o', username: 'owner', isOwner: true }), ...many];
  assert.throws(
    () => chooseRecipients({ candidates, to: many.map((m) => m.username), serverId: SERVER, pins: emptyPins() }),
    /64/,
  );
  assert.doesNotThrow(() =>
    chooseRecipients({ candidates, to: many.slice(0, 63).map((m) => m.username), serverId: SERVER, pins: emptyPins() }),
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
  const rotated = makePerson({ index: 1 });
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
    () => chooseRecipients({ candidates, to: ['alice'], serverId: SERVER, pins }),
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
    () => chooseRecipients({ candidates, to: ['alice'], serverId: SERVER, pins }),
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
  assert.ok(JSON.parse(await readFile(file, 'utf8')).servers[SERVER][alice.did]);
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
    signature: signRaw(person.walletKey, statementText(person.did, publicKey, index, signedAt)),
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
    const result = chooseRecipients({ candidates, to: [to], serverId: SERVER, pins: emptyPins() });
    assert.deepEqual(
      result.recipients.map((r) => r.did),
      [owner.did, r1.did],
    );
  }
});
