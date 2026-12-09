// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// Who the file is for. The mainframe's list (`sealed-recipients`) is untrusted: each key statement is checked here,
// keys are compared with the ones used before, and the Owner is always included, first.

import { isDid, verifyKeyStatement } from './keys.js';
import { pinFor } from './pins.js';
import { MAX_RECIPIENTS } from './request.js';
import { clean } from './text.js';

/**
 * @typedef {'verified' | 'new' | 'key-changed' | 'invalid' | 'ineligible'} Status
 * @typedef {{
 *   userId: string, username: string, did: string, isOwner: boolean, status: Status, reason?: string,
 *   key?: { x25519: string, index: number }
 * }} Evaluated
 * @typedef {{ userId: string, username: string, did: string, x25519: string, index: number, status: Status }} Chosen
 */

const USER_ID = /^[0-9A-Za-z-]{1,64}$/;

/** @param {unknown} reason */
function ineligibleReason(reason) {
  if (reason === 'no-key') return 'hasn’t set up sealed files yet (they need the latest Terminal app)';
  if (reason === 'held-identity') return 'uses a Held identity, which can’t receive sealed files';
  if (reason === 'banned') return 'is banned from this Mainframe';
  return 'can’t receive sealed files, the Mainframe says';
}

/**
 * Judges one entry from `sealed-recipients`.
 * @param {any} c
 * @param {string} serverId
 * @param {import('./pins.js').Pins} pins
 * @returns {Evaluated}
 */
export function evaluateCandidate(c, serverId, pins) {
  const userId = typeof c?.userId === 'string' && USER_ID.test(c.userId) ? c.userId : '';
  const username = clean(c?.username);
  const did = isDid(c?.did) ? c.did.toLowerCase() : '';
  const base = { userId, username, did, isOwner: c?.isOwner === true };
  if (!userId || !did) return { ...base, status: 'invalid', reason: 'the Mainframe listed them with a malformed id' };
  if (c.eligible !== true) return { ...base, status: 'ineligible', reason: ineligibleReason(c.ineligibleReason) };
  if (!c.sealedKey) return { ...base, status: 'ineligible', reason: ineligibleReason('no-key') };
  const verdict = verifyKeyStatement(c.sealedKey, did);
  if (!verdict.ok) return { ...base, status: 'invalid', reason: verdict.reason };

  const key = { x25519: c.sealedKey.publicKey.toLowerCase(), index: c.sealedKey.keyIndex };
  const pinned = pinFor(pins, serverId, did);
  if (!pinned) return { ...base, status: 'new', key };
  if ((pinned.x25519 === key.x25519 && pinned.index === key.index) || key.index > pinned.index) {
    return { ...base, status: 'verified', key };
  }
  return {
    ...base,
    status: 'key-changed',
    key,
    reason: 'their Encryption key changed since quotient-seal last used it on this Mainframe',
  };
}

/** @param {Evaluated} e */
const label = (e) => `${e.username || 'someone'} (${e.did || 'no Quotient ID'})`;

/**
 * @param {Evaluated} e
 * @param {Set<string>} accepted
 * @param {string} who
 * @returns {Chosen}
 */
function usable(e, accepted, who) {
  if (e.status === 'key-changed' && !accepted.has(e.did)) {
    throw new Error(
      `${who} ${label(e)}: ${e.reason}. That can be a real new key (a restored phone) or the Mainframe swapping it. ` +
        `Check with them, then run again with --accept-key-change ${e.did}.`,
    );
  }
  if (!e.key || (e.status !== 'verified' && e.status !== 'new' && e.status !== 'key-changed')) {
    throw new Error(`${who} ${label(e)} can’t receive this sealed file: ${e.reason}.`);
  }
  return {
    userId: e.userId,
    username: e.username,
    did: e.did,
    x25519: e.key.x25519,
    index: e.key.index,
    status: e.status,
  };
}

/**
 * The Owner and the people `to` names, checked. `to` entries are exact usernames or DIDs.
 * @param {{ candidates: any[], to: string[], serverId: string, pins: import('./pins.js').Pins, acceptKeyChanges?: string[] }} o
 * @returns {{ owner: Chosen, recipients: Chosen[] }}
 */
export function chooseRecipients({ candidates, to, serverId, pins, acceptKeyChanges = [] }) {
  const accepted = new Set(acceptKeyChanges.map((d) => d.toLowerCase()));
  const list = candidates.map((c) => ({ raw: c, e: evaluateCandidate(c, serverId, pins) }));

  const owners = list.filter((x) => x.e.isOwner);
  if (owners.length !== 1) {
    throw new Error('The Mainframe didn’t list exactly one Owner for this Qfolder, so quotient-seal can’t continue.');
  }
  const owner = usable(owners[0].e, accepted, 'The Owner');

  /** @type {Chosen[]} */
  const chosen = [];
  const seen = new Set([owner.did]);
  for (const wanted of to) {
    const matches = isDid(wanted)
      ? list.filter((x) => x.e.did === wanted.toLowerCase())
      : list.filter((x) => x.raw?.username === wanted || x.e.username === clean(wanted));
    const shown = clean(wanted);
    if (matches.length === 0) {
      throw new Error(
        `No one called "${shown}" is in this Qfolder. Run "quotient-seal people --folder …" to see who is.`,
      );
    }
    if (matches.length > 1) {
      throw new Error(
        `More than one person in this Qfolder is called "${shown}": ${matches.map((m) => m.e.did || '?').join(', ')}. ` +
          'Use --to with the Quotient ID (0x…) of the one you mean.',
      );
    }
    const e = matches[0].e;
    if (seen.has(e.did)) continue;
    chosen.push(usable(e, accepted, 'Recipient'));
    seen.add(e.did);
  }
  if (chosen.length === 0) throw new Error('Choose at least one person besides the Owner, with --to.');
  if (chosen.length + 1 > MAX_RECIPIENTS) {
    throw new Error(`A sealed file can be for at most ${MAX_RECIPIENTS} people, the Owner included.`);
  }
  return { owner, recipients: [owner, ...chosen] };
}
