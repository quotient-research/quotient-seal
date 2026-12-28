// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// Who the file is for. The mainframe's list (`sealed-recipients`) is untrusted, down to who it says the Owner is and
// which Quotient ID a name means: each key statement is checked here, and keys, the Owner and the Quotient ID behind
// each person are compared with what quotient-seal saw before (CONTRACT §5, "Trust anchors"). The Owner is always
// included, first.

import { isDid, verifyKeyStatement } from './keys.js';
import { MAX_RECIPIENTS } from './request.js';
import { clean } from './text.js';

/**
 * @typedef {'verified' | 'new' | 'key-changed'} KeyStatus
 * @typedef {KeyStatus | 'id-changed' | 'invalid' | 'ineligible'} Status
 * @typedef {{
 *   userId: string, username: string, did: string, isOwner: boolean, status: Status, reason?: string,
 *   key?: { x25519: string, index: number }, keyStatus?: KeyStatus, previousDid?: string
 * }} Evaluated
 * @typedef {{ userId: string, username: string, did: string, x25519: string, index: number, status: KeyStatus }} Chosen
 */

const USER_ID = /^[0-9A-Za-z-]{1,64}$/;

/** How to check an Owner's Quotient ID, for the messages below. */
const CHECK_OWNER =
  'Before you accept it, compare it with the Owner’s Quotient ID in the Terminal app: a Qfolder’s Guests and permissions, on the Owner’s entry, which shows the first and last characters (such as 0x71C7…976F).';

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
  const server = /** @type {import('./pins.js').ServerPins | undefined} */ (pins.servers[serverId]);
  const pinned = server?.keys[did];
  /** @type {KeyStatus} */
  const keyStatus = !pinned
    ? 'new'
    : (pinned.x25519 === key.x25519 && pinned.index === key.index) || key.index > pinned.index
      ? 'verified'
      : 'key-changed';

  // Another Quotient ID behind a user id or a name quotient-seal sealed for before.
  const previousDid = [server?.userIds[userId], username ? server?.usernames[username] : undefined].find(
    (known) => known !== undefined && known !== did,
  );
  if (previousDid) {
    return {
      ...base,
      status: 'id-changed',
      key,
      keyStatus,
      previousDid,
      reason: `the Mainframe now gives them another Quotient ID than when quotient-seal last sealed for them here (it was ${previousDid})`,
    };
  }
  if (keyStatus === 'key-changed') {
    return {
      ...base,
      status: 'key-changed',
      key,
      keyStatus,
      reason: 'their Encryption key changed since quotient-seal last used it on this Mainframe',
    };
  }
  return { ...base, status: keyStatus, key, keyStatus };
}

/** @param {Evaluated} e */
const label = (e) => `${e.username || 'someone'} (${e.did || 'no Quotient ID'})`;

/**
 * @param {Evaluated} e
 * @param {{ keys: Set<string>, ids: Set<string> }} accepted
 * @param {string} who
 * @returns {Chosen}
 */
function usable(e, accepted, who) {
  if (e.status === 'id-changed' && !accepted.ids.has(e.did)) {
    throw new Error(
      `${who} ${label(e)}: ${e.reason}. That can be a real change (they set up a new Quotient ID) or the Mainframe ` +
        'putting someone else behind their name. Check their Quotient ID with them, then run again with ' +
        `--accept-id-change ${e.did}.`,
    );
  }
  const status = e.status === 'id-changed' ? e.keyStatus : e.status;
  if (status === 'key-changed' && !accepted.keys.has(e.did)) {
    throw new Error(
      `${who} ${label(e)}: their Encryption key changed since quotient-seal last used it on this Mainframe. ` +
        'That can be a real new key (a restored phone) or the Mainframe swapping it. ' +
        `Check with them, then run again with --accept-key-change ${e.did}.`,
    );
  }
  if (!e.key || (status !== 'verified' && status !== 'new' && status !== 'key-changed')) {
    throw new Error(`${who} ${label(e)} can’t receive this sealed file: ${e.reason}.`);
  }
  return { userId: e.userId, username: e.username, did: e.did, x25519: e.key.x25519, index: e.key.index, status };
}

/**
 * Which Owner this Mainframe may have, checked against the configured Owner and against what this address answered
 * the first time. Returns the anchor to record when this is the first contact, or when a change was accepted.
 * @param {{
 *   listed: Evaluated, serverId: string, origin: string, pins: import('./pins.js').Pins,
 *   configuredOwner?: string, acceptOwnerChange?: string
 * }} o
 * @returns {{ record: import('./pins.js').Anchor | null, firstContact: boolean, accepted: boolean }}
 */
function checkOwner({ listed, serverId, origin, pins, configuredOwner, acceptOwnerChange }) {
  const now = { serverId, owner: listed.did };
  if (configuredOwner && listed.did !== configuredOwner) {
    throw new Error(
      `The Mainframe lists ${label(listed)} as the Owner, but the Owner you configured (QUOTIENT_OWNER or "owner" in ` +
        `the config file) is ${configuredOwner}. quotient-seal won’t seal: a Mainframe, or someone answering for it, ` +
        'can claim any Owner. If the Owner really changed, check the new Quotient ID in the Terminal app (a Qfolder’s Guests and permissions, on the Owner’s entry, which shows the first and last characters (such as 0x71C7…976F)) ' +
        'and change the configured Owner.',
    );
  }
  // What this address answered before, or else what any other address for the same Mainframe did.
  const atOrigin = /** @type {import('./pins.js').Anchor | undefined} */ (pins.mainframes[origin]);
  const sameServer = Object.values(pins.mainframes).find((a) => a.serverId === serverId);
  const before = atOrigin ?? sameServer;
  if (!before) return { record: now, firstContact: true, accepted: false };
  if (before.serverId === serverId && before.owner === listed.did) {
    return { record: atOrigin ? null : now, firstContact: !atOrigin, accepted: false };
  }
  const accept = acceptOwnerChange?.toLowerCase();
  if (accept === listed.did) return { record: now, firstContact: false, accepted: true };
  const what =
    before.serverId !== serverId
      ? `${origin} now answers as another Mainframe (serverId ${serverId}; it was ${before.serverId}), with ${label(listed)} as its Owner`
      : `The Mainframe now lists ${label(listed)} as its Owner; it was ${before.owner}`;
  throw new Error(
    `${what}. That can be a real change (the Mainframe was set up again, or has a new Owner) or someone answering in ` +
      `its place. ${CHECK_OWNER} Then run again with --accept-owner-change ${listed.did || '<0x…>'}.`,
  );
}

/**
 * The Owner and the people `to` names, checked. `to` entries are exact usernames or DIDs.
 * @param {{
 *   candidates: any[], to: string[], serverId: string, pins: import('./pins.js').Pins, origin: string,
 *   configuredOwner?: string, acceptKeyChanges?: string[], acceptIdChanges?: string[], acceptOwnerChange?: string
 * }} o
 * @returns {{
 *   owner: Chosen, recipients: Chosen[], anchor: import('./pins.js').Anchor | null, firstContact: boolean,
 *   ownerChangeAccepted: boolean, newPeople: Chosen[]
 * }}
 */
export function chooseRecipients({
  candidates,
  to,
  serverId,
  pins,
  origin,
  configuredOwner,
  acceptKeyChanges = [],
  acceptIdChanges = [],
  acceptOwnerChange,
}) {
  const keys = new Set(acceptKeyChanges.map((d) => d.toLowerCase()));
  const ids = new Set(acceptIdChanges.map((d) => d.toLowerCase()));
  const list = candidates.map((c) => evaluateCandidate(c, serverId, pins));

  const owners = list.filter((e) => e.isOwner);
  if (owners.length !== 1) {
    throw new Error('The Mainframe didn’t list exactly one Owner for this Qfolder, so quotient-seal can’t continue.');
  }
  const listed = owners[0];
  const ownerCheck = checkOwner({
    listed,
    serverId,
    origin,
    pins,
    configuredOwner: configuredOwner?.toLowerCase(),
    acceptOwnerChange,
  });
  // An Owner the person named (configured, or accepted by --accept-owner-change) needs no second flag for its id.
  const ownerNamed = Boolean(configuredOwner) || ownerCheck.accepted;
  const owner = usable(listed, { keys, ids: ownerNamed ? new Set([...ids, listed.did]) : ids }, 'The Owner');

  /** @type {Chosen[]} */
  const chosen = [];
  const seen = new Set([owner.did]);
  for (const wanted of to) {
    const shown = clean(wanted);
    // An unset variable in a script must not pick the one person the Mainframe lists without a name.
    if (!shown) throw new Error('Say who it is for with --to (a name or 0x… Quotient ID).');
    const matches = list.filter((e) => (isDid(wanted) ? e.did === wanted.toLowerCase() : e.username === shown));
    if (matches.length === 0) {
      throw new Error(
        `No one called "${shown}" is in this Qfolder. Run "quotient-seal people --folder …" to see who is.`,
      );
    }
    if (matches.length > 1) {
      throw new Error(
        `More than one person in this Qfolder is called "${shown}": ${matches.map((m) => m.did || '?').join(', ')}. ` +
          'Use --to with the Quotient ID (0x…) of the one you mean.',
      );
    }
    const e = matches[0];
    if (seen.has(e.did)) continue;
    chosen.push(usable(e, { keys, ids }, 'Recipient'));
    seen.add(e.did);
  }
  if (chosen.length === 0) throw new Error('Choose at least one person besides the Owner, with --to.');
  if (chosen.length + 1 > MAX_RECIPIENTS) {
    throw new Error(`A sealed file can be for at most ${MAX_RECIPIENTS} people, the Owner included.`);
  }
  return {
    owner,
    recipients: [owner, ...chosen],
    anchor: ownerCheck.record,
    firstContact: ownerCheck.firstContact,
    ownerChangeAccepted: ownerCheck.accepted,
    newPeople: chosen.filter((r) => r.status === 'new'),
  };
}
