// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// The Mainframe routes quotient-seal uses, with every answer checked before it is used. Names are cleaned here, as
// they arrive, so nothing later can print them raw.

import { clean } from './text.js';

export const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const STATES = ['waiting', 'sealed', 'declined', 'expired', 'failed'];

/** @typedef {import('./http.js').Client} Client */
/** @typedef {'waiting' | 'sealed' | 'declined' | 'expired' | 'failed'} State */

/** @param {unknown} value */
const guid = (value) => (typeof value === 'string' && GUID.test(value.toLowerCase()) ? value.toLowerCase() : null);

/**
 * The Mainframe's id, once it says it takes seal requests.
 * @param {Client} client
 * @param {AbortSignal} [signal]
 */
export async function serverInfo(client, signal) {
  const status = await client.get('/api/server/status', { signal });
  if (status?.sealRequests !== true) {
    throw new Error('This Mainframe can’t take seal requests yet. Update the Mainframe, then try again.');
  }
  const serverId = guid(status.serverId);
  if (!serverId || serverId === '00000000-0000-0000-0000-000000000000') {
    throw new Error('This Mainframe has no Owner yet. Set it up in the Terminal app first.');
  }
  return { serverId };
}

/**
 * The Qfolders this access key covers, names cleaned.
 * @param {Client} client
 * @param {AbortSignal} [signal]
 * @returns {Promise<{ id: string, name: string }[]>}
 */
export async function listFolders(client, signal) {
  const folders = await client.get('/api/folders', { signal });
  if (!Array.isArray(folders)) throw new Error('The Mainframe’s list of Qfolders isn’t a list.');
  return folders.flatMap((f) => {
    const id = guid(f?.id);
    return id ? [{ id, name: clean(f.name) }] : [];
  });
}

/**
 * Finds a Qfolder by id, or by its name as `quotient-seal folders` shows it.
 * @param {Client} client
 * @param {string} wanted
 * @param {AbortSignal} [signal]
 */
export async function resolveFolder(client, wanted, signal) {
  const folders = await listFolders(client, signal);
  const byId = guid(wanted);
  const matches = byId ? folders.filter((f) => f.id === byId) : folders.filter((f) => f.name === wanted);
  if (matches.length === 0) {
    throw new Error(
      `This access key can’t see a Qfolder called "${clean(wanted)}". Run "quotient-seal folders" to list the ones it can.`,
    );
  }
  if (matches.length > 1) {
    throw new Error(
      `More than one Qfolder is called "${clean(wanted)}": ${matches.map((f) => f.id).join(', ')}. Use --folder with the id.`,
    );
  }
  return matches[0];
}

/**
 * The Qfolder's members as `sealed-recipients` lists them (unverified).
 * @param {Client} client
 * @param {string} folderId
 * @param {AbortSignal} [signal]
 * @returns {Promise<any[]>}
 */
export async function sealedRecipients(client, folderId, signal) {
  const list = await client.get(`/api/users/folder/${folderId}/sealed-recipients`, { signal });
  if (!Array.isArray(list)) throw new Error('The Mainframe’s list of people isn’t a list.');
  return list;
}

/**
 * The state of a seal request (CONTRACT §3.7).
 * @param {Client} client
 * @param {string} uploadId
 * @param {AbortSignal} [signal]
 * @returns {Promise<{ state: State, fileId: string | null, missing: number[] }>}
 */
export async function requestStatus(client, uploadId, signal) {
  const status = await client.get(`/api/uploads/${uploadId}/status`, { signal });
  const state = status?.sealRequest?.state;
  if (!STATES.includes(state)) throw new Error('The Mainframe doesn’t report this upload as a seal request.');
  const missing = Array.isArray(status.missing)
    ? status.missing.filter((/** @type {unknown} */ i) => Number.isSafeInteger(i))
    : [];
  return { state, fileId: guid(status.resultFileId), missing };
}
