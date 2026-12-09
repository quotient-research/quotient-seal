// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// The code the Owner scans (CONTRACT §2). It has no address: the Phone dials the Mainframe it saved for `sid`, and the
// hash `h` binds the code to the exact request bytes, so neither the mainframe nor the LAN can swap the request.

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * @param {{ serverId: string, uploadId: string, requestHash: Uint8Array }} parts
 */
export function sealLink({ serverId, uploadId, requestHash }) {
  if (!GUID.test(serverId)) throw new Error('The Mainframe reported a server id quotient-seal doesn’t recognise.');
  if (!GUID.test(uploadId)) throw new Error('The Mainframe reported an upload id quotient-seal doesn’t recognise.');
  if (requestHash.length !== 32) throw new Error('The request hash must be 32 bytes.');
  const h = Buffer.from(requestHash).toString('base64url');
  return `quotient://seal?v=1&sid=${serverId}&id=${uploadId}&h=${h}`;
}
