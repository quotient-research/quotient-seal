// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// The code the Owner scans (CONTRACT §2). It has no address: the Phone dials the Mainframe it saved for `sid`, and the
// hash `h` binds the code to the exact request bytes, so neither the mainframe nor the LAN can swap the request.

/**
 * @param {{ serverId: string, uploadId: string, requestHash: Uint8Array }} parts
 */
export function sealLink({ serverId, uploadId, requestHash }) {
  const h = Buffer.from(requestHash).toString('base64url');
  return `quotient://seal?v=1&sid=${serverId}&id=${uploadId}&h=${h}`;
}
