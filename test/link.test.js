// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { inflateSync } from 'node:zlib';
import { sealLink } from '../src/link.js';
import { encodePng } from '../src/png.js';
import { qrMatrix, renderTerminal } from '../src/qr.js';

const serverId = '6f1c1d4e-5b7a-4c1e-9d55-0e3a2b9c8f10';
const uploadId = '0b6a1c55-7d3e-4f2a-9b1c-1234567890ab';
const hash = createHash('sha256').update('request').digest();

test('the link is exactly the contract form, with a 43-character base64url hash', () => {
  const link = sealLink({ serverId, uploadId, requestHash: hash });
  const h = hash.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  assert.equal(link, `quotient://seal?v=1&sid=${serverId}&id=${uploadId}&h=${h}`);
  assert.equal(h.length, 43);
});

test('the link refuses ids that are not lowercase GUIDs and hashes that are not 32 bytes', () => {
  assert.throws(() => sealLink({ serverId: 'x&url=http://evil', uploadId, requestHash: hash }));
  assert.throws(() => sealLink({ serverId, uploadId: `${uploadId}&x=1`, requestHash: hash }));
  assert.throws(() => sealLink({ serverId: serverId.toUpperCase(), uploadId, requestHash: hash }));
  assert.throws(() => sealLink({ serverId, uploadId, requestHash: hash.subarray(0, 31) }));
});

test('the terminal code uses half blocks, two modules per character row, with a quiet zone', () => {
  const matrix = qrMatrix(sealLink({ serverId, uploadId, requestHash: hash }));
  const size = matrix.length;
  assert.ok(size >= 21 && (size - 17) % 4 === 0);
  const plain = renderTerminal(matrix, { color: false });
  const lines = plain.split('\n');
  const border = 4;
  assert.equal(lines.length, Math.ceil((size + 2 * border) / 2));
  for (const line of lines) assert.equal([...line].length, size + 2 * border);
  assert.match(plain, /^[ ▀▄█\n]+$/u);
  // The finder pattern's top-left module is dark.
  const row = lines[border / 2];
  assert.ok(['█', '▀'].includes([...row][border]));

  const colored = renderTerminal(matrix, { color: true });
  assert.ok(colored.includes('\u001b[30;47m') || colored.includes('\u001b[97;40m'));
});

test('the PNG is a valid greyscale image of the code with a quiet zone', () => {
  const matrix = qrMatrix(sealLink({ serverId, uploadId, requestHash: hash }));
  const scale = 8;
  const border = 4;
  const png = encodePng(matrix, { scale, border });
  assert.deepEqual([...png.subarray(0, 8)], [137, 80, 78, 71, 13, 10, 26, 10]);

  /** @type {Record<string, Buffer>} */
  const chunks = {};
  /** @type {Buffer[]} */
  const idat = [];
  let at = 8;
  while (at < png.length) {
    const len = png.readUInt32BE(at);
    const type = png.subarray(at + 4, at + 8).toString('latin1');
    const data = png.subarray(at + 8, at + 8 + len);
    const crc = png.readUInt32BE(at + 8 + len);
    assert.equal(crc, crc32(png.subarray(at + 4, at + 8 + len)), `${type} CRC`);
    if (type === 'IDAT') idat.push(data);
    else chunks[type] = data;
    at += 12 + len;
  }
  assert.ok('IHDR' in chunks && 'IEND' in chunks);
  const width = chunks.IHDR.readUInt32BE(0);
  const height = chunks.IHDR.readUInt32BE(4);
  const side = (matrix.length + 2 * border) * scale;
  assert.equal(width, side);
  assert.equal(height, side);
  assert.equal(chunks.IHDR[8], 8); // bit depth
  assert.equal(chunks.IHDR[9], 0); // greyscale

  const raw = inflateSync(Buffer.concat(idat));
  assert.equal(raw.length, height * (width + 1));
  const pixel = (/** @type {number} */ x, /** @type {number} */ y) => raw[y * (width + 1) + 1 + x];
  assert.equal(pixel(0, 0), 255);
  for (let y = 0; y < matrix.length; y++) {
    for (let x = 0; x < matrix.length; x++) {
      const px = pixel((x + border) * scale + scale / 2, (y + border) * scale + scale / 2);
      assert.equal(px, matrix[y][x] ? 0 : 255);
    }
  }
});

/** Reference CRC-32 (IEEE), bit by bit. @param {Uint8Array} bytes */
function crc32(bytes) {
  let crc = 0xffffffff;
  for (const b of bytes) {
    crc ^= b;
    for (let k = 0; k < 8; k++) crc = crc & 1 ? (crc >>> 1) ^ 0xedb88320 : crc >>> 1;
  }
  return (crc ^ 0xffffffff) >>> 0;
}
