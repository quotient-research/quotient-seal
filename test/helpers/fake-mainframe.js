// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// An in-process mainframe implementing the routes quotient-seal uses, with the checks CONTRACT §3 gives the real one.

import { createHash, randomUUID } from 'node:crypto';
import { createServer } from 'node:http';

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * @typedef {{
 *   uploadId: string, folderId: string, fileId: string, recipientUserIds: string[], request: Buffer,
 *   bodySha256: string, fileSize: number, totalChunks: number, chunks: Map<number, Buffer>,
 *   state: 'waiting' | 'sealed' | 'declined' | 'expired' | 'failed', resultFileId: string | null
 * }} Session
 */

/**
 * @param {{
 *   accessKey: string, serverId: string, folders: { id: string, name: string }[],
 *   recipients: Record<string, any[]>
 * }} options
 */
export async function startFakeMainframe(options) {
  /** @type {Map<string, Session>} */
  const sessions = new Map();
  /**
   * Every request: `rest` is its other headers and its body, where the access key must never be.
   * @type {{ method: string, url: string, authorization: string | undefined, rest: string }[]}
   */
  const log = [];
  const control = {
    sealRequests: true,
    /** Fail this many chunk PUTs with 503 before accepting them. */
    failChunks: 0,
    /** Fail this many status checks with 503 before answering them. */
    failStatus: 0,
    /** Drop the connection half way through this many status answers. */
    dropStatus: 0,
    /** Answer uploads/init with this instead of the real upload id. */
    /** @type {string | null} */
    uploadId: null,
    /** Called on every status poll, to play the Phone. */
    /** @type {((session: Session, polls: number) => void) | null} */
    onStatus: null,
    statusPolls: 0,
    /** Called after each chunk is stored. */
    /** @type {((session: Session) => void) | null} */
    onChunk: null,
    /** Never answer uploads/init (to test stopping while a request hangs). */
    hangInit: false,
  };

  const server = createServer((req, res) => {
    /** @type {Buffer[]} */
    const parts = [];
    req.on('data', (c) => parts.push(c));
    req.on('end', () => {
      const url = req.url ?? '';
      const body = Buffer.concat(parts);
      const { authorization, ...headers } = req.headers;
      log.push({
        method: req.method ?? '',
        url,
        authorization,
        rest: JSON.stringify(headers) + body.toString('latin1'),
      });
      const ok = (/** @type {unknown} */ data) => json(200, { success: true, statusCode: 200, data });
      /** @param {number} status @param {string} detail */
      const problem = (status, detail) => json(status, { type: 'about:blank', status, detail });
      /** @param {number} status @param {unknown} payload */
      function json(status, payload) {
        res.writeHead(status, { 'content-type': 'application/json' });
        res.end(JSON.stringify(payload));
      }

      if (url === '/api/server/status' && req.method === 'GET') {
        return ok({
          serverId: options.serverId,
          serverName: 'Home \u001b[31mMainframe\u001b[0m',
          ...(control.sealRequests ? { sealRequests: true } : {}),
        });
      }
      if (req.headers.authorization !== `Bearer ${options.accessKey}`) return problem(401, 'Unauthorized');

      if (url === '/api/folders' && req.method === 'GET') return ok(options.folders);

      let m = url.match(/^\/api\/users\/folder\/([^/]+)\/sealed-recipients$/);
      if (m && req.method === 'GET') {
        const list = options.recipients[m[1]];
        return list ? ok(list) : problem(403, 'Access token is not allowed for this folder');
      }

      if (url === '/api/uploads/init' && req.method === 'POST') {
        if (control.hangInit) return;
        const init = JSON.parse(body.toString('utf8'));
        const sealed = init.sealed;
        if (!sealed || sealed.manifest !== undefined || sealed.copyStatement !== undefined) {
          return problem(403, 'Access token is not allowed for this folder');
        }
        if (init.issueUploadToken || init.completeWhenReceived) return problem(400, 'Not for a seal request');
        if (init.customName !== undefined || init.originalDate !== undefined) return problem(400, 'No metadata');
        if (!GUID.test(sealed.fileId)) return problem(400, 'A sealed upload needs a file id');
        if (typeof sealed.bodySha256 !== 'string' || !/^[0-9a-f]{64}$/.test(sealed.bodySha256)) {
          return problem(400, 'bodySha256');
        }
        const request = Buffer.from(sealed.request ?? '', 'base64');
        if (request.length === 0 || request.toString('base64') !== sealed.request) return problem(400, 'request');
        if (request.length > 16 * 1024) return problem(413, 'request too large');
        const members = options.recipients[init.folderId];
        if (!members) return problem(403, 'Access token is not allowed for this folder');
        const owner = members.find((c) => c.isOwner);
        const ids = sealed.recipientUserIds;
        if (!Array.isArray(ids) || !ids.includes(owner.userId) || ids.length < 2 || ids.length > 64) {
          return problem(400, 'recipients');
        }
        for (const id of ids) {
          const c = members.find((x) => x.userId === id);
          if (!c?.eligible) return problem(400, 'recipient');
        }
        if (
          init.fileName !== `${sealed.fileId}.age` ||
          init.mimeType !== 'application/octet-stream' ||
          init.fileType !== 8
        ) {
          return problem(400, 'sealed name/type');
        }
        const chunkSize = 64 * 1024;
        const uploadId = randomUUID();
        sessions.set(uploadId, {
          uploadId,
          folderId: init.folderId,
          fileId: sealed.fileId,
          recipientUserIds: ids,
          request,
          bodySha256: sealed.bodySha256,
          fileSize: init.fileSize,
          totalChunks: Math.ceil(init.fileSize / chunkSize),
          chunks: new Map(),
          state: 'waiting',
          resultFileId: null,
        });
        return ok({
          uploadId: control.uploadId ?? uploadId,
          chunkSize,
          totalChunks: Math.ceil(init.fileSize / chunkSize),
        });
      }

      m = url.match(/^\/api\/uploads\/([^/]+)\/chunks\/(\d+)$/);
      if (m && req.method === 'PUT') {
        const s = sessions.get(m[1]);
        if (!s) return problem(403, 'Access token is not allowed for this folder');
        if (req.headers['content-type'] !== 'application/octet-stream') return problem(400, 'binary only');
        if (control.failChunks > 0) {
          control.failChunks--;
          return problem(503, 'busy');
        }
        const index = Number(m[2]);
        if (index >= s.totalChunks) return problem(400, 'index');
        s.chunks.set(index, body);
        control.onChunk?.(s);
        return ok(null);
      }

      m = url.match(/^\/api\/uploads\/([^/]+)\/status$/);
      if (m && req.method === 'GET') {
        const s = sessions.get(m[1]);
        if (!s) return problem(403, 'Access token is not allowed for this folder');
        if (control.failStatus > 0) {
          control.failStatus--;
          return problem(503, 'busy');
        }
        if (control.dropStatus > 0) {
          control.dropStatus--;
          res.writeHead(200, { 'content-type': 'application/json', 'content-length': '100' });
          return res.write('{"success":true,', () => res.destroy());
        }
        control.statusPolls++;
        control.onStatus?.(s, control.statusPolls);
        const missing = [];
        for (let i = 0; i < s.totalChunks; i++) if (!s.chunks.has(i)) missing.push(i);
        return ok({
          missing,
          resultFileId: s.resultFileId,
          sealRequest: { state: s.state },
        });
      }

      m = url.match(/^\/api\/uploads\/([^/]+)$/);
      if (m && req.method === 'DELETE') {
        const s = sessions.get(m[1]);
        if (!s) return problem(403, 'Access token is not allowed for this folder');
        if (s.state === 'waiting') s.state = 'failed';
        s.chunks.clear();
        return ok(true);
      }
      return problem(404, 'Not found');
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(undefined)));
  const address = /** @type {import('node:net').AddressInfo} */ (server.address());

  return {
    origin: `http://127.0.0.1:${address.port}`,
    sessions,
    log,
    control,
    /** The body exactly as the mainframe would assemble it. @param {Session} s */
    body(s) {
      const parts = [];
      for (let i = 0; i < s.totalChunks; i++) {
        const part = s.chunks.get(i);
        if (!part) throw new Error(`chunk ${i} missing`);
        parts.push(part);
      }
      return Buffer.concat(parts);
    },
    /** What 3.5 does: check the body hash, then seal. @param {Session} s */
    approve(s) {
      const body = this.body(s);
      if (createHash('sha256').update(body).digest('hex') !== s.bodySha256) {
        s.state = 'failed';
        return;
      }
      s.state = 'sealed';
      s.resultFileId = s.fileId;
    },
    async close() {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(() => resolve(undefined)));
    },
  };
}
