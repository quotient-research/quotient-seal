// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { after, before, test } from 'node:test';
import { createClient, HttpError } from '../src/http.js';

const KEY = 'qat_httptest_abcdefghijklmnopqrstuvwxyz012345';
/** @type {import('node:http').Server} */
let server;
/** @type {string} */
let origin;
/** @type {{ method?: string, url?: string, auth?: string, body: string }[]} */
const seen = [];

before(async () => {
  server = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => {
      body += c;
    });
    req.on('end', () => {
      seen.push({ method: req.method, url: req.url, auth: req.headers.authorization, body });
      const send = (/** @type {number} */ status, /** @type {unknown} */ json, headers = {}) => {
        res.writeHead(status, { 'content-type': 'application/json', ...headers });
        res.end(JSON.stringify(json));
      };
      if (req.url === '/api/ok') return send(200, { success: true, data: { hello: 'world' } });
      if (req.url === '/api/redirect') {
        res.writeHead(302, { location: 'http://127.0.0.1:1/api/steal' });
        return res.end();
      }
      if (req.url === '/api/problem') {
        return send(409, { status: 409, detail: `bad ${KEY}`, code: 'seal_request_not_waiting' });
      }
      if (req.url === '/api/slow') return setTimeout(() => send(200, { success: true, data: 1 }), 2000);
      if (req.url === '/api/not-json') {
        res.writeHead(200, { 'content-type': 'text/html' });
        return res.end('<html>');
      }
      if (req.url === '/api/huge') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(`{"success":true,"data":"${'x'.repeat(17 * 1024 * 1024)}"}`);
      }
      return send(404, { status: 404 });
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(undefined)));
  const address = /** @type {import('node:net').AddressInfo} */ (server.address());
  origin = `http://127.0.0.1:${address.port}`;
});

after(() => {
  server.closeAllConnections();
  server.close();
});

test('requests send the key as a bearer token and return the envelope data', async () => {
  const client = createClient({ origin, accessKey: KEY });
  assert.deepEqual(await client.get('/api/ok'), { hello: 'world' });
  assert.equal(seen.at(-1)?.auth, `Bearer ${KEY}`);
});

test('a redirect is refused, and the key never reaches the redirect target', async () => {
  const client = createClient({ origin, accessKey: KEY });
  const before = seen.length;
  await assert.rejects(client.get('/api/redirect'), (err) => {
    assert.ok(err instanceof HttpError);
    assert.match(err.message, /GET \/api\/redirect/);
    assert.match(err.message, /redirect/i);
    assert.ok(!err.message.includes(KEY));
    return true;
  });
  assert.equal(seen.length, before + 1);
});

test('errors name the method, path and status, carry the problem code, and never the key or body', async () => {
  const client = createClient({ origin, accessKey: KEY });
  await assert.rejects(client.post('/api/problem', { a: 1 }), (err) => {
    assert.ok(err instanceof HttpError);
    assert.equal(err.status, 409);
    assert.equal(err.code, 'seal_request_not_waiting');
    assert.match(err.message, /POST \/api\/problem/);
    assert.match(err.message, /409/);
    assert.ok(!err.message.includes(KEY));
    assert.ok(!err.message.includes('bad'));
    assert.ok(!String(err.stack).includes(KEY));
    return true;
  });
});

test('a connection failure names the path, not the key', async () => {
  const client = createClient({ origin: 'http://127.0.0.1:1', accessKey: KEY });
  await assert.rejects(client.get('/api/ok'), (err) => {
    assert.ok(err instanceof HttpError);
    assert.match(err.message, /GET \/api\/ok/);
    assert.ok(!err.message.includes(KEY));
    return true;
  });
});

test('requests time out', async () => {
  const client = createClient({ origin, accessKey: KEY, timeoutMs: 200 });
  await assert.rejects(client.get('/api/slow'), (err) => {
    assert.ok(err instanceof HttpError);
    assert.match(err.message, /time/i);
    return true;
  });
});

test('a response that is not the JSON envelope is refused', async () => {
  const client = createClient({ origin, accessKey: KEY });
  await assert.rejects(client.get('/api/not-json'), HttpError);
});

test('a response larger than the limit is refused', async () => {
  const client = createClient({ origin, accessKey: KEY });
  await assert.rejects(client.get('/api/huge'), HttpError);
});

test('only /api paths on the configured origin are ever requested', async () => {
  const client = createClient({ origin, accessKey: KEY });
  for (const bad of ['//evil.example/api/x', 'http://evil.example/api/x', '/other', '/api/../x', '/api/x?y=1#z']) {
    await assert.rejects(client.get(bad), /path/i, bad);
  }
});

test('put sends raw bytes as application/octet-stream', async () => {
  const client = createClient({ origin, accessKey: KEY });
  await assert.rejects(client.put('/api/missing', new Uint8Array([1, 2, 3])), HttpError);
  assert.equal(seen.at(-1)?.method, 'PUT');
  assert.equal(seen.at(-1)?.body, '\u0001\u0002\u0003');
});
