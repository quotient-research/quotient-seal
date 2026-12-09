// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// The only network code. Every request goes to the configured origin's /api with the access key, never follows a
// redirect, and times out. Errors say the method, path and status, never the key or what the mainframe said.

const API_PATH = /^\/api(?:\/[A-Za-z0-9._~-]+)+$/;
const MAX_RESPONSE_BYTES = 16 * 1024 * 1024;

export class HttpError extends Error {
  /**
   * @param {string} message
   * @param {{ method: string, path: string, status?: number, code?: string }} details
   */
  constructor(message, details) {
    super(message);
    this.name = 'HttpError';
    this.method = details.method;
    this.path = details.path;
    /** @type {number | undefined} */
    this.status = details.status;
    /** @type {string | undefined} The ProblemDetails `code`, when it is a plain identifier. */
    this.code = details.code;
  }
}

/** @param {number} status */
function hint(status) {
  if (status === 401) return 'The access key was refused. Check it is still on in the Terminal app.';
  if (status === 403) return 'The access key can’t do this. It needs "View and add" for this Qfolder.';
  if (status === 404) return 'The Mainframe doesn’t have it.';
  if (status === 413) return 'The Mainframe says it is too large.';
  if (status === 402) return 'The Mainframe’s licence doesn’t allow more files. Check it in the Terminal app.';
  if (status >= 500) return 'The Mainframe had a problem. Try again in a moment.';
  return '';
}

/**
 * Reads at most MAX_RESPONSE_BYTES of a response body.
 * @param {Response} res
 */
async function readCapped(res) {
  if (!res.body) return new Uint8Array(0);
  const reader = res.body.getReader();
  /** @type {Uint8Array[]} */
  const parts = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > MAX_RESPONSE_BYTES) {
      await reader.cancel();
      throw new RangeError('response too large');
    }
    parts.push(value);
  }
  return Buffer.concat(parts);
}

/**
 * @param {{ origin: string, accessKey: string, timeoutMs?: number, fetch?: typeof fetch }} options
 */
export function createClient({ origin, accessKey, timeoutMs = 30_000, fetch: fetchImpl = fetch }) {
  /**
   * @param {string} method
   * @param {string} path
   * @param {{ json?: unknown, bytes?: Uint8Array, timeoutMs?: number, signal?: AbortSignal }} [options]
   * @returns {Promise<any>} The envelope's `data`.
   */
  async function request(method, path, options = {}) {
    if (!API_PATH.test(path) || path.split('/').some((part) => part === '..' || part === '.')) {
      throw new TypeError(`Refusing to request an unexpected path: ${path}`);
    }
    const url = new URL(path, origin);
    if (url.origin !== origin) throw new TypeError(`Refusing to request an unexpected path: ${path}`);
    const what = `${method} ${path}`;

    /** @type {Record<string, string>} */
    const headers = { authorization: `Bearer ${accessKey}`, accept: 'application/json' };
    /** @type {string | Uint8Array | undefined} */
    let body;
    if (options.json !== undefined) {
      headers['content-type'] = 'application/json';
      body = JSON.stringify(options.json);
    } else if (options.bytes) {
      headers['content-type'] = 'application/octet-stream';
      body = options.bytes;
    }
    const signals = [AbortSignal.timeout(options.timeoutMs ?? timeoutMs)];
    if (options.signal) signals.push(options.signal);

    /** @type {Response} */
    let res;
    try {
      res = await fetchImpl(url, { method, headers, body, redirect: 'error', signal: AbortSignal.any(signals) });
    } catch (err) {
      throw new HttpError(`${what} failed: ${describeFailure(err, options.signal)}`, { method, path });
    }

    /** @type {any} */
    let parsed;
    try {
      const bytes = await readCapped(res);
      parsed = bytes.length ? JSON.parse(new TextDecoder().decode(bytes)) : null;
    } catch (err) {
      if (err instanceof RangeError) {
        throw new HttpError(`${what}: the Mainframe's answer was too large.`, { method, path, status: res.status });
      }
      parsed = undefined;
    }

    if (!res.ok) {
      const code = typeof parsed?.code === 'string' && /^[a-z0-9_]{1,64}$/.test(parsed.code) ? parsed.code : undefined;
      const extra = hint(res.status);
      throw new HttpError(`${what} answered ${res.status}.${extra ? ` ${extra}` : ''}`, {
        method,
        path,
        status: res.status,
        code,
      });
    }
    if (typeof parsed !== 'object' || parsed === null || parsed.success !== true) {
      throw new HttpError(`${what} answered ${res.status} with something that isn't a Quotient API answer.`, {
        method,
        path,
        status: res.status,
      });
    }
    return parsed.data;
  }

  return {
    origin,
    /** @param {string} path @param {{ signal?: AbortSignal }} [o] */
    get: (path, o) => request('GET', path, o),
    /** @param {string} path @param {unknown} json @param {{ signal?: AbortSignal }} [o] */
    post: (path, json, o) => request('POST', path, { ...o, json }),
    /** @param {string} path @param {Uint8Array} bytes @param {{ signal?: AbortSignal, timeoutMs?: number }} [o] */
    put: (path, bytes, o) => request('PUT', path, { ...o, bytes }),
    /** @param {string} path @param {{ signal?: AbortSignal, timeoutMs?: number }} [o] */
    del: (path, o) => request('DELETE', path, o),
  };
}

/** @typedef {ReturnType<typeof createClient>} Client */

/**
 * A short reason for a failed fetch, without the URL or anything the server sent.
 * @param {unknown} err
 * @param {AbortSignal | undefined} signal
 */
function describeFailure(err, signal) {
  if (signal?.aborted) return 'stopped.';
  const e = /** @type {{ name?: string, cause?: { message?: string, code?: string } }} */ (err);
  if (e?.name === 'TimeoutError') return 'the Mainframe took too long to answer (timed out).';
  const cause = e?.cause;
  if (cause?.message && /redirect/i.test(cause.message)) {
    return 'the Mainframe answered with a redirect, which quotient-seal refuses so the access key goes nowhere else.';
  }
  if (cause?.code && /^[A-Z_]+$/.test(cause.code)) return `couldn't reach the Mainframe (${cause.code}).`;
  return 'couldn’t reach the Mainframe.';
}
