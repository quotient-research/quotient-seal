// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// Commands and options. `main` takes its environment as arguments, so tests run it in-process.

import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { ConfigError, configDir, loadConfig } from './config.js';
import { createClient } from './http.js';
import { isDid } from './keys.js';
import { GUID, listFolders, requestStatus, resolveFolder, sealedRecipients, serverInfo } from './mainframe.js';
import { createOutput } from './output.js';
import { loadPins } from './pins.js';
import { evaluateCandidate } from './recipients.js';
import { EXIT, report, seal } from './seal.js';

const VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;

const HELP = `quotient-seal ${VERSION}: seal a file from this computer for people in a Quotient Qfolder.
The Owner approves it by scanning a code with the Terminal app on their phone.

Usage:
  quotient-seal <file> --folder <name or id> --to <name or 0x…> [--to …]
                [--type <mime>] [--qr <png path>] [--json] [--no-wait | --wait <minutes>]
                [--accept-key-change <0x…>] [--accept-id-change <0x…>] [--accept-owner-change <0x…>]
                [--follow-links]
  quotient-seal folders                      the Qfolders this access key covers
  quotient-seal people --folder <name or id> who can receive a sealed file there
  quotient-seal status <uploadId>            what became of a seal request
  quotient-seal cancel <uploadId>            cancel a seal request that is waiting

Setup: set QUOTIENT_MAINFRAME (such as http://192.168.1.20) and QUOTIENT_ACCESS_KEY, or write
~/.config/quotient-seal/config.json (mode 0600): { "mainframe": "http://…", "accessKey": "qat_…" }.
Both come from the same place. The access key is never taken from the command line.
Optionally anchor the Owner: QUOTIENT_OWNER=0x… (with the environment) or "owner": "0x…" (in the file).
Without it, the first contact with an address is taken on trust and remembered.

Exit codes: 0 sealed, 2 declined, 3 expired or failed, 4 stopped waiting (the request still waits), 1 any error.`;

const OPTIONS = /** @type {const} */ ({
  folder: { type: 'string' },
  to: { type: 'string', multiple: true },
  type: { type: 'string' },
  qr: { type: 'string' },
  json: { type: 'boolean' },
  'no-wait': { type: 'boolean' },
  wait: { type: 'string' },
  'accept-key-change': { type: 'string', multiple: true },
  'accept-id-change': { type: 'string', multiple: true },
  'accept-owner-change': { type: 'string' },
  'follow-links': { type: 'boolean' },
  help: { type: 'boolean', short: 'h' },
  version: { type: 'boolean' },
});

/**
 * @typedef {{
 *   env: Record<string, string | undefined>, home: string,
 *   stdout: import('./output.js').Stream, stderr: import('./output.js').Stream,
 *   signal?: AbortSignal, pollIntervalMs?: number, retryDelayMs?: number
 * }} Io
 */

/**
 * Runs one command. Resolves with the exit code; never throws.
 * @param {string[]} argv
 * @param {Io} io
 */
export async function main(argv, io) {
  const json = argv.includes('--json');
  const out = createOutput({ json, stdout: io.stdout, stderr: io.stderr });
  try {
    if (argv.some((a) => /^--(access-?key|key|token)(=|$)/i.test(a))) {
      throw new ConfigError(
        'The access key is never taken from the command line, where other people on this computer could see it. Set QUOTIENT_ACCESS_KEY or use the config file.',
      );
    }
    let parsed;
    try {
      parsed = parseArgs({ args: argv, options: OPTIONS, allowPositionals: true, strict: true });
    } catch (err) {
      throw new Error(`${/** @type {Error} */ (err).message.split('\n')[0]} Run "quotient-seal --help" for usage.`);
    }
    const { values, positionals } = parsed;
    if (values.help) {
      io.stdout.write(`${HELP}\n`);
      return 0;
    }
    if (values.version) {
      io.stdout.write(`${VERSION}\n`);
      return 0;
    }
    if (positionals.length === 0) throw new Error('Name a file to seal. Run "quotient-seal --help" for usage.');

    const [command, ...rest] = positionals;
    const config = await loadConfig({ env: io.env, home: io.home });
    const client = createClient({ origin: config.origin, accessKey: config.accessKey });
    const signal = io.signal;

    if (command === 'folders') {
      noExtra(rest);
      const folders = await listFolders(client, signal);
      out.event({ event: 'folders', folders });
      if (folders.length === 0) out.print('This access key covers no Qfolders.');
      for (const f of folders) out.print(`${f.id}  ${f.name}`);
      return 0;
    }

    if (command === 'people') {
      noExtra(rest);
      if (!values.folder) throw new Error('Say which Qfolder with --folder.');
      const { serverId } = await serverInfo(client, signal);
      const folder = await resolveFolder(client, values.folder, signal);
      const pins = await loadPins(configDir(io.home));
      const people = (await sealedRecipients(client, folder.id, signal)).map((c) => {
        const e = evaluateCandidate(c, serverId, pins);
        const canReceive = e.status === 'verified' || e.status === 'new';
        return {
          userId: e.userId,
          username: e.username,
          did: e.did,
          isOwner: e.isOwner,
          canReceive,
          status: e.status,
          ...(e.reason ? { reason: e.reason } : {}),
        };
      });
      out.event({ event: 'people', folder, people });
      out.print(`People in ${folder.name || folder.id}:`);
      for (const p of people) {
        const what = p.canReceive ? 'can receive' : `can't receive: ${p.reason}`;
        out.print(`  ${p.username || '(no name)'}${p.isOwner ? ' (Owner)' : ''}  ${p.did || '?'}  ${what}`);
      }
      return 0;
    }

    if (command === 'status' || command === 'cancel') {
      const uploadId = (rest[0] ?? '').toLowerCase();
      noExtra(rest.slice(1));
      if (!GUID.test(uploadId)) throw new Error(`"quotient-seal ${command}" needs the upload id the tool printed.`);
      if (command === 'cancel') {
        await client.del(`/api/uploads/${uploadId}`, { signal });
        out.event({ event: 'cancelled', uploadId });
        out.print('Cancelled. The upload was deleted.');
        return 0;
      }
      const status = await requestStatus(client, uploadId, signal);
      return report(out, uploadId, status.state, status.fileId);
    }

    // Sealing a file.
    noExtra(rest);
    if (!values.folder) throw new Error('Say which Qfolder with --folder.');
    if (!values.to?.length) throw new Error('Say who it is for with --to (a name or 0x… Quotient ID).');
    if (values['no-wait'] && values.wait !== undefined) throw new Error('Use --no-wait or --wait, not both.');
    for (const flag of /** @type {const} */ (['accept-key-change', 'accept-id-change', 'accept-owner-change'])) {
      const given = values[flag];
      for (const did of Array.isArray(given) ? given : given === undefined ? [] : [given]) {
        if (!isDid(did)) throw new Error(`--${flag} takes a Quotient ID: 0x followed by 40 hex digits.`);
      }
    }
    let waitMinutes;
    if (values.wait !== undefined) {
      waitMinutes = Number(values.wait);
      if (!Number.isFinite(waitMinutes) || waitMinutes <= 0 || waitMinutes > 24 * 60) {
        throw new Error('--wait takes a number of minutes, up to 1440 (24 hours).');
      }
    }
    return await seal({
      client,
      out,
      configDir: configDir(io.home),
      origin: config.origin,
      owner: config.owner,
      file: command,
      folder: values.folder,
      to: values.to,
      type: values.type,
      qrPath: values.qr,
      noWait: values['no-wait'] === true,
      waitMinutes,
      acceptKeyChanges: values['accept-key-change'] ?? [],
      acceptIdChanges: values['accept-id-change'] ?? [],
      acceptOwnerChange: values['accept-owner-change'],
      followLinks: values['follow-links'] === true,
      color: io.stdout.isTTY === true && !io.env.NO_COLOR,
      signal,
      pollIntervalMs: io.pollIntervalMs ?? 3000,
      retryDelayMs: io.retryDelayMs ?? 1000,
    });
  } catch (err) {
    out.error(err instanceof Error ? err.message : String(err));
    return EXIT.error;
  }
}

/** @param {string[]} extra */
function noExtra(extra) {
  if (extra.length) throw new Error(`Unexpected argument "${extra[0]}". Run "quotient-seal --help" for usage.`);
}
