// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
// Rules for the repository itself: what an auditor relies on stays true.

import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const lock = JSON.parse(readFileSync(join(root, 'npm-shrinkwrap.json'), 'utf8'));

/** @param {string} dir @returns {string[]} */
function jsFiles(dir) {
  return readdirSync(join(root, dir), { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? jsFiles(join(dir, e.name)) : e.name.endsWith('.js') ? [join(dir, e.name)] : [],
  );
}

test('every source and test file carries the SPDX header and is type-checked', () => {
  for (const file of [...jsFiles('src'), ...jsFiles('test')]) {
    const lines = readFileSync(join(root, file), 'utf8').split('\n');
    const start = lines[0].startsWith('#!') ? 1 : 0;
    assert.equal(lines[start], '// SPDX-License-Identifier: AGPL-3.0-only', file);
    assert.equal(lines[start + 1], '// @ts-check', file);
  }
});

test('no source file hides characters a reviewer can’t see (control, zero-width or bidirectional)', () => {
  // biome-ignore lint/suspicious/noControlCharactersInRegex: this test looks for control characters
  const hidden = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\u061c\ufeff]/;
  for (const file of [
    ...jsFiles('src'),
    ...jsFiles('test'),
    'package.json',
    'README.md',
    'skills/quotient-seal/SKILL.md',
  ]) {
    assert.doesNotMatch(readFileSync(join(root, file), 'utf8'), hidden, file);
  }
});

test('runtime dependencies are exactly the four, pinned to exact versions', () => {
  assert.deepEqual(Object.keys(pkg.dependencies).sort(), ['@noble/curves', '@noble/hashes', 'age-encryption', 'uqr']);
  for (const [name, version] of Object.entries({ ...pkg.dependencies, ...pkg.devDependencies })) {
    assert.match(String(version), /^\d+\.\d+\.\d+$/, name);
  }
});

test('nothing runs at install time: no lifecycle scripts here or in any locked package', () => {
  const lifecycle = [
    'preinstall',
    'install',
    'postinstall',
    'prepare',
    'prepublish',
    'prepublishOnly',
    'prepack',
    'postpack',
  ];
  for (const name of lifecycle) assert.equal(pkg.scripts?.[name], undefined, name);
  for (const [path, entry] of Object.entries(lock.packages)) {
    assert.notEqual(/** @type {any} */ (entry).hasInstallScript, true, path);
  }
});

test('the package is the source: licence, bin, files allowlist, engines', () => {
  assert.equal(pkg.name, 'quotient-seal');
  assert.equal(pkg.license, 'AGPL-3.0-only');
  assert.deepEqual(pkg.bin, { 'quotient-seal': 'src/cli.js' });
  assert.deepEqual(pkg.files, ['src/', 'skills/', 'npm-shrinkwrap.json', 'README.md', 'SECURITY.md', 'LICENSE']);
  assert.equal(pkg.engines.node, '>=22');
  assert.equal(pkg.type, 'module');
});

test('the lockfile ships with the package as npm-shrinkwrap.json, so installs get exactly what CI tested', () => {
  // npm ignores a package-lock.json inside an installed package but honours npm-shrinkwrap.json, so `npx
  // quotient-seal` gets the locked versions of age-encryption's own dependencies too, not the newest in range.
  assert.ok(existsSync(join(root, 'npm-shrinkwrap.json')), 'npm-shrinkwrap.json exists');
  assert.ok(!existsSync(join(root, 'package-lock.json')), 'there is no package-lock.json beside it');
  assert.equal(lock.name, pkg.name);
  assert.equal(lock.version, pkg.version);
  const top = lock.packages[''];
  assert.deepEqual(top.dependencies, pkg.dependencies);
  assert.deepEqual(top.devDependencies, pkg.devDependencies);
  for (const [path, entry] of Object.entries(lock.packages)) {
    if (path === '') continue;
    const e = /** @type {any} */ (entry);
    assert.match(String(e.resolved), /^https:\/\/registry\.npmjs\.org\//, path);
    assert.match(String(e.integrity), /^sha512-/, path);
  }
});

test('a release publishes only a commit on main, through the npm environment, with no install scripts', () => {
  const release = readFileSync(join(root, '.github', 'workflows', 'release.yml'), 'utf8');
  assert.match(release, /^on:\n {2}push:\n {4}tags: \['v\*'\]\n/m);
  assert.match(release, /^ {4}environment: npm$/m);
  assert.match(release, /fetch-depth: 0/);
  assert.match(release, /git merge-base --is-ancestor "\$commit" refs\/remotes\/origin\/main/);
  // The ancestry check runs before anything is installed or published.
  assert.ok(release.indexOf('merge-base --is-ancestor') < release.indexOf('npm ci'));
  assert.match(release, /npm publish --provenance --access public --ignore-scripts/);
  assert.doesNotMatch(release, /NODE_AUTH_TOKEN|NPM_TOKEN/);
  for (const file of readdirSync(join(root, '.github', 'workflows'))) {
    const text = readFileSync(join(root, '.github', 'workflows', file), 'utf8');
    for (const [, ref] of text.matchAll(/uses: [^@\s]+@(\S+)/g)) assert.match(ref, /^[0-9a-f]{40}$/, file);
  }
});
