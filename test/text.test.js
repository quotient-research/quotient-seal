// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { clean } from '../src/text.js';

test('clean leaves ordinary names alone, including non-Latin text', () => {
  assert.equal(clean('Family photos'), 'Family photos');
  assert.equal(clean('Zoë · 写真 🙂'), 'Zoë · 写真 🙂');
});

test('clean removes ANSI escape sequences', () => {
  assert.equal(clean('\u001b[31mred\u001b[0m'), 'red');
  assert.equal(clean('a\u001b[2J\u001b[Hb'), 'ab');
  // OSC 8 hyperlink and OSC title, with BEL and ST terminators.
  assert.equal(clean('\u001b]8;;https://evil.example\u0007click\u001b]8;;\u0007'), 'click');
  assert.equal(clean('\u001b]0;title\u001b\\x'), 'x');
  // C1 CSI (U+009B) form.
  assert.equal(clean('\u009b31mx'), 'x');
});

test('clean removes C0 and C1 control characters, newlines included', () => {
  assert.equal(clean('line1\nline2\r\tend'), 'line1line2end');
  assert.equal(clean('a\u0000b\u0007c\u007fd\u0085e\u009fz'), 'abcdez');
});

test('clean removes bidirectional overrides that would reorder what the terminal shows', () => {
  assert.equal(clean('abc\u202edcba\u202c'), 'abcdcba');
  assert.equal(clean('\u2066x\u2069'), 'x');
});

test('clean turns non-strings into empty text', () => {
  assert.equal(clean(undefined), '');
  assert.equal(clean(null), '');
  assert.equal(clean(42), '');
});
