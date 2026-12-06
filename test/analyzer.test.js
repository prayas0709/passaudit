'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { analyze, audit, mask, humanDuration } = require('../src/analyzer');

test('rejects empty, non-string and over-long passwords', () => {
  assert.throws(() => analyze(''), /empty/);
  assert.throws(() => analyze(null), /string/);
  assert.throws(() => analyze('x'.repeat(257)), /256/);
});

test('flags the most common passwords with a near-zero score', () => {
  for (const pw of ['password', '123456', 'qwerty']) {
    const r = analyze(pw);
    assert.ok(r.score <= 5, `${pw} should score <= 5, got ${r.score}`);
    assert.equal(r.grade, 'Very weak');
    assert.ok(r.findings.some((f) => /most-used/.test(f)));
  }
});

test('leetspeak on a common password is caught', () => {
  const r = analyze('p@ssw0rd');
  assert.ok(r.score <= 5, `expected <= 5, got ${r.score}`);
  assert.ok(r.findings.some((f) => /leetspeak/.test(f)));
});

test('a long random passphrase scores strong or excellent', () => {
  const r = analyze('correct-horse-battery-staple-92!');
  assert.ok(r.score > 55, `expected > 55, got ${r.score}`);
  assert.ok(['Strong', 'Excellent'].includes(r.grade));
});

test('detects sequences, repeats, keyboard walks and dates', () => {
  assert.ok(analyze('xabcdwxyz9!Q').findings.some((f) => /sequence/.test(f)));
  assert.ok(analyze('Banaaana99!').findings.some((f) => /Repeats/.test(f)));
  assert.ok(analyze('Qwpoiu789!xx').findings.some((f) => /keyboard walk/.test(f)));
  assert.ok(analyze('Ravi1994!xyz').findings.some((f) => /date/.test(f)));
});

test('crack time grows with entropy and humanDuration formats', () => {
  const weak = analyze('abc123!');
  const strong = analyze('Tq9#mZ2!vL8*xR4&pW7@');
  assert.ok(strong.crackTime.offlineSeconds > weak.crackTime.offlineSeconds);
  assert.equal(humanDuration(0.2), 'less than a second');
  assert.equal(humanDuration(7200), '2 hours');
  assert.equal(humanDuration(1e15), 'centuries');
});

test('audit aggregates counts, reuse and distribution', () => {
  const r = audit(['password', 'password', 'Tq9#mZ2!vL8*xR4&pW7@', 'Sunflower-72-trail']);
  assert.equal(r.count, 4);
  assert.equal(r.commonCount, 2); // both copies of 'password'
  assert.equal(r.reusedCount, 2); // both copies of 'password'
  assert.equal(r.results.length, 4);
  assert.ok(r.results.every((x) => !x.masked.includes('word9') && x.masked.includes('*')));
});

test('audit rejects bad input', () => {
  assert.throws(() => audit([]), /non-empty/);
  assert.throws(() => audit('nope'), /non-empty/);
  assert.throws(() => audit(['ok', 42]), /item 2/);
});

test('mask never leaks more than the first character', () => {
  assert.equal(mask('secret99'), 's******* (8 chars)');
  assert.equal(mask('a'), '*');
});
