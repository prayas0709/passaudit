'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createServer } = require('../src/server');

let server, base;

test.before(async () => {
  server = createServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

test.after(() => server.close());

async function post(path, body) {
  return fetch(base + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

test('GET /api/health returns ok', async () => {
  const res = await fetch(base + '/api/health');
  assert.equal(res.status, 200);
  assert.equal((await res.json()).status, 'ok');
});

test('POST /api/v1/analyze returns a full analysis', async () => {
  const res = await post('/api/v1/analyze', { password: 'Tq9#mZ2!vL8*xR4&pW7@' });
  assert.equal(res.status, 200);
  const r = await res.json();
  assert.ok(r.score > 55);
  assert.ok(r.crackTime.offlineLabel);
  assert.ok(Array.isArray(r.suggestions));
});

test('POST /api/v1/analyze validates input with 400', async () => {
  for (const body of [{}, { password: '' }, { password: 42 }]) {
    const res = await post('/api/v1/analyze', body);
    assert.equal(res.status, 400);
    const r = await res.json();
    assert.ok(r.error);
    assert.ok(!JSON.stringify(r).includes('42'));
  }
});

test('POST /api/v1/audit aggregates a batch', async () => {
  const res = await post('/api/v1/audit', { passwords: ['password', 'Sunflower-72-trail', 'Tq9#mZ2!vL8*xR4&pW7@'] });
  assert.equal(res.status, 200);
  const r = await res.json();
  assert.equal(r.count, 3);
  assert.equal(r.commonCount, 1);
  assert.equal(r.distribution.veryWeak, 1);
});

test('POST /api/v1/report returns HTML that masks every password', async () => {
  const secrets = ['hunter2-special', 'P@ssw0rd-unique-9', 'Zebra-long-passphrase-9911!'];
  const res = await post('/api/v1/report', { passwords: secrets, organization: 'Acme Dental' });
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type'), /text\/html/);
  const html = await res.text();
  assert.match(html, /Password Hygiene Report/);
  assert.match(html, /Acme Dental/);
  assert.match(html, /What to do about it/);
  for (const s of secrets) {
    assert.ok(!html.includes(s), `report leaked a raw password: ${s}`);
  }
});

test('static UI is served at /', async () => {
  const res = await fetch(base + '/');
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, /PassAudit/);
});

test('unknown API route returns 404, bad JSON returns 400', async () => {
  const res = await fetch(base + '/api/v1/nope', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
  assert.equal(res.status, 404);
  const res2 = await fetch(base + '/api/v1/analyze', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{not json' });
  assert.equal(res2.status, 400);
});
