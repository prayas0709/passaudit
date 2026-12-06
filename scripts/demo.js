'use strict';

// Generates a sample team audit report at docs/sample-report.html using a
// fictional set of passwords, so the report format can be reviewed without
// touching real credentials.

const fs = require('fs');
const path = require('path');
const { audit } = require('../src/analyzer');
const { buildReport } = require('../src/report');

const SAMPLE = [
  'password',
  '123456',
  'qwerty',
  'letmein',
  'Password1',
  'Ravi1994!',
  'sunshine',
  'iloveyou',
  'Summer2025',
  'P@ssw0rd',
  'qwerty123',
  'Monsoon-2024-Office',
  'Tq9#mZ2!vL8*xR4&pW7@',
  'correct-horse-battery-staple-92!',
  'Sunflower-72-trail-bakes',
  'aaabbbccc',
  'abc123xyz!',
  'football',
  'dragon',
  'Welcome@123',
  'K9!vR2#xL8*qW4&zP7@mN5$t',
  'mumbai-dahi-puri-47-train',
  'Password1',
  'admin',
  'Summer2025',
];

const result = audit(SAMPLE);
const html = buildReport(result, { organization: 'Brightfield Studio (sample data)' });
const out = path.join(__dirname, '..', 'docs', 'sample-report.html');
fs.writeFileSync(out, html);
console.log(`Wrote ${out} (${SAMPLE.length} sample passwords, avg score ${result.averageScore})`);
