'use strict';

/**
 * PassAudit analyzer engine.
 *
 * Pure functions, no I/O, no logging. Passwords are analyzed in memory and
 * never persisted. Shared by the HTTP API and the batch auditor.
 */

const fs = require('fs');
const path = require('path');

const COMMON_PASSWORDS = new Set(
  fs
    .readFileSync(path.join(__dirname, '..', 'data', '10k-most-common.txt'), 'utf8')
    .split('\n')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean)
);

const KEYBOARD_ROWS = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm', '1234567890'];
const MAX_PASSWORD_LENGTH = 256;
const MAX_BATCH_SIZE = 5000;

// Guesses per second for an offline attack against a fast hash (e.g. NTLM/MD5
// dumped from a breach) on commodity GPU hardware.
const OFFLINE_GUESSES_PER_SECOND = 1e10;
// Guesses per second for an online attack against a login form with rate
// limiting. One attempt every 10 ms sustained.
const ONLINE_GUESSES_PER_SECOND = 100;

const LEET_MAP = { '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b', '@': 'a', '$': 's', '!': 'i' };

function unleetspeak(pw) {
  return pw
    .toLowerCase()
    .split('')
    .map((c) => LEET_MAP[c] || c)
    .join('');
}

function hasSequence(pw, minRun) {
  const s = pw.toLowerCase();
  let run = 1;
  for (let i = 1; i < s.length; i++) {
    const diff = s.charCodeAt(i) - s.charCodeAt(i - 1);
    if (diff === 1 || diff === -1) {
      run++;
      if (run >= minRun) return true;
    } else {
      run = 1;
    }
  }
  return false;
}

function hasRepeat(pw, minRun) {
  return new RegExp('(.)\\1{' + (minRun - 1) + ',}').test(pw);
}

function hasKeyboardWalk(pw, minRun) {
  const s = pw.toLowerCase();
  for (const row of KEYBOARD_ROWS) {
    for (let i = 0; i + minRun <= row.length; i++) {
      const chunk = row.slice(i, i + minRun);
      if (s.includes(chunk) || s.includes([...chunk].reverse().join(''))) return true;
    }
  }
  return false;
}

function hasDatePattern(pw) {
  // 4-digit years 1900-2099, or ddmm/mmdd style 4-digit runs, or 6-8 digit dates.
  if (/(19|20)\d{2}/.test(pw)) return true;
  const digits = pw.replace(/\D/g, '');
  return digits.length >= 4 && /\d{4,}/.test(pw) && pw.length - digits.length <= 8 && digits.length >= 6;
}

function charsetSize(pw) {
  let size = 0;
  if (/[a-z]/.test(pw)) size += 26;
  if (/[A-Z]/.test(pw)) size += 26;
  if (/[0-9]/.test(pw)) size += 10;
  if (/[^A-Za-z0-9]/.test(pw)) size += 33;
  return size;
}

function entropyBits(pw) {
  const size = charsetSize(pw);
  if (pw.length === 0 || size === 0) return 0;
  let bits = pw.length * Math.log2(size);
  // Penalties for structure an attacker guesses early.
  if (COMMON_PASSWORDS.has(pw.toLowerCase()) || COMMON_PASSWORDS.has(unleetspeak(pw))) return Math.min(bits, 6);
  if (hasSequence(pw, 4)) bits *= 0.5;
  if (hasKeyboardWalk(pw, 4)) bits *= 0.5;
  if (hasRepeat(pw, 3)) bits *= 0.7;
  if (hasDatePattern(pw)) bits *= 0.7;
  if (/^[A-Z][a-z]+[0-9!@#$%]*$/.test(pw)) bits *= 0.6; // Capitalized word + trailing digits
  return bits;
}

function crackTimeSeconds(bits, guessesPerSecond) {
  // Average case: half the keyspace.
  const guesses = Math.pow(2, bits) / 2;
  return guesses / guessesPerSecond;
}

function humanDuration(seconds) {
  if (!isFinite(seconds) || seconds > 3e12) return 'centuries';
  if (seconds < 1) return 'less than a second';
  const units = [
    ['year', 31557600],
    ['month', 2629800],
    ['week', 604800],
    ['day', 86400],
    ['hour', 3600],
    ['minute', 60],
  ];
  for (const [name, secs] of units) {
    if (seconds >= secs) {
      const n = Math.round(seconds / secs);
      if (name === 'year' && n > 100) return 'centuries';
      return `${n} ${name}${n === 1 ? '' : 's'}`;
    }
  }
  return `${Math.round(seconds)} seconds`;
}

/**
 * Analyze a single password.
 * @returns {{score:number, grade:string, entropyBits:number, checks:object,
 *   findings:string[], suggestions:string[], crackTime:object}}
 */
function analyze(password) {
  if (typeof password !== 'string') {
    const err = new Error('password must be a string');
    err.status = 400;
    throw err;
  }
  if (password.length > MAX_PASSWORD_LENGTH) {
    const err = new Error(`password must be at most ${MAX_PASSWORD_LENGTH} characters`);
    err.status = 400;
    throw err;
  }
  if (password.length === 0) {
    const err = new Error('password must not be empty');
    err.status = 400;
    throw err;
  }

  const checks = {
    length12: password.length >= 12,
    length16: password.length >= 16,
    lowercase: /[a-z]/.test(password),
    uppercase: /[A-Z]/.test(password),
    digit: /[0-9]/.test(password),
    symbol: /[^A-Za-z0-9]/.test(password),
  };

  const findings = [];
  const suggestions = [];
  const lower = password.toLowerCase();
  const unleet = unleetspeak(password);

  if (COMMON_PASSWORDS.has(lower) || COMMON_PASSWORDS.has(unleet)) {
    findings.push('This password (or its common leetspeak form) is on lists of the most-used passwords in the world. Attackers try these first.');
    suggestions.push('Never reuse a well-known password, even with character substitutions like @ for a.');
  }
  if (hasKeyboardWalk(password, 4)) {
    findings.push('Contains a keyboard walk (e.g. "qwerty" or "poiu"), which cracking tools guess almost immediately.');
  }
  if (hasSequence(password, 4)) {
    findings.push('Contains a sequence like "abcd" or "4321", which adds almost no real strength.');
  }
  if (hasRepeat(password, 3)) {
    findings.push('Repeats the same character 3+ times, which weakens it.');
  }
  if (hasDatePattern(password)) {
    findings.push('Looks like it contains a date or year. Dates are among the first patterns attackers try.');
    suggestions.push('Avoid birthdays, anniversaries and years in passwords.');
  }
  if (/^[A-Z][a-z]+[0-9!@#$%]*$/.test(password) && !COMMON_PASSWORDS.has(lower)) {
    findings.push('Follows the "capitalized word plus digits" shape, the single most common password pattern.');
  }
  if (!checks.length12) {
    suggestions.push('Use at least 12 characters; 16 or more is better. Length beats complexity.');
  } else if (!checks.length16) {
    suggestions.push('Growing past 16 characters would make this much stronger.');
  }
  const variety = [checks.lowercase, checks.uppercase, checks.digit, checks.symbol].filter(Boolean).length;
  if (variety < 3) {
    suggestions.push('Mix upper and lower case letters, numbers and symbols.');
  }
  if (findings.length === 0 && checks.length12) {
    suggestions.push('Good shape. Keep it unique per account and store it in a password manager.');
  }
  suggestions.push('Turn on two-factor authentication so a stolen password alone is not enough.');

  const bits = entropyBits(password);
  const offlineSeconds = crackTimeSeconds(bits, OFFLINE_GUESSES_PER_SECOND);
  const onlineSeconds = crackTimeSeconds(bits, ONLINE_GUESSES_PER_SECOND);

  // Score 0-100 from entropy with hard caps for fatal flaws.
  let score = Math.round(Math.min(100, (bits / 90) * 100));
  if (COMMON_PASSWORDS.has(lower) || COMMON_PASSWORDS.has(unleet)) score = Math.min(score, 5);
  else if (offlineSeconds < 3600) score = Math.min(score, 25);
  else if (offlineSeconds < 86400 * 30) score = Math.min(score, 45);

  let grade;
  if (score <= 10) grade = 'Very weak';
  else if (score <= 30) grade = 'Weak';
  else if (score <= 55) grade = 'Fair';
  else if (score <= 80) grade = 'Strong';
  else grade = 'Excellent';

  return {
    score,
    grade,
    entropyBits: Math.round(bits * 10) / 10,
    checks,
    findings,
    suggestions,
    crackTime: {
      offlineSeconds: Math.round(offlineSeconds),
      offlineLabel: humanDuration(offlineSeconds),
      onlineLabel: humanDuration(onlineSeconds),
      assumption: `offline attack at ${OFFLINE_GUESSES_PER_SECOND.toExponential(0)} guesses/sec (fast leaked hash)`,
    },
  };
}

function mask(password) {
  if (password.length <= 1) return '*';
  return password[0] + '*'.repeat(Math.min(password.length - 1, 12)) + ` (${password.length} chars)`;
}

/**
 * Batch audit. Returns aggregate stats and masked per-item results.
 */
function audit(passwords) {
  if (!Array.isArray(passwords) || passwords.length === 0) {
    const err = new Error('passwords must be a non-empty array');
    err.status = 400;
    throw err;
  }
  if (passwords.length > MAX_BATCH_SIZE) {
    const err = new Error(`batch size limit is ${MAX_BATCH_SIZE}`);
    err.status = 413;
    throw err;
  }
  const results = passwords.map((p, i) => {
    if (typeof p !== 'string' || p.length === 0 || p.length > MAX_PASSWORD_LENGTH) {
      const err = new Error(`item ${i + 1} is not a valid password string`);
      err.status = 400;
      throw err;
    }
    const r = analyze(p);
    return { index: i, masked: mask(p), score: r.score, grade: r.grade, findings: r.findings, entropyBits: r.entropyBits };
  });

  const count = results.length;
  const avg = results.reduce((a, r) => a + r.score, 0) / count;
  const seen = new Map();
  let reused = 0;
  passwords.forEach((p) => seen.set(p, (seen.get(p) || 0) + 1));
  seen.forEach((n) => {
    if (n > 1) reused += n;
  });
  const common = results.filter((_, i) => COMMON_PASSWORDS.has(passwords[i].toLowerCase()) || COMMON_PASSWORDS.has(unleetspeak(passwords[i]))).length;
  const weakOrWorse = results.filter((r) => r.score <= 30).length;

  return {
    count,
    averageScore: Math.round(avg * 10) / 10,
    weakCount: weakOrWorse,
    commonCount: common,
    reusedCount: reused,
    distribution: {
      veryWeak: results.filter((r) => r.score <= 10).length,
      weak: results.filter((r) => r.score > 10 && r.score <= 30).length,
      fair: results.filter((r) => r.score > 30 && r.score <= 55).length,
      strong: results.filter((r) => r.score > 55 && r.score <= 80).length,
      excellent: results.filter((r) => r.score > 80).length,
    },
    results,
  };
}

module.exports = { analyze, audit, mask, humanDuration, MAX_BATCH_SIZE, MAX_PASSWORD_LENGTH, COMMON_PASSWORDS };
