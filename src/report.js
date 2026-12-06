'use strict';

/**
 * Builds a self-contained HTML audit report written for a non-technical
 * manager: plain English, no jargon, no raw passwords.
 */

function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function gradeWord(score) {
  if (score <= 10) return 'critical';
  if (score <= 30) return 'poor';
  if (score <= 55) return 'fair';
  if (score <= 80) return 'good';
  return 'excellent';
}

function recommendationList(auditResult) {
  const recs = [];
  const { count, weakCount, commonCount, reusedCount } = auditResult;
  if (commonCount > 0) {
    recs.push(
      `<strong>Reset ${commonCount} password${commonCount === 1 ? '' : 's'} immediately.</strong> ` +
        `These appear on public lists of the world's most-used passwords and are tried within seconds in any attack.`
    );
  }
  if (weakCount > 0) {
    recs.push(
      `<strong>Set a minimum standard of 12 characters.</strong> ${weakCount} of ${count} passwords checked ` +
        `(${Math.round((weakCount / count) * 100)}%) could be cracked quickly. A passphrase of four or more random words is both stronger and easier to remember.`
    );
  }
  if (reusedCount > 0) {
    recs.push(
      `<strong>Stop password reuse.</strong> ${reusedCount} password${reusedCount === 1 ? ' is' : 's are'} used more than once in this set. ` +
        `When one service is breached, reused passwords are replayed against email, banking and work accounts within hours.`
    );
  }
  recs.push(
    '<strong>Roll out a password manager.</strong> It generates and remembers a unique strong password per account, ' +
      'which removes the reason people choose weak or repeated passwords.'
  );
  recs.push(
    '<strong>Turn on two-factor authentication everywhere it is offered.</strong> ' +
      'Even a stolen password then cannot open the account on its own.'
  );
  return recs;
}

/**
 * @param {object} auditResult output of analyzer.audit()
 * @param {object} opts {organization?: string, preparedBy?: string}
 * @returns {string} self-contained HTML document
 */
function buildReport(auditResult, opts = {}) {
  const org = opts.organization || 'Your team';
  const when = opts.generatedAt || new Date().toISOString().slice(0, 10);
  const { count, averageScore, weakCount, commonCount, reusedCount, distribution, results } = auditResult;
  const overall = gradeWord(averageScore);
  const weakPct = Math.round((weakCount / count) * 100);
  const recs = recommendationList(auditResult);
  const weakest = [...results].sort((a, b) => a.score - b.score).slice(0, 10);

  const findingCounts = new Map();
  for (const r of results) {
    for (const f of r.findings) {
      const key = f.split(',')[0].replace(/\.$/, '');
      findingCounts.set(key, (findingCounts.get(key) || 0) + 1);
    }
  }
  const topFindings = [...findingCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);

  const bar = (label, n, color) => `
    <div class="bar-row">
      <span class="bar-label">${label}</span>
      <div class="bar-track"><div class="bar-fill" style="width:${count ? Math.round((n / count) * 100) : 0}%;background:${color}"></div></div>
      <span class="bar-n">${n}</span>
    </div>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Password Hygiene Report - ${esc(org)}</title>
<style>
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
         margin: 0; background: #f4f6f8; color: #1c2733; line-height: 1.55; }
  .page { max-width: 820px; margin: 0 auto; padding: 40px 24px 64px; }
  header { border-bottom: 3px solid #0d6e5f; padding-bottom: 16px; margin-bottom: 28px; }
  h1 { font-size: 26px; margin: 0 0 4px; }
  .meta { color: #5b6b7a; font-size: 14px; }
  h2 { font-size: 19px; margin: 34px 0 10px; color: #0d6e5f; }
  .score-card { background: #fff; border-radius: 12px; padding: 24px; display: flex; gap: 28px;
                align-items: center; box-shadow: 0 1px 3px rgba(16,30,44,.08); }
  .score-big { font-size: 56px; font-weight: 700; line-height: 1; }
  .score-word { font-size: 18px; font-weight: 600; text-transform: capitalize; }
  .score-word.critical, .score-word.poor { color: #b3261e; }
  .score-word.fair { color: #9a6700; }
  .score-word.good, .score-word.excellent { color: #0d6e5f; }
  .card { background: #fff; border-radius: 12px; padding: 20px 24px; box-shadow: 0 1px 3px rgba(16,30,44,.08); margin-top: 14px; }
  .stat-row { display: flex; flex-wrap: wrap; gap: 14px; margin-top: 14px; }
  .stat { flex: 1 1 150px; background: #fff; border-radius: 12px; padding: 16px; box-shadow: 0 1px 3px rgba(16,30,44,.08); }
  .stat .n { font-size: 30px; font-weight: 700; }
  .stat .l { font-size: 13px; color: #5b6b7a; }
  .bar-row { display: flex; align-items: center; gap: 10px; margin: 6px 0; font-size: 14px; }
  .bar-label { width: 90px; color: #41505e; }
  .bar-track { flex: 1; background: #e6eaee; border-radius: 6px; height: 14px; overflow: hidden; }
  .bar-fill { height: 100%; border-radius: 6px; }
  .bar-n { width: 34px; text-align: right; font-variant-numeric: tabular-nums; }
  table { width: 100%; border-collapse: collapse; font-size: 14px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #e6eaee; }
  th { color: #5b6b7a; font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }
  ol.recs li { margin-bottom: 12px; }
  .note { font-size: 13px; color: #5b6b7a; margin-top: 40px; border-top: 1px solid #dde3e8; padding-top: 14px; }
  @media print { body { background: #fff; } .card, .stat, .score-card { box-shadow: none; border: 1px solid #dde3e8; } }
</style>
</head>
<body>
<div class="page">
  <header>
    <h1>Password Hygiene Report</h1>
    <div class="meta">${esc(org)} &middot; ${esc(when)} &middot; ${count} password${count === 1 ? '' : 's'} checked</div>
  </header>

  <h2>The headline</h2>
  <div class="score-card">
    <div>
      <div class="score-big">${Math.round(averageScore)}</div>
      <div class="score-word ${overall}">${overall}</div>
    </div>
    <p>Out of 100, the average password strength in this set is <strong>${Math.round(averageScore)}</strong>.
    ${weakCount > 0
      ? `<strong>${weakCount} of ${count} (${weakPct}%) are weak enough to be cracked quickly</strong> by tools anyone can download.`
      : 'None of the passwords checked fall into the quick-to-crack range.'}
    ${commonCount > 0 ? ` ${commonCount} appear${commonCount === 1 ? 's' : ''} on public lists of the most-used passwords in the world.` : ''}
    ${reusedCount > 0 ? ` ${reusedCount} ${reusedCount === 1 ? 'is' : 'are'} used more than once, so one breach could unlock several accounts.` : ''}</p>
  </div>

  <h2>What we found</h2>
  <div class="stat-row">
    <div class="stat"><div class="n">${count}</div><div class="l">passwords checked</div></div>
    <div class="stat"><div class="n">${weakCount}</div><div class="l">weak or very weak</div></div>
    <div class="stat"><div class="n">${commonCount}</div><div class="l">on public most-used lists</div></div>
    <div class="stat"><div class="n">${reusedCount}</div><div class="l">used more than once</div></div>
  </div>
  <div class="card">
    ${bar('Very weak', distribution.veryWeak, '#b3261e')}
    ${bar('Weak', distribution.weak, '#d96c2f')}
    ${bar('Fair', distribution.fair, '#e3a008')}
    ${bar('Strong', distribution.strong, '#2f8f5b')}
    ${bar('Excellent', distribution.excellent, '#0d6e5f')}
  </div>
  ${topFindings.length ? `<div class="card"><strong>Most common problems:</strong><ul>${topFindings
    .map(([f, n]) => `<li>${esc(f)} <span style="color:#5b6b7a">(${n} password${n === 1 ? '' : 's'})</span></li>`)
    .join('')}</ul></div>` : ''}

  <h2>What to do about it</h2>
  <div class="card"><ol class="recs">${recs.map((r) => `<li>${r}</li>`).join('')}</ol></div>

  <h2>The weakest ${weakest.length} (masked)</h2>
  <div class="card">
    <table>
      <thead><tr><th>#</th><th>Password (masked)</th><th>Score</th><th>Grade</th></tr></thead>
      <tbody>${weakest
        .map((r) => `<tr><td>${r.index + 1}</td><td><code>${esc(r.masked)}</code></td><td>${r.score}</td><td>${esc(r.grade)}</td></tr>`)
        .join('')}</tbody>
    </table>
  </div>

  <p class="note">Passwords were analyzed in memory only. They are never stored, logged or included in this report; entries are masked.
  Strength estimates assume an offline attack on a leaked fast hash at 10 billion guesses per second. Generated by PassAudit.</p>
</div>
</body>
</html>`;
}

module.exports = { buildReport };
