const passwordInput = document.getElementById('password');
const toggleButton = document.getElementById('toggle-password');
const meter = document.getElementById('meter');
const gradeEl = document.getElementById('grade');
const scoreEl = document.getElementById('score');
const crackCards = document.getElementById('crack-cards');
const crackOffline = document.getElementById('crack-offline');
const crackOnline = document.getElementById('crack-online');
const checksBox = document.getElementById('checks');
const checkList = document.getElementById('check-list');
const findingsBox = document.getElementById('findings');
const findingList = document.getElementById('finding-list');
const adviceBox = document.getElementById('advice');
const adviceList = document.getElementById('advice-list');

const GRADE_COLORS = {
  'Very weak': '#ef5b5b',
  'Weak': '#d96c2f',
  'Fair': '#e3a008',
  'Strong': '#2fbf8f',
  'Excellent': '#2dd4a7',
};

toggleButton.addEventListener('click', () => {
  const showing = passwordInput.type === 'text';
  passwordInput.type = showing ? 'password' : 'text';
  toggleButton.textContent = showing ? 'Show' : 'Hide';
});

let debounce;
passwordInput.addEventListener('input', () => {
  clearTimeout(debounce);
  const pw = passwordInput.value;
  if (!pw) {
    renderEmpty();
    return;
  }
  debounce = setTimeout(() => analyze(pw), 150);
});

function renderEmpty() {
  meter.style.width = '0';
  gradeEl.textContent = 'Not evaluated';
  scoreEl.textContent = '';
  crackCards.hidden = true;
  checksBox.hidden = true;
  findingsBox.hidden = true;
  adviceBox.hidden = true;
}

async function analyze(pw) {
  let result;
  try {
    const res = await fetch('/api/v1/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: pw }),
    });
    if (!res.ok) throw new Error();
    result = await res.json();
  } catch {
    gradeEl.textContent = 'Could not analyze';
    return;
  }
  render(result);
}

function li(text, cls) {
  const el = document.createElement('li');
  el.textContent = text;
  el.className = cls;
  return el;
}

function render(r) {
  meter.style.width = Math.max(3, r.score) + '%';
  meter.style.background = GRADE_COLORS[r.grade] || '#888';
  gradeEl.textContent = r.grade;
  scoreEl.textContent = r.score + ' / 100';

  crackCards.hidden = false;
  crackOffline.textContent = r.crackTime.offlineLabel;
  crackOnline.textContent = r.crackTime.onlineLabel;

  checksBox.hidden = false;
  checkList.replaceChildren(
    li('At least 12 characters', r.checks.length12 ? 'ok' : 'no'),
    li('At least 16 characters', r.checks.length16 ? 'ok' : 'no'),
    li('Lowercase letters', r.checks.lowercase ? 'ok' : 'no'),
    li('Uppercase letters', r.checks.uppercase ? 'ok' : 'no'),
    li('Numbers', r.checks.digit ? 'ok' : 'no'),
    li('Symbols', r.checks.symbol ? 'ok' : 'no')
  );

  findingsBox.hidden = r.findings.length === 0;
  findingList.replaceChildren(...r.findings.map((f) => li(f, 'warn')));

  adviceBox.hidden = false;
  adviceList.replaceChildren(...r.suggestions.map((s) => li(s, 'tip')));
}

// --- Team audit ---

const batchEl = document.getElementById('batch');
const orgEl = document.getElementById('org');
const runAuditBtn = document.getElementById('run-audit');
const makeReportBtn = document.getElementById('make-report');
const summaryEl = document.getElementById('audit-summary');

function batchPasswords() {
  return batchEl.value.split('\n').map((s) => s.trim()).filter(Boolean);
}

runAuditBtn.addEventListener('click', async () => {
  const passwords = batchPasswords();
  if (!passwords.length) return;
  const res = await fetch('/api/v1/audit', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ passwords }),
  });
  const data = await res.json();
  if (!res.ok) {
    summaryEl.hidden = false;
    summaryEl.textContent = 'Audit failed: ' + (data.error || res.status);
    return;
  }
  summaryEl.hidden = false;
  makeReportBtn.disabled = false;
  const chip = (n, l) => `<div class="chip"><b>${n}</b>${l}</div>`;
  summaryEl.innerHTML =
    '<div class="chips">' +
    chip(data.count, 'checked') +
    chip(data.averageScore, 'avg score / 100') +
    chip(data.weakCount, 'weak or very weak') +
    chip(data.commonCount, 'on public lists') +
    chip(data.reusedCount, 'reused') +
    '</div>' +
    '<p class="lede">Distribution: ' +
    `${data.distribution.excellent} excellent, ${data.distribution.strong} strong, ${data.distribution.fair} fair, ` +
    `${data.distribution.weak} weak, ${data.distribution.veryWeak} very weak.</p>`;
});

makeReportBtn.addEventListener('click', async () => {
  const passwords = batchPasswords();
  if (!passwords.length) return;
  const res = await fetch('/api/v1/report', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ passwords, organization: orgEl.value.trim() || undefined }),
  });
  const html = await res.text();
  const blob = new Blob([html], { type: 'text/html' });
  window.open(URL.createObjectURL(blob), '_blank');
});

// Demo prefill for screenshots and walkthroughs: ?pw=example (never use with a real password)
const demo = new URLSearchParams(location.search).get('pw');
if (demo) {
  passwordInput.value = demo;
  analyze(demo);
}
