# PassAudit

**Live demo:** https://passaudit-ndgw.onrender.com - try it, no login. Hosted on the Render free tier, so the first click after idle can take up to a minute to wake.

How fast would your password actually fall?

PassAudit is a password hygiene checker with three faces:

1. **A web tool** for checking one password interactively: live strength meter, a checklist, plain-English findings, and two crack-time estimates (offline attack on a leaked hash, and online attack through a rate-limited login page).
2. **A JSON API** so the same analysis can be wired into onboarding flows, internal tools or CI checks.
3. **A manager report**: paste a set of passwords from a security review and PassAudit produces a self-contained HTML report written for a non-technical reader - the headline, what was found, what to do about it, and a masked table of the weakest entries.

It grew out of a simple front-end-only strength checker. The scoring has been rebuilt around entropy with penalties for the patterns real cracking tools try first: the 10,000 most common passwords, leetspeak variants of them, keyboard walks, sequences, repeats, date patterns, and the "Capitalized word plus digits" shape.

## Run it

```sh
node src/server.js        # listens on http://localhost:8080 (PORT to change)
npm test                  # node:test suite, no dependencies
npm run demo              # writes docs/sample-report.html from fictional data
```

Node 18+. Zero npm dependencies.

## API

All endpoints are POST + JSON unless noted. Passwords are analyzed in memory and are never stored, logged or returned.

### `POST /api/v1/analyze`

```json
{ "password": "hunter2" }
```

Returns:

```json
{
  "score": 5, "grade": "Very weak", "entropyBits": 6,
  "checks": { "length12": false, "length16": false, "lowercase": true, "uppercase": false, "digit": true, "symbol": false },
  "findings": ["This password (or its common leetspeak form) is on lists of the most-used passwords in the world. ..."],
  "suggestions": ["Use at least 12 characters; 16 or more is better. ..."],
  "crackTime": { "offlineSeconds": 0, "offlineLabel": "less than a second", "onlineLabel": "seconds", "assumption": "..." }
}
```

### `POST /api/v1/audit`

```json
{ "passwords": ["pw1", "pw2", "..."] }
```

Returns the batch aggregate: `count`, `averageScore`, `weakCount`, `commonCount`, `reusedCount`, a five-band `distribution`, and per-item results with passwords masked. Limit 5,000 per batch.

### `POST /api/v1/report`

```json
{ "passwords": ["..."], "organization": "Acme Dental" }
```

Returns `text/html`: a printable one-page report for a non-technical audience. Every entry is masked (`h******* (7 chars)`); raw passwords never appear in the output.

`GET /api/health` returns `{ "status": "ok" }`.

## How scoring works

- Base strength is entropy: `length * log2(charset size)`.
- Multiplicative penalties for guessable structure: sequences (`abcd`), keyboard walks (`qwerty`), repeated characters, date-like digit runs, capitalized-word-plus-digits.
- A password on the common-password list (or a leetspeak spelling of one) is capped at a score of 5 regardless of length: attackers try these before anything else.
- Score maps to grades: Very weak / Weak / Fair / Strong / Excellent.
- Crack time assumes an offline attack at 10 billion guesses/second (a fast leaked hash such as NTLM or MD5 on commodity GPUs) and a separate online estimate at 100 guesses/second. Real attacks against slow hashes (bcrypt, Argon2) are far slower; the estimate is deliberately conservative.

## Privacy and limits

- Passwords are held in memory for the duration of the request only. Nothing is written to disk or logs. Error responses never echo input.
- The report masks every entry and shows at most the first character plus length.
- This is a strength estimator, not a breach checker: it does not query Have I Been Pwned or any external service, so "not on the common list" does not mean "never breached".
- The `?pw=` URL parameter exists only for demos and screenshots. Never put a real password in a URL.

## Project layout

```
src/analyzer.js   analysis engine (pure functions, shared by API and audit)
src/report.js     manager-report HTML generator
src/server.js     zero-dependency HTTP server (static + API)
public/           web UI
data/             10k most common passwords (SecLists)
test/             node:test suites for the engine and the API
scripts/demo.js   generates docs/sample-report.html
```
