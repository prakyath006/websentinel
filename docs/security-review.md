# Security Review — real findings from Phase 2's attack runs

This documents what was actually confirmed against the Juice Shop + Nginx lab during
Phase 2's `run_all.sh` session (2026-12-02, 12:14:08–12:17:56 UTC) and the manual follow-up
traffic added in Phases 4–5. It is **not** generic OWASP theory: every item below has a real
log line or tool-output line behind it, drawn from `data/logs/access.log`,
`data/attack_output/`, and `data/ground_truth.jsonl`.

A deliberate distinction is kept throughout: **"accepted"** means the server returned a
non-error status for a malicious payload; **"confirmed exploited"** means there is direct
evidence the payload actually did something (a real login succeeded, a real file's contents
came back, etc.). Several findings below are accepted but explicitly **not** confirmed
exploited — that gap is called out each time, not glossed over.

## 1. Login brute force → confirmed successful authentication (High/Critical)
**Reproduced by:** `attacks/bruteforce_login.py` (10 common passwords against the real
Juice Shop seed account, then one guaranteed-good password against a throwaway account).
**Evidence — confirmed exploited**, not just accepted: of 10 guesses, `admin123` actually
authenticated against the real `admin@juice-sh.op` account:
```
POST /rest/user/login {"email":"admin@juice-sh.op","password":"123456"}  -> 401
...
POST /rest/user/login {"email":"admin@juice-sh.op","password":"admin123"} -> 200
```
No rate limiting, lockout, or backoff was observed across the 10 rapid attempts.
**OWASP:** A07:2021 - Identification and Authentication Failures. **MITRE:** T1110.001
(Password Guessing). **Severity:** High (real account compromise; our detector scores the
overall incident Critical because of the chain, not this alert alone).
**Remediation:** rate-limit/lock out after a handful of failed attempts from one source;
never allow a seed/demo account to keep a guessable default password in anything reachable
from the internet.

## 2. SPA fallback defeats status-code-based content discovery (Medium, project-adaptation note)
**Reproduced by:** `attacks/dir_enum.sh` (ffuf) and `attacks/scan.sh` (nikto), both probing
~90–7000+ paths each.
**Evidence:** across the entire Phase 2 run, the attacker IP received **zero** `404`
responses — every missing path came back `200` (Angular's client-side router serving
`index.html` for any unmatched route) or `502` (the app was momentarily overloaded by the
combined scan traffic). This is real behavior, not a guess: `grep '"172.28.0.66"'
data/logs/access.log` shows status codes `{200, 201, 204, 400, 401, 405, 499, 500, 502}` and
no `404` at all.
**Project impact:** Phase 3's directory-enumeration detector originally assumed 404s (as most
apps return) and never fired against this app. Phase 4 fixed it to key off distinct-path
volume instead of status code (`detector/config.yaml`'s `require_404: false`), which does
fire correctly now (confirmed: `behavioral_dir_enumeration` produced 4 real alerts in the
post-fix dataset).
**OWASP:** A05:2021 - Security Misconfiguration. **Remediation:** this is normal SPA routing
behavior, not itself a misconfiguration to fix in Juice Shop — the real lesson is for anyone
building a detector: don't assume 404 semantics, verify against the real target.

## 3. Shellshock (CVE-2014-6271) probe — accepted, not exploited (informational)
**Reproduced by:** nikto's built-in Shellshock test, which injects a bash function
definition into the `User-Agent` and `Referer` headers.
**Evidence:**
```
GET / HTTP/1.1
User-Agent: () { :; }; echo 93e4r0-cve-2014-6271: true;echo;echo;
Referer: () { _; } >_[$($())] { echo 93e4r0-cve-2014-6278: true; echo;echo; }
-> 200
```
**Not confirmed exploited:** the response was a normal `200` for `GET /`, with no sign the
injected shell command ran (no echoed marker string, no anomalous timing/size). Juice Shop is
a Node.js app, not a CGI/bash-backed server, so it was never a realistic Shellshock target —
nikto tests for it regardless. Recorded here because the probe is real and our
`shellshock_ua_probe` rule correctly flags the attempt (61 alerts across the scan), which is
the right behavior for a detector even when the underlying exploit doesn't apply.
**OWASP:** A06:2021 - Vulnerable and Outdated Components (the check nikto is making).
**Remediation:** not applicable to this stack; keep any CGI/shell-invoking components patched
if they're ever introduced.

## 4. SQL injection — tested, not found (negative result, reported honestly)
**Reproduced by:** `attacks/sqli.sh` (sqlmap) against `/rest/products/search?q=`.
**Evidence:** sqlmap's own conclusion, verbatim from `data/attack_output/sqli/sqlmap.log`:
> `[CRITICAL] all tested parameters do not appear to be injectable.`

This is a genuine negative result, not a detector gap: Juice Shop's search endpoint uses an
ORM (Sequelize) rather than raw SQL string concatenation at this parameter, so boolean/error/
UNION-based injection at the tested level/risk settings found nothing. Our `sqli_*` signature
rules still correctly alerted on the attempt itself (sqlmap's probe strings match the
tautology/UNION/error-based patterns), which is the intended behavior — detecting the *attempt*
is the job, regardless of whether the backend happens to be vulnerable.
**OWASP:** A03:2021 - Injection (attempt classification). **Remediation:** none needed here;
general best practice (parameterized queries) is already in effect for this parameter.

## 5. XSS payloads — accepted by the server, execution not verified (Medium, caveated)
**Reproduced by:** `attacks/manual_payloads.py` against `/rest/products/search` (reflected
context) and `/api/Feedbacks` (stored-comment context).
**Evidence:**
- Search: `GET /rest/products/search?q=<script>alert(1)</script>` → `200`, 30-byte response
  (the same size Juice Shop returns for *any* no-match search, benign or not — see the
  over-flagging note in Finding 6).
- Feedback: `POST /api/Feedbacks {"comment":"<script>alert(1)</script>","rating":1}` → `500`
  Internal Server Error (also true for the `onerror=`/`<svg onload=` variants).
**Not confirmed exploited:** no headless browser was used to check whether the script tag
actually executed when the comment or search result was later rendered, and the lab doesn't
capture response bodies (only status/size), so the 500's root cause wasn't inspected. The
500 itself suggests the payload hit *some* unhandled code path (plausibly a validation
rejection, not necessarily a successful stored-XSS write) — this is accepted/noteworthy, not
confirmed.
**OWASP:** A03:2021 - Injection. **MITRE:** T1190. **Remediation:** context-aware output
encoding on comment rendering; validate/sanitize `comment` server-side regardless of what the
500 turns out to be.

## 6. Path traversal — accepted by the endpoint, explicitly NOT confirmed exploited (known over-flagging)
**Reproduced by:** `attacks/manual_payloads.py` (`../../../../etc/passwd`,
`..%2f..%2f..%2fetc%2fpasswd`, `..\..\..\windows\win.ini`, plus double-encoded variants) against
`/rest/products/search`.
**Evidence:** every traversal payload returned `200` with a 30-byte body — **identical** to
the response for a completely benign nonsense search term. No file contents, no error, no
behavioral difference whatsoever between a traversal attempt and `?q=banana`.
**Explicitly not exploited:** this is the clearest example in the whole project of "accepted
≠ worked." The 200 is Juice Shop's normal "no products matched" response, not evidence of
directory traversal succeeding — the search endpoint never touches the filesystem this way.
**Known detector limitation (carried from Phase 4):** our `success.py` heuristic marks *any*
2xx response to a `path_traversal_*` alert as `possible_success`, which is **wrong** for this
specific app/endpoint — it's exactly this always-200 behavior that trips it up. The Critical
severity on the real incident in this dataset is partly inflated by this for the traversal
alerts specifically (the login-brute-force success is separately, and correctly, confirmed per
Finding 1).
**OWASP:** A01:2021 - Broken Access Control. **Remediation for Juice Shop:** n/a (not
actually vulnerable at this endpoint). **Remediation for the detector:** tighten the success
heuristic to require evidence the response actually changed (e.g. compare body size/content
against the same endpoint's benign baseline) rather than status code alone — tracked as future
work.

## 7. Command injection payloads — rejected, not exploited (informational)
**Reproduced by:** manual follow-up traffic in Phase 4/5 (`; whoami`, `| uname -a`, `$(cat
/etc/passwd)` etc. into `/api/BasketItems`'s `ProductId` field) and the baseline search-field
probes from `manual_payloads.py`.
**Evidence:** every `BasketItems` command-injection attempt returned `401 Unauthorized`
(the endpoint requires a valid session token the attacker never had) — e.g.
```
POST /api/BasketItems {"ProductId":"1; whoami","BasketId":"1","quantity":1} -> 401
```
**Not exploited:** rejected at the authentication layer before the payload could reach any
command-execution path (which likely doesn't exist here anyway — this is a Node/Express app,
not a shell-backed one). Our `cmdi_shell_metachar_command` rule correctly alerts on the
attempt (41+ alerts) regardless of the backend's actual exposure.
**OWASP:** A03:2021 - Injection. **Remediation:** n/a for this app; general best practice
(never build shell commands from user input) stands for any app that does shell out.

## 8. Missing security headers + outdated Nginx version (Low, real lab misconfiguration)
**Reproduced by:** `attacks/scan.sh` (nikto).
**Evidence**, verbatim from `data/attack_output/scan/nikto.txt`:
```
+ HEAD nginx/1.31.1 appears to be outdated (current is at least 1.31.3).
+ GET /: Suggested security header missing: strict-transport-security.
+ GET /: Suggested security header missing: referrer-policy.
+ GET /: Suggested security header missing: content-security-policy.
```
This is a genuine, real finding about **our own lab's** `lab/nginx/nginx.conf` — it never
sets these headers. **OWASP:** A05:2021 - Security Misconfiguration. **Severity:** Low (no
direct exploit demonstrated; defense-in-depth gap). **Remediation:** add
`Strict-Transport-Security`, `Referrer-Policy`, and a `Content-Security-Policy` header in the
Nginx config; pin and update the Nginx image version.

## Summary table

| # | Finding | Accepted | Confirmed exploited | OWASP | Severity |
|---|---|---|---|---|---|
| 1 | Login brute force | ✅ | ✅ (real login succeeded) | A07 | High |
| 2 | SPA fallback defeats 404 scanning | n/a | n/a (behavioral note) | A05 | Medium |
| 3 | Shellshock UA probe | ✅ | ❌ | A06 | Informational |
| 4 | SQL injection | — | ❌ (tested, not vulnerable) | A03 | n/a (negative result) |
| 5 | XSS (search + feedback) | ✅ | ❌ (not verified) | A03 | Medium |
| 6 | Path traversal | ✅ | ❌ (explicitly not — over-flagged by detector) | A01 | Medium (detector: inflated) |
| 7 | Command injection | ❌ (401'd) | ❌ | A03 | Informational |
| 8 | Missing headers / outdated Nginx | — | ✅ (real config gap) | A05 | Low |
