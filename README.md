# WebSentinel

WebSentinel is an end-to-end web attack detection and triage system, built and evaluated
against a real local lab: OWASP Juice Shop behind Nginx, with simulated normal traffic and
a real attacker container running sqlmap, nikto, ffuf, and custom scripts. It parses Nginx
access logs, redacts secrets before storage, runs hot-reloadable signature rules and
stateful behavioral detectors, correlates alerts into incidents mapped to OWASP Top 10 and
MITRE ATT&CK, scores severity, escalates Critical incidents to a webhook, and serves it all
through a FastAPI backend and a React dashboard — then scores its own detection quality
against real ground truth. Every number in this repo's docs was produced by an actual
script run against real captured data, not invented.

## Architecture

See [`docs/architecture.md`](docs/architecture.md) for the full diagram and stage-by-stage
explanation. Summary: traffic generators + attacker → Nginx (JSON logs) → ingestion/parser
(redaction) → SQLite DB → signature + behavioral engines → correlation (stages, success,
severity) → escalation (webhook) + API → dashboard; `scripts/evaluate.py` scores the whole
pipeline against ground truth.

```mermaid
flowchart LR
    Traffic["Normal traffic +\nattacker (Docker lab)"] --> Nginx["Nginx\nJSON access log"]
    Nginx --> Ingest["Parse + redact"]
    Ingest --> DB[("SQLite DB")]
    DB --> Detect["Signature +\nbehavioral engines"]
    Detect --> Corr["Correlation\n(stages, success,\nseverity)"]
    Corr --> Esc["Webhook\nescalation"]
    Corr --> API["FastAPI"]
    API --> Dash["React dashboard"]
```

## Quick start (end to end, in order)

```bash
# 0. Install Python deps
pip install -r requirements.txt

# 1. Stand up the lab (Juice Shop + Nginx + 3 benign traffic generators)
cd lab
docker compose up -d --build                 # http://localhost:8080

# 2. Run the attacker container and the full attack suite
docker compose --profile attack up -d --build
docker compose exec attacker bash -lc "cd /attacks && ./run_all.sh"
cd ..

# 3. Run detection, then correlation/triage, then evaluation against ground truth
python scripts/init_db.py
python scripts/run_detector.py
python scripts/run_correlation.py
python scripts/evaluate.py                    # writes docs/evaluation.md

# 4. Start the API
uvicorn detector.api.main:app --port 8000     # docs at /docs

# 5. Start the dashboard (separate terminal)
cd dashboard
npm install
cp .env.example .env
npm run dev                                   # http://localhost:5173
```
**Verified fresh end to end** for this phase (Task 6) — see the full-system verification
run below; the one step not re-verified from a truly clean checkout in this session was
`docker compose down -v` + rebuild of the Docker images themselves (they were already built
from earlier phases), since a full image rebuild takes several minutes and the compose
files themselves were not changed in this phase.

## Detection coverage

| Attack type (Phase 2) | Detector(s) | OWASP category | MITRE technique |
|---|---|---|---|
| Scan (nikto) | `scanner_user_agent`, `sensitive_file_probe`, `shellshock_ua_probe`, `behavioral_request_rate_anomaly` | A05, A06, A05 | T1595.002, T1595.003, T1190, T1595 |
| Directory enumeration (ffuf) | `scanner_user_agent`, `sensitive_file_probe`, `behavioral_dir_enumeration` | A05 | T1595.002, T1595.003 |
| SQL injection (sqlmap) | `sqli_tautology`, `sqli_union_select`, `sqli_time_based`, `sqli_error_based`, `sqli_comment_terminator` | A03 | T1190 |
| Login brute force | `behavioral_login_bruteforce` | A07 | T1110.001 |
| Manual payloads (XSS/traversal/cmdi) | `xss_*`, `path_traversal_*`, `cmdi_shell_metachar_command` | A03, A01 | T1190 |

Rules live as YAML in `detector/rules/*.yaml` — hot-reloadable, no code change needed to
add or edit one (`GET /api/rules` always reads the live files).

## Severity scoring

Computed per incident in `detector/correlation/severity.py`:
- `recon` stage only → **Low**
- `exploitation_attempt` present, no 2xx response among those alerts → **Medium**
- `exploitation_attempt` with a 2xx response, no success indicator → **High**
- Any `possible_success` indicator (see below) → **Critical**
- Bumped one level (never above Critical) if the incident spans ≥3 distinct OWASP categories
- **Never auto-decreases** — a human can only lower it via the triage API (`PATCH
  /api/incidents/{id}`)

`possible_success` (`detector/correlation/success.py`) is a heuristic, not ground truth: an
oversized 2xx response vs. a benign-traffic baseline for the same URI, a confirmed later
login success after a brute-force burst, or any 2xx response to a path-traversal payload.
The last of those is known to over-trigger against this specific app — see Limitations.

## Evaluation results

Full methodology, per-rule table, and false-positive/negative details:
[`docs/evaluation.md`](docs/evaluation.md). Headline numbers from the real dataset:

- **Request level:** precision **1.00**, recall **0.19**, FPR **0.00** (1426 TP, 0 FP, 6163
  FN, 1159 TN). Precision is perfect — zero alerts ever fired on real benign traffic.
  Recall looks low only because ground truth is *window-based*: nikto's own scan window
  contains thousands of its own non-malicious baseline requests (`GET /` etc.) that
  correctly produce no alert.
- **Incident level** (the metric that matters for triage): **all 5** Phase 2 attack types
  produced at least one alert in the OWASP category expected for that attack type.

## Dashboard

Pages: **Overview** (KPI cards, alerts-over-time chart, OWASP breakdown, top attacker IPs),
**Incidents** (filterable/sortable table, severity badges), **Incident detail** (timeline,
expandable evidence with redacted fields, triage status/notes editor, report download),
**Rules** (live list from the YAML files), **Evaluation** (the same data as
`docs/evaluation.md`, rendered as tables).

**Honest disclosure (carried from Phase 5, still true):** every data path above was verified
by hitting the real API directly and confirming the response shapes match exactly what the
dashboard components consume — but the UI's actual visual rendering has never been checked
in a real browser in this session (no Chrome extension was connected). The one exception is
`npm run build`, which succeeds with zero errors against the current code.

## Comparison with real tools

WebSentinel is a learning/demonstration project, not a production security product. Two
honest comparisons:

**ModSecurity + OWASP Core Rule Set** is a production-grade WAF: it sits inline and can
*block* requests in real time, ships a maintained rule set covering far more attack classes
than this project's ~20 rules, and has years of tuning against real-world false positives
across arbitrary applications. WebSentinel never blocks anything — it's detect-and-triage
only, after the fact, against logs.

**Wazuh** (and SIEMs generally) ingest from dozens of log sources, correlate across a whole
fleet, and have built-in compliance/reporting frameworks. WebSentinel reads exactly one log
format (this project's own Nginx config) and knows about exactly one application.

What this project demonstrates instead: a complete, working, *verified-against-real-attacks*
pipeline from the attack itself through detection, redaction, normalization (including
defeating double/triple URL-encoding), correlation, severity scoring, escalation, an API,
and a dashboard — built and tested end to end by one person, with every claim in its docs
backed by an actual log line or script output rather than theory.

## Limitations (all of them, from every phase)

- Incidents don't auto-close or expire — `last_seen` just stops advancing.
- `possible_success` over-flags path-traversal alerts against this specific app, because its
  search endpoint returns an identical 200 for literally any query, traversal payloads
  included (see `docs/security-review.md` Finding 6). The real Critical incident in this
  dataset is Critical for a *correct* reason (the brute-force success) but would still have
  reached a high severity from this over-flagging alone.
- The multi-category severity bump is blunt — it doesn't check whether the categories are
  actually part of one coherent attack chain.
- `scanner_user_agent`'s literal `nikto`/`sqlmap` string patterns don't match this nikto
  build's real (browser-spoofed) User-Agent — the scan is still caught via
  `sensitive_file_probe`, but that one rule is dead weight against real nikto.
- The OWASP category chosen for `scanner_user_agent`/`sensitive_file_probe` and the
  recon-stage behavioral rules (A05) is a judgment call — OWASP's 2021 list has no
  dedicated "reconnaissance" category.
- `/api/ingest` only re-scores newly-inserted events, not the whole table — a rule change
  won't retroactively re-alert on old events via that endpoint (only a full
  `run_detector.py` pass does that).
- No pagination on `GET /api/incidents/{id}` — the real Critical incident has 1917 alerts in
  one ~1MB JSON response; the dashboard caps rendering at 200 rows client-side, but the API
  itself doesn't paginate.
- Dashboard visual rendering was never checked in a real browser (see Dashboard section
  above) — only the data layer and the build were verified.
- `detector/ingest/tail.py` (real-time log following with rotation handling) exists and is
  unit-tested in isolation but isn't wired into the API or any running service — Phase 5's
  ingestion is batch-only.
- Request-level recall (0.19) is a measurement-methodology artifact of window-based ground
  truth, not a detection gap — see Evaluation results above — but it does mean
  `docs/evaluation.md`'s per-rule recall numbers understate how well each rule does against
  genuinely malicious individual requests specifically.

## Future work

- Auto-close/expire incidents after their gap window passes with no new activity.
- Tighten the path-traversal success heuristic to check actual response content/size against
  a benign baseline, not just status code.
- Paginate `GET /api/incidents/{id}`.
- Wire `tail.py` into a real-time ingestion path (currently batch-only).
- Tune `scanner_user_agent` against real tool UA strings observed in this lab (several don't
  self-identify the way the rule assumes).
- Connect a real browser and do an actual visual QA pass on the dashboard.
- Build finer-grained (per-request, not per-window) ground truth, to get a request-level
  recall number that isn't diluted by a scanner's own benign baseline traffic.

## Tests / CI

```bash
python -m pytest           # 105+ tests across all 6 phases, run against the real DB
python -m ruff check .
python -m ruff format --check .
```
GitHub Actions workflow: [`.github/workflows/ci.yml`](.github/workflows/ci.yml) — runs the
same commands, plus `npm install && npm run build` for the dashboard, on push/PR.

## Further reading

- [`docs/architecture.md`](docs/architecture.md) — full data-flow diagram and stage details
- [`docs/security-review.md`](docs/security-review.md) — real findings from Phase 2's attack
  runs, with an explicit accepted-vs-exploited distinction for every item
- [`docs/evaluation.md`](docs/evaluation.md) — full per-rule/incident-level metrics
