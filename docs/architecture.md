# Architecture

This reflects what's actually implemented (Phases 1–6), not an idealized design.

```mermaid
flowchart TD
    subgraph Lab["Docker lab (lab/docker-compose.yml)"]
        TG["Normal traffic generators\n172.28.0.11-.13\n(lab/traffic/traffic.py)"]
        AT["Attacker container 172.28.0.66\nsqlmap, nikto, ffuf,\nbruteforce_login.py, manual_payloads.py\n(attacks/)"]
        JS["Juice Shop\n(deliberately vulnerable app)"]
        NG["Nginx reverse proxy\nJSON access log,\nrequest bodies included\n(lab/nginx/nginx.conf)"]
        TG --> NG
        AT --> NG
        NG --> JS
        NG -->|writes| LOG["data/logs/access.log"]
    end

    LOG --> PARSE["Ingestion + parser\n(detector/ingest/)\nparse JSON line, split URI,\nparse body, REDACT secrets"]
    PARSE --> DB[("data/websentinel.db\nSQLAlchemy / SQLite\nRequestEvent, Alert, Incident")]

    DB --> SIG["Signature engine\n(detector/engines/signature.py)\nhot-reloadable YAML rules\n(detector/rules/*.yaml)\nnormalize -> regex match"]
    DB --> BEH["Behavioral engine\n(detector/engines/behavioral.py)\nbrute force / dir enum /\nrequest-rate sliding windows"]
    SIG --> DB
    BEH --> DB

    DB --> CORR["Correlation\n(detector/correlation/)\ngroup.py: alerts -> Incidents by IP + time gap\nstages.py: recon / exploitation_attempt\nsuccess.py: possible_success heuristic\nseverity.py: low->critical scoring"]
    CORR --> DB

    DB --> ESC["Escalation\n(detector/alerting/webhook.py)\nCritical incident -> Slack-style\nwebhook, cooldown dedup"]
    ESC --> HOOK(["ALERT_WEBHOOK_URL\n(or console log if unset)"])

    DB --> EVAL["scripts/evaluate.py\n(detector/evaluation.py)\nscores against\ndata/ground_truth.jsonl"]
    EVAL --> EVALMD["docs/evaluation.md"]

    DB --> API["FastAPI (detector/api/)\nincidents, alerts, stats, rules,\nevaluation, ingest, reports"]
    API --> DASH["React + Vite dashboard\n(dashboard/)\nOverview / Incidents / Detail /\nRules / Evaluation"]
    API --> REPORT["Incident report\n(detector/reports/builder.py)\nmd / html, per incident"]
```

## Stage by stage

**Lab (Phase 1–2).** `docker-compose.yml` runs Juice Shop behind Nginx on an isolated
`172.28.0.0/16` network. Nginx logs every request as one JSON line, with the full
request body included (needed for login/body-based detection) and sensitive values still
in plaintext at this point — redaction happens downstream, not here. Three traffic-generator
containers (`.11-.13`) simulate normal shoppers; one attacker container (`.66`) runs real
tools (sqlmap, nikto, ffuf) and two custom scripts (brute-force login, hand-crafted
payloads) against the same Nginx endpoint.

**Ingestion (Phase 3).** `detector/ingest/parser.py` parses one raw log line into a
structured event: splits the URI into path/query, parses the body as JSON or form-encoded
where the content type says so, and — critically — masks any field whose name contains
`password`/`pass`/`pwd`/`token`/`secret`/`authorization` *before* anything is written to
the database. `batch.py` does this for a whole file at once (skipping and counting
malformed lines); `tail.py` is a poll-based follower for real-time ingestion (not wired
into the API's `/api/ingest` yet — that endpoint currently does a one-shot batch parse per
upload).

**Detection (Phase 3).** Two independent engines read from the same `RequestEvent` table.
The **signature engine** re-reads every `*.yaml` file in `detector/rules/` on each run (no
caching), normalizes each candidate string (repeated URL-decode, HTML-entity decode, NFKC,
null-byte strip, lowercase, whitespace collapse) and runs each rule's regexes against both
the normalized and original value. The **behavioral engine** keeps per-source-IP sliding
windows for login brute force, directory enumeration (distinct-path volume, not status-code
dependent — see Phase 4's fix), and request-rate anomalies.

**Correlation (Phase 4).** `group.py` assigns every not-yet-assigned alert to an existing
open `Incident` for its source IP, or starts a new one if the gap since that IP's last
alert exceeds `incident_gap_minutes`; this is incremental, so re-running it never duplicates
incidents. `stages.py` tags each alert `recon` or `exploitation_attempt` from a config-driven
rule-id pattern map. `success.py` is the one deliberately heuristic step — it upgrades an
alert (and its incident) to `possible_success` on a handful of judgment-call signals (an
oversized 2xx response vs. a benign baseline, a later successful login after a brute-force
burst, or any 2xx to a path-traversal payload). `severity.py` scores the incident from its
stage set, bumping one level if it spans 3+ OWASP categories, and never auto-decreases.

**Escalation (Phase 4).** Any incident that reaches Critical gets one webhook POST (Slack-
compatible `{"text": ...}` payload), deduplicated by a cooldown window tracked on the
incident itself; with no `ALERT_WEBHOOK_URL` set, the same payload just goes to the log.

**API + dashboard (Phase 5).** FastAPI serves everything live from the same SQLAlchemy
models — no parallel data store. The React dashboard is a thin client over that API:
nothing in the frontend computes detection logic itself.

**Evaluation (Phase 6).** `scripts/evaluate.py` is the only place ground truth
(`data/ground_truth.jsonl`) gets used after Phase 2 generated it — it labels every stored
request as attack/benign/excluded and scores precision/recall/FPR per rule, overall, and
per Phase 2 attack type, writing `docs/evaluation.md` and backing the API's
`/api/evaluation` endpoint.
