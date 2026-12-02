"""Evaluate detection quality against Phase 2's ground_truth.jsonl.

Ground-truth labeling (per request event):
- "attack":   source_ip is the attacker (172.28.0.66) AND the request's time
              falls within a ground_truth.jsonl window, +/- 2s (same tolerance
              used for incident cross-checks in Phase 4 - Nginx's $time_iso8601
              has 1-second resolution, so a small window is needed).
- "benign":   source_ip is one of the Phase 1 traffic generators (.11-.13).
- "excluded": everything else - specifically 172.28.0.1 (manual host-side test
              traffic from Phases 4/5) AND any 172.28.0.66 request OUTSIDE a
              ground-truth window (later manual attacker-container probes from
              Phases 4/5 that were never recorded in ground_truth.jsonl). These
              are real traffic, but scoring them as "attack" or "benign" would
              be inventing a label not backed by a ground-truth record, so they
              are excluded from precision/recall/FPR entirely and reported
              separately as a count, per the brief's explicit option to do so.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from detector.db.models import Alert, RequestEvent

GT_TOLERANCE = timedelta(seconds=2)

EXPECTED_OWASP_BY_ATTACK_TYPE = {
    "scan": {
        "A05:2021 - Security Misconfiguration",
        "A06:2021 - Vulnerable and Outdated Components",
    },
    "dir_enum": {"A05:2021 - Security Misconfiguration"},
    "sqli": {"A03:2021 - Injection"},
    "bruteforce_login": {"A07:2021 - Identification and Authentication Failures"},
    "manual_payloads": {"A03:2021 - Injection", "A01:2021 - Broken Access Control"},
}


def _naive(dt: datetime) -> datetime:
    """Strip tzinfo: SQLite round-trips RequestEvent.time as naive UTC, so every
    comparison here is done naive-to-naive (both sides are UTC regardless)."""
    return dt.replace(tzinfo=None) if dt.tzinfo is not None else dt


def _load_ground_truth(path: str | Path) -> list[dict[str, Any]]:
    entries = []
    gt_path = Path(path)
    if not gt_path.exists():
        return entries
    for line in gt_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            entries.append(json.loads(line))
    return entries


def _in_any_window(time: datetime, windows: list[tuple[datetime, datetime]]) -> bool:
    return any(
        start - GT_TOLERANCE <= time <= end + GT_TOLERANCE for start, end in windows
    )


def label_events(
    session: Session,
    config: dict[str, Any],
    ground_truth_path: str = "data/ground_truth.jsonl",
) -> dict[int, str]:
    """Return {request_event_id: "attack" | "benign" | "excluded"}."""
    gt = _load_ground_truth(ground_truth_path)
    windows = [
        (
            _naive(datetime.fromisoformat(e["start_time"])),
            _naive(datetime.fromisoformat(e["end_time"])),
        )
        for e in gt
    ]
    attacker_ip = gt[0]["source_ip"] if gt else "172.28.0.66"
    benign_ips = set(config["lab"]["benign_ips"])

    labels: dict[int, str] = {}
    for event in session.query(RequestEvent).all():
        if event.source_ip in benign_ips:
            labels[event.id] = "benign"
        elif event.source_ip == attacker_ip and _in_any_window(event.time, windows):
            labels[event.id] = "attack"
        else:
            labels[event.id] = "excluded"
    return labels


def _prf(tp: int, fp: int, fn: int, tn: int) -> dict[str, float | None]:
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    fpr = fp / (fp + tn) if (fp + tn) else None
    return {"precision": precision, "recall": recall, "fpr": fpr}


def compute_evaluation(
    session: Session,
    config: dict[str, Any],
    ground_truth_path: str = "data/ground_truth.jsonl",
) -> dict[str, Any]:
    """Compute per-rule, overall, and incident-level metrics against ground truth."""
    labels = label_events(session, config, ground_truth_path)
    attack_ids = {eid for eid, lbl in labels.items() if lbl == "attack"}
    benign_ids = {eid for eid, lbl in labels.items() if lbl == "benign"}
    excluded_count = sum(1 for lbl in labels.values() if lbl == "excluded")

    alerts = session.query(Alert).all()
    fired_by_rule: dict[str, set[int]] = {}
    for alert in alerts:
        if alert.request_event_id is None:
            continue
        fired_by_rule.setdefault(alert.rule_id, set()).add(alert.request_event_id)

    scored_ids = attack_ids | benign_ids

    per_rule = []
    for rule_id, fired in sorted(fired_by_rule.items()):
        fired_scored = fired & scored_ids
        tp = len(fired_scored & attack_ids)
        fp = len(fired_scored & benign_ids)
        fn = len(attack_ids - fired_scored)
        tn = len(benign_ids - fired_scored)
        per_rule.append(
            {
                "rule_id": rule_id,
                "tp": tp,
                "fp": fp,
                "fn": fn,
                "tn": tn,
                **_prf(tp, fp, fn, tn),
            }
        )

    fired_any = set().union(*fired_by_rule.values()) if fired_by_rule else set()
    fired_any_scored = fired_any & scored_ids
    tp = len(fired_any_scored & attack_ids)
    fp = len(fired_any_scored & benign_ids)
    fn = len(attack_ids - fired_any_scored)
    tn = len(benign_ids - fired_any_scored)
    overall = {"tp": tp, "fp": fp, "fn": fn, "tn": tn, **_prf(tp, fp, fn, tn)}

    # Incident-level: per ground-truth attack type, which rules/categories actually fired.
    gt = _load_ground_truth(ground_truth_path)
    events_by_id = {e.id: e for e in session.query(RequestEvent).all()}
    incident_level = []
    for entry in gt:
        start = _naive(datetime.fromisoformat(entry["start_time"]))
        end = _naive(datetime.fromisoformat(entry["end_time"]))
        window_event_ids = {
            eid
            for eid, ev in events_by_id.items()
            if ev.source_ip == entry["source_ip"]
            and start - GT_TOLERANCE <= ev.time <= end + GT_TOLERANCE
        }
        matched_alerts = [a for a in alerts if a.request_event_id in window_event_ids]
        rules_fired = sorted({a.rule_id for a in matched_alerts})
        categories_fired = sorted({a.owasp_category for a in matched_alerts})
        expected = EXPECTED_OWASP_BY_ATTACK_TYPE.get(entry["attack_type"], set())
        incident_level.append(
            {
                "attack_type": entry["attack_type"],
                "expected_owasp": sorted(expected),
                "owasp_categories_fired": categories_fired,
                "rules_fired": rules_fired,
                "correct": bool(expected & set(categories_fired)),
            }
        )

    false_positives = [
        {
            "request_event_id": eid,
            "uri": events_by_id[eid].uri,
            "source_ip": events_by_id[eid].source_ip,
        }
        for eid in sorted(fired_any & benign_ids)
    ]
    false_negatives = [
        {
            "request_event_id": eid,
            "uri": events_by_id[eid].uri,
            "source_ip": events_by_id[eid].source_ip,
        }
        for eid in sorted(attack_ids - fired_any)
    ]

    return {
        "per_rule": per_rule,
        "overall": overall,
        "incident_level": incident_level,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "counts": {
            "attack_events": len(attack_ids),
            "benign_events": len(benign_ids),
            "excluded_events": excluded_count,
        },
    }
