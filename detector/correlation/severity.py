"""Per-incident severity scoring. Severity only ever moves up automatically;
a human can downgrade it via detector/correlation/triage.py's manual override.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from detector.db.models import Alert, Incident, RequestEvent


def compute_severity(
    incident: Incident,
    alerts_with_events: list[tuple[Alert, RequestEvent]],
    config: dict[str, Any],
) -> tuple[str, str]:
    """Return (severity, severity_reason) for one incident given its alerts."""
    levels = config["severity"]["levels"]
    stages = set(incident.attack_stages)

    if "possible_success" in stages:
        severity = "critical"
        reason = (
            "Possible successful exploitation detected (success indicator matched)."
        )
    elif "exploitation_attempt" in stages:
        has_2xx = any(
            200 <= event.status < 300
            for alert, event in alerts_with_events
            if alert.stage == "exploitation_attempt"
        )
        if has_2xx:
            severity = "high"
            reason = (
                "Exploitation attempt(s) received a 2xx response, "
                "but no confirmed success indicator."
            )
        else:
            severity = "medium"
            reason = "Exploitation attempt(s) observed; no 2xx response seen."
    elif "recon" in stages:
        severity = "low"
        reason = "Reconnaissance/scanning activity only."
    else:
        severity = "low"
        reason = "No classified activity yet."

    bump_threshold = config["severity"]["multi_category_bump_threshold"]
    categories = set(incident.owasp_categories)
    if len(categories) >= bump_threshold:
        idx = levels.index(severity)
        if idx < len(levels) - 1:
            severity = levels[idx + 1]
            reason += (
                f" Bumped one level: spans {len(categories)} distinct OWASP categories."
            )

    return severity, reason


def apply_severity(session: Session, config: dict[str, Any]) -> int:
    """Recompute severity for every incident. Returns the count that changed level."""
    levels = config["severity"]["levels"]
    changed = 0
    for incident in session.query(Incident).all():
        alerts_with_events = (
            session.query(Alert, RequestEvent)
            .join(RequestEvent, Alert.request_event_id == RequestEvent.id)
            .filter(Alert.incident_id == incident.id)
            .all()
        )
        new_severity, reason = compute_severity(incident, alerts_with_events, config)
        if levels.index(new_severity) > levels.index(incident.severity):
            incident.severity = new_severity
            incident.severity_reason = reason
            changed += 1
        elif not incident.severity_reason:
            incident.severity_reason = reason
    session.commit()
    return changed
