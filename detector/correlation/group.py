"""Group alerts by source IP into time-gapped Incidents.

Incremental by design: only alerts with incident_id IS NULL are processed, so
calling run_correlation again (e.g. after new alerts arrive in Phase 5's
real-time mode) never re-groups or duplicates existing incidents.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from sqlalchemy.orm import Session

from detector.db.models import Alert, Incident, RequestEvent


def _latest_incident_for_ip(session: Session, source_ip: str) -> Incident | None:
    return (
        session.query(Incident)
        .filter(Incident.source_ip == source_ip)
        .order_by(Incident.last_seen.desc())
        .first()
    )


def run_correlation(session: Session, config: dict[str, Any]) -> int:
    """Assign every unassigned alert to an incident. Returns the count assigned."""
    gap = timedelta(minutes=config["correlation"]["incident_gap_minutes"])

    pending = (
        session.query(Alert, RequestEvent)
        .join(RequestEvent, Alert.request_event_id == RequestEvent.id)
        .filter(Alert.incident_id.is_(None))
        .order_by(RequestEvent.time)
        .all()
    )

    open_incidents: dict[str, Incident] = {}
    assigned = 0
    for alert, event in pending:
        ip = event.source_ip
        incident = open_incidents.get(ip) or _latest_incident_for_ip(session, ip)
        if incident is None or (event.time - incident.last_seen) > gap:
            incident = Incident(
                source_ip=ip,
                first_seen=event.time,
                last_seen=event.time,
                status="open",
                severity="low",
                severity_reason="",
                owasp_categories=[],
                mitre_techniques=[],
                attack_stages=[],
            )
            session.add(incident)
            session.flush()  # assign incident.id
        else:
            incident.last_seen = max(incident.last_seen, event.time)

        alert.incident_id = incident.id
        if alert.owasp_category not in incident.owasp_categories:
            incident.owasp_categories = [
                *incident.owasp_categories,
                alert.owasp_category,
            ]
        if alert.mitre_technique not in incident.mitre_techniques:
            incident.mitre_techniques = [
                *incident.mitre_techniques,
                alert.mitre_technique,
            ]
        open_incidents[ip] = incident
        assigned += 1

    session.commit()
    return assigned
