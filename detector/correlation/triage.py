"""Manual triage actions on an incident: status, notes, severity override.

No API yet (Phase 5) - these are the plain functions an API/CLI will call.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy.orm import Session

from detector.db.models import Incident

VALID_STATUSES = {"open", "investigating", "escalated", "resolved", "false_positive"}


def set_status(session: Session, incident_id: int, status: str) -> Incident:
    """Update an incident's triage status."""
    if status not in VALID_STATUSES:
        raise ValueError(f"invalid status {status!r}, expected one of {VALID_STATUSES}")
    incident = session.get(Incident, incident_id)
    if incident is None:
        raise ValueError(f"no incident with id {incident_id}")
    incident.status = status
    incident.updated_at = datetime.now(UTC)
    session.commit()
    return incident


def add_note(session: Session, incident_id: int, note: str) -> Incident:
    """Append a timestamped analyst note to an incident."""
    incident = session.get(Incident, incident_id)
    if incident is None:
        raise ValueError(f"no incident with id {incident_id}")
    timestamp = datetime.now(UTC).isoformat()
    line = f"[{timestamp}] {note}"
    incident.notes = f"{incident.notes}\n{line}" if incident.notes else line
    incident.updated_at = datetime.now(UTC)
    session.commit()
    return incident


def override_severity(
    session: Session, incident_id: int, new_severity: str, reason: str
) -> Incident:
    """Manually set severity (up or down), recording why in severity_reason."""
    incident = session.get(Incident, incident_id)
    if incident is None:
        raise ValueError(f"no incident with id {incident_id}")
    incident.severity = new_severity
    incident.severity_reason = f"Manual override to {new_severity}: {reason}"
    incident.updated_at = datetime.now(UTC)
    session.commit()
    return incident
