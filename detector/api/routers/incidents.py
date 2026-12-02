"""Incident list, detail, patch (triage), and report endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from detector.api.deps import get_db
from detector.api.schemas import (
    AlertOut,
    IncidentDetailOut,
    IncidentOut,
    IncidentPatchIn,
)
from detector.correlation import triage
from detector.db.models import Alert, Incident, RequestEvent
from detector.reports.builder import build_report

router = APIRouter(prefix="/api/incidents", tags=["incidents"])


def _alert_count(session: Session, incident_id: int) -> int:
    return session.query(Alert).filter(Alert.incident_id == incident_id).count()


def _to_incident_out(incident: Incident, session: Session) -> IncidentOut:
    return IncidentOut(
        id=incident.id,
        source_ip=incident.source_ip,
        first_seen=incident.first_seen,
        last_seen=incident.last_seen,
        status=incident.status,
        severity=incident.severity,
        severity_reason=incident.severity_reason,
        owasp_categories=incident.owasp_categories,
        mitre_techniques=incident.mitre_techniques,
        attack_stages=incident.attack_stages,
        alert_count=_alert_count(session, incident.id),
    )


@router.get("", response_model=list[IncidentOut])
def list_incidents(
    session: Annotated[Session, Depends(get_db)],
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    ip: str | None = Query(default=None),
    since: datetime | None = Query(default=None),
    until: datetime | None = Query(default=None),
) -> list[IncidentOut]:
    """List incidents, optionally filtered by severity/status/ip/time window."""
    q = session.query(Incident)
    if severity:
        q = q.filter(Incident.severity == severity)
    if status:
        q = q.filter(Incident.status == status)
    if ip:
        q = q.filter(Incident.source_ip == ip)
    if since:
        q = q.filter(Incident.last_seen >= since)
    if until:
        q = q.filter(Incident.first_seen <= until)
    incidents = q.order_by(Incident.first_seen.desc()).all()
    return [_to_incident_out(i, session) for i in incidents]


@router.get("/{incident_id}", response_model=IncidentDetailOut)
def get_incident(
    incident_id: int, session: Annotated[Session, Depends(get_db)]
) -> IncidentDetailOut:
    """Full incident detail: fields + its ordered alerts with underlying events."""
    incident = session.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(404, f"no incident with id {incident_id}")
    alerts = (
        session.query(Alert)
        .join(RequestEvent, Alert.request_event_id == RequestEvent.id)
        .filter(Alert.incident_id == incident_id)
        .order_by(RequestEvent.time)
        .all()
    )
    return IncidentDetailOut(
        **_to_incident_out(incident, session).model_dump(),
        notes=incident.notes,
        created_at=incident.created_at,
        updated_at=incident.updated_at,
        last_escalated_at=incident.last_escalated_at,
        alerts=[AlertOut.model_validate(a) for a in alerts],
    )


@router.patch("/{incident_id}", response_model=IncidentDetailOut)
def patch_incident(
    incident_id: int,
    body: IncidentPatchIn,
    session: Annotated[Session, Depends(get_db)],
) -> IncidentDetailOut:
    """Update status/notes/severity. Reuses Phase 4's triage.py, not reimplemented here."""
    if session.get(Incident, incident_id) is None:
        raise HTTPException(404, f"no incident with id {incident_id}")

    if body.status is not None:
        try:
            triage.set_status(session, incident_id, body.status)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
    if body.notes is not None:
        triage.add_note(session, incident_id, body.notes)
    if body.severity is not None:
        triage.override_severity(
            session,
            incident_id,
            body.severity,
            body.severity_reason or "manual override via API",
        )

    return get_incident(incident_id, session)


@router.get("/{incident_id}/report")
def get_incident_report(
    incident_id: int, session: Annotated[Session, Depends(get_db)], format: str = "md"
) -> Response:
    """Generate the incident report as Markdown or HTML."""
    if format not in ("md", "html"):
        raise HTTPException(400, "format must be 'md' or 'html'")
    try:
        content = build_report(session, incident_id, fmt=format)
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc
    media_type = "text/html" if format == "html" else "text/markdown"
    return Response(content=content, media_type=media_type)
