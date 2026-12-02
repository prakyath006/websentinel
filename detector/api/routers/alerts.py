"""Alert listing with filters."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from detector.api.deps import get_db
from detector.api.schemas import AlertOut
from detector.db.models import Alert, RequestEvent

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


@router.get("", response_model=list[AlertOut])
def list_alerts(
    session: Annotated[Session, Depends(get_db)],
    rule_id: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    ip: str | None = Query(default=None),
    since: datetime | None = Query(default=None),
    until: datetime | None = Query(default=None),
) -> list[AlertOut]:
    """List alerts, optionally filtered by rule_id/severity/source ip/time range."""
    q = session.query(Alert).join(
        RequestEvent, Alert.request_event_id == RequestEvent.id
    )
    if rule_id:
        q = q.filter(Alert.rule_id == rule_id)
    if severity:
        q = q.filter(Alert.severity == severity)
    if ip:
        q = q.filter(RequestEvent.source_ip == ip)
    if since:
        q = q.filter(RequestEvent.time >= since)
    if until:
        q = q.filter(RequestEvent.time <= until)
    alerts = q.order_by(RequestEvent.time.desc()).all()
    return [AlertOut.model_validate(a) for a in alerts]
