"""Upload a log file and run it through the existing batch-parse + correlation pipeline."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, UploadFile
from sqlalchemy.orm import Session

from detector.alerting.webhook import escalate
from detector.api.deps import get_config, get_db
from detector.api.schemas import IngestResultOut
from detector.correlation.group import run_correlation
from detector.correlation.severity import apply_severity
from detector.correlation.stages import apply_stage_tags
from detector.correlation.success import detect_success
from detector.db.models import Alert, Incident, RequestEvent
from detector.engines.behavioral import run_behavioral_engine
from detector.engines.signature import run_signature_engine
from detector.ingest.batch import ingest_file

router = APIRouter(prefix="/api/ingest", tags=["ingest"])


@router.post("", response_model=IngestResultOut)
async def ingest_log_file(
    file: UploadFile,
    session: Annotated[Session, Depends(get_db)],
    config: Annotated[dict, Depends(get_config)],
) -> IngestResultOut:
    """Parse an uploaded log file, detect, and correlate it - reusing Phase 3/4 code."""
    max_id_before = (
        session.query(RequestEvent.id).order_by(RequestEvent.id.desc()).first()
    )
    max_id_before = max_id_before[0] if max_id_before else 0

    with tempfile.NamedTemporaryFile(mode="wb", suffix=".log", delete=False) as tmp:
        tmp.write(await file.read())
        tmp_path = Path(tmp.name)
    try:
        events_added, events_skipped = ingest_file(tmp_path, session)
    finally:
        tmp_path.unlink(missing_ok=True)

    new_events = (
        session.query(RequestEvent)
        .filter(RequestEvent.id > max_id_before)
        .order_by(RequestEvent.id)
        .all()
    )
    alerts = run_signature_engine(
        new_events,
        config["paths"]["rules_dir"],
        config["normalize"]["max_url_decode_passes"],
        allowlist_config=config,
    )
    alerts += run_behavioral_engine(new_events, config)
    session.add_all(alerts)
    session.commit()

    run_correlation(session, config)
    apply_stage_tags(session, config)
    detect_success(session, config)
    apply_severity(session, config)
    for incident in (
        session.query(Incident).filter(Incident.severity == "critical").all()
    ):
        escalate(incident, config, session)

    affected_incidents = {
        a.incident_id
        for a in session.query(Alert).filter(Alert.id.in_([a.id for a in alerts])).all()
        if a.incident_id is not None
    }

    return IngestResultOut(
        events_added=events_added,
        events_skipped=events_skipped,
        alerts_created=len(alerts),
        incidents_affected=len(affected_incidents),
    )
