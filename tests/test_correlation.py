"""Incident splitting by time gap; incremental re-runs don't duplicate incidents."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from detector.correlation.group import run_correlation
from detector.db.models import Alert, Incident, RequestEvent
from detector.db.session import get_engine, get_session, init_db

T0 = datetime(2026, 1, 1, tzinfo=UTC)
CONFIG = {"correlation": {"incident_gap_minutes": 15}}


@pytest.fixture
def session(tmp_path: Path) -> Session:
    engine = get_engine(str(tmp_path / "test.db"))
    init_db(engine)
    return get_session(engine)


def add_alert(
    session: Session, ip: str, seconds: float, rule_id: str = "sqli_tautology"
) -> Alert:
    event = RequestEvent(
        time=T0 + timedelta(seconds=seconds),
        source_ip=ip,
        method="GET",
        uri="/x",
        raw_uri_query="",
        status=200,
        body_bytes_sent=0,
        request_time=0.0,
        user_agent="x",
        referer="",
        request_body_redacted=None,
        content_type="",
    )
    session.add(event)
    session.flush()
    alert = Alert(
        request_event_id=event.id,
        rule_id=rule_id,
        rule_name=rule_id,
        owasp_category="A03:2021 - Injection",
        mitre_technique="T1190",
        severity="high",
        detector_type="signature",
        evidence={},
    )
    session.add(alert)
    session.commit()
    return alert


def test_two_alerts_within_gap_join_one_incident(session: Session) -> None:
    add_alert(session, "172.28.0.66", 0)
    add_alert(session, "172.28.0.66", 60)  # 1 minute later, well within 15min gap
    run_correlation(session, CONFIG)
    incidents = session.query(Incident).all()
    assert len(incidents) == 1
    assert session.query(Alert).filter(Alert.incident_id.is_(None)).count() == 0


def test_alerts_beyond_gap_split_into_two_incidents(session: Session) -> None:
    add_alert(session, "172.28.0.66", 0)
    add_alert(session, "172.28.0.66", 20 * 60)  # 20 minutes later, beyond 15min gap
    run_correlation(session, CONFIG)
    incidents = session.query(Incident).order_by(Incident.first_seen).all()
    assert len(incidents) == 2


def test_different_ips_get_different_incidents(session: Session) -> None:
    add_alert(session, "172.28.0.66", 0)
    add_alert(session, "172.28.0.11", 0)
    run_correlation(session, CONFIG)
    incidents = session.query(Incident).all()
    assert {i.source_ip for i in incidents} == {"172.28.0.66", "172.28.0.11"}


def test_rerun_does_not_duplicate_incidents(session: Session) -> None:
    add_alert(session, "172.28.0.66", 0)
    run_correlation(session, CONFIG)
    assert session.query(Incident).count() == 1

    # New alert arrives later (simulating Phase 5 real-time mode); re-run.
    add_alert(session, "172.28.0.66", 60)
    assigned = run_correlation(session, CONFIG)
    assert assigned == 1  # only the new alert was unassigned
    assert session.query(Incident).count() == 1  # still joined to the same incident


def test_incident_tracks_owasp_categories(session: Session) -> None:
    add_alert(session, "172.28.0.66", 0, rule_id="sqli_tautology")
    run_correlation(session, CONFIG)
    incident = session.query(Incident).one()
    assert incident.owasp_categories == ["A03:2021 - Injection"]
