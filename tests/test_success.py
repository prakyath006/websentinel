"""Success-indicator detection: constructed before/after cases for each path."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from detector.correlation.success import detect_success
from detector.db.models import Alert, RequestEvent
from detector.db.session import get_engine, get_session, init_db

T0 = datetime(2026, 1, 1, tzinfo=UTC)
CONFIG = {
    "lab": {"benign_ips": ["172.28.0.11", "172.28.0.12", "172.28.0.13"]},
    "success": {"body_bytes_multiplier": 3},
    "behavioral": {"login_bruteforce": {"uri_prefix": "/rest/user/login"}},
}


@pytest.fixture
def session(tmp_path: Path) -> Session:
    engine = get_engine(str(tmp_path / "test.db"))
    init_db(engine)
    return get_session(engine)


def add_event(
    session: Session,
    ip: str,
    seconds: float,
    status: int,
    uri: str,
    body_bytes: int = 100,
) -> RequestEvent:
    event = RequestEvent(
        time=T0 + timedelta(seconds=seconds),
        source_ip=ip,
        method="GET",
        uri=uri,
        raw_uri_query="",
        status=status,
        body_bytes_sent=body_bytes,
        request_time=0.0,
        user_agent="x",
        referer="",
        request_body_redacted=None,
        content_type="",
    )
    session.add(event)
    session.flush()
    return event


def add_alert(session: Session, event: RequestEvent, rule_id: str) -> Alert:
    alert = Alert(
        request_event_id=event.id,
        rule_id=rule_id,
        rule_name=rule_id,
        owasp_category="A03:2021 - Injection",
        mitre_technique="T1190",
        severity="high",
        detector_type="signature",
        evidence={},
        stage="exploitation_attempt",
    )
    session.add(alert)
    session.commit()
    return alert


def seed_benign_baseline(session: Session, uri: str, sizes: list[int]) -> None:
    for i, size in enumerate(sizes):
        add_event(session, "172.28.0.11", i, 200, uri, body_bytes=size)
    session.commit()


def test_oversized_2xx_response_marks_success(session: Session) -> None:
    seed_benign_baseline(session, "/rest/products/search?q=x", [100, 100, 100])
    event = add_event(
        session, "172.28.0.66", 100, 200, "/rest/products/search?q=x", 500
    )
    alert = add_alert(session, event, "sqli_union_select")
    marked = detect_success(session, CONFIG)
    assert marked == 1
    assert alert.stage == "possible_success"


def test_normal_sized_2xx_response_not_marked(session: Session) -> None:
    seed_benign_baseline(session, "/rest/products/search?q=x", [100, 100, 100])
    event = add_event(
        session, "172.28.0.66", 100, 200, "/rest/products/search?q=x", 150
    )
    alert = add_alert(session, event, "sqli_union_select")
    detect_success(session, CONFIG)
    assert alert.stage == "exploitation_attempt"


def test_no_benign_baseline_skips_check(session: Session) -> None:
    # No benign traffic for this uri at all: must not guess.
    event = add_event(session, "172.28.0.66", 100, 200, "/no/baseline", 999999)
    alert = add_alert(session, event, "sqli_union_select")
    detect_success(session, CONFIG)
    assert alert.stage == "exploitation_attempt"


def test_bruteforce_with_later_success_login_marked(session: Session) -> None:
    event = add_event(session, "172.28.0.66", 0, 401, "/rest/user/login", 26)
    alert = add_alert(session, event, "behavioral_login_bruteforce")
    add_event(session, "172.28.0.66", 10, 200, "/rest/user/login", 800)  # later success
    marked = detect_success(session, CONFIG)
    assert marked == 1
    assert alert.stage == "possible_success"


def test_bruteforce_without_later_success_not_marked(session: Session) -> None:
    event = add_event(session, "172.28.0.66", 0, 401, "/rest/user/login", 26)
    alert = add_alert(session, event, "behavioral_login_bruteforce")
    detect_success(session, CONFIG)
    assert alert.stage == "exploitation_attempt"


def test_path_traversal_with_2xx_marked_regardless_of_size(session: Session) -> None:
    seed_benign_baseline(session, "/rest/products/search?q=x", [100])
    event = add_event(
        session, "172.28.0.66", 100, 200, "/rest/products/search?q=x", 101
    )
    alert = add_alert(session, event, "path_traversal_dotdot")
    marked = detect_success(session, CONFIG)
    assert marked == 1
    assert alert.stage == "possible_success"


def test_path_traversal_with_non_2xx_not_marked(session: Session) -> None:
    event = add_event(session, "172.28.0.66", 100, 404, "/etc/passwd", 50)
    alert = add_alert(session, event, "path_traversal_sensitive_target")
    detect_success(session, CONFIG)
    assert alert.stage == "exploitation_attempt"
