"""Webhook escalation: fires once per cooldown window, not duplicated."""

import http.server
import threading
import typing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from detector.alerting.webhook import escalate
from detector.db.models import Incident
from detector.db.session import get_engine, get_session, init_db

CONFIG = {
    "escalation": {"cooldown_minutes": 10, "webhook_env_var": "TEST_WEBHOOK_URL_UNSET"},
}


@pytest.fixture
def session(tmp_path: Path) -> Session:
    engine = get_engine(str(tmp_path / "test.db"))
    init_db(engine)
    return get_session(engine)


def make_incident(session: Session, severity: str = "critical") -> Incident:
    now = datetime.now(UTC)
    incident = Incident(
        source_ip="172.28.0.66",
        first_seen=now,
        last_seen=now,
        status="open",
        severity=severity,
        severity_reason="test",
        owasp_categories=["A03:2021 - Injection"],
        mitre_techniques=["T1190"],
        attack_stages=["possible_success"],
    )
    session.add(incident)
    session.commit()
    return incident


def test_non_critical_incident_never_escalates(session: Session) -> None:
    incident = make_incident(session, severity="high")
    assert escalate(incident, CONFIG, session) is False
    assert incident.last_escalated_at is None


def test_critical_incident_escalates_once(session: Session) -> None:
    incident = make_incident(session)
    assert escalate(incident, CONFIG, session) is True
    assert incident.last_escalated_at is not None


def test_second_call_within_cooldown_is_suppressed(session: Session) -> None:
    incident = make_incident(session)
    assert escalate(incident, CONFIG, session) is True
    first_time = incident.last_escalated_at
    assert escalate(incident, CONFIG, session) is False  # within 10-minute cooldown
    assert incident.last_escalated_at == first_time


def test_escalates_again_after_cooldown_expires(session: Session) -> None:
    incident = make_incident(session)
    incident.last_escalated_at = datetime.now(UTC) - timedelta(minutes=11)
    session.commit()
    assert escalate(incident, CONFIG, session) is True


class _CapturingHandler(http.server.BaseHTTPRequestHandler):
    received: typing.ClassVar[list[bytes]] = []

    def do_POST(self) -> None:
        length = int(self.headers["Content-Length"])
        _CapturingHandler.received.append(self.rfile.read(length))
        self.send_response(200)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        pass  # keep test output quiet


def test_real_http_delivery_to_local_server(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Stand up a real local HTTP server and confirm the webhook actually posts to it."""
    server = http.server.HTTPServer(("127.0.0.1", 0), _CapturingHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.handle_request, daemon=True)
    thread.start()

    monkeypatch.setenv("TEST_WEBHOOK_URL_UNSET", f"http://127.0.0.1:{port}/")
    incident = make_incident(session)
    _CapturingHandler.received.clear()

    assert escalate(incident, CONFIG, session) is True
    thread.join(timeout=5)

    assert len(_CapturingHandler.received) == 1
    body = _CapturingHandler.received[0].decode()
    assert "172.28.0.66" in body
    assert "Critical" in body or "critical" in body.lower() or "A03:2021" in body
