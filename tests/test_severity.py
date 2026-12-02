"""One test per severity level, the multi-category bump, and never-auto-decrease."""

from datetime import UTC, datetime

from detector.correlation.severity import compute_severity
from detector.db.models import Alert, Incident, RequestEvent

CONFIG = {
    "severity": {
        "levels": ["low", "medium", "high", "critical"],
        "multi_category_bump_threshold": 3,
    }
}


def make_incident(stages: list[str], categories: list[str]) -> Incident:
    return Incident(
        source_ip="172.28.0.66",
        first_seen=datetime.now(UTC),
        last_seen=datetime.now(UTC),
        status="open",
        severity="low",
        severity_reason="",
        owasp_categories=categories,
        mitre_techniques=[],
        attack_stages=stages,
    )


def make_alert(stage: str, status: int) -> tuple[Alert, RequestEvent]:
    event = RequestEvent(
        time=datetime.now(UTC),
        source_ip="172.28.0.66",
        method="GET",
        uri="/x",
        raw_uri_query="",
        status=status,
        body_bytes_sent=0,
        request_time=0.0,
        user_agent="x",
        referer="",
        request_body_redacted=None,
        content_type="",
    )
    alert = Alert(
        rule_id="x",
        rule_name="x",
        owasp_category="A03:2021 - Injection",
        mitre_technique="T1190",
        severity="high",
        detector_type="signature",
        evidence={},
        stage=stage,
    )
    return alert, event


def test_recon_only_is_low() -> None:
    incident = make_incident(["recon"], ["A05:2021 - Security Misconfiguration"])
    severity, reason = compute_severity(incident, [], CONFIG)
    assert severity == "low"
    assert "reconnaissance" in reason.lower()


def test_exploitation_without_2xx_is_medium() -> None:
    incident = make_incident(["exploitation_attempt"], ["A03:2021 - Injection"])
    alerts = [make_alert("exploitation_attempt", 403)]
    severity, reason = compute_severity(incident, alerts, CONFIG)
    assert severity == "medium"
    assert "no 2xx" in reason.lower()


def test_exploitation_with_2xx_is_high() -> None:
    incident = make_incident(["exploitation_attempt"], ["A03:2021 - Injection"])
    alerts = [make_alert("exploitation_attempt", 200)]
    severity, reason = compute_severity(incident, alerts, CONFIG)
    assert severity == "high"
    assert "2xx" in reason.lower()


def test_possible_success_is_critical() -> None:
    incident = make_incident(
        ["exploitation_attempt", "possible_success"], ["A03:2021 - Injection"]
    )
    alerts = [make_alert("possible_success", 200)]
    severity, reason = compute_severity(incident, alerts, CONFIG)
    assert severity == "critical"
    assert "success" in reason.lower()


def test_multi_category_bump_from_medium_to_high() -> None:
    categories = [
        "A03:2021 - Injection",
        "A01:2021 - Broken Access Control",
        "A05:2021 - Security Misconfiguration",
    ]
    incident = make_incident(["exploitation_attempt"], categories)
    alerts = [make_alert("exploitation_attempt", 403)]
    severity, reason = compute_severity(incident, alerts, CONFIG)
    assert severity == "high"  # medium bumped one level
    assert "bumped" in reason.lower()


def test_bump_never_exceeds_critical() -> None:
    categories = [
        "A03:2021 - Injection",
        "A01:2021 - Broken Access Control",
        "A05:2021 - Security Misconfiguration",
    ]
    incident = make_incident(["possible_success"], categories)
    severity, _ = compute_severity(incident, [], CONFIG)
    assert severity == "critical"


def test_severity_never_auto_decreases() -> None:
    import tempfile

    from detector.correlation.severity import apply_severity
    from detector.db.session import get_engine, get_session, init_db

    engine = get_engine(f"{tempfile.mkdtemp()}/sev.db")
    init_db(engine)
    session = get_session(engine)

    incident = make_incident(["possible_success"], ["A03:2021 - Injection"])
    session.add(incident)
    session.commit()
    apply_severity(session, CONFIG)
    assert incident.severity == "critical"

    # Now the incident's only recorded stage looks like just recon (e.g. a stale
    # recompute); severity must still not drop below what it already reached.
    incident.attack_stages = ["recon"]
    session.commit()
    apply_severity(session, CONFIG)
    assert incident.severity == "critical"
