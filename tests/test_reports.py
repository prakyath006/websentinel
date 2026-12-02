"""Report generation against the real Critical incident from the real DB."""

from __future__ import annotations

from detector.config import load_config
from detector.db.models import Incident
from detector.db.session import get_engine, get_session
from detector.reports.builder import build_report

CONFIG = load_config()


def _session():
    engine = get_engine(CONFIG["paths"]["db_file"])
    return get_session(engine)


def _real_critical_incident_id() -> int:
    session = _session()
    incident = session.query(Incident).filter(Incident.severity == "critical").first()
    assert incident is not None, (
        "expected a real Critical incident in data/websentinel.db"
    )
    return incident.id


def test_markdown_report_has_all_required_sections() -> None:
    session = _session()
    report = build_report(session, _real_critical_incident_id(), fmt="md")
    for heading in [
        "## Summary",
        "## Timeline",
        "## Evidence",
        "## OWASP / MITRE Mapping",
        "## Likely Impact",
        "## Recommended Remediation",
    ]:
        assert heading in report, f"missing section: {heading}"


def test_markdown_report_sections_are_non_empty() -> None:
    session = _session()
    report = build_report(session, _real_critical_incident_id(), fmt="md")
    sections = report.split("## ")
    by_heading = {
        s.split("\n", 1)[0]: s.split("\n", 1)[1].strip() for s in sections[1:]
    }
    for heading, body in by_heading.items():
        assert body, f"section {heading!r} is empty"


def test_html_report_renders() -> None:
    session = _session()
    report = build_report(session, _real_critical_incident_id(), fmt="html")
    assert "<html>" in report
    assert "Incident Report" in report


def test_report_never_leaks_unredacted_password() -> None:
    session = _session()
    for fmt in ("md", "html"):
        report = build_report(session, _real_critical_incident_id(), fmt=fmt)
        # Real passwords used by Phase 1/2 traffic generators; must never appear verbatim.
        for leaked in ["admin123", "Summer2024!", "Pw!"]:
            assert leaked not in report, (
                f"unredacted secret {leaked!r} leaked into {fmt} report"
            )
        assert "***REDACTED***" in report


def test_report_unknown_incident_raises() -> None:
    import pytest

    session = _session()
    with pytest.raises(ValueError):
        build_report(session, 999999, fmt="md")
