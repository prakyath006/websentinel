"""Phase 4 Task 0: dir-enum must fire on non-404 responses by default."""

from datetime import UTC, datetime, timedelta

from detector.db.models import RequestEvent
from detector.engines.behavioral import detect_dir_enumeration

T0 = datetime(2026, 1, 1, tzinfo=UTC)

BASE_CFG = {
    "not_found_status": 404,
    "min_requests": 20,
    "min_distinct_paths": 15,
    "window_seconds": 60,
    "owasp_category": "A05:2021 - Security Misconfiguration",
    "mitre_technique": "T1595.003",
    "severity": "medium",
}


def make_event(i: int, seconds: float, status: int, uri: str) -> RequestEvent:
    return RequestEvent(
        id=i,
        time=T0 + timedelta(seconds=seconds),
        source_ip="172.28.0.66",
        method="GET",
        uri=uri,
        raw_uri_query="",
        status=status,
        body_bytes_sent=0,
        request_time=0.0,
        user_agent="ffuf",
        referer="",
        request_body_redacted=None,
        content_type="",
    )


def test_default_mode_fires_on_200_responses() -> None:
    cfg = {**BASE_CFG, "require_404": False}
    events = [make_event(i, i, 200, f"/path{i}") for i in range(15)]
    alerts = detect_dir_enumeration(events, cfg)
    assert len(alerts) == 1
    assert alerts[0].evidence["require_404"] is False
    assert alerts[0].evidence["distinct_paths"] == 15


def test_default_mode_fires_on_502_responses() -> None:
    cfg = {**BASE_CFG, "require_404": False}
    events = [make_event(i, i, 502, f"/path{i}") for i in range(15)]
    alerts = detect_dir_enumeration(events, cfg)
    assert len(alerts) == 1


def test_default_mode_below_distinct_path_threshold_no_alert() -> None:
    cfg = {**BASE_CFG, "require_404": False}
    events = [
        make_event(i, i, 200, f"/path{i % 5}") for i in range(30)
    ]  # only 5 distinct
    assert detect_dir_enumeration(events, cfg) == []


def test_require_404_mode_still_works_with_real_404s() -> None:
    cfg = {**BASE_CFG, "require_404": True}
    events = [
        make_event(i, i, 404, f"/path{i}") for i in range(20)
    ]  # 20 reqs, 20 distinct
    alerts = detect_dir_enumeration(events, cfg)
    assert len(alerts) == 1
    assert alerts[0].evidence["require_404"] is True


def test_require_404_mode_ignores_non_404_responses() -> None:
    cfg = {**BASE_CFG, "require_404": True}
    events = [
        make_event(i, i, 200, f"/path{i}") for i in range(20)
    ]  # all 200s, not 404
    assert detect_dir_enumeration(events, cfg) == []


def test_require_404_mode_enforces_min_requests() -> None:
    cfg = {**BASE_CFG, "require_404": True, "min_requests": 20}
    # 15 distinct 404 paths but only 15 requests, below min_requests=20
    events = [make_event(i, i, 404, f"/path{i}") for i in range(15)]
    assert detect_dir_enumeration(events, cfg) == []
