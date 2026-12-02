"""Below/above threshold cases for each behavioral detector."""

from datetime import UTC, datetime, timedelta

from detector.db.models import RequestEvent
from detector.engines.behavioral import (
    detect_dir_enumeration,
    detect_login_bruteforce,
    detect_request_rate_anomaly,
)

T0 = datetime(2026, 1, 1, tzinfo=UTC)

BRUTEFORCE_CFG = {
    "uri_prefix": "/rest/user/login",
    "failure_status": 401,
    "min_failures": 5,
    "window_seconds": 60,
    "owasp_category": "A07:2021 - Identification and Authentication Failures",
    "mitre_technique": "T1110.001",
    "severity": "high",
}
DIR_ENUM_CFG = {
    # require_404 here preserves this file's original legacy-mode test intent;
    # the new default (require_404: false) semantics are covered by
    # tests/test_dir_enum_fix.py.
    "require_404": True,
    "not_found_status": 404,
    "min_requests": 20,
    "min_distinct_paths": 15,
    "window_seconds": 60,
    "owasp_category": "A05:2021 - Security Misconfiguration",
    "mitre_technique": "T1595.003",
    "severity": "medium",
}
RATE_CFG = {
    "window_seconds": 10,
    "max_requests_per_window": 100,
    "cooldown_seconds": 10,
    "owasp_category": "A05:2021 - Security Misconfiguration",
    "mitre_technique": "T1595",
    "severity": "medium",
}


def make_event(
    i: int, seconds: float, status: int, uri: str, ip: str = "172.28.0.66"
) -> RequestEvent:
    return RequestEvent(
        id=i,
        time=T0 + timedelta(seconds=seconds),
        source_ip=ip,
        method="GET",
        uri=uri,
        raw_uri_query="",
        status=status,
        body_bytes_sent=0,
        request_time=0.0,
        user_agent="x",
        referer="",
        request_body_redacted=None,
        content_type="",
    )


def test_bruteforce_below_threshold_no_alert() -> None:
    events = [
        make_event(i, i, 401, "/rest/user/login")
        for i in range(4)  # only 4 failures
    ]
    assert detect_login_bruteforce(events, BRUTEFORCE_CFG) == []


def test_bruteforce_above_threshold_alerts() -> None:
    events = [
        make_event(i, i, 401, "/rest/user/login") for i in range(5)
    ]  # 5 within 60s
    alerts = detect_login_bruteforce(events, BRUTEFORCE_CFG)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "behavioral_login_bruteforce"
    assert alerts[0].evidence["failed_attempts"] == 5


def test_bruteforce_successful_login_not_counted() -> None:
    events = [
        make_event(i, i, 200, "/rest/user/login") for i in range(10)
    ]  # all succeed
    assert detect_login_bruteforce(events, BRUTEFORCE_CFG) == []


def test_dir_enum_below_threshold_no_alert() -> None:
    # 20 requests but only 3 distinct paths: fails the distinct-paths condition.
    events = [make_event(i, i, 404, f"/path{i % 3}") for i in range(20)]
    assert detect_dir_enumeration(events, DIR_ENUM_CFG) == []


def test_dir_enum_above_threshold_alerts() -> None:
    events = [
        make_event(i, i, 404, f"/path{i}") for i in range(20)
    ]  # 20 reqs, 20 distinct paths
    alerts = detect_dir_enumeration(events, DIR_ENUM_CFG)
    assert len(alerts) == 1
    assert alerts[0].evidence["distinct_paths"] == 20


def test_rate_anomaly_below_threshold_no_alert() -> None:
    events = [
        make_event(i, i * 0.5, 200, "/") for i in range(50)
    ]  # 50 reqs / 25s ~= 2/s
    assert detect_request_rate_anomaly(events, RATE_CFG) == []


def test_rate_anomaly_above_threshold_alerts() -> None:
    # 150 requests inside a 1-second span: far above 10 req/s within the 10s window.
    events = [make_event(i, i * 0.01, 200, "/") for i in range(150)]
    alerts = detect_request_rate_anomaly(events, RATE_CFG)
    assert len(alerts) >= 1
    assert alerts[0].rule_id == "behavioral_request_rate_anomaly"


def test_behavioral_detectors_scope_per_ip() -> None:
    # 401s split across two IPs, 4 each: neither alone crosses the threshold of 5.
    events = [
        make_event(i, i, 401, "/rest/user/login", ip="10.0.0.1") for i in range(4)
    ]
    events += [
        make_event(i + 10, i, 401, "/rest/user/login", ip="10.0.0.2") for i in range(4)
    ]
    assert detect_login_bruteforce(events, BRUTEFORCE_CFG) == []
