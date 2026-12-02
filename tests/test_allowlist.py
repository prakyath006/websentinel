"""An allowlisted IP or path produces no alert, even with an attack payload."""

from datetime import UTC, datetime

from detector.db.models import RequestEvent
from detector.engines.behavioral import run_behavioral_engine
from detector.engines.signature import run_signature_engine

RULES_DIR = "detector/rules"


def make_event(uri: str, ip: str, status: int = 401) -> RequestEvent:
    return RequestEvent(
        id=1,
        time=datetime.now(UTC),
        source_ip=ip,
        method="GET",
        uri=uri,
        raw_uri_query=uri.split("?", 1)[1] if "?" in uri else "",
        status=status,
        body_bytes_sent=0,
        request_time=0.0,
        user_agent="x",
        referer="",
        request_body_redacted=None,
        content_type="",
    )


def test_allowlisted_ip_produces_no_signature_alert() -> None:
    config = {"allowlist": {"ips": ["172.28.0.99"], "path_prefixes": []}}
    event = make_event(
        "/rest/products/search?q=<script>alert(1)</script>", "172.28.0.99", 200
    )
    alerts = run_signature_engine([event], RULES_DIR, allowlist_config=config)
    assert alerts == []


def test_non_allowlisted_ip_still_alerts() -> None:
    config = {"allowlist": {"ips": ["172.28.0.99"], "path_prefixes": []}}
    event = make_event(
        "/rest/products/search?q=<script>alert(1)</script>", "172.28.0.66", 200
    )
    alerts = run_signature_engine([event], RULES_DIR, allowlist_config=config)
    assert len(alerts) > 0


def test_allowlisted_path_prefix_produces_no_alert() -> None:
    config = {"allowlist": {"ips": [], "path_prefixes": ["/health"]}}
    event = make_event("/health?cmd=; whoami", "172.28.0.66", 200)
    alerts = run_signature_engine([event], RULES_DIR, allowlist_config=config)
    assert alerts == []


def test_allowlist_applies_to_behavioral_engine_too() -> None:
    config = {
        "allowlist": {"ips": ["172.28.0.66"], "path_prefixes": []},
        "behavioral": {
            "login_bruteforce": {
                "uri_prefix": "/rest/user/login",
                "failure_status": 401,
                "min_failures": 5,
                "window_seconds": 60,
                "owasp_category": "A07:2021 - Identification and Authentication Failures",
                "mitre_technique": "T1110.001",
                "severity": "high",
            },
            "dir_enumeration": {
                "require_404": False,
                "not_found_status": 404,
                "min_requests": 20,
                "min_distinct_paths": 15,
                "window_seconds": 60,
                "owasp_category": "A05:2021 - Security Misconfiguration",
                "mitre_technique": "T1595.003",
                "severity": "medium",
            },
            "request_rate_anomaly": {
                "window_seconds": 10,
                "max_requests_per_window": 100,
                "cooldown_seconds": 10,
                "owasp_category": "A05:2021 - Security Misconfiguration",
                "mitre_technique": "T1595",
                "severity": "medium",
            },
        },
    }
    events = [make_event("/rest/user/login", "172.28.0.66", 401) for _ in range(10)]
    alerts = run_behavioral_engine(events, config)
    assert alerts == []
