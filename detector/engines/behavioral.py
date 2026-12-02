"""Stateful, per-source-IP behavioral detectors over a time-ordered event stream."""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime
from typing import Any

from detector.db.models import Alert, RequestEvent


def _sliding_window_alerts(
    events: list[RequestEvent],
    *,
    keep: callable,
    window_seconds: float,
    threshold_met: callable,
    rearm_seconds: float,
    make_evidence: callable,
    rule_id: str,
    rule_name: str,
    cfg: dict[str, Any],
) -> list[Alert]:
    """Shared sliding-window-per-IP logic: fire once per qualifying burst, then
    stay quiet for rearm_seconds before firing again for the same IP."""
    windows: dict[str, deque[RequestEvent]] = defaultdict(deque)
    last_alert: dict[str, datetime] = {}
    alerts: list[Alert] = []

    for event in events:
        if not keep(event):
            continue
        ip = event.source_ip
        window = windows[ip]
        window.append(event)
        cutoff = event.time.timestamp() - window_seconds
        while window and window[0].time.timestamp() < cutoff:
            window.popleft()

        if not threshold_met(window):
            continue
        prev = last_alert.get(ip)
        if prev is not None and (event.time - prev).total_seconds() < rearm_seconds:
            continue
        last_alert[ip] = event.time
        alerts.append(
            Alert(
                request_event_id=event.id,
                rule_id=rule_id,
                rule_name=rule_name,
                owasp_category=cfg["owasp_category"],
                mitre_technique=cfg["mitre_technique"],
                severity=cfg["severity"],
                detector_type="behavioral",
                evidence=make_evidence(ip, window, event),
            )
        )
    return alerts


def detect_login_bruteforce(
    events: list[RequestEvent], cfg: dict[str, Any]
) -> list[Alert]:
    """>= min_failures failed logins within window_seconds from one source IP."""
    prefix = cfg["uri_prefix"]
    failure_status = cfg["failure_status"]
    min_failures = cfg["min_failures"]

    def keep(e: RequestEvent) -> bool:
        return e.uri.startswith(prefix) and e.status == failure_status

    def make_evidence(
        ip: str, window: deque[RequestEvent], event: RequestEvent
    ) -> dict:
        return {
            "source_ip": ip,
            "failed_attempts": len(window),
            "window_seconds": cfg["window_seconds"],
            "uri": event.uri,
        }

    return _sliding_window_alerts(
        events,
        keep=keep,
        window_seconds=cfg["window_seconds"],
        threshold_met=lambda w: len(w) >= min_failures,
        rearm_seconds=cfg["window_seconds"],
        make_evidence=make_evidence,
        rule_id="behavioral_login_bruteforce",
        rule_name="Login brute force",
        cfg=cfg,
    )


def detect_dir_enumeration(
    events: list[RequestEvent], cfg: dict[str, Any]
) -> list[Alert]:
    """>= min_distinct_paths distinct paths within window_seconds from one IP.

    Default signal (require_404: false) looks at distinct paths regardless of
    status code: apps like Juice Shop return 200 (SPA fallback) or 502 (under
    load) for missing paths, never 404, so a 404-only signal never fires.
    Set require_404: true for apps that do return proper 404s; that mode also
    enforces the min_requests floor, matching the original Phase 3 behavior.
    """
    require_404 = cfg.get("require_404", False)
    not_found = cfg["not_found_status"]
    min_requests = cfg["min_requests"]
    min_distinct_paths = cfg["min_distinct_paths"]

    def keep(e: RequestEvent) -> bool:
        return (e.status == not_found) if require_404 else True

    def threshold_met(window: deque[RequestEvent]) -> bool:
        if require_404 and len(window) < min_requests:
            return False
        return len({e.uri for e in window}) >= min_distinct_paths

    def make_evidence(
        ip: str, window: deque[RequestEvent], event: RequestEvent
    ) -> dict:
        return {
            "source_ip": ip,
            "requests_in_window": len(window),
            "distinct_paths": len({e.uri for e in window}),
            "window_seconds": cfg["window_seconds"],
            "require_404": require_404,
        }

    return _sliding_window_alerts(
        events,
        keep=keep,
        window_seconds=cfg["window_seconds"],
        threshold_met=threshold_met,
        rearm_seconds=cfg["window_seconds"],
        make_evidence=make_evidence,
        rule_id="behavioral_dir_enumeration",
        rule_name="Directory enumeration",
        cfg=cfg,
    )


def detect_request_rate_anomaly(
    events: list[RequestEvent], cfg: dict[str, Any]
) -> list[Alert]:
    """Sustained > max_requests_per_window requests within window_seconds from one IP."""
    max_requests = cfg["max_requests_per_window"]

    def make_evidence(
        ip: str, window: deque[RequestEvent], event: RequestEvent
    ) -> dict:
        return {
            "source_ip": ip,
            "requests_in_window": len(window),
            "window_seconds": cfg["window_seconds"],
        }

    return _sliding_window_alerts(
        events,
        keep=lambda e: True,
        window_seconds=cfg["window_seconds"],
        threshold_met=lambda w: len(w) > max_requests,
        rearm_seconds=cfg["cooldown_seconds"],
        make_evidence=make_evidence,
        rule_id="behavioral_request_rate_anomaly",
        rule_name="Request rate anomaly",
        cfg=cfg,
    )


def run_behavioral_engine(
    events: list[RequestEvent], config: dict[str, Any]
) -> list[Alert]:
    """Run all three behavioral detectors over the time-ordered events list.

    Events matching config's allowlist (Task 7) are dropped first.
    """
    from detector.allowlist import filter_allowlisted

    ordered = sorted(filter_allowlisted(events, config), key=lambda e: e.time)
    cfg = config["behavioral"]
    alerts: list[Alert] = []
    alerts += detect_login_bruteforce(ordered, cfg["login_bruteforce"])
    alerts += detect_dir_enumeration(ordered, cfg["dir_enumeration"])
    alerts += detect_request_rate_anomaly(ordered, cfg["request_rate_anomaly"])
    return alerts
