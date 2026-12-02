"""Heuristic success-indicator detection. This is a judgment call, not ground truth.

An alert is marked possible_success (overwriting its earlier stage, per spec:
stages.py never assigns possible_success itself) when any of:

1. Its request got a 2xx response AND body_bytes_sent is more than
   `success.body_bytes_multiplier` times the median body_bytes_sent for that
   exact uri across all benign-IP traffic. Skipped entirely if there's no
   benign baseline for that uri (we'd be guessing otherwise).
2. It's a behavioral_login_bruteforce alert whose incident has a LATER 2xx
   response to the login endpoint from the same source IP.
3. It's a path_traversal_* alert whose request got a 2xx response (a 2xx to a
   traversal payload is itself suspicious, regardless of response size).
"""

from __future__ import annotations

import statistics
from collections import defaultdict
from typing import Any

from sqlalchemy.orm import Session

from detector.db.models import Alert, Incident, RequestEvent


def _benign_median_body_bytes(
    session: Session, config: dict[str, Any]
) -> dict[str, float]:
    benign_ips = config["lab"]["benign_ips"]
    rows = (
        session.query(RequestEvent.uri, RequestEvent.body_bytes_sent)
        .filter(RequestEvent.source_ip.in_(benign_ips))
        .all()
    )
    by_uri: dict[str, list[int]] = defaultdict(list)
    for uri, body_bytes in rows:
        by_uri[uri].append(body_bytes)
    return {uri: statistics.median(sizes) for uri, sizes in by_uri.items()}


def _is_2xx(status: int) -> bool:
    return 200 <= status < 300


def _later_successful_login(
    session: Session, uri_prefix: str, source_ip: str, after_time
) -> bool:
    # >= not >: Nginx's $time_iso8601 has 1-second resolution, so the success
    # that follows a brute-force burst routinely logs at the identical second.
    # Safe here since the alert's own triggering event is always a failure
    # (never 2xx), so it can never match itself.
    return (
        session.query(RequestEvent)
        .filter(
            RequestEvent.source_ip == source_ip,
            RequestEvent.uri.startswith(uri_prefix),
            RequestEvent.status >= 200,
            RequestEvent.status < 300,
            RequestEvent.time >= after_time,
        )
        .first()
        is not None
    )


def detect_success(session: Session, config: dict[str, Any]) -> int:
    """Mark qualifying alerts possible_success. Returns the count newly marked."""
    medians = _benign_median_body_bytes(session, config)
    multiplier = config["success"]["body_bytes_multiplier"]
    login_prefix = config["behavioral"]["login_bruteforce"]["uri_prefix"]

    rows = (
        session.query(Alert, RequestEvent)
        .join(RequestEvent, Alert.request_event_id == RequestEvent.id)
        .filter(Alert.stage != "possible_success")
        .all()
    )

    marked = 0
    for alert, event in rows:
        is_success = False

        if _is_2xx(event.status):
            median = medians.get(event.uri)
            if median is not None and event.body_bytes_sent > multiplier * median:
                is_success = True
            if alert.rule_id.startswith("path_traversal_"):
                is_success = True

        if (
            not is_success
            and alert.rule_id == "behavioral_login_bruteforce"
            and _later_successful_login(
                session, login_prefix, event.source_ip, event.time
            )
        ):
            is_success = True

        if is_success:
            alert.stage = "possible_success"
            marked += 1
            if alert.incident_id is not None:
                incident = session.get(Incident, alert.incident_id)
                if "possible_success" not in incident.attack_stages:
                    incident.attack_stages = [
                        *incident.attack_stages,
                        "possible_success",
                    ]

    session.commit()
    return marked
