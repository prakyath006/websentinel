"""Known-benign IPs/path prefixes that never generate alerts (Task 7, Phase 4)."""

from __future__ import annotations

from typing import Any

from detector.db.models import RequestEvent


def is_allowlisted(event: RequestEvent, config: dict[str, Any]) -> bool:
    """True if event matches an allowlisted IP or path prefix."""
    allow = config.get("allowlist", {})
    if event.source_ip in allow.get("ips", []):
        return True
    return any(event.uri.startswith(p) for p in allow.get("path_prefixes", []))


def filter_allowlisted(
    events: list[RequestEvent], config: dict[str, Any]
) -> list[RequestEvent]:
    """Drop events that match the allowlist, so engines never alert on them."""
    return [e for e in events if not is_allowlisted(e, config)]
