"""Parse one raw JSON Nginx access-log line into a ParsedEvent, redacting as we go."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import parse_qs, urlparse

from detector.ingest.redact import redact

REQUIRED_FIELDS = (
    "time",
    "remote_addr",
    "method",
    "uri",
    "status",
    "body_bytes_sent",
    "request_time",
    "user_agent",
    "referer",
    "request_body",
    "content_type",
)


@dataclass
class ParsedEvent:
    """One request, ready to insert as a RequestEvent row."""

    time: datetime
    source_ip: str
    method: str
    uri: str
    raw_uri_query: str
    status: int
    body_bytes_sent: int
    request_time: float
    user_agent: str
    referer: str
    request_body_redacted: object
    content_type: str


def _parse_body(raw_body: str, content_type: str) -> object:
    """Parse request_body as JSON, form-encoded, or leave as raw text."""
    if not raw_body:
        return None
    content_type = content_type or ""
    if "application/json" in content_type:
        try:
            return json.loads(raw_body)
        except (json.JSONDecodeError, TypeError):
            return raw_body
    if "application/x-www-form-urlencoded" in content_type:
        parsed = parse_qs(raw_body, keep_blank_values=True)
        return {k: v[0] if len(v) == 1 else v for k, v in parsed.items()}
    return raw_body


def parse_line(raw_line: str) -> ParsedEvent:
    """Parse one log line. Raises ValueError on any malformed/incomplete line."""
    try:
        entry = json.loads(raw_line)
    except json.JSONDecodeError as exc:
        raise ValueError(f"not valid JSON: {exc}") from exc
    if not isinstance(entry, dict):
        raise ValueError("log line is not a JSON object")  # noqa: TRY004 - caller only catches ValueError
    missing = [f for f in REQUIRED_FIELDS if f not in entry]
    if missing:
        raise ValueError(f"missing fields: {missing}")

    try:
        time = datetime.fromisoformat(entry["time"])
    except (TypeError, ValueError) as exc:
        raise ValueError(f"bad time value: {entry.get('time')!r}") from exc

    query = urlparse(entry["uri"]).query
    body = redact(_parse_body(entry["request_body"], entry["content_type"]))

    try:
        return ParsedEvent(
            time=time,
            source_ip=str(entry["remote_addr"]),
            method=str(entry["method"]),
            uri=str(entry["uri"]),
            raw_uri_query=query,
            status=int(entry["status"]),
            body_bytes_sent=int(entry["body_bytes_sent"]),
            request_time=float(entry["request_time"]),
            user_agent=str(entry["user_agent"]),
            referer=str(entry["referer"]),
            request_body_redacted=body,
            content_type=str(entry["content_type"]),
        )
    except (TypeError, ValueError) as exc:
        raise ValueError(f"bad field type: {exc}") from exc
