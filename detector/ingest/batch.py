"""Parse an entire log file into RequestEvent rows, skipping malformed lines."""

from __future__ import annotations

import logging
from pathlib import Path

from sqlalchemy.orm import Session

from detector.db.models import RequestEvent
from detector.ingest.parser import parse_line

log = logging.getLogger(__name__)


def ingest_file(path: str | Path, session: Session) -> tuple[int, int]:
    """Parse every line of path into the DB. Returns (inserted, skipped)."""
    inserted = skipped = 0
    with open(path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                event = parse_line(line)
            except ValueError as exc:
                skipped += 1
                log.warning("skipping malformed log line %d: %s", lineno, exc)
                continue
            session.add(
                RequestEvent(
                    time=event.time,
                    source_ip=event.source_ip,
                    method=event.method,
                    uri=event.uri,
                    raw_uri_query=event.raw_uri_query,
                    status=event.status,
                    body_bytes_sent=event.body_bytes_sent,
                    request_time=event.request_time,
                    user_agent=event.user_agent,
                    referer=event.referer,
                    request_body_redacted=event.request_body_redacted,
                    content_type=event.content_type,
                )
            )
            inserted += 1
    session.commit()
    return inserted, skipped
