"""Tests for malformed log line handling in detector.ingest.parser."""

import json
import tempfile
from pathlib import Path

import pytest

from detector.db.models import RequestEvent
from detector.db.session import get_engine, get_session, init_db
from detector.ingest.batch import ingest_file
from detector.ingest.parser import parse_line

VALID = json.dumps(
    {
        "time": "2026-12-02T12:17:35+00:00",
        "remote_addr": "172.28.0.66",
        "method": "GET",
        "uri": "/rest/products/search?q=test",
        "status": 200,
        "body_bytes_sent": 30,
        "request_time": 0.01,
        "user_agent": "python-requests/2.34.2",
        "referer": "",
        "request_body": "",
        "content_type": "",
    }
)


def test_parse_line_valid() -> None:
    event = parse_line(VALID)
    assert event.source_ip == "172.28.0.66"
    assert event.status == 200


def test_parse_line_truncated_json_raises() -> None:
    with pytest.raises(ValueError):
        parse_line('{"time": "2026-12-02T12:17:35+00:00", "remote_addr": "1.2.3.4"')


def test_parse_line_not_json_raises() -> None:
    with pytest.raises(ValueError):
        parse_line("this is not json at all")


def test_parse_line_missing_field_raises() -> None:
    with pytest.raises(ValueError):
        parse_line(json.dumps({"time": "2026-12-02T12:17:35+00:00"}))


def test_parse_line_bad_time_raises() -> None:
    bad = json.loads(VALID)
    bad["time"] = "not-a-timestamp"
    with pytest.raises(ValueError):
        parse_line(json.dumps(bad))


def test_ingest_file_skips_malformed_and_keeps_valid(tmp_path: Path) -> None:
    log_path = tmp_path / "access.log"
    log_path.write_text(VALID + "\nnot json\n" + VALID + "\n\n", encoding="utf-8")

    engine = get_engine(f"{tempfile.mkdtemp()}/test.db")
    init_db(engine)
    session = get_session(engine)

    inserted, skipped = ingest_file(log_path, session)

    assert inserted == 2
    assert skipped == 1
    assert session.query(RequestEvent).count() == 2
