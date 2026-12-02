"""Tests for redaction, using real login bodies captured in Phase 1/2."""

import json

from detector.ingest.parser import parse_line
from detector.ingest.redact import redact

# Real captured bodies from data/logs/access.log.
BFVICTIM_LOGIN_LINE = json.dumps(
    {
        "time": "2026-12-02T12:17:35+00:00",
        "remote_addr": "172.28.0.66",
        "method": "POST",
        "uri": "/rest/user/login",
        "status": 200,
        "body_bytes_sent": 810,
        "request_time": 0.010,
        "user_agent": "python-requests/2.34.2",
        "referer": "",
        "request_body": '{"email": "bfvictim-7bbfcb@lab.test", "password": "Summer2024!"}',
        "content_type": "application/json",
    }
)
ADMIN_LOGIN_LINE = json.dumps(
    {
        "time": "2026-12-02T12:17:14+00:00",
        "remote_addr": "172.28.0.66",
        "method": "POST",
        "uri": "/rest/user/login",
        "status": 401,
        "body_bytes_sent": 26,
        "request_time": 0.010,
        "user_agent": "python-requests/2.34.2",
        "referer": "",
        "request_body": '{"email": "admin@juice-sh.op", "password": "123456"}',
        "content_type": "application/json",
    }
)


def test_redact_masks_password_field() -> None:
    assert redact({"email": "a@b.com", "password": "secret123"}) == {
        "email": "a@b.com",
        "password": "***REDACTED***",
    }


def test_redact_is_case_insensitive_and_substring() -> None:
    body = {"Password": "x", "passwordRepeat": "x", "authToken": "x", "pwd": "x"}
    redacted = redact(body)
    assert all(v == "***REDACTED***" for v in redacted.values())


def test_redact_leaves_non_sensitive_fields() -> None:
    body = {"email": "a@b.com", "comment": "hello"}
    assert redact(body) == body


def test_parse_line_redacts_real_bfvictim_login_body() -> None:
    event = parse_line(BFVICTIM_LOGIN_LINE)
    assert event.request_body_redacted == {
        "email": "bfvictim-7bbfcb@lab.test",
        "password": "***REDACTED***",
    }


def test_parse_line_redacts_real_admin_login_body() -> None:
    event = parse_line(ADMIN_LOGIN_LINE)
    assert event.request_body_redacted["password"] == "***REDACTED***"
    assert event.request_body_redacted["email"] == "admin@juice-sh.op"
