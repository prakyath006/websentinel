"""API tests against the REAL existing data/websentinel.db (per project convention).

Assumes Phase 4's real pipeline has been run at least once, producing at least
one Critical incident (incident id 1 in this project's captured dataset).
"""

from __future__ import annotations

import io

from fastapi.testclient import TestClient

from detector.api.main import app

client = TestClient(app)


def test_health() -> None:
    assert client.get("/api/health").json() == {"status": "ok"}


def test_list_incidents_success() -> None:
    r = client.get("/api/incidents")
    assert r.status_code == 200
    incidents = r.json()
    assert len(incidents) >= 3
    assert any(i["severity"] == "critical" for i in incidents)


def test_list_incidents_filter_by_severity() -> None:
    r = client.get("/api/incidents", params={"severity": "critical"})
    assert r.status_code == 200
    incidents = r.json()
    assert len(incidents) >= 1
    assert all(i["severity"] == "critical" for i in incidents)


def test_get_incident_detail_success() -> None:
    r = client.get("/api/incidents/1")
    assert r.status_code == 200
    body = r.json()
    assert body["severity"] == "critical"
    assert len(body["alerts"]) > 0
    assert "evidence" in body["alerts"][0]


def test_get_incident_detail_not_found() -> None:
    r = client.get("/api/incidents/999999")
    assert r.status_code == 404


def test_patch_incident_persists() -> None:
    r = client.patch(
        "/api/incidents/2", json={"status": "investigating", "notes": "pytest check"}
    )
    assert r.status_code == 200
    assert r.json()["status"] == "investigating"

    # confirm via a fresh GET that it actually persisted in the DB
    r2 = client.get("/api/incidents/2")
    assert r2.json()["status"] == "investigating"
    assert "pytest check" in r2.json()["notes"]


def test_patch_incident_not_found() -> None:
    r = client.patch("/api/incidents/999999", json={"status": "resolved"})
    assert r.status_code == 404


def test_patch_incident_invalid_status() -> None:
    r = client.patch("/api/incidents/2", json={"status": "not_a_real_status"})
    assert r.status_code == 400


def test_list_alerts_success() -> None:
    r = client.get("/api/alerts")
    assert r.status_code == 200
    assert len(r.json()) > 0


def test_list_alerts_filter_by_rule_id() -> None:
    r = client.get("/api/alerts", params={"rule_id": "sqli_tautology"})
    assert r.status_code == 200
    alerts = r.json()
    assert len(alerts) > 0
    assert all(a["rule_id"] == "sqli_tautology" for a in alerts)


def test_list_alerts_invalid_time_range_is_422() -> None:
    r = client.get("/api/alerts", params={"since": "not-a-date"})
    assert r.status_code == 422


def test_stats_success() -> None:
    r = client.get("/api/stats")
    assert r.status_code == 200
    body = r.json()
    assert "critical" in body["by_severity"]
    assert len(body["alerts_over_time"]) > 0


def test_evaluation_success() -> None:
    r = client.get("/api/evaluation")
    assert r.status_code == 200
    body = r.json()
    assert body["overall"]["fp"] == 0
    assert len(body["per_rule"]) > 0
    assert len(body["incident_level"]) == 5


def test_list_rules_success() -> None:
    r = client.get("/api/rules")
    assert r.status_code == 200
    rules = r.json()
    assert len(rules) >= 15
    assert any(rule["id"] == "sqli_tautology" for rule in rules)


def test_report_md_success() -> None:
    r = client.get("/api/incidents/1/report", params={"format": "md"})
    assert r.status_code == 200
    assert "text/markdown" in r.headers["content-type"]
    assert "# Incident Report" in r.text
    assert "172.28.0.66" in r.text


def test_report_html_success() -> None:
    r = client.get("/api/incidents/1/report", params={"format": "html"})
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert "<html>" in r.text


def test_report_invalid_format() -> None:
    r = client.get("/api/incidents/1/report", params={"format": "pdf"})
    assert r.status_code == 400


def test_report_not_found() -> None:
    r = client.get("/api/incidents/999999/report")
    assert r.status_code == 404


def test_ingest_adds_real_events_without_duplicating_incident() -> None:
    before = {i["id"] for i in client.get("/api/incidents").json()}

    line = (
        '{"time": "2026-12-02T13:40:00+00:00", "remote_addr": "172.28.0.66", '
        '"method": "GET", "uri": "/rest/products/search?q=test", "status": 200, '
        '"body_bytes_sent": 30, "request_time": 0.01, "user_agent": "pytest-ingest", '
        '"referer": "", "request_body": "", "content_type": ""}\n'
    )
    files = {"file": ("snippet.log", io.BytesIO(line.encode()), "text/plain")}
    r = client.post("/api/ingest", files=files)
    assert r.status_code == 200
    body = r.json()
    assert body["events_added"] == 1
    assert body["events_skipped"] == 0

    after = {i["id"] for i in client.get("/api/incidents").json()}
    assert (
        before <= after
    )  # only ever adds incidents, never removes/duplicates existing ones


def test_ingest_skips_malformed_line_gracefully() -> None:
    files = {"file": ("bad.log", io.BytesIO(b"not valid json\n"), "text/plain")}
    r = client.post("/api/ingest", files=files)
    assert r.status_code == 200
    body = r.json()
    assert body["events_added"] == 0
    assert body["events_skipped"] == 1
