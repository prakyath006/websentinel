"""Pydantic response/request models for the API."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    source_ip: str
    first_seen: datetime
    last_seen: datetime
    status: str
    severity: str
    severity_reason: str
    owasp_categories: list[str]
    mitre_techniques: list[str]
    attack_stages: list[str]
    alert_count: int


class RequestEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    time: datetime
    source_ip: str
    method: str
    uri: str
    status: int
    body_bytes_sent: int
    request_time: float
    user_agent: str
    referer: str
    request_body_redacted: Any
    content_type: str


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    rule_id: str
    rule_name: str
    owasp_category: str
    mitre_technique: str
    severity: str
    detector_type: str
    stage: str | None
    evidence: Any
    incident_id: int | None
    created_at: datetime
    request_event: RequestEventOut | None


class IncidentDetailOut(IncidentOut):
    notes: str | None
    created_at: datetime
    updated_at: datetime
    last_escalated_at: datetime | None
    alerts: list[AlertOut]


class IncidentPatchIn(BaseModel):
    status: str | None = None
    notes: str | None = None
    severity: str | None = None
    severity_reason: str | None = (
        None  # required justification when overriding severity
    )


class RuleOut(BaseModel):
    id: str
    name: str
    owasp_category: str
    mitre_technique: str
    severity: str


class TopIp(BaseModel):
    source_ip: str
    alert_count: int


class TimeBucket(BaseModel):
    bucket_start: datetime
    count: int


class StatsOut(BaseModel):
    by_severity: dict[str, int]
    by_owasp_category: dict[str, int]
    top_source_ips: list[TopIp]
    alerts_over_time: list[TimeBucket]


class IngestResultOut(BaseModel):
    events_added: int
    events_skipped: int
    alerts_created: int
    incidents_affected: int
