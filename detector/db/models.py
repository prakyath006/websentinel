"""SQLAlchemy models for ingested requests and the alerts they trigger."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.types import JSON


def utcnow() -> datetime:
    """Current UTC time for created_at defaults."""
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class RequestEvent(Base):
    """One parsed Nginx access-log line."""

    __tablename__ = "request_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    time: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    source_ip: Mapped[str] = mapped_column(String(64), index=True)
    method: Mapped[str] = mapped_column(String(16))
    uri: Mapped[str] = mapped_column(Text)
    raw_uri_query: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[int] = mapped_column(Integer, index=True)
    body_bytes_sent: Mapped[int] = mapped_column(Integer, default=0)
    request_time: Mapped[float] = mapped_column(Float, default=0.0)
    user_agent: Mapped[str] = mapped_column(Text, default="")
    referer: Mapped[str] = mapped_column(Text, default="")
    # Parsed body (dict/list/str) or None, with sensitive fields already masked.
    request_body_redacted: Mapped[object] = mapped_column(JSON, nullable=True)
    content_type: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )


class Incident(Base):
    """A correlated cluster of alerts from one source IP over a time window."""

    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_ip: Mapped[str] = mapped_column(String(64), index=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(16), default="open")
    # open | investigating | escalated | resolved | false_positive
    severity: Mapped[str] = mapped_column(String(16), default="low")
    severity_reason: Mapped[str] = mapped_column(Text, default="")
    owasp_categories: Mapped[list] = mapped_column(JSON, default=list)
    mitre_techniques: Mapped[list] = mapped_column(JSON, default=list)
    attack_stages: Mapped[list] = mapped_column(JSON, default=list)
    # recon | exploitation_attempt | possible_success
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_escalated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


class Alert(Base):
    """A detection hit, from either the signature or behavioral engine."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    request_event_id: Mapped[int | None] = mapped_column(
        ForeignKey("request_events.id"), nullable=True
    )
    rule_id: Mapped[str] = mapped_column(String(128), index=True)
    rule_name: Mapped[str] = mapped_column(String(256))
    owasp_category: Mapped[str] = mapped_column(String(128))
    mitre_technique: Mapped[str] = mapped_column(String(32))
    severity: Mapped[str] = mapped_column(String(16))
    detector_type: Mapped[str] = mapped_column(String(32))  # "signature" | "behavioral"
    evidence: Mapped[object] = mapped_column(JSON)
    stage: Mapped[str | None] = mapped_column(String(32), nullable=True)
    # recon | exploitation_attempt | possible_success, set by Phase 4 correlation
    incident_id: Mapped[int | None] = mapped_column(
        ForeignKey("incidents.id"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )

    request_event: Mapped[RequestEvent | None] = relationship()
