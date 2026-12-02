"""Escalate Critical incidents to a Slack-compatible webhook, with cooldown dedupe."""

from __future__ import annotations

import logging
import os
from datetime import UTC, datetime, timedelta
from typing import Any

import requests
from dotenv import load_dotenv
from sqlalchemy.orm import Session

from detector.db.models import Incident

log = logging.getLogger(__name__)


def webhook_url(config: dict[str, Any]) -> str | None:
    """Read the webhook URL from .env (via the configured env var name), if set."""
    load_dotenv()
    return os.environ.get(config["escalation"]["webhook_env_var"]) or None


def build_payload(incident: Incident) -> dict[str, str]:
    """A Slack-compatible {"text": ...} payload summarizing the incident."""
    categories = ", ".join(incident.owasp_categories) or "none"
    text = (
        f"*WebSentinel Critical Incident* — source {incident.source_ip}\n"
        f"Severity reason: {incident.severity_reason}\n"
        f"OWASP categories: {categories}\n"
        f"Window: {incident.first_seen.isoformat()} .. {incident.last_seen.isoformat()}"
    )
    return {"text": text}


def escalate(incident: Incident, config: dict[str, Any], session: Session) -> bool:
    """Send (or log) one escalation for a Critical incident. Returns True if sent."""
    if incident.severity != "critical":
        return False
    cooldown = timedelta(minutes=config["escalation"]["cooldown_minutes"])
    now = datetime.now(UTC)
    last = incident.last_escalated_at
    if last is not None:
        # SQLite round-trips datetimes as naive even when stored as UTC-aware.
        if last.tzinfo is None:
            last = last.replace(tzinfo=UTC)
        if (now - last) < cooldown:
            return False

    payload = build_payload(incident)
    url = webhook_url(config)
    if url:
        try:
            requests.post(url, json=payload, timeout=10)
        except requests.RequestException as exc:
            log.warning("webhook POST to %s failed: %s", url, exc)
    else:
        log.info("ALERT_WEBHOOK_URL not set; escalation would be: %s", payload["text"])

    incident.last_escalated_at = now
    session.commit()
    return True
