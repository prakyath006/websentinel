"""Tag each alert with an attack stage, from a config-driven rule_id -> stage mapping.

possible_success is never produced here: detector/correlation/success.py sets it.
"""

from __future__ import annotations

import fnmatch
from typing import Any

from sqlalchemy.orm import Session

from detector.db.models import Alert, Incident


def stage_for_rule(rule_id: str, config: dict[str, Any]) -> str | None:
    """Return the configured stage whose pattern list matches rule_id, or None."""
    for stage, patterns in config["stages"].items():
        if any(fnmatch.fnmatch(rule_id, pattern) for pattern in patterns):
            return stage
    return None


def apply_stage_tags(session: Session, config: dict[str, Any]) -> int:
    """Tag every untagged alert and record the stage on its incident. Returns count tagged."""
    alerts = session.query(Alert).filter(Alert.stage.is_(None)).all()
    tagged = 0
    for alert in alerts:
        stage = stage_for_rule(alert.rule_id, config)
        if stage is None:
            continue
        alert.stage = stage
        tagged += 1
        if alert.incident_id is not None:
            incident = session.get(Incident, alert.incident_id)
            if stage not in incident.attack_stages:
                incident.attack_stages = [*incident.attack_stages, stage]
    session.commit()
    return tagged
