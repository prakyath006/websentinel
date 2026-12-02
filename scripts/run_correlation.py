"""Phase 4 end-to-end CLI: correlate, tag stages, detect success, score, escalate."""

from __future__ import annotations

import logging
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from detector.alerting.webhook import escalate
from detector.config import load_config
from detector.correlation.group import run_correlation
from detector.correlation.severity import apply_severity
from detector.correlation.stages import apply_stage_tags
from detector.correlation.success import detect_success
from detector.db.models import Incident
from detector.db.session import get_engine, get_session, init_db


def main() -> int:
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    config = load_config()

    engine = get_engine(config["paths"]["db_file"])
    init_db(engine)
    session = get_session(engine)

    assigned = run_correlation(session, config)
    tagged = apply_stage_tags(session, config)
    success_marked = detect_success(session, config)
    changed = apply_severity(session, config)

    escalated_ips = []
    for incident in (
        session.query(Incident).filter(Incident.severity == "critical").all()
    ):
        if escalate(incident, config, session):
            escalated_ips.append(incident.source_ip)

    incidents = session.query(Incident).all()
    print(f"Alerts newly assigned to incidents: {assigned}")
    print(f"Alerts newly stage-tagged:          {tagged}")
    print(f"Alerts newly marked possible_success:{success_marked}")
    print(f"Incidents whose severity changed:   {changed}")
    print(f"\nTotal incidents: {len(incidents)}")

    print("\nIncidents by severity:")
    for severity, count in Counter(i.severity for i in incidents).most_common():
        print(f"  {severity:<12}{count}")

    print("\nIncidents by stage composition:")
    for stages, count in Counter(
        tuple(sorted(i.attack_stages)) for i in incidents
    ).most_common():
        print(f"  {stages or '(none)'}: {count}")

    if escalated_ips:
        print(f"\nEscalated this run: {escalated_ips}")
    else:
        print("\nEscalated this run: none")

    session.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
