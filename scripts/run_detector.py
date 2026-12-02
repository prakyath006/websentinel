"""Phase 3 end-to-end CLI: ingest a log file, run both engines, print a summary."""

from __future__ import annotations

import argparse
import logging
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from detector.config import load_config
from detector.db.models import RequestEvent
from detector.db.session import get_engine, get_session, init_db
from detector.engines.behavioral import run_behavioral_engine
from detector.engines.signature import run_signature_engine
from detector.ingest.batch import ingest_file


def main() -> int:
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    config = load_config()

    parser = argparse.ArgumentParser(
        description="Run the WebSentinel detector over a log file."
    )
    parser.add_argument("log_file", nargs="?", default=config["paths"]["log_file"])
    args = parser.parse_args()

    engine = get_engine(config["paths"]["db_file"])
    init_db(engine)
    session = get_session(engine)

    inserted, skipped = ingest_file(args.log_file, session)

    events = session.query(RequestEvent).order_by(RequestEvent.time).all()
    alerts = run_signature_engine(
        events,
        config["paths"]["rules_dir"],
        config["normalize"]["max_url_decode_passes"],
        allowlist_config=config,
    )
    alerts += run_behavioral_engine(events, config)
    session.add_all(alerts)
    session.commit()

    print(f"Log file:        {args.log_file}")
    print(f"Events inserted: {inserted} (skipped malformed: {skipped})")
    print(f"Total alerts:    {len(alerts)}")

    print("\nAlerts by rule:")
    for rule_id, count in Counter(a.rule_id for a in alerts).most_common():
        print(f"  {rule_id:<35}{count}")

    print("\nAlerts by detector type:")
    for detector_type, count in Counter(a.detector_type for a in alerts).most_common():
        print(f"  {detector_type:<35}{count}")

    print("\nAlerts by severity:")
    for severity, count in Counter(a.severity for a in alerts).most_common():
        print(f"  {severity:<35}{count}")

    session.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
