"""Create the WebSentinel SQLite tables (idempotent)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from detector.config import load_config
from detector.db.session import get_engine, init_db


def main() -> int:
    config = load_config()
    engine = get_engine(config["paths"]["db_file"])
    init_db(engine)
    print(f"Initialized database at {config['paths']['db_file']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
