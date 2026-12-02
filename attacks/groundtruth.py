"""Shared ground-truth logger: one JSON line per attack run in data/ground_truth.jsonl."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

GT_PATH = Path(__file__).resolve().parent / "data" / "ground_truth.jsonl"


def now() -> str:
    """Current UTC time, ISO8601, matching the Nginx log format."""
    return datetime.now(UTC).isoformat()


def log_attack(
    attack_type: str,
    tool: str,
    start_time: str,
    source_ip: str = "172.28.0.66",
    notes: str = "",
) -> None:
    """Append one ground-truth record. Call once per script, after the run finishes."""
    record = {
        "attack_type": attack_type,
        "tool": tool,
        "source_ip": source_ip,
        "start_time": start_time,
        "end_time": now(),
        "notes": notes,
    }
    GT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with GT_PATH.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")
