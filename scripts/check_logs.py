"""Summarise data/logs/access.log (Phase 1 verification)."""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
LOG = DATA_DIR / "logs" / "access.log"
GROUND_TRUTH = DATA_DIR / "ground_truth.jsonl"
ATTACKER_IP = "172.28.0.66"


def main(path: Path = LOG, ground_truth: Path = GROUND_TRUTH) -> int:
    """Print request totals, per-IP and per-status counts, body count, and attack summary."""
    if not path.exists():
        print(f"No log file at {path}")
        return 1
    ips: Counter[str] = Counter()
    statuses: Counter[int] = Counter()
    attacker_statuses: Counter[int] = Counter()
    bodies = bad = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            bad += 1
            continue
        ips[e["remote_addr"]] += 1
        statuses[e["status"]] += 1
        bodies += bool(e.get("request_body"))
        if e["remote_addr"] == ATTACKER_IP:
            attacker_statuses[e["status"]] += 1
    print(f"Total requests: {sum(ips.values())} (invalid lines: {bad})")
    print("Requests per source IP:")
    for ip, n in sorted(ips.items()):
        print(f"  {ip:<16}{n}")
    print("Status codes:")
    for s, n in sorted(statuses.items()):
        print(f"  {s}  {n}")
    print(f"Entries with non-empty request_body: {bodies}")

    if ground_truth.exists():
        attack_types: Counter[str] = Counter()
        for line in ground_truth.read_text(encoding="utf-8").splitlines():
            if line.strip():
                attack_types[json.loads(line)["attack_type"]] += 1
        print(f"\nGround-truth attack runs: {sum(attack_types.values())}")
        for t, n in sorted(attack_types.items()):
            print(f"  {t:<20}{n}")
        print(
            f"Requests from attacker ({ATTACKER_IP}): {sum(attacker_statuses.values())}"
        )
        for s, n in sorted(attacker_statuses.items()):
            print(f"  {s}  {n}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
