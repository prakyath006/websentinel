#!/usr/bin/env bash
# Runs every attack in order, spaced out so they're distinguishable by time in the logs.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
source ./_lib.sh
set -e

SLEEP=20

echo "=== WebSentinel attack run: $(date -u +%FT%TZ) ==="

echo "--- scan ---"; ./scan.sh; sleep "$SLEEP"
echo "--- dir_enum ---"; ./dir_enum.sh; sleep "$SLEEP"
echo "--- sqli ---"; ./sqli.sh; sleep "$SLEEP"
echo "--- bruteforce_login ---"; python3 bruteforce_login.py; sleep "$SLEEP"
echo "--- manual_payloads ---"; python3 manual_payloads.py

echo "=== summary ==="
echo "Ground truth entries:"
tail -n 5 "$(dirname "$0")/data/ground_truth.jsonl" 2>/dev/null || echo "  (none written)"
echo "=== done: $(date -u +%FT%TZ) ==="
