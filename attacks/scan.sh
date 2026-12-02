#!/usr/bin/env bash
# Nikto vulnerability/misconfiguration scan against the lab nginx host.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
source ./_lib.sh

OUT_DIR="$OUT_ROOT/scan"
mkdir -p "$OUT_DIR"

echo "[scan] running nikto against $TARGET_URL ..."
nikto -h "$TARGET_URL" -maxtime 120s -o "$OUT_DIR/nikto.txt" || true

log_ground_truth "scan" "nikto" "generic vulnerability scan of $TARGET_URL"
echo "[scan] done. Output: $OUT_DIR"
