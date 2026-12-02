#!/usr/bin/env bash
# SQL injection scan against the Juice Shop product search parameter.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
source ./_lib.sh

OUT_DIR="$OUT_ROOT/sqli"
mkdir -p "$OUT_DIR"

echo "[sqli] targeting $TARGET_URL/rest/products/search?q= ..."
# level=1/risk=1, skip time-based/stacked techniques: keeps this a quick scan, not hours.
sqlmap -u "$TARGET_URL/rest/products/search?q=test" \
    --batch --level=1 --risk=1 --technique=BEU --time-sec=1 \
    --output-dir="$OUT_DIR" \
    | tee "$OUT_DIR/sqlmap.log"

log_ground_truth "sqli" "sqlmap" "scanned /rest/products/search?q= param"
echo "[sqli] done. Output: $OUT_DIR"
