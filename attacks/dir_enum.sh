#!/usr/bin/env bash
# Directory/file brute-force against the lab nginx host using ffuf.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
source ./_lib.sh

OUT_DIR="$OUT_ROOT/dir_enum"
mkdir -p "$OUT_DIR"

echo "[dir_enum] fuzzing $TARGET_URL/FUZZ ..."
ffuf -u "$TARGET_URL/FUZZ" -w ./wordlists/common.txt \
    -o "$OUT_DIR/ffuf.json" -of json

log_ground_truth "dir_enum" "ffuf" "brute-forced paths from wordlists/common.txt"
echo "[dir_enum] done. Output: $OUT_DIR"
