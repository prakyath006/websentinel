#!/usr/bin/env bash
# Shared helpers for the shell attack scripts. Source, don't execute.
set -euo pipefail

TARGET_URL="${TARGET_URL:-http://nginx}"

# Refuse to run against anything but the lab's nginx container.
check_target() {
    host="$(echo "$TARGET_URL" | sed -E 's#^[a-z]+://([^/:]+).*#\1#')"
    if [ "$host" != "nginx" ]; then
        echo "Refusing to run: TARGET_URL=$TARGET_URL is not the lab nginx host" >&2
        exit 1
    fi
}

check_target
OUT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/data/attack_output"
START_TIME="$(python3 -c 'from datetime import datetime,timezone; print(datetime.now(timezone.utc).isoformat())')"

log_ground_truth() {
    # args: attack_type tool notes
    python3 -c "
import sys
sys.path.insert(0, '$(dirname "${BASH_SOURCE[0]}")')
from groundtruth import log_attack
log_attack('$1', '$2', '$START_TIME', notes='$3')
"
}
