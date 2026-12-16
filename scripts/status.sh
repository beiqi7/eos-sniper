#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="${EOS_SNIPER_HOME:-$SCRIPT_DIR}"

exec python3 "$SCRIPT_DIR/sniper.py" --workdir "$WORKDIR" status "$@"
