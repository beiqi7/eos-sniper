#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ -n "${EOS_SNIPER_HOME:-}" ]]; then
  exec python3 "$SCRIPT_DIR/sniper.py" --workdir "$EOS_SNIPER_HOME" status "$@"
fi

exec python3 "$SCRIPT_DIR/sniper.py" status "$@"
