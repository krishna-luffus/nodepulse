#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DB_PATH="${NODEPULSE_DB:-$REPO_DIR/data/telemetry.db}"

PYTHONPATH="$REPO_DIR/src" python3 -m nodepulse.cli \
  --db "$DB_PATH" \
  check \
  "$@"
