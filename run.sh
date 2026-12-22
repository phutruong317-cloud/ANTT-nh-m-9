#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
PY=$(command -v python || command -v python3)
"$PY" src/main.py "$@"
