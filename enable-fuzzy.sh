#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
mode=both
case "${1:-}" in tlsh|ssdeep|both) mode="$1"; shift;; esac
exec python3 "$DIR/optional_deps.py" "$mode" "$@"
