#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VENV="${XDG_DATA_HOME:-$HOME/.local/share}/noctistrace/yara-venv"
PYTHON=python3
if [ -f "$VENV/.noctistrace-ready" ] && [ -x "$VENV/bin/python" ]; then PYTHON="$VENV/bin/python"; fi
exec "$PYTHON" "$DIR/tests/validate_imphash_corpus.py" "$@"
