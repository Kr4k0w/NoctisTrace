#!/usr/bin/env bash
# Optional dependency installation: requires internet access and authorization by running this script.
set -euo pipefail
if [ "$EUID" -eq 0 ]; then echo 'Run without sudo.' >&2; exit 1; fi
APP="${XDG_DATA_HOME:-$HOME/.local/share}/hexvigil"
VENV="$APP/yara-venv"
if [ ! -f "$APP/.hexvigil-owned" ] || [ ! -f "$APP/hexvigil.py" ]; then echo 'Run ./install.sh first.' >&2; exit 1; fi
if [ -L "$VENV" ] || { [ -e "$VENV" ] && [ ! -f "$VENV/.hexvigil-owned" ]; }; then echo 'yara-venv already exists and was not created by HexVigil. Stopping to preserve it.' >&2; exit 1; fi
mkdir -p "$VENV"
touch "$VENV/.hexvigil-owned"
rm -f -- "$VENV/.hexvigil-ready"
python3 -m venv "$VENV"
"$VENV/bin/python" -m pip install --disable-pip-version-check "yara-python==4.5.4"
"$VENV/bin/python" -c 'import yara; print("YARA",yara.__version__)'
touch "$VENV/.hexvigil-ready"
echo 'YARA enabled in HexVigil. No external rules were downloaded.'
