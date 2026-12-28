#!/usr/bin/env bash
# Optional dependency installation: requires internet access and authorization by running this script.
set -euo pipefail
if [ "$EUID" -eq 0 ]; then echo 'Run without sudo.' >&2; exit 1; fi
APP="${XDG_DATA_HOME:-$HOME/.local/share}/noctistrace"
VENV="$APP/yara-venv"
if [ ! -f "$APP/.noctistrace-owned" ] || [ ! -f "$APP/noctistrace.py" ]; then echo 'Run ./install.sh first.' >&2; exit 1; fi
if [ -L "$VENV" ] || { [ -e "$VENV" ] && [ ! -f "$VENV/.noctistrace-owned" ]; }; then echo 'yara-venv already exists and was not created by NoctisTrace. Stopping to preserve it.' >&2; exit 1; fi
mkdir -p "$VENV"
touch "$VENV/.noctistrace-owned"
rm -f -- "$VENV/.noctistrace-ready"
python3 -m venv "$VENV"
"$VENV/bin/python" -m pip install --disable-pip-version-check "yara-python==4.5.4"
"$VENV/bin/python" -c 'import yara; print("YARA",yara.__version__)'
touch "$VENV/.noctistrace-ready"
echo 'YARA enabled in NoctisTrace. No external rules were downloaded.'
