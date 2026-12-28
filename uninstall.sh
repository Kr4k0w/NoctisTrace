#!/usr/bin/env bash
set -euo pipefail
if [ "$EUID" -eq 0 ]; then echo 'Run without sudo.' >&2; exit 1; fi
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
APP="$DATA_HOME/hexvigil"
if [ -L "$APP" ] || [ ! -f "$APP/.hexvigil-owned" ]; then echo "No owned HexVigil installation found."; exit 0; fi
# Remove our launchers only, leaving unrelated commands intact.
for launcher in "$HOME/.local/bin/hexvigil"; do
  if [ -f "$launcher" ] && [ ! -L "$launcher" ] && grep -Fq '# HexVigil user launcher' "$launcher"; then
    rm -f -- "$launcher"
  fi
done
rm -f -- "$DATA_HOME/applications/hexvigil.desktop" "$DATA_HOME/icons/hicolor/512x512/apps/hexvigil.png"
rm -f -- "$DATA_HOME/hexvigil/assets/hexvigil.png" "$DATA_HOME/hexvigil/assets/hexvigil-56.png" "$DATA_HOME/hexvigil/assets/hexvigil-128.png"
rmdir -- "$DATA_HOME/hexvigil/assets" 2>/dev/null || true
rm -f -- "$DATA_HOME/hexvigil/triage_engine.py" "$DATA_HOME/hexvigil/enable-yara.sh" "$DATA_HOME/hexvigil/rules/triage.yar" "$DATA_HOME/hexvigil/__pycache__"/triage_engine.cpython-*.pyc
rmdir -- "$DATA_HOME/hexvigil/rules" 2>/dev/null || true
if [ -f "$DATA_HOME/hexvigil/yara-venv/.hexvigil-owned" ]; then rm -rf -- "$DATA_HOME/hexvigil/yara-venv"; fi
rm -f -- "$DATA_HOME/hexvigil/dotnet_engine.py" "$DATA_HOME/hexvigil/DNFILE_LICENSE.txt" "$DATA_HOME/hexvigil/__pycache__"/dotnet_engine.cpython-*.pyc
rm -f -- "$DATA_HOME/hexvigil/dnfile/"{__init__,base,codedindex,enums,errors,mdtable,resource,stream,utils}.py "$DATA_HOME/hexvigil/dnfile/__pycache__/"{__init__,base,codedindex,enums,errors,mdtable,resource,stream,utils}.cpython-*.pyc
rmdir -- "$DATA_HOME/hexvigil/dnfile/__pycache__" "$DATA_HOME/hexvigil/dnfile" 2>/dev/null || true
rm -f -- "$DATA_HOME/hexvigil/pefile.py" "$DATA_HOME/hexvigil/PEFILE_LICENSE.txt"
rm -f -- "$DATA_HOME/hexvigil/ordlookup/"{__init__,oleaut32,ws2_32,wsock32}.py "$DATA_HOME/hexvigil/ordlookup/__pycache__/"{__init__,oleaut32,ws2_32,wsock32}.cpython-*.pyc
rmdir -- "$DATA_HOME/hexvigil/ordlookup/__pycache__" "$DATA_HOME/hexvigil/ordlookup" 2>/dev/null || true
rm -f -- "$DATA_HOME/hexvigil/__pycache__"/pefile.cpython-*.pyc
rm -f -- "$DATA_HOME/hexvigil/hexvigil.py" "$DATA_HOME/hexvigil/pe_engine.py" "$DATA_HOME/hexvigil/README.md" "$DATA_HOME/hexvigil/LICENSE"
rm -f -- "$DATA_HOME/hexvigil/__pycache__"/pe_engine.cpython-*.pyc "$DATA_HOME/hexvigil/__pycache__"/hexvigil.cpython-*.pyc
rmdir -- "$APP/__pycache__" 2>/dev/null || true
if [ -z "$(find "$APP" -mindepth 1 -maxdepth 1 ! -name .hexvigil-owned -print -quit)" ]; then
  rm -f -- "$APP/.hexvigil-owned"; rmdir -- "$APP" 2>/dev/null || true
fi
echo 'HexVigil removed; exported analysis files were preserved.'
