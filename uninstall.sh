#!/usr/bin/env bash
set -euo pipefail
if [ "$EUID" -eq 0 ]; then echo 'Run without sudo.' >&2; exit 1; fi
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
APP="$DATA_HOME/noctistrace"
if [ -L "$APP" ] || [ ! -f "$APP/.noctistrace-owned" ]; then echo "No owned NoctisTrace installation found."; exit 0; fi
# Remove our launchers only, leaving unrelated commands intact.
for launcher in "$HOME/.local/bin/noctistrace"; do
  if [ -f "$launcher" ] && [ ! -L "$launcher" ] && grep -Fq '# NoctisTrace user launcher' "$launcher"; then
    rm -f -- "$launcher"
  fi
done
rm -f -- "$DATA_HOME/applications/noctistrace.desktop" "$DATA_HOME/icons/hicolor/512x512/apps/noctistrace.png"
rm -f -- "$DATA_HOME/noctistrace/assets/noctistrace.png" "$DATA_HOME/noctistrace/assets/noctistrace-56.png" "$DATA_HOME/noctistrace/assets/noctistrace-128.png"
rmdir -- "$DATA_HOME/noctistrace/assets" 2>/dev/null || true
rm -f -- "$APP/advanced_engine.py" "$APP/enable-disasm.sh" "$APP/__pycache__"/advanced_engine.cpython-*.pyc
rm -f -- "$DATA_HOME/noctistrace/triage_engine.py" "$DATA_HOME/noctistrace/enable-yara.sh" "$DATA_HOME/noctistrace/enable-fuzzy.sh" "$APP/enable-lief.sh" "$APP/lief_worker.py" "$APP/__pycache__"/lief_worker.cpython-*.pyc "$DATA_HOME/noctistrace/optional_deps.py" "$DATA_HOME/noctistrace/imphash_audit.py" "$DATA_HOME/noctistrace/__pycache__"/imphash_audit.cpython-*.pyc "$DATA_HOME/noctistrace/__pycache__"/optional_deps.cpython-*.pyc "$DATA_HOME/noctistrace/rules/triage.yar" "$DATA_HOME/noctistrace/__pycache__"/triage_engine.cpython-*.pyc
rmdir -- "$DATA_HOME/noctistrace/rules" 2>/dev/null || true
if [ -f "$DATA_HOME/noctistrace/yara-venv/.noctistrace-owned" ]; then rm -rf -- "$DATA_HOME/noctistrace/yara-venv"; fi
rm -f -- "$DATA_HOME/noctistrace/dotnet_engine.py" "$DATA_HOME/noctistrace/DNFILE_LICENSE.txt" "$DATA_HOME/noctistrace/__pycache__"/dotnet_engine.cpython-*.pyc
rm -f -- "$DATA_HOME/noctistrace/dnfile/"{__init__,base,codedindex,enums,errors,mdtable,resource,stream,utils}.py "$DATA_HOME/noctistrace/dnfile/__pycache__/"{__init__,base,codedindex,enums,errors,mdtable,resource,stream,utils}.cpython-*.pyc
rmdir -- "$DATA_HOME/noctistrace/dnfile/__pycache__" "$DATA_HOME/noctistrace/dnfile" 2>/dev/null || true
rm -f -- "$DATA_HOME/noctistrace/pefile.py" "$DATA_HOME/noctistrace/PEFILE_LICENSE.txt"
rm -f -- "$DATA_HOME/noctistrace/ordlookup/"{__init__,oleaut32,ws2_32,wsock32}.py "$DATA_HOME/noctistrace/ordlookup/__pycache__/"{__init__,oleaut32,ws2_32,wsock32}.cpython-*.pyc
rmdir -- "$DATA_HOME/noctistrace/ordlookup/__pycache__" "$DATA_HOME/noctistrace/ordlookup" 2>/dev/null || true
rm -f -- "$DATA_HOME/noctistrace/__pycache__"/pefile.cpython-*.pyc
rm -f -- "$DATA_HOME/noctistrace/noctistrace.py" "$DATA_HOME/noctistrace/pe_engine.py" "$DATA_HOME/noctistrace/README.md" "$DATA_HOME/noctistrace/LICENSE"
rm -f -- "$DATA_HOME/noctistrace/__pycache__"/pe_engine.cpython-*.pyc "$DATA_HOME/noctistrace/__pycache__"/noctistrace.cpython-*.pyc
rmdir -- "$APP/__pycache__" 2>/dev/null || true
if [ -z "$(find "$APP" -mindepth 1 -maxdepth 1 ! -name .noctistrace-owned -print -quit)" ]; then
  rm -f -- "$APP/.noctistrace-owned"; rmdir -- "$APP" 2>/dev/null || true
fi
echo 'NoctisTrace removed; exported analysis files were preserved.'
