#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
command -v python3 >/dev/null || { echo 'Install Python 3.10 or later.' >&2; exit 1; }
python3 -c 'import sys; assert sys.version_info >= (3,10)' || { echo 'Python 3.10+ is required.' >&2; exit 1; }
if ! python3 -c 'import tkinter' 2>/dev/null; then
  echo 'Tkinter is not installed. For the graphical interface:'
  echo '  Fedora: sudo dnf install python3-tkinter'
  echo '  Debian/Ubuntu: sudo apt install python3-tk'
  echo 'CLI mode works without Tkinter.'
fi
if [ "$EUID" -eq 0 ]; then
  echo 'Run without sudo, as your regular user.' >&2
  exit 1
fi
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
APP="$DATA_HOME/hexvigil"
BIN="$HOME/.local/bin"
ICON_DIR="$DATA_HOME/icons/hicolor/512x512/apps"
# Do not write into an unrelated existing directory.
if [ -L "$APP" ] || { [ -e "$APP" ] && [ ! -d "$APP" ]; }; then
  echo "Unsafe or unrelated application path: $APP" >&2; exit 1
fi
if [ -d "$APP" ] && [ ! -f "$APP/.hexvigil-owned" ] && [ -n "$(find "$APP" -mindepth 1 -maxdepth 1 -print -quit)" ]; then
  echo "Existing application directory is not owned by HexVigil: $APP" >&2; exit 1
fi
mkdir -p "$APP" "$BIN" "$DATA_HOME/applications" "$ICON_DIR"
# Never replace an unrelated command with the new launcher.
if [ -e "$BIN/hexvigil" ] || [ -L "$BIN/hexvigil" ]; then
  if [ -L "$BIN/hexvigil" ] || ! grep -Fq '# HexVigil user launcher' "$BIN/hexvigil"; then
    echo "An unrelated hexvigil launcher exists. Remove or rename it before installation." >&2
    exit 1
  fi
fi
touch "$APP/.hexvigil-owned"
install -m 644 pe_engine.py hexvigil.py dotnet_engine.py triage_engine.py pefile.py PEFILE_LICENSE.txt DNFILE_LICENSE.txt README.md LICENSE "$APP/"
mkdir -p "$APP/ordlookup"
install -m 644 ordlookup/*.py "$APP/ordlookup/"
mkdir -p "$APP/dnfile"
install -m 644 dnfile/*.py "$APP/dnfile/"
mkdir -p "$APP/rules"
install -m 644 rules/triage.yar "$APP/rules/"
install -m 755 enable-yara.sh "$APP/enable-yara.sh"
mkdir -p "$APP/assets"
install -m 644 assets/hexvigil.png assets/hexvigil-56.png assets/hexvigil-128.png "$APP/assets/"
install -m 644 assets/hexvigil.png "$ICON_DIR/hexvigil.png"
# Wrapper resolves application location at runtime using the same XDG convention.
cat > "$BIN/hexvigil" <<'EOF'
#!/usr/bin/env bash
# HexVigil user launcher
APP="${XDG_DATA_HOME:-$HOME/.local/share}/hexvigil"
if [ -f "$APP/yara-venv/.hexvigil-ready" ] && [ -x "$APP/yara-venv/bin/python" ]; then
  exec "$APP/yara-venv/bin/python" "$APP/hexvigil.py" "$@"
fi
exec python3 "$APP/hexvigil.py" "$@"
EOF
chmod 755 "$BIN/hexvigil"
# Desktop Entry Exec field: quote and escape characters that have special meaning.
python3 - "$BIN/hexvigil" "$DATA_HOME/applications/hexvigil.desktop" <<'PY'
import sys, pathlib
exe=sys.argv[1]
# Exec field requires doubling backslashes and escaping \ $ ` " inside quotes.
quoted='"'+exe.replace('\\','\\\\\\\\').replace('"','\\\\"').replace('`','\\\\`').replace('$','\\\\$').replace('%','%%')+'"'
pathlib.Path(sys.argv[2]).write_text(f'''[Desktop Entry]
Type=Application
Name=HexVigil
GenericName=Threat Hunting and Malware Triage
Comment=Static executable analysis for threat hunting and malware triage
Exec={quoted} %f
Icon=hexvigil
Terminal=false
Categories=Development;Utility;
StartupNotify=true
''',encoding='utf-8')
PY
chmod 644 "$DATA_HOME/applications/hexvigil.desktop"
if command -v update-desktop-database >/dev/null; then update-desktop-database "$DATA_HOME/applications" || true; fi
echo "HexVigil has been installed in the application menu."
echo "Launch: $BIN/hexvigil"
echo "CLI: $BIN/hexvigil --cli sample.exe"
