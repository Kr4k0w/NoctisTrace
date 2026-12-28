# HexVigil 1.0.0 — Release validation

## Local test results

- All 63 regression tests passed across two local runs: 62 headless tests, including all three optional YARA tests with yara-python 4.5.4, and one separate Linux/X11 graphical smoke test.
- Coverage includes native and managed PE parsing, malformed input, table bounds, hashes, PE and CLR fingerprints, sections, entropy, static capabilities, IOC extraction, sample comparison, reports, and local YARA matching. The bundled triage rules were compiled and matched against synthetic bytes.
- The GUI smoke test covered all 34 navigation views, both palettes, loaded icon, import filtering, clipboard, comparison, and window sizing at 1440×900 and 1024×650. README screenshots are real application captures of synthetic PE fixtures.
- Fresh non-root installation, CLI analysis, HTML/JSON reports, optional YARA virtual-environment installation, local YARA scan, reinstall, and uninstall passed with spaces in HOME and XDG_DATA_HOME. Additional custom rules and unrelated application data were preserved; the installer rejected an unrelated existing data directory.
- The static analysis contents and fingerprints were compared with an authorized read-only CLR reference sample and remained unchanged, except for the public JSON schema identifier. The empirical PEStudio-style candidate was validated against one reference observation only. This is not proof of universal compatibility.
- Python compilation, shell syntax checks, YAML configuration parsing, and final archive integrity checks passed.

## Scope and limitations

- Testing used a Linux environment with Python 3.12 for core/YARA tests and system Python 3.13 with Tk 8.6 for GUI testing. No claim is made that every Linux distribution, desktop environment or Python version has been tested.
- The repository contains synthetic regression fixtures only. No live PE sample was executed or distributed.
- Static findings are evidence and investigative leads, not confirmed runtime behavior or a maliciousness verdict.
- The GitHub Actions workflow is included for future automated tests; it has not yet run on GitHub. Test the release on the target Fedora workstation before relying on it in production.
