<p align="center">
  <img src="assets/noctistrace.png" alt="NoctisTrace icon — a tactical cybernetic owl" width="144">
</p>

<h1 align="center">NoctisTrace</h1>

<p align="center"><strong>Trace the evidence. Hunt the threat.</strong></p>

<p align="center">
  Linux-native malware triage and static PE analysis for threat hunters, SOC analysts and DFIR responders.
</p>

<p align="center">
  <img alt="Version 1.0.0" src="https://img.shields.io/badge/version-1.0.0-2563eb">
  <img alt="Platform Linux" src="https://img.shields.io/badge/platform-Linux-2c3e50">
  <img alt="Python 3.10 or newer" src="https://img.shields.io/badge/python-3.10%2B-3776ab">
  <img alt="Analysis Static" src="https://img.shields.io/badge/analysis-static-0d9488">
  <img alt="License MIT" src="https://img.shields.io/badge/license-MIT-blue">
</p>

## Overview

**NoctisTrace** is a Linux-native tool for inspecting Windows Portable Executable (PE) files without running them. It brings file fingerprints, PE/CLR metadata, import analysis, suspicious static references, useful indicators, and local YARA matching into one desktop application and command-line workflow.

It is designed for SOC analysts, malware analysts, threat hunters, incident responders, and cybersecurity students who prefer working on Linux. The core analysis runs locally, without a cloud service or an internet connection. NoctisTrace is an independent project. It is not an official port of or affiliated with PEStudio.

> **Analysis scope:** Findings are static observations and heuristics, not a verdict that a file is malicious. NoctisTrace does not execute, unpack, decrypt, or emulate samples.

## Desktop experience

<p align="center">
  <img src="assets/noctistrace-dashboard.png" alt="NoctisTrace dark-mode dashboard analyzing a synthetic three-section PE fixture" width="100%">
</p>

The interface features a tactical cyberpunk investigation workspace with graphite and midnight surfaces, cyan and cobalt accent cards, categorized navigation, a proportional file-offset entropy graph and section map, selectable and copyable fingerprints, severity-colored evidence tables, a count-based indicator severity distribution (not a risk score), and a color-coded hexadecimal viewer. The layout includes scrollable panels for smaller screens and an optional [light theme](assets/noctistrace-dashboard-light.png). See the [indicators view](assets/noctistrace-indicators.png) for the detailed triage table.

Screenshots are actual application captures using an automatically generated synthetic test fixture, not a live malware sample or a design mockup.

## Features

| Area | Capabilities |
| :--- | :--- |
| File identification | PE32/PE32+, architecture, file characteristics, entry point, MD5, SHA-1, SHA-256, entropy |
| Fingerprints | Native IMPHASH, EXPHASH, CLR P/Invoke fingerprint, explicitly labeled experimental PEStudio-style CLR candidate |
| Native imports | Standard and delay imports, DLL grouping, ordinals, name resolution where supported, hints and thunk RVAs |
| Managed PE (.NET) | CLR headers, metadata streams, assemblies, modules, types, methods, ImplMap P/Invoke declarations and decoded `#US` strings |
| Structure | Sections, raw and virtual addresses, R/W/X permissions, data directories, exports, TLS, debug information and certificates |
| Entropy and packing | Block entropy, section entropy, known packer-like names and markers, correlated packing indicators |
| Static capabilities | References associated with process injection, runtime API resolution, anti-analysis, credential stores, startup persistence, networking, file modification and cryptography |
| Resources and payload observations | Resource metadata, overlay, recognizable format headers, embedded PE locations, resource and section hashes |
| Indicators | Candidate URLs, IPs, domains, emails, paths and hash strings; offsets, context, occurrences and defanged representation |
| YARA | Optional scanning with trusted local source rules; match names, tags and offsets |
| Comparison | Compare two specimens using SHA-256, native IMPHASH, P/Invoke fingerprints and Jaccard similarity of static evidence |
| Reports | JSON, standalone HTML, text summary and filtered CSV export from the GUI |
| Validation | Independent pefile table-count checks, malformed-layout findings and bounded parsing |

### What NoctisTrace can help you investigate

NoctisTrace highlights combinations of static references that may warrant further analysis of loaders, infostealers, ransomware, remote-access tooling, and persistence. These are investigation leads, **not family signatures or evidence that an API was executed**. Legitimate software can exhibit the same characteristics.

## Installation

### Requirements

- Linux and Python **3.10+**
- Tkinter for the graphical interface (not required for CLI mode)
- Optional: `yara-python` for local YARA matching

`pefile` and `dnfile` are bundled with their original MIT license notices, so core analysis requires no pip installation.

### Fedora

```bash
sudo dnf install python3 python3-tkinter
```

### Debian / Ubuntu

```bash
sudo apt install python3 python3-tk
```

### Arch Linux / CachyOS

```bash
sudo pacman -S python tk
```

### Install from the source directory

Download the repository ZIP from GitHub or extract the supplied release archive. Open a terminal in the extracted directory containing `install.sh`.

```bash
chmod +x install.sh
./install.sh
```

Run the installer as your regular user, **without sudo**.

The launcher is installed in `~/.local/bin/noctistrace`, with an application-menu entry and icon. If `~/.local/bin` is not on your PATH, launch with its absolute path or add it to your shell's PATH.

```bash
noctistrace --version
noctistrace
```

To use the tool directly without installing it:

```bash
python3 noctistrace.py --cli sample.exe
```

NoctisTrace stores application files and optional local YARA dependencies in `$XDG_DATA_HOME/noctistrace` (or `~/.local/share/noctistrace` if XDG_DATA_HOME is unset). No system-wide Python packages are installed by the core installer. Keep custom rules in separately named files.

## Quick start

### Graphical interface

```bash
noctistrace sample.exe
```

1. Select **Analyze sample** to inspect an authorized sample.
2. Review **Overview**, **Indicators**, **Capabilities**, and **Packing** for initial triage.
3. Inspect **Imports**, **Libraries**, **.NET P/Invoke**, **Strings**, **IOCs**, and **Resources** for supporting evidence.
4. Use **Compare** to examine another file or **YARA** to select a trusted local rule file.
5. Select **Export** to save findings for a case report.

The interface includes dark and light themes, categorized expandable navigation, a scrollable dashboard, evidence filtering, sorting, pagination, and a color-coded scrollable hexadecimal preview.

### Command line

```bash
# Full static analysis summary
noctistrace --cli sample.exe

# Save machine-readable findings
noctistrace sample.exe --json analysis.json

# Save an offline HTML report
noctistrace sample.exe --report analysis.html

# Extract longer strings
noctistrace --cli sample.exe --strings-min 8

# JSON to standard output
noctistrace sample.exe --json - > analysis.json
```

### File fingerprints and IMPHASH

```bash
# Strict, conventional native IMPHASH
noctistrace sample.exe --native-imphash

# Native IMPHASH, or labeled experimental CLR compatibility candidate
noctistrace sample.exe --imphash

# Independent CLR P/Invoke fingerprint
noctistrace managed.exe --pinvoke-hash
```

The conventional native IMPHASH is calculated using `pefile` from normalized normal imports in table order. Delay imports are excluded. A managed .NET assembly may have no native import table; in that case a native IMPHASH is unavailable.

NoctisTrace distinguishes three values:

| Value | Definition |
| :--- | :--- |
| Native IMPHASH | Conventional hash of normal PE imports, via pefile |
| CLR P/Invoke fingerprint | MD5 of the normalized, ordered complete ImplMap declaration list; a project-specific fingerprint |
| Experimental PEStudio-style CLR candidate | When strict eligibility conditions are met, MD5 of the first normalized P/Invoke declaration. Confirmed against one reference sample only; not an official PEStudio algorithm. |

The candidate is offered only when native import, IAT and delay-import directories are absent and the complete P/Invoke list refers to one library. `--imphash` prefers the native value and emits a warning if it falls back to the experimental candidate. `--native-imphash` never performs that fallback. JSON and HTML reports retain distinct fields so these fingerprints are not confused. Do not treat the CLR candidate as a VirusTotal or Sysmon native IMPHASH.

### Compare two samples

```bash
noctistrace sample-a.exe --compare sample-b.dll \
  --json comparison.json --report comparison.html
```

Similarity is calculated using the Jaccard index (intersection divided by union) on extracted evidence sets such as imports, exports, resource hashes, strings, IOCs and capabilities. A value of 100% means the relevant extracted sets are identical, not that the two binaries share a malware family. Equal SHA-256 values are reported separately. Empty sets have no similarity score.

### Local YARA scanning (optional)

Install NoctisTrace first, then run from the source directory:

```bash
./enable-yara.sh
```

This installs `yara-python 4.5.4` in an application-specific virtual environment without modifying the system Python. That installation step may require internet access; analysis itself is local. On Debian/Ubuntu, install `python3-venv` if virtual environments are unavailable.

```bash
# Scan with the bundled generic triage rules
noctistrace --cli sample.exe --yara "${XDG_DATA_HOME:-$HOME/.local/share}/noctistrace/rules/triage.yar"

# Scan with a trusted custom source file
noctistrace --cli sample.exe --yara custom-rules.yar
```

The bundled rules detect generic static reference combinations, not known malware families. Source rules are limited to 1 MiB, includes are disabled, and matching has a ten-second timeout. A scan error is reported as unavailable, not as a clean result. No rule subscription or cloud upload is required.

## Suggested investigation workflow

| Stage | Analyst action |
| :--- | :--- |
| Identify | Record SHA-256, architecture, CLR status and file metadata. |
| Inspect | Review sections, entry point, entropy, imports and resources. |
| Correlate | Pivot on capabilities, suspicious API references, P/Invoke declarations and strings. |
| Validate | Examine each candidate IOC in context and run relevant local YARA rules. |
| Compare | Compare related samples or known-good files; interpret similarity alongside hashes. |
| Report | Export observations to JSON or HTML for a SOC/DFIR case. |

## Security and limitations

- Samples are read as bytes. No Windows binary is launched or loaded as an executable library.
- Static analysis cannot recover all dynamically resolved APIs, hidden configuration, packed code or runtime behavior. A lack of findings is not proof that a sample is benign.
- Heuristic labels and suggested MITRE ATT&CK techniques require analyst validation. They are not proof that a technique occurred.
- Packing markers and entropy are not proprietary packer signatures. Certificate presence is reported, but Authenticode trust is **not verified**.
- IOC observations are not reputation results; the tool does not automatically contact extracted domains. The optional VirusTotal button opens a hash lookup in your browser and may disclose that hash to the service.
- Inputs and extracted content are untrusted. Use a dedicated isolated analysis environment, current dependencies and authorized samples only. Review and trust YARA rules before loading them.
- Inputs are bounded to 256 MiB, with additional limits on metadata, strings, table traversal and entropy sampling. Windows PE32/PE32+ is the target format; ELF and other executable formats are outside the current scope.
- The native IMPHASH implementation is separate from the experimental single-library CLR candidate; compatibility with every PEStudio version or assembly is not claimed.

## Project structure

```text
NoctisTrace/
├── assets/                 # Application PNG icon and real GUI screenshots
├── noctistrace.py             # Desktop interface and command-line entry point
├── pe_engine.py            # PE parser, hashes and static analysis
├── dotnet_engine.py        # CLR metadata and P/Invoke analysis
├── triage_engine.py        # Static triage, YARA and sample comparison
├── rules/                  # Generic local YARA rules
├── tests/                  # Synthetic regression fixtures and tests
├── pefile.py               # Bundled pefile implementation
├── ordlookup/              # Bundled ordinal lookup tables
├── dnfile/                 # Bundled dnfile library
├── install.sh
├── enable-yara.sh
├── uninstall.sh
├── LICENSE                 # MIT license
├── CHANGELOG.md            # Release history
├── SECURITY.md             # Responsible reporting guidance
└── TEST_RESULTS.md         # Release validation and limitations
```

JSON exports use the schema identifiers `noctistrace.analysis.v1` and `noctistrace.compare.v1`. Bundled rule names use the `NoctisTrace_` prefix.

## Testing

Run tests from the repository root:

```bash
python3 -m unittest discover -s tests -v
```

The suite uses synthetic fixtures rather than distributing live malware. Tests requiring YARA are skipped if `yara-python` is unavailable.

The regression suite covers native and managed PE parsing, fingerprints, triage, reports and GUI interactions. Optional YARA tests skip if the dependency is unavailable; the GUI smoke test requires a working display. See [TEST_RESULTS.md](TEST_RESULTS.md) for the actual local validation scope and limitations. The GitHub Actions workflow provides headless Python testing and a separate X11 GUI smoke-test job.

## Roadmap

- [ ] Broaden automated tests across Linux distributions and Python versions.
- [ ] Add a public, documented cross-validation corpus of safe and authorized PE/CLR fixtures.
- [ ] Evaluate additional CLR fingerprint compatibility cases.
- [ ] Package RPM, DEB, and AppImage releases.
- [ ] Expand bulk triage.
- [ ] Expand local YARA rule management and reporting.

These items are planned improvements, not current features.

## Contributing

Feedback, reproducible bug reports, test cases, and improvements to documentation are welcome.

For parsing or fingerprint issues, provide the tool version, Linux distribution, relevant command, expected behavior and sanitized output. **Do not attach live malware or confidential samples to public GitHub issues.** Prefer a synthetic fixture or a minimal sanitized reproduction.

## Uninstall

Run from the extracted source directory:

```bash
./uninstall.sh
```

This removes NoctisTrace's installed user-level launcher, desktop entry, packaged application files, and its own optional YARA environment. Exported analysis reports and additional rule files are preserved.

## Licensing and acknowledgments

The project's own code and bundled original assets are distributed under the [MIT License](LICENSE). Bundled dependencies retain their existing license terms:

- [pefile](https://github.com/erocarrera/pefile) — Ero Carrera and contributors; MIT. See [PEFILE_LICENSE.txt](PEFILE_LICENSE.txt).
- [dnfile](https://github.com/malwarefrank/dnfile) — MalwareFrank and contributors; MIT. See [DNFILE_LICENSE.txt](DNFILE_LICENSE.txt).
- [yara-python](https://github.com/VirusTotal/yara-python) — optional, installed separately; not bundled with NoctisTrace.

NoctisTrace has its own independent identity. It does not distribute PEStudio binaries, assets, or proprietary signature data.

<p align="center"><strong>NoctisTrace — Trace the evidence. Hunt the threat.</strong></p>
