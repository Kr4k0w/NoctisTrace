<p align="center">
  <img src="assets/noctistrace.png" alt="NoctisTrace icon — a tactical cybernetic owl" width="144">
</p>

<h1 align="center">NoctisTrace</h1>

<p align="center"><strong>Trace the evidence. Hunt the threat.</strong></p>

<p align="center">
  Linux-native malware triage and static PE analysis for threat hunters, SOC analysts and DFIR responders.
</p>

<p align="center">
  <img alt="Version 1.2.0" src="https://img.shields.io/badge/version-1.2.0-2563eb">
  <img alt="Platform Linux" src="https://img.shields.io/badge/platform-Linux-2c3e50">
  <img alt="Python 3.10 or newer" src="https://img.shields.io/badge/python-3.10%2B-3776ab">
  <img alt="Analysis Static" src="https://img.shields.io/badge/analysis-static-0d9488">
  <img alt="License MIT" src="https://img.shields.io/badge/license-MIT-blue">
</p>

## Overview

**NoctisTrace** is a Linux-native tool for inspecting Windows Portable Executable (PE) files without running them. It brings file fingerprints, PE/CLR metadata, import analysis, suspicious static references, useful indicators, and local YARA matching into one desktop application and command-line workflow.

It is designed for SOC analysts, malware analysts, threat hunters, incident responders, and cybersecurity students who prefer working on Linux. The core analysis runs locally, without a cloud service or an internet connection. NoctisTrace is an independent project. It is not an official port of or affiliated with PEStudio.

> **Analysis scope:** Findings are static observations and heuristics, not a verdict that a file is malicious. NoctisTrace does not execute, unpack, decrypt, or emulate samples.

## New in v1.2.0 — Advanced PE Analysis

- **Integrity:** SHA-256 Authentihash for supported conventional PE layouts, declared/computed PE checksum and explicit status. No signature trust claim.
- **Rich Header:** bounded DanS/Rich decoding, raw toolchain records and separately labeled decoded-profile MD5. No claim of universal PE-bear hash compatibility.
- **Advanced PE structure:** selected Load Configuration fields, mitigation declarations and base relocation records with malformed/truncated structure diagnostics.
- **Read-only decoding and navigation:** x86/x64 entry-point or user-selected linear disassembly via optional Capstone or GNU objdump, RVA/VA/file-offset converter, raw hex/ASCII search, evidence-to-offset navigation.
- **Binary comparison:** header differences, section name/occurrence pairing and additional hashes, bounded absolute-offset byte differences.
- **Threat hunting:** static ATT&CK candidate mapping from existing correlated evidence, compiler/linker metadata, JSON IOC export, bounded batch directory analysis with cancelable GUI.
- **Reliability preserved:** the native IMPHASH algorithm, primary pefile profile, optional YARA/LIEF cross-validation and CLR fingerprint distinction are unchanged.

See [Advanced PE analysis](docs/advanced-analysis.md) for exact hash profiles, limits, commands and interpretation.

## v1.1.0 — Analysis Reliability Update

- **IMPHASH context:** explain when sparse normal imports, potential packing or incomplete parsing reduce the fingerprint's discriminatory value. The primary fingerprint algorithms remain unchanged.
- **Native IMPHASH cross-validation:** independently compute YARA PE-module and LIEF PEFILE-mode digests when installed, record the exact pinned pefile normalization, compare ordered input against the internal parser, and expose disagreement or unavailability. No CLR fallback in native hash-only CLI modes.
- **Packing evidence:** distinguish executable entropy from ordinary high-entropy data; correlate independent evidence groups instead of counting repeated observations as independent proof.
- **Sample comparison:** inspect hashes, packing context and shared/unique evidence side by side. An explicit warning appears when different files share a native IMPHASH.
- **Optional fuzzy hashing:** TLSH and ssdeep provide independent, whole-file comparison signals when their Python bindings are installed.
- **Reference validation:** compare a fingerprint with a known reference, explicitly choosing the native or CLR hash type.
- **YARA comparison:** compare successful matches only when both scans used identical verified rule-source bytes.
- **Optional dependency setup:** distro-aware native-first installation, isolated source-build fallback and functional self-tests; Fedora/Python 3.15 installation feedback incorporated.

<p align="center">
  <img src="assets/noctistrace-comparison-v1.1.png" alt="Two synthetic PE files with different SHA-256 and matching native IMPHASH; the comparison highlights reduced discriminatory value" width="100%">
</p>

## Desktop experience

<p align="center">
  <img src="assets/noctistrace-dashboard-v1.1.png" alt="NoctisTrace dark-mode dashboard analyzing a synthetic three-section PE fixture" width="100%">
</p>

The interface features a tactical cyberpunk investigation workspace with graphite and midnight surfaces, cyan and cobalt accent cards, categorized navigation, a proportional file-offset entropy graph and section map, selectable and copyable fingerprints, severity-colored evidence tables, a count-based indicator severity distribution (not a risk score), and a color-coded hexadecimal viewer. The layout includes scrollable panels for smaller screens and an optional [light theme](assets/noctistrace-dashboard-light-v1.1.png). See the [indicators view](assets/noctistrace-indicators-v1.1.png) for the detailed triage table.

Screenshots are actual **v1.1.0** application captures using an automatically generated synthetic test fixture, not a live malware sample or a design mockup. The v1.2.0 interface adds the Advanced PE navigation group, address conversion, disassembly, batch triage and binary differences. Updated captures are pending a desktop run.

## Features

| Area | Capabilities |
| :--- | :--- |
| File identification | PE32/PE32+, architecture, file characteristics, entry point, MD5, SHA-1, SHA-256, entropy |
| Fingerprints | Native IMPHASH with cross-engine validation, ordered normalized input and interpretation context, EXPHASH, CLR P/Invoke fingerprint, PEStudio-compatible CLR Hash (validated scope), optional TLSH and ssdeep |
| Native imports | Standard and delay imports, DLL grouping, ordinals, name resolution where supported, hints and thunk RVAs |
| Managed PE (.NET) | CLR headers, metadata streams, assemblies, modules, types, methods, ImplMap P/Invoke declarations and decoded `#US` strings |
| Structure | Sections, raw and virtual addresses, R/W/X permissions, data directories, exports, TLS, debug information and certificates |
| Entropy and packing | Block entropy, section entropy, known packer-like names and markers, correlated packing indicators |
| Static capabilities | References associated with process injection, runtime API resolution, anti-analysis, credential stores, startup persistence, networking, file modification and cryptography |
| Resources and payload observations | Resource metadata, overlay, recognizable format headers, embedded PE locations, resource and section hashes |
| Indicators | Candidate URLs, IPs, domains, emails, paths and hash strings; offsets, context, occurrences and defanged representation |
| YARA | Optional scanning with trusted local source rules; match names, tags and offsets |
| Comparison | Side-by-side comparison, shared IMPHASH warnings, SHA-256, native IMPHASH, P/Invoke fingerprints, Jaccard evidence similarity and optional fuzzy metrics |
| Reports | JSON, standalone HTML, text summary and filtered CSV export from the GUI |
| Advanced PE | Rich records, PE checksum, SHA-256 Authentihash (supported layouts), Load Config, mitigation declarations, base relocation entries, compiler hints |
| Binary inspection | Read-only x86/x64 disassembly, address conversion, byte search, offset navigation and bounded byte differences |
| Hunting workflow | Evidence-based ATT&CK candidates, JSON IOC export and bounded batch directory triage |
| Validation | Independent pefile table-count checks, malformed-layout findings and bounded parsing |

### What NoctisTrace can help you investigate

NoctisTrace highlights combinations of static references that may warrant further analysis of loaders, infostealers, ransomware, remote-access tooling, and persistence. These are investigation leads, **not family signatures or evidence that an API was executed**. Legitimate software can exhibit the same characteristics.

## Installation

### Requirements

- Linux and Python **3.10+**
- Tkinter for the graphical interface (not required for CLI mode)
- Optional: `yara-python` for local YARA matching and IMPHASH verification; `lief` for additional IMPHASH verification; `py-tlsh` and `ssdeep` for fuzzy fingerprints; `capstone` or GNU binutils for x86/x64 static disassembly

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

NoctisTrace stores application files and optional analysis dependencies in `$XDG_DATA_HOME/noctistrace` (or `~/.local/share/noctistrace` if XDG_DATA_HOME is unset). No system-wide Python packages are installed by the core installer. Keep custom rules in separately named files. Optional installers can install distribution-managed packages only with your confirmation or the explicit `--yes` flag, and may enable system-site-packages in the owned environment after a successful native binding check. Existing working optional packages are reused, not reinstalled.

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

### Advanced analysis and batch triage

```bash
# Existing local dependencies are preserved on upgrade.
./install.sh

# Optional Capstone (GNU objdump also works for x86/x64).
./enable-disasm.sh
./enable-disasm.sh --check

# Convert an RVA to its preferred VA and raw file offset.
noctistrace sample.exe --address RVA:0x1000

# Decode bounded bytes, without executing them.
noctistrace sample.exe --disasm entry --disasm-bytes 256
noctistrace sample.exe --disasm RVA:0x1000 --disasm-bytes 512

# Save candidate IOC observations (not confirmed threat indicators).
noctistrace --cli sample.exe --ioc-export iocs.json

# Analyze PE candidates, including extensionless files, with a new output file.
noctistrace --batch ~/lab/samples --recursive --json batch.json
```

For Fedora, GNU objdump is provided by binutils. Capstone is optional and follows the same native-first setup and shared virtual environment as the existing dependencies. All analysis remains offline after installation.

### File fingerprints and IMPHASH

```bash
# Strict, conventional native IMPHASH
noctistrace sample.exe --native-imphash

# Same strict native fingerprint (no CLR fallback)
noctistrace sample.exe --imphash

# PEStudio-compatible CLR Hash (validated scope; not native IMPHASH)
noctistrace managed.exe --clr-candidate

# Independent CLR P/Invoke fingerprint
noctistrace managed.exe --pinvoke-hash
```

The conventional native IMPHASH is calculated using `pefile` from normalized normal imports in table order. Delay imports are excluded. A managed .NET assembly may have no native import table; in that case a native IMPHASH is unavailable.

NoctisTrace distinguishes three values:

| Value | Definition |
| :--- | :--- |
| Native IMPHASH | Conventional hash of normal PE imports, via pefile |
| CLR P/Invoke fingerprint | MD5 of the normalized, ordered complete ImplMap declaration list; a project-specific fingerprint |
| PEStudio-compatible CLR Hash (validated scope) | When strict eligibility conditions are met, MD5 of the first normalized P/Invoke declaration. Matches PEStudio 9.61 on four synthetic reference cases and one real-world sample; not an official PEStudio algorithm. |

The CLR compatibility hash is offered only when native import, IAT and delay-import directories are absent and the complete P/Invoke list refers to one library. **CLI change:** both `--imphash` and `--native-imphash` are now strict native-only modes; use `--clr-candidate` (or `--pestudio-imphash`) for the scoped CLR compatibility hash. An unavailable native hash returns a nonzero exit code with no hash on stdout. The raw primary digest, when available, is printed with a stderr warning if cross-validation is unavailable, disagrees or has uncertain coverage. The legacy JSON `imphash_display` and `imphash_display_kind` remain for existing consumers; use `file.imphash` for native-only correlation. JSON, CLI, GUI and HTML identify native, scoped CLR compatibility and complete P/Invoke fingerprints separately. Do not treat the CLR compatibility hash as a VirusTotal or Sysmon native IMPHASH. Historical CLI aliases, JSON keys and warning codes containing “candidate” or “experimental_clr” are retained for compatibility.

See [CLR reference validation](docs/clr-validation.md) for the exact tested scope, observed digests and reproducible regression commands.

### Native IMPHASH cross-validation

The primary profile is deliberately pinned to **pefile 2024.8.26**, the latest tagged release checked during this pre-release review. The newer upstream development branch documents a distinct frozen ordinal normalization profile; it is not silently substituted into the bundled release. See [pefile releases](https://github.com/erocarrera/pefile/releases), [upstream ordinal compatibility discussion](https://github.com/erocarrera/pefile/issues/141), [Mandiant's import hashing methodology](https://cloud.google.com/blog/topics/threat-intelligence/tracking-malware-import-hashing/) and [YARA's PE module](https://yara.readthedocs.io/en/latest/modules/pe.html).

NoctisTrace independently obtains `pe.imphash()` and the number of normal imported functions from local YARA (4.2+ console interface required). It captures the engine's actual output via a fixed internal rule and console callback with a ten-second timeout. LIEF is an additional optional independent engine, using `lief.PE.IMPHASH_MODE.PEFILE` and its own normal-import count. Both optional engines are used automatically when installed, even without a user-selected rule. LIEF runs in a separate Python process with a 20-second timeout and receives the same sample bytes; failures are reported as unavailable. The internal NoctisTrace parser separately reconstructs ordered normalized imports, checks that the displayed pefile input actually reproduces the primary digest, and records parser warnings. User-selected YARA rules are not needed for this check; their match counts stay independent.

| Status | Interpretation |
| --- | --- |
| MATCH | The primary and at least one optional engine agree on nonempty digest and normal-import count, without any observed disagreement. Check `matching_engines` and coverage to distinguish two-engine and three-engine agreement. |
| MISMATCH | The engines disagree on native digest/count or one reports imports while the other does not. Each observation and version remains separate; the primary is preserved. |
| UNAVAILABLE | Independent validation or a usable primary digest could not be obtained. A primary digest may still be reported. |
| NOT_APPLICABLE | No normal import directory/evidence was observed; no fake empty MD5 or CLR substitute is produced. |

Coverage is explicitly separate from digest equality: an ordered sequence agreement is not proof that all possible imports were recovered. Unterminated descriptors/thunks, inconsistent directory bounds, parsing limits and uncertain names are recorded. Ordinal-based imports retain their ordinal, the actual normalized name or fallback, and resolution method. A WSOCK32 case may include an alternate using the bundled WS2_32 ordinal table; it is a diagnostic candidate, **not** a verified complete historical profile or replacement primary hash.

```bash
# Complete audit JSON, including the original normalization input and separate engines
noctistrace sample.exe --imphash-details
# Equivalent alias
noctistrace sample.exe --verify-imphash
```

Audit exit codes: 0 = matching engines and parsed sequence agreement; 1 = mismatch or uncertain import coverage; 2 = unavailable or not applicable with no identified coverage issue. Ordinary analysis remains available in all cases. Cross-validation is not a maliciousness verdict, a family classifier or a guarantee of universal compatibility.

For the full methodology, exact status meanings and limits, see [docs/imphash.md](docs/imphash.md).

### Enable optional LIEF verification

```bash
./install.sh
./enable-lief.sh --pip
./enable-lief.sh --check
noctistrace sample.exe --imphash-details
```

LIEF 1.0.0 is the tested pip fallback; a working binding is reused. The setup uses compatible binary wheels only, in the same owned optional environment as YARA/TLSH/ssdeep. It does not replace the system Python or build LIEF from source. When no compatible wheel is available, core analysis and the other bindings remain usable. LIEF is installed separately and is never required for core analysis.

### Reproducible offline reference corpus

Run from the extracted source directory after installation. The 11 cases are synthetic PE-format byte arrays with documented expected primary normalization, including PE32, PE32+, DLL, ordered multiple libraries, known/unknown ordinals, WSOCK32 diagnostic alternate, no imports, delay-only, CLR and malformed descriptor boundaries. They are never executed or uploaded.

```bash
./validate-imphash.sh
# Require the real YARA and LIEF bindings (recommended release acceptance check):
./validate-imphash.sh --require-yara --require-lief
# Optional machine-readable output:
./validate-imphash.sh --require-yara --require-lief --json > imphash-validation.json
```

An expected, explicitly identified WSOCK32 divergence is accepted by the corpus without falsely labeling the engines a match. In the tested combination, both YARA and LIEF produce the diagnostic alternate. The suite reports unexpected digest, count or coverage outcomes for review.

### Interpreting IMPHASH and packing

Review the fingerprint context in the dashboard, CLI summary, JSON or HTML. The label describes the **discriminatory value of the observed import data**, not the probability that a file is malicious.

- Eight or fewer distinct parsed normal imports are treated as sparse, an intentionally conservative heuristic, not a standard or a calibrated cutoff.
- Correlated packing signals and incomplete parsing can reduce confidence in an import-based pivot. High overall entropy or high-entropy non-executable sections, embedded PE headers and incomplete section coverage are shown as contextual evidence. When these are the only observations, the packing assessment is `Inconclusive`; they do not establish packing.
- The CLR compatibility hash matched all four observed synthetic PEStudio 9.61 cases and one real-world reference. It remains distinct from native IMPHASH; twelve synthetic cases have no independent PEStudio digest observation.
- A match between different SHA-256 values may reflect the same visible imports rather than shared lineage. Correlate independent evidence; never attribute a malware family on IMPHASH alone.

Compare a specific fingerprint against an analyst-supplied 32-digit hexadecimal reference (illustrative value):

```bash
noctistrace sample.exe --check-imphash 0123456789abcdef0123456789abcdef --fingerprint-kind native
```

The reference check returns JSON and exits with status 0 for a match, or 1 for mismatch/unavailable/error. Other explicit types are `clr-candidate` and `pinvoke`. This verifies the supplied value only; it is not a claim of universal PEStudio compatibility.

### Compare two samples

```bash
noctistrace sample-a.exe --compare sample-b.dll \
  --json comparison.json --report comparison.html
```

Similarity is calculated using the Jaccard index (intersection divided by union) on extracted evidence sets such as imports, exports, resource hashes, strings, IOCs and capabilities. A value of 100% means the relevant extracted sets are identical, not that the two binaries share a malware family. Equal SHA-256 values are reported separately. Empty sets have no similarity score. YARA similarity is available only when both scans succeed and have the same SHA-256 of the rule source. URL and path case is preserved in IOC comparison.

### Optional fuzzy fingerprints

After installing the application, enable either or both optional libraries:

```bash
./enable-fuzzy.sh tlsh
./enable-fuzzy.sh ssdeep
# Or enable both:
./enable-fuzzy.sh both
```

The installers attempt existing working bindings first, then native distribution packages, then a local pip fallback. TLSH reports a distance (lower is closer); ssdeep reports a 0–100 score. Neither is a probability of common malware-family membership. No fuzzy hash is fabricated if a binding is absent or the input is unsuitable.

### Optional dependency setup and troubleshooting

The scripts share an application-owned virtual environment at `$XDG_DATA_HOME/noctistrace/yara-venv` (or the default user data directory), preserving existing YARA and fuzzy packages. The legacy environment name is retained for compatibility. They detect Fedora/RHEL-like, Debian/Ubuntu-like and Arch-like systems, query the available repository packages, and validate the imported binding by performing a small synthetic functional check.

| Distribution family | Preferred YARA binding | Preferred TLSH binding | ssdeep fallback development headers |
| :--- | :--- | :--- | :--- |
| Fedora | python3-yara | python3-tlsh | python3-devel, gcc, libffi-devel, ssdeep-devel |
| Debian / Ubuntu | python3-yara | python3-tlsh | python3-dev, build-essential, libffi-dev, libfuzzy-dev |
| Arch / CachyOS | python-yara | python-tlsh | python, gcc, libffi, ssdeep |

Package availability and Python ABI depend on the installed release and enabled repositories. Debian/Ubuntu and Arch also attempt a packaged ssdeep Python binding when the repository provides it. No third-party repository is added. On unsupported distributions, the installer uses the application-local pip fallback and reports missing prerequisites.

```bash
# Native-first (default, prompts before using sudo)
./enable-yara.sh
./enable-fuzzy.sh both

# Read-only checks: no installation, no sudo, no network
./enable-yara.sh --check
./enable-fuzzy.sh both --check
./enable-lief.sh --check

# Require native bindings, or use application-local pip for a missing binding
./enable-yara.sh --native
./enable-fuzzy.sh ssdeep --pip

# Explicitly authorize system package installation, for unattended setup
./enable-yara.sh --yes
./enable-fuzzy.sh both --yes
```

Normal installation may require internet access. Run the scripts as a regular user. With no interactive terminal, system package changes are skipped unless `--yes` is supplied. When a distro binding is usable, the existing owned virtual environment is configured to see distro Python packages; this widens package visibility but avoids compiling against mismatched headers. `--pip` skips native binding installation, not checks for already working packages, and still asks before installing build prerequisites. The fallback tries a wheel before checking matching development headers. It uses a temporary build environment with `setuptools<82` and `--no-build-isolation` for ssdeep 3.4 to handle the removal of `pkg_resources`, without downgrading the shared runtime's setuptools. Partial failures do not disable previously working dependencies. On Debian/Ubuntu, install `python3-venv` if needed. Never replace the system Python to address an optional-library failure.

For **Fedora with Python 3.15**, the official `python3-yara` and `python3-tlsh` packages avoid the source build failure caused by missing `Python.h`. To install these packages manually if desired:

```bash
sudo dnf install python3-yara python3-tlsh
./enable-yara.sh --native
./enable-fuzzy.sh tlsh --native
./enable-fuzzy.sh ssdeep
```

If a previous installation failed, rerun the updated scripts; do not delete the optional environment. See [py-tlsh](https://pypi.org/project/py-tlsh/), [ssdeep](https://pypi.org/project/ssdeep/) and [yara-python](https://github.com/VirusTotal/yara-python) for upstream build details. The user-reported Fedora/Python 3.15 validation covered actual YARA, TLSH and ssdeep analysis, the real YARA corpus (11/11), and LIEF 1.0.0 in a separate test environment. The integrated LIEF installer still needs an end-to-end run on that workstation. See [TEST_RESULTS.md](TEST_RESULTS.md).

### Local YARA scanning (optional)

Install NoctisTrace first, then run from the source directory:

```bash
./enable-yara.sh
```

This reuses a working local binding or prefers a distribution-managed YARA package, with `yara-python 4.5.4` as the pip fallback. The package-manager step requires authorization; the analysis itself remains local.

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
- The native IMPHASH implementation is separate from the scoped single-library CLR compatibility hash; compatibility with every PEStudio version or assembly is not claimed.

## Project structure

```text
NoctisTrace/
├── assets/                 # Application PNG icon and real GUI screenshots
├── noctistrace.py             # Desktop interface and command-line entry point
├── advanced_engine.py      # Advanced PE parsing, address/byte tools and batch triage
├── enable-disasm.sh         # Optional Capstone installer and functional check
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
├── enable-fuzzy.sh
├── optional_deps.py         # Shared distro-aware dependency installer and self-tests
├── imphash_audit.py         # Native digest provenance and YARA/LIEF cross-validation
├── lief_worker.py           # Isolated, timed LIEF verification and functional check
├── enable-lief.sh           # Optional LIEF setup and check
├── docs/imphash.md          # Fingerprint methodology
├── validate-imphash.sh      # Source-tree reference corpus runner
├── uninstall.sh
├── LICENSE                 # MIT license
├── CHANGELOG.md            # Release history
├── SECURITY.md             # Responsible reporting guidance
└── TEST_RESULTS.md         # Release validation and limitations
```

JSON exports use the schema identifiers `noctistrace.analysis.v1` and `noctistrace.compare.v1`. v1.2.0 adds advanced fields without changing the analysis/compare schema identifiers; new batch and IOC exports use `noctistrace.batch.v1` and `noctistrace.iocs.v1`. Unavailable comparison metrics can be null. Bundled rule names use the `NoctisTrace_` prefix.

## Testing

Run tests from the repository root:

```bash
python3 -m unittest discover -s tests -v
```

The suite uses synthetic fixtures rather than distributing live malware. Tests requiring YARA or LIEF are skipped if the respective binding is unavailable.

The regression suite covers native and managed PE parsing, fingerprints, triage, reports and GUI interactions. Optional YARA and LIEF tests skip if the respective dependency is unavailable; the GUI smoke test requires a working display. See [TEST_RESULTS.md](TEST_RESULTS.md) for the actual local validation scope and limitations. The GitHub Actions workflow provides headless Python testing and a separate X11 GUI smoke-test job.

## Roadmap

Future milestones beyond v1.2.0, subject to testing and feedback:

- [ ] Broaden automated tests across Linux distributions and Python versions.
- [x] Add an initial documented cross-validation corpus of synthetic PE/CLR fixtures.
- [ ] Broaden the corpus with authorized independent reference observations and diverse compilers.
- [ ] Evaluate additional CLR fingerprint compatibility cases.
- [ ] Package RPM, DEB, and AppImage releases.
- [x] Add bounded bulk triage and standalone IOC export.
- [ ] Expand ATT&CK mapping coverage and validate more independent PE fingerprint observations.
- [ ] Explore ELF / telfhash in a separate future release.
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

This removes NoctisTrace's installed user-level launcher, desktop entry, packaged application files, and its own optional dependency environment. Exported analysis reports, additional rule files and distribution-managed packages are preserved.

## Licensing and acknowledgments

The project's own code and bundled original assets are distributed under the [MIT License](LICENSE). Bundled dependencies retain their existing license terms:

- [pefile](https://github.com/erocarrera/pefile) — Ero Carrera and contributors; MIT. See [PEFILE_LICENSE.txt](PEFILE_LICENSE.txt).
- [dnfile](https://github.com/malwarefrank/dnfile) — MalwareFrank and contributors; MIT. See [DNFILE_LICENSE.txt](DNFILE_LICENSE.txt).
- [yara-python](https://github.com/VirusTotal/yara-python), [py-tlsh](https://pypi.org/project/py-tlsh/), [ssdeep](https://pypi.org/project/ssdeep/) and [LIEF](https://lief.re/) — optional, installed separately; not bundled with NoctisTrace.

NoctisTrace has its own independent identity. It does not distribute PEStudio binaries, assets, or proprietary signature data.

<p align="center"><strong>NoctisTrace — Trace the evidence. Hunt the threat.</strong></p>
