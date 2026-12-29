# Changelog

## 1.2.0 — Advanced PE Analysis

- Add Rich Header decoding and explicitly profiled hashes, PE checksum and conventional-layout Authentihash.
- Add LoadConfig, mitigations, relocation inspection and compiler metadata.
- Add optional x86/x64 Capstone or GNU objdump static decoding, address conversion and read-only hex search.
- Add section/header and bounded byte comparison, ATT&CK candidates, batch analysis and IOC JSON export.
- Preserve native IMPHASH and CLR fingerprint algorithms, existing optional environment and MIT license.
- Relabel the CLR compatibility hash as PEStudio-compatible (validated scope), with four synthetic matches, one real-world reference match, and a documented 12-case pending external validation set. Include the reproducible CLR corpus and observation CSV.
- Add synthetic regression tests, new export fields and opt-in disassembler setup.

## 1.1.0 — Analysis Reliability Update

- Explain IMPHASH discriminatory value using sparse native imports, correlated packing evidence and parser coverage; preserve existing fingerprint algorithms.
- Add explicit same-IMPHASH/different-SHA-256 warnings, a side-by-side comparison workspace and optional TLSH/ssdeep fingerprints.
- Add reference-hash validation with explicit native, experimental CLR-candidate and P/Invoke types.
- Compare YARA results only for successful scans of identical rule-source bytes; preserve IOC case-sensitive values.
- Extend CLI, GUI, JSON and HTML evidence, regression tests, installer and documentation.
- Add native IMPHASH cross-validation against the local YARA PE module, exact normalized primary input, ordered parser agreement, ordinal trace and documented WSOCK32 diagnostic alternate. Keep pefile pinned; never substitute a competing digest.
- Strict native-only `--imphash`, explicit `--clr-candidate`, audit JSON via `--imphash-details`, and an 11-case synthetic corpus.
- During v1.1.0 pre-release validation, replace separate pip-only setup scripts with a shared distro-aware installer. Prefer existing and native bindings, check missing build prerequisites, isolate the ssdeep legacy build tools and preserve partial successes. Add read-only functional checks and Fedora/Python 3.15 acceptance-test workflow.

- Add optional LIEF 1.0.0 PEFILE-mode validation in an isolated, timed worker, with per-engine digest, version, count and comparison in CLI, GUI, JSON and HTML. Preserve two-engine checks when LIEF is unavailable and flag any observed disagreement.
- Expose high overall/non-executable entropy, embedded headers and partial section coverage as packing context; report inconclusive assessments where independent packing evidence is insufficient.
- Add `enable-lief.sh`, `--require-lief` corpus checks, three-engine CI coverage and public fingerprint methodology. Fix duplicate native IMPHASH N/A formatting.

## 1.0.0 — Initial public release

- Linux-native, offline PE32/PE32+ and CLR static analysis, with GUI and CLI.
- SHA-256, SHA-1, MD5, native IMPHASH, EXPHASH, and separately labeled CLR fingerprints.
- File structure, imports, exports, resources, entropy, packing indicators, static capabilities, strings, and candidate IOCs.
- Local optional YARA scanning, sample comparison, and JSON, HTML, text and CSV reporting.
- Tactical cyberpunk interface, dark/light themes, searchable evidence and hexadecimal preview.
- MIT license, synthetic regression tests, user-level installer, and GitHub Actions test workflow.

Static indicators and import references are investigative leads, not confirmed runtime behavior or a maliciousness verdict.
