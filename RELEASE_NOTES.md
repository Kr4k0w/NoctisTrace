# NoctisTrace v1.2.0 — Advanced PE Analysis

NoctisTrace expands its Linux-native offline static-analysis workflow with
advanced PE structure inspection and practical threat-hunting tools.

## Highlights

- Rich Header decoding and explicit decoded-profile MD5 with raw product/build records.
- SHA-256 Authentihash for conventional, supported PE layouts; declared and independently computed PE checksum.
- Load Configuration, mitigation declarations, base relocation records and compiler/linker clues.
- Read-only x86/x64 disassembly using optional Capstone or GNU objdump, RVA/VA/raw-offset conversion, hex/ASCII search and evidence navigation.
- Header, section and bounded absolute-offset byte comparisons, with additional fingerprint correlation.
- Evidence-backed ATT&CK candidate mappings, candidate IOC JSON export and bounded batch directory analysis.
- Existing local optional dependencies and primary IMPHASH/CLR algorithms retained.
- PEStudio-compatible CLR Hash (validated scope): four synthetic and one real-world PEStudio 9.61 reference matches; 12 synthetic external observations remain pending. See docs/clr-validation.md.

## Upgrade

```bash
./install.sh
noctistrace --version
./enable-disasm.sh
./enable-disasm.sh --check
./validate-imphash.sh --require-yara --require-lief
```

Capstone installation is optional; existing working analysis bindings are
preserved. GNU objdump can provide the static x86/x64 preview instead.
See docs/advanced-analysis.md and TEST_RESULTS.md for details and limitations.

## Validation status

The v1.2.0 local test suite passed 150 of 157 discovered tests, with seven
skipped because optional YARA/LIEF bindings and a graphical display were absent.
The 11-case native IMPHASH corpus passed its expected outcomes with optional
engines unavailable. The earlier v1.1.0 three-engine validation is not a
substitute for re-running that validation on v1.2.0. Review GUI and real-world
Authentihash/Rich Header reference results before publishing a stable release.

Static findings are investigatory evidence, not proof of execution or a
maliciousness verdict. NoctisTrace is an independent MIT-licensed project.
