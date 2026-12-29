# Advanced PE analysis — v1.2.0

The new components are independently implemented and maintain the project's MIT
license. PE-bear is a functional reference, not an embedded component. Samples
are not run, patched, unpacked or uploaded. Static parsers can have vulnerabilities;
inspect untrusted files in an isolated disposable analysis environment.

## Hash and integrity profiles

- **Native IMPHASH:** unchanged from v1.1.0; primary pinned pefile 2024.8.26,
  optional independent YARA and LIEF PEFILE-mode checks. The [PEStudio-compatible CLR hash (validated scope)](clr-validation.md) remains
  separate. See [IMPHASH methodology](imphash.md).
- **Rich Header MD5 (decoded profile):** search the aligned DOS stub up to 1 MiB
  for a unique XOR-encoded DanS sentinel, three key DWORDs, pairs of
  little-endian CompID/count words, and the Rich footer followed by the key.
  MD5 covers decoded DanS, three zero DWORDs and all decoded pairs; excludes
  the footer/key. Encoded-region MD5 is shown separately. This is a specified
  local profile, not a verified reproduction of PE-bear or PEStudio's algorithm.
  The recorded key is not independently verified. Product IDs and build numbers
  are reported raw; do not infer exact compiler identity, sample family or
  provenance from a Rich hash alone. A maximum 4096 record rows are displayed.
- **PE checksum:** independently calculate little-endian 16-bit additive
  checksum with end-around carry, excluding the four checksum bytes and adding
  the original file length. A declared zero is reported as Not set. A mismatch
  does not prove tampering or maliciousness. Synthetic aligned PE32/PE32+
  examples including odd tails are tested against bundled pefile.
- **Authentihash (SHA-256):** the conventional Authenticode PE image hash
  excludes the checksum field, certificate-table directory field and terminal
  certificate table. Contiguous raw sections are processed in file order,
  including non-certificate trailing bytes before the certificate table.
  To avoid publishing uncertain results, this implementation refuses
  inconsistent directory fields, absent declared certificate-table slot,
  nonterminal/misaligned/malformed certificate tables, raw section gaps,
  overlap or out-of-file extents. Such files can still have flat SHA-256 and
  IMPHASH. Authentihash is not certificate chain validation, signature
  verification or a maliciousness verdict. Compatibility with external tools
  on unusual layouts is not claimed. Compare a real file's digest with its
  independently observed VirusTotal/LIEF result before using it as evidence.

## Advanced structure

Load Config decodes size-bounded selected PE32/PE32+ fields, including cookie,
SafeSEH, CFG pointers/counts and guard flags. Old, short structures omit
unavailable fields; partial mapping is explicit. Mitigations show header
declarations, not runtime enforcement. Base Relocations show page/target RVA,
type, mapped raw offset and padding; HIGHADJ pairs are decoded for x86. Other
architecture-specific entries use numeric labels. Parsing is bounded to 4096
blocks and 20,000 entries. No relocation is applied.

Compiler evidence reports linker header, raw Rich records, CLR version, debug
metadata and limited section-name hints. These may be forged. ATT&CK candidates
reuse the existing context-dependent capability rules, not behavior traces,
automatic Sigma generation or a complete MITRE knowledge base.

## Address and byte inspection

```bash
noctistrace file.exe --address RVA:0x1000
noctistrace file.exe --address VA:0x140001000
noctistrace file.exe --address Offset:0x400
noctistrace file.exe --disasm entry --disasm-bytes 256
noctistrace file.exe --disasm RVA:0x1000 --disasm-bytes 512
```

Addresses are hexadecimal and VA uses the preferred image base, not the
runtime ASLR address. Multiple raw/virtual mappings remain ambiguous;
virtual-only tails and unmapped file bytes are distinguished. Hex search
supports exact ASCII or hexadecimal bytes, up to 1024 search bytes, with first
and next match. Double-click evidence records with available offsets to jump
to the hex viewer. A snapshot is checked against the original SHA-256 before
byte inspection or comparison, avoiding silent inspection of a replaced file.

Linear static x86/x64 disassembly uses installed Capstone if available or GNU
objdump on a bounded raw byte slice. It inspects only declared executable
sections: 256 bytes by default, 512 in the interactive custom preview, max
4096 per CLI invocation. No control-flow reconstruction, .NET IL decoding,
ARM decoding, emulation or execution. Bytes marked executable can still be
data. Interactive previews do not change the default entry-point preview in
the complete JSON/HTML analysis; table CSV can export the selected preview.
Disassembly engine provenance and limitations are displayed.

## Batch and comparison

```bash
noctistrace --batch ./samples --recursive --json batch.json
noctistrace --cli file.exe --ioc-export iocs.json
noctistrace file1.exe --compare file2.exe --json comparison.json
```

Batch inspects regular files beginning with MZ regardless of extension,
skips symlinks and non-PE files, preserves individual parse errors, and
stops at 1000 candidate results or 20,000 directory entries. GUI scans in
a worker thread and cancellation stops before the next candidate. JSON
batch outputs must be new paths. IOC exports are candidate observations
with context (not automatically confirmed or safe to block).

Binary comparison pairs sections by name and occurrence, comparing complete
section SHA-256 values, raw and virtual layout, permissions and entropy.
Absolute-offset differences inspect at most the first 16 MiB of shared
file data, count unmatched tail bytes separately and report up to 128
differing 64 KiB blocks. This is not instruction diffing or sequence alignment.
All paths are read only.

## Technical references

- Microsoft PE format specification: https://learn.microsoft.com/en-us/windows/win32/debug/pe-format
- Microsoft Load Configuration structure: https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-image_load_config_directory64
- Microsoft Authenticode hashing context: https://learn.microsoft.com/en-us/windows/security/threat-protection/windows-defender-application-control/select-types-of-rules-to-create
- Capstone: https://www.capstone-engine.org/
- Functional reference: https://github.com/hasherezade/pe-bear
