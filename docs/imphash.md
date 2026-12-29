# IMPHASH methodology and validation

NoctisTrace computes native IMPHASH offline over the visible normal imports of Windows PE32 and PE32+ files. The analysis reads file bytes; it never executes the specimen. The primary implementation is the bundled **pefile 2024.8.26**.

## Primary digest and audit

1. Parse the normal import directory and walk its DLL descriptors and imported functions in their original order.
2. Normalize the library name and function name to lowercase. Remove a final `.dll`, `.ocx` or `.sys` suffix from the library name. Resolve imports by ordinal using the pinned pefile mapping, or retain its ordinal fallback.
3. Build comma-separated `library.function` entries. The audit exports the exact ordered input only when its MD5 reproduces the primary pefile result.
4. Report the pefile digest and its version, parsed count, and normalization profile. Delay imports are excluded. Empty or unusable import evidence does not produce a synthetic empty MD5.

The ordinal table is version-dependent. The WSOCK32 diagnostic uses the bundled WS2_32 mapping for comparison only. It never replaces the primary digest.

## Independent checks

| Engine | Method | Runtime |
|---|---|---|
| pefile | `PE.get_imphash()` | Bundled pinned primary |
| YARA | `pe.imphash()`, with normal imported function count from its PE module | Optional local binding, fixed internal rule, 10-second timeout |
| LIEF | `lief.PE.get_imphash(binary, lief.PE.IMPHASH_MODE.PEFILE)`, with its own normal-import count | Optional local binding, separate Python worker, 20-second timeout |

LIEF's default fingerprint uses different semantics, so NoctisTrace explicitly requests PEFILE mode. LIEF receives the same in-memory bytes as the other engines and runs with isolated Python imports, no sample execution and no file writes. A worker failure, missing binding or timeout is recorded as unavailable. Process isolation protects the main analysis from ordinary worker crashes, but is not a full security sandbox.

The internal NoctisTrace parser also reconstructs the ordered normal imports for comparison against the primary normalization. This is a coverage check, not another independent hash standard. YARA rule matching requested by an analyst is separate from the built-in IMPHASH audit.

## Reading the results

- **MATCH**: The primary digest and at least one independent digest and normal-import count match, with no observed disagreement. Read `matching_engines` to determine which engines agreed. An unavailable optional engine does not turn a valid two-engine match into a three-engine match.
- **MISMATCH**: At least one available independent engine disagrees on digest or count, or reports imports absent from another parser. Review each engine's observations. The primary digest is not replaced by a vote.
- **UNAVAILABLE**: A useful primary/independent comparison could not be completed.
- **NOT_APPLICABLE**: No normal import directory or contrary import evidence was observed. An absent optional engine is still explicitly listed as unavailable.

Each independent engine also has its own comparison status. **Parsed sequence agrees** means that the available ordered import evidence agrees with the primary normalization. **Incomplete or uncertain** means the observed directory, import sequence or parser evidence has limitations. Equal digests never certify that every runtime import was recovered.

## Packing and embedded content

NoctisTrace evaluates executable-section entropy, section properties, name/marker clues, sparse native imports and correlated evidence. Complete sections of at least 1 KiB with entropy at or above 7.2 bits per byte are flagged. Whole-file high entropy uses the same heuristic threshold. Non-executable high entropy, embedded PE headers and partial section coverage appear as context without incrementing the independent packing support groups by themselves. When only contextual observations are present, the result is **Inconclusive**. No known marker names does not demonstrate absence of packing. Compression and legitimate installers can also produce these observations.

An IMPHASH can be shared by unrelated files, especially for sparse imports. Correlate SHA-256, static evidence, fuzzy fingerprints and other appropriately collected signals. Managed CLR P/Invoke fingerprints and the [PEStudio-compatible CLR hash (validated scope)](clr-validation.md) have separate semantics; they do not stand in for missing native IMPHASH.

## Reproduce validation locally

```bash
./install.sh
./enable-yara.sh --check
./enable-lief.sh --pip
./enable-lief.sh --check
./validate-imphash.sh --require-yara --require-lief
./validate-imphash.sh --require-yara --require-lief --json > validation.json

noctistrace sample.exe --imphash-details
noctistrace sample.exe --check-imphash 9771ee6344923fa220489ab01239bdfd
noctistrace sample.exe --json analysis.json --report analysis.html
```

Replace the path and reference digest with values for the exact authorized sample under review. Compare the SHA-256 as well. The corpus builds 11 deterministic synthetic PE data fixtures, contains no real malware and never executes them. An expected WSOCK32 diagnostic divergence and an uncertain descriptor-boundary case pass when the expected observations and warnings are preserved. See [TEST_RESULTS.md](../TEST_RESULTS.md) for evidence and current limitations.

## References

- [Mandiant — Tracking malware with import hashing](https://cloud.google.com/blog/topics/threat-intelligence/tracking-malware-import-hashing/)
- [pefile](https://github.com/erocarrera/pefile)
- [YARA PE module](https://yara.readthedocs.io/en/latest/modules/pe.html)
- [LIEF PE Python API](https://lief.re/doc/stable/formats/pe/python.html)
