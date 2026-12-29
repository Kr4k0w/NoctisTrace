# v1.2.0 local test results

Environment: Linux, Python 3.12.16, bundled pefile 2024.8.26, GNU objdump 2.44.
Tests use only synthetic fixtures. No sample is executed.

## Automated tests

```
python3 -m unittest discover -s tests -v
Ran 157 tests
OK (skipped=7)
```

150 tests passed; seven skipped (optional YARA/LIEF and graphical display).
31 new advanced-analysis tests were added, including one optional LIEF
Authentihash comparison test. Prior test coverage was retained.

New verified cases include:

- PE32/PE32+ independent checksum versus bundled pefile, including odd-length tails.
- Rich decoding, exact decoded hash input, false markers, ambiguous candidates.
- Authentihash exact ranges on synthetic contiguous files, checksum/certificate
  invariance, non-certificate trailing data and rejection of unsupported layouts.
- RVA/VA/file offset round trips, overlapping mappings, virtual-only locations
  and unmapped file bytes.
- PE32/PE32+ LoadConfig sizes and selected fields, partial configuration,
  relocation block boundaries and x86 HIGHADJ pair handling.
- Actual GNU objdump nop/ret decoding, zero entry point, non-executable region,
  per-request byte limits.
- Exact hex/ASCII search, modified-input guard, binary diff and unchanged IMPHASH.
- Bounded batch scan, skipped symlinks/non-PE files, malformed candidates,
  cancellation/limits, CLI JSON reports and output protection.
- HTML report output and escaping; inputs unchanged.

## IMPHASH corpus

```
python3 tests/validate_imphash_corpus.py
11/11 expectations met.
Required engines: none (optional).
```

Primary pefile results and diagnostic expectations preserved; YARA and LIEF
were not installed in the present environment and therefore unavailable.
Do not interpret 11/11 as a three-engine match. Run on the existing Fedora lab:

```bash
./validate-imphash.sh --require-yara --require-lief
./enable-disasm.sh --check
```

## Known validation limits

- The new GUI views are implemented and included in the GUI smoke-test traversal.
  The current environment cannot create an X11 display (socket creation denied),
  so the visual smoke-test was skipped; README screenshots explicitly depict
  v1.1.0, not the new GUI.
- Capstone, real YARA/LIEF cross-validation, and real-world Authentihash cross-checks
  were not executed here. GNU objdump decoding and the pefile reference tests
  did run. CI is configured to exercise optional engines and the GUI.
- Decoded-profile Rich MD5 compatibility with PE-bear is not claimed.
- Authentihash supports conventional contiguous layouts only; malformed or
  ambiguous layouts return N/A instead of a guessed digest.
- This is not a comprehensive parser-security audit or a malware classification
  benchmark. Use an isolated lab for untrusted files.

## CLR compatibility label and evidence update

The existing 157-test suite was rerun after the label update: 150 passed,
7 skipped, 0 failures. All 16 local CLR corpus expectations passed, and
the comparison against the existing PEStudio 9.61 manual observation CSV
returned 4/4 matching eligible digests, zero mismatches and 12 pending cases.
The original 11 native IMPHASH corpus expectations also passed; optional
YARA/LIEF engines and GUI display remained unavailable in this environment.
See [CLR reference validation](docs/clr-validation.md).
