# PEStudio-compatible CLR Hash (validated scope)

The CLR compatibility hash is an independently implemented, empirically validated
fingerprint, not the official PEStudio algorithm or the native PE IMPHASH.
PEStudio 9.61 (Windows 10 VM) was used by the project author as a reference,
with NoctisTrace running on Linux. No sample execution was required.

## Algorithm and eligibility

- All three native normal-import, IAT and delay-import directories must be absent.
- CLR metadata must expose complete, parsed P/Invoke mappings, with the first
  ImplMap row present and all declarations referring to one library
  (case-insensitive library comparison).
- Form a token using the first ImplMap row's native import name, not its managed
  method alias: lowercase library name, strip a final .dll/.ocx/.sys suffix,
  append a dot and the lowercase native import name.
- Compute MD5 over the UTF-8 token, without a newline.
- Unsupported or incomplete cases return no CLR compatibility hash.
  The complete P/Invoke fingerprint remains a separate field.

## Observed results, 2026-12-29

| Synthetic fixture | NoctisTrace and PEStudio 9.61 digest | Result |
|---|---|---|
| 01_first_then_second | `27abfd9cfda7519d5efb3f08a2a4f3ce` | Match |
| 02_reverse_order | `6cb7c652105d9b2b2ff7b5309e0e37cf` | Match |
| 03_same_first_new_tail | `27abfd9cfda7519d5efb3f08a2a4f3ce` | Match |
| 08_managed_alias | `27abfd9cfda7519d5efb3f08a2a4f3ce` | Match |

These are manually transcribed observations from the author's PEStudio
screenshots, with complete SHA-256 values checked against the synthetic corpus
manifest. The [observations CSV](clr-corpus/pestudio-9.61-observed.csv) retains
all 16 cases, including 12 pending independent observations. The first normalized
native mapping is the only tested hypothesis that agrees with all four observed
synthetic digests. Reverse order, changed trailing declarations and managed
aliases are covered. Case/extension variants, PE32 and multi-library behavior
are not independently confirmed by these four observations.

An additional real-world reference, PhantomLoader.exe, matched the manually
observed PEStudio 9.61 digest and the NoctisTrace CLI value:

- SHA-256: `d09a3f6ef14179d8b5cc940bd3e27cb9a14665423774be10cff8b54561cd924a`
- Observed CLR compatibility digest: `5756e74760b77aa00d17391f9d5586a6`
- Normalized input reported by NoctisTrace: `kernel32.openprocess`
- Native IMPHASH: unavailable in NoctisTrace (no normal import table).

No real-world malware files or PEStudio binaries are distributed in the corpus.
The reference is an observation supplied by the author, not a new local scan.

## Reproduce the synthetic tests

From the repository root:

```bash
python3 docs/clr-corpus/validate_clr.py generate
python3 docs/clr-corpus/validate_clr.py run --tool "python3 noctistrace.py" --output /tmp/noctistrace-clr-audit.json
python3 docs/clr-corpus/validate_clr.py compare --local /tmp/noctistrace-clr-audit.json --observations docs/clr-corpus/pestudio-9.61-observed.csv
```

Use a fresh output filename for each run; the validator refuses to overwrite
existing reports. The generator creates metadata-only synthetic PE fixtures
for static inspection; no sample should be executed. To extend the independent
reference set, inspect the generated fixtures in PEStudio 9.61, record the
observed SHA-256 and digest or explicit N/A in a copy of the observation CSV,
and run the comparison again. The script distinguishes missing observations
from mismatches. The local 16-case regression suite tests the implementation
and eligibility; its passing result alone does not demonstrate PEStudio
compatibility.

## Interpretation

Four observed synthetic digest matches out of four compared (12 pending), plus
one real-world reference match, support the tested scope only. They do not
guarantee matching output on every CLR assembly, tool version or malformed
binary. A first-mapping hash has low discriminatory value and should not be used
alone to group malware. Compare SHA-256, complete P/Invoke mappings, fuzzy hashes,
and other independent evidence.

The native IMPHASH command, native cross-validation and existing JSON fields
are unchanged. The historical `--clr-candidate` and
`--pestudio-imphash` commands remain explicit CLR-only aliases, and the historical
`pestudio_imphash_candidate` field and warning codes remain stable for existing
integrations.
