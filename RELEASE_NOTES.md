# NoctisTrace v1.0.0 — Initial Public Release

**Trace the evidence. Hunt the threat.**

NoctisTrace is an open-source, Linux-native static PE analysis and malware triage toolkit for threat hunters, Blue Team professionals, SOC analysts, malware analysts, and DFIR responders.

## Features

- Static PE32 and PE32+ analysis with GUI and CLI.
- MD5, SHA-1, SHA-256, native IMPHASH, and EXPHASH.
- CLR metadata inspection, separate P/Invoke fingerprint, and explicitly experimental PEStudio-style CLR fingerprint candidate.
- Suspicious API references, static capability candidates, entropy, packing indicators, extracted strings, and candidate IOCs.
- Optional local YARA scanning, sample comparison and JSON, HTML, text and CSV reporting.
- Tactical cyberpunk design, dark/light themes, and offline core analysis.

## Install on Linux

Extract the release archive, then run:

```bash
chmod +x install.sh
./install.sh
noctistrace --version
noctistrace
```

For CLI analysis: `noctistrace --cli sample.exe`.

## Scope

Static findings require analyst validation; they do not prove runtime behavior or maliciousness. The experimental CLR fingerprint is not universally validated against PEStudio. Do not upload malware or confidential artifacts to public issues.

Open source under the **MIT License**. Stars, forks, constructive feedback and contributions are welcome.

**Built for defenders. Designed for hunters.**
