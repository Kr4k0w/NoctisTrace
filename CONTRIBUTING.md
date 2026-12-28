# Contributing to NoctisTrace

Contributions to static-analysis accuracy, Linux compatibility, evidence presentation, documentation, and regression tests are welcome.

1. Fork the repository and create a focused branch.
2. Run `python3 -m unittest discover -s tests -v`.
3. Add synthetic tests for changed parsing behavior. Never include live malware, confidential samples, or real incident credentials.
4. Explain the motivation, test results and limitations in the pull request.

For findings based on static analysis, distinguish observed file content from inferred capabilities and confirmed runtime behavior. Keep the default workflow offline and read-only. Review optional YARA rules and dependency changes carefully. Changes to the public JSON format should be documented.

Use the vulnerability reporting process in [SECURITY.md](SECURITY.md) for security issues.
