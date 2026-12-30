# Changelog

## 0.1.0

- Initial release.
- Static rules for remote-code execution, dynamic execution, credential
  access, network exfiltration, obfuscation, persistence, system
  modification, install hooks, shipped binaries, and prompt injection in
  skill instructions.
- Text and JSON reports with severity counts, a 0-100 score, a verdict,
  referenced-domain inventory, and redacted snippets.
- Exit codes suitable for CI, plus `--fail-on`, `--exclude`, and
  `--max-file-size` options.
- Zero dependencies; Python 3.10+.
