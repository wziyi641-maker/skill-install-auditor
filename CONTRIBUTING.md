# Contributing

Thanks for helping make skill installation safer.

## Adding a rule

1. Add the rule to `RULES` in `auditor.py` with a stable ID, a severity,
   and a plain-language message explaining the risk.
2. Write the pattern so this repository still passes its own scan
   (`python3 auditor.py .` must report no findings). Character classes
   such as `web[h]ook` keep rule definitions from matching themselves.
3. Add a test in `tests/test_auditor.py`. Build risky sample strings by
   concatenation so the test file itself stays clean under the scan.
4. Run the full suite: `python3 -m unittest discover -s tests -v`

## Reporting false positives

Open an issue with the rule ID, the flagged line (redact any secrets),
and why the code is legitimate. A rule that cries wolf on common,
legitimate patterns will be narrowed or downgraded.

## Scope

This tool is a static, read-only auditor. Contributions must not add
network access, code execution of scanned content, or third-party
dependencies.
