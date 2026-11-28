# Contributing to Windows Event Log Threat Hunter

Thanks for helping make Windows Event Log Threat Hunter better. This is
a small, dependency-free tool, and contributions that keep it that way
are especially welcome.

## Quick steps

1. Fork the repository and clone your fork.
2. Create a branch for your change:
   `git checkout -b fix/describe-the-change`
3. Make the change. Keep the tool Python standard library only; do not
   add third-party dependencies.
4. Add or update tests in `tests/` for any behaviour you change.
5. Run the full suite and make sure all tests pass:
   `python3 tests/run_tests.py`
6. Run a smoke check of the CLI:
   `python3 windows_event_log_threat_hunter.py examples/sample-attack-events.jsonl`
7. Open a pull request describing the change and why it helps. Fill in
   the pull request template.

## What to work on

- A new threat check, with a severity, tests, and a README entry in
  the "The 23 checks" table. Do not add a check you have not
  verified against real scripts: a loose pattern turns ordinary
  admin scripts into false alarms, and a triage queue built on
  false alarms gets ignored.
- A corrected pattern for a check that misses or over-fires, with
  the script excerpt that shows it (redacted, with synthetic
  examples).
- Better plain-language wording for a finding or its next step.
- Documentation fixes, typo corrections, and clearer examples.
- Bug reports: include the command you ran, the report excerpt
  involved (use synthetic IOCs, never live indicators from an active
  incident), and the output you got versus what you expected.

## Ground rules

- Only analyse scripts you are authorised to handle.
  This tool is for triaging your own incidents, not for harvesting
  other people's scripts.
- Never include a live malicious script in an issue or a pull
  request. Use synthetic examples (example.com URLs, invented
  paths, the sample files' fixtures) in examples, as the sample
  files do.
- Keep the tool dependency-free (Python standard library only).
