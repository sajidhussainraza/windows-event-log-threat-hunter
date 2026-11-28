# Changelog

All notable changes to Windows Event Log Threat Hunter are documented
here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-11-28

### Added

- Event log threat-hunting CLI
  (`windows_event_log_threat_hunter.py`, dependency-free, Python
  standard library only).
- 21 detection rules across 8 categories (initial-access,
  credential-access, privilege-escalation, persistence,
  defense-evasion, execution, command-and-control,
  lateral-movement), each with a severity, a MITRE ATT&CK technique,
  a plain-language explanation, a concrete fix, and the event numbers
  that triggered it.
- Three correlation rules: brute force (5+ failed logons in 10
  minutes), successful logon after repeated failures, and password
  spraying (one source against 5+ accounts).
- Scoring 0-100 with grades A-F: high findings cost 25 points,
  medium 10, low 3.
- Input as JSON lines or CSV, auto-detected, read from a file or
  stdin; field names matched case-insensitively with common aliases
  for Event Viewer, wevtutil, Get-WinEvent, Sysmon and forwarded-event
  exports.
- Machine-readable output: `--json` for the full report, `--csv`
  for one row per finding.
- Triage gate: `--fail-on {high,medium,low,none}` (default `none`)
  exits 1 when findings at or above that severity are found.
- Filters: `--min-severity {low,medium,high}` and repeatable
  `--category`.
- Exit codes 0 (pass), 1 (findings at or above `--fail-on`),
  2 (usage or input error).
- Two sample logs with real saved text, JSON and CSV output: an
  attack chain (`examples/sample-attack-events.jsonl`, 0/100, grade
  F, 17 findings: 10 high, 6 medium, 1 low) and a clean working day
  (`examples/sample-clean-events.jsonl`, 100/100, grade A, 0
  findings).
- 36 tests (stdlib `unittest`, no pytest needed), including tests
  that pin both shipped samples to their exact scores and finding
  counts.
