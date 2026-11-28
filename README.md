<p align="center">
  <img src="assets/banner.svg" alt="Windows Event Log Threat Hunter banner: a shield over a log timeline, the project name, and the tagline 'Your logs already saw the attack. Read them.'" width="1280">
</p>

<h1 align="center">Windows Event Log Threat Hunter</h1>

<p align="center"><strong>Grade a Windows event log export for attacker techniques, and get a plain-language explanation and fix for every finding. The log is only read, never executed or modified.</strong></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License: MIT"></a>
  <a href="https://github.com/sajidhussainraza/windows-event-log-threat-hunter/releases"><img src="https://img.shields.io/github/v/release/sajidhussainraza/windows-event-log-threat-hunter" alt="Latest release: v1.0.0"></a>
  <a href="https://github.com/sajidhussainraza/windows-event-log-threat-hunter/stargazers"><img src="https://img.shields.io/github/stars/sajidhussainraza/windows-event-log-threat-hunter" alt="GitHub stars"></a>
  <a href="https://github.com/sajidhussainraza/windows-event-log-threat-hunter/network/members"><img src="https://img.shields.io/github/forks/sajidhussainraza/windows-event-log-threat-hunter" alt="GitHub forks"></a>
  <a href="https://github.com/sajidhussainraza/windows-event-log-threat-hunter/issues"><img src="https://img.shields.io/github/issues/sajidhussainraza/windows-event-log-threat-hunter" alt="Open issues"></a>
  <a href="https://github.com/sajidhussainraza/windows-event-log-threat-hunter/commits/main"><img src="https://img.shields.io/github/last-commit/sajidhussainraza/windows-event-log-threat-hunter" alt="Last commit"></a>
  <a href="https://github.com/sajidhussainraza/windows-event-log-threat-hunter/actions/workflows/ci.yml"><img src="https://github.com/sajidhussainraza/windows-event-log-threat-hunter/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10 or newer"></a>
  <a href="CONTRIBUTING.md"><img src="https://img.shields.io/badge/PRs-welcome-brightgreen.svg" alt="Pull requests welcome"></a>
</p>

<p align="center">
  <a href="#demo">Demo</a> |
  <a href="#quick-start">Quick Start</a> |
  <a href="#installation">Install</a> |
  <a href="#detection-rules">Detection Rules</a> |
  <a href="#exporting-your-logs">Exporting Your Logs</a> |
  <a href="docs/demo-capture.md">Docs</a> |
  <a href="https://github.com/sajidhussainraza/windows-event-log-threat-hunter/issues/new?template=bug_report.yml">Report Bug</a> |
  <a href="https://github.com/sajidhussainraza/windows-event-log-threat-hunter/issues/new?template=feature_request.yml">Request Feature</a>
</p>

## Why this exists

**Problem:** after an incident, the Windows Security log usually
already contains the whole attack: the brute force, the guessed
password, the Mimikatz script block, the new scheduled task, the
service installed from `C:\Users\Public\`, and finally the cleared
log. But the signs are spread across thousands of events in a format
most people never read, so the story stays buried until someone
manually filters event IDs one by one.

**Solution:** this dependency-free Python CLI reads an exported event
log (JSON lines or CSV) and checks it against 21 detection rules
covering initial access, credential theft, persistence, defence
evasion and lateral movement, each mapped to MITRE ATT&CK. It also
correlates events across time: repeated failed logons become a
brute-force finding, and a success straight after them becomes a
"password guessed" finding.

**Result:** you get a score out of 100, a grade A-F, and a plain
English explanation and fix for every finding, with the event numbers
so you can check each one against the original log.

> Only analyse logs you are authorised to handle. Event logs can
> contain usernames, hostnames and IP addresses: treat an export as
> sensitive data, do not share it publicly, and handle incident logs
> under your organisation's incident process. This tool only reads
> the file you give it.

## Demo

<p align="center">
  <img src="assets/demo.svg" alt="Terminal preview of Windows Event Log Threat Hunter grading the attack sample 0 out of 100, grade F, with 17 findings: 10 high, 6 medium, 1 low" width="1000">
</p>

> No `demo.gif` yet. `assets/demo.svg` is a static preview of the
> real output above. To record the real GIF, follow
> [docs/demo-capture.md](docs/demo-capture.md). Do not fake a demo.

## Quick Start

No installation needed. Python 3.10 or newer, nothing else.

```bash
# Grade the attack-chain sample (expect 0/100, grade F, 17 findings)
python3 windows_event_log_threat_hunter.py examples/sample-attack-events.jsonl

# Grade a normal working day (expect 100/100, grade A, no findings)
python3 windows_event_log_threat_hunter.py examples/sample-clean-events.jsonl

# Machine-readable output for a SIEM or a ticket
python3 windows_event_log_threat_hunter.py events.jsonl --json > report.json
python3 windows_event_log_threat_hunter.py events.jsonl --csv > report.csv

# Use it as a triage gate in a pipeline: exit 1 when a high finding appears
python3 windows_event_log_threat_hunter.py events.jsonl --fail-on high
```

## Installation

```bash
git clone https://github.com/sajidhussainraza/windows-event-log-threat-hunter.git
cd windows-event-log-threat-hunter
python3 windows_event_log_threat_hunter.py --help
```

There are no dependencies to install: the tool uses only the Python
standard library, so it runs on Windows, macOS and Linux exactly as
cloned.

## Exporting Your Logs

The tool reads the file you give it; it never touches the live event
log. Any of these exports work:

**Event Viewer (CSV):** open Event Viewer, select the Security log,
choose *Filter Current Log* if you want a time range, then *Save
Filtered Log File As...* and pick CSV.

**wevtutil (JSON):**

```powershell
wevtutil qe Security /f:json /c:5000 > events.jsonl
```

**PowerShell (JSON lines):**

```powershell
Get-WinEvent -LogName Security -MaxEvents 5000 |
  Select-Object Id, TimeCreated, MachineName,
    @{n='TargetUserName';e={$_.Properties[5].Value}},
    @{n='LogonType';e={$_.Properties[10].Value}} |
  ConvertTo-Json -Compress | Out-File events.jsonl
```

**Sysmon / forwarded events (WEF):** exports in the same JSON-lines
or CSV shapes parse as well; the field names are matched
case-insensitively and the common aliases are accepted (for example
`EventID`, `Event ID`, `TimeCreated`, `Time Generated`,
`NewProcessName`, `CreatorProcessName`, `ScriptBlockText`).

## Detection Rules

21 rules across 8 categories. Every rule carries a severity, a
MITRE ATT&CK technique, a plain-language explanation, a concrete fix,
and the event numbers that triggered it.

| Rule | Severity | MITRE | What it catches |
| --- | --- | --- | --- |
| `BRUTE-FORCE` | High | T1110.001 | 5+ failed logons for one account in 10 minutes |
| `SUCCESS-AFTER-BRUTE-FORCE` | High | T1110.001 | Successful logon right after repeated failures |
| `PASSWORD-SPRAYING` | High | T1110.003 | One source failed against 5+ accounts |
| `RDP-LOGON` | High/Med | T1021.001 | Remote Desktop logon (high when the source is external) |
| `CREDENTIAL-THEFT-KEYWORDS` | High | T1003.001 | Mimikatz / LSASS / DCSync in a script block or command |
| `LSASS-ACCESS` | High | T1003.001 | A process opened LSASS memory (events 4656/4663) |
| `ENCODED-POWERSHELL` | High | T1140 | Encoded or base64-obfuscated PowerShell |
| `DOWNLOAD-CRADLE` | High | T1105 | A download cradle in a command or script block |
| `OFFICE-SPAWNED-SHELL` | High | T1204.002 | Word/Excel/Outlook launched cmd or PowerShell |
| `LOLBIN-EXECUTION` | High | T1218 | rundll32 / certutil / mshta / bitsadmin abused |
| `SERVICE-INSTALLED` | High/Med | T1543.003 | A service installed (high from a suspicious path) |
| `PRIVILEGED-GROUP-ADD` | High | T1098 | Account added to Domain Admins or similar |
| `LOG-CLEARED` | High | T1070.001 | Security or System log cleared (events 1102/104) |
| `EXPLICIT-CREDENTIALS` | Medium | T1078 | Logon with explicit credentials (event 4648) |
| `SPECIAL-PRIVILEGES` | Medium | T1078 | Admin-equivalent privileges assigned at logon |
| `ACCOUNT-CREATED` | Medium | T1136 | A new user account was created |
| `ACCOUNT-LOCKED` | Medium | T1110 | An account locked out after failed logons |
| `AUDIT-POLICY-CHANGED` | Medium | T1562.002 | System audit policy changed |
| `SCHEDULED-TASK-CREATED` | Medium | T1053.005 | A scheduled task was created |
| `ADMIN-SHARE-ACCESS` | Medium | T1021.002 | ADMIN$ / C$ / IPC$ share accessed |
| `OFF-HOURS-LOGON` | Low | T1078 | Successful logon outside 07:00-19:00 on a weekday |

### Scoring

The log starts at 100. Each high finding costs 25 points, each
medium 10, each low 3; the score never drops below 0.

| Grade | Score | Meaning |
| --- | --- | --- |
| A | 90-100 | Clean. No significant attacker behaviour. |
| B | 80-89 | Mostly clean. Review the low and medium findings. |
| C | 70-79 | Suspicious activity present. Investigate. |
| D | 50-69 | Concerning. Treat the high findings as a possible incident. |
| F | 0-49 | Compromise indicators present. Treat as an incident now. |

## Usage

```
python3 windows_event_log_threat_hunter.py [-h] [--format {auto,jsonl,csv}]
    [--json] [--csv] [--min-severity {low,medium,high}]
    [--category CATEGORY] [--fail-on {high,medium,low,none}]
    [--version] [input]
```

- `input` — the event log file (`.jsonl` or `.csv`); `-` reads stdin.
- `--format` — `auto` (default) guesses from the first character:
  `{` means JSON lines, anything else means CSV.
- `--json` — print the full report as JSON (score, grade, events by
  ID, every finding with its MITRE technique and evidence).
- `--csv` — print one row per finding, for spreadsheets and tickets.
- `--min-severity` — only report findings at or above this severity.
- `--category` — only report one category (repeatable), for example
  `--category persistence --category credential-access`.
- `--fail-on` — exit 1 when findings at or above this severity are
  found, so the tool works as a gate in a script or pipeline.
  Default `none` (always exit 0 on a successful run).

Exit codes: `0` pass, `1` findings at or above `--fail-on`,
`2` usage or input error (missing file, empty input, bad JSON/CSV).

### Examples

```bash
# Only persistence findings, as JSON
python3 windows_event_log_threat_hunter.py events.jsonl \
  --category persistence --json

# Hide the noise, show medium and high only
python3 windows_event_log_threat_hunter.py events.jsonl --min-severity medium

# Pipe a live export straight in (PowerShell)
Get-WinEvent -LogName Security -MaxEvents 2000 |
  ConvertTo-Json -Compress |
  python3 windows_event_log_threat_hunter.py - --format jsonl
```

## Samples

Two realistic samples ship in `examples/`, each with the real saved
text, JSON and CSV output so you can check the tool's answers:

- **Attack chain** (`sample-attack-events.jsonl`, 21 events):
  an external RDP logon at 03:12, a 6-attempt brute force against
  `administrator`, a guessed-password logon, encoded PowerShell,
  a Mimikatz script block, LSASS access, a Word document launching
  PowerShell, a scheduled task, a service installed from
  `C:\Users\Public\`, an account added to Domain Admins, an ADMIN$
  access, an audit-policy change, a lockout, and finally the cleared
  Security log. Scores **0/100, grade F, 17 findings: 10 high,
  6 medium, 1 low**.
- **Clean working day** (`sample-clean-events.jsonl`, 10 events):
  normal logons, Chrome, Word, Excel, one mistyped password that is
  immediately followed by a successful logon, and a benign
  `Get-Process` in PowerShell. Scores **100/100, grade A, 0 findings**.

The samples are synthetic and the IP address `45.148.10.61` and the
hostnames are fictional.

## How the Correlation Works

Single events tell you little; sequences tell you the story. Three
rules look across the whole log:

1. **Brute force** groups failed logons (4625) by account and source
   IP and fires when 5 or more fall inside any 10-minute window.
2. **Success after brute force** fires when a successful logon (4624)
   for the same account lands within 15 minutes of 5 failed attempts.
3. **Password spraying** fires when one source IP fails against 5 or
   more different accounts (10+ failures total), the pattern that
   dodges account lockouts.

Each correlation fires at most once per account/source, so a long
attack does not flood the report with duplicates.

## Limitations

- The tool reads exports; it does not parse raw `.evtx` files. Export
  to JSON or CSV first (see above).
- Detection is signature-based, not behavioural: a novel technique
  with no matching rule is not reported, and a legitimate admin doing
  something that looks like an attack (installing a service, using
  RDP) is reported as a finding to check, not proof of compromise.
- Off-hours is judged against 07:00-19:00 on weekdays; shift work
  and other time zones will produce low-severity noise. Filter with
  `--min-severity medium` if that does not fit your environment.
- Timestamps are read as written in the export; mixed time zones in
  one file can confuse the correlation windows.

## Tests

36 tests, standard library `unittest` only, no pytest needed:

```bash
python3 tests/run_tests.py
```

The suite covers parsing (JSON lines, CSV, auto-detection, key
casing, bad input), every detection rule and its quiet cases, the
three correlation rules, scoring and grade boundaries, the JSON/CSV
output shapes, and the CLI exit codes. Two tests pin the shipped
samples: the attack sample must score exactly 0 with 17 findings,
and the clean sample exactly 100 with none.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Bug reports and feature
requests use the templates in `.github/ISSUE_TEMPLATE/`. Please do
not paste real event logs into issues: redact usernames, hostnames
and IP addresses first, or reproduce the problem with the synthetic
samples.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.
Event logs are sensitive data: this tool never sends anything
anywhere, it only reads the file you point it at.

## License

MIT. See [LICENSE](LICENSE).

## About the author

**Sajid Hussain Raza** — University Cyber Security Lecturer, AI
Security Engineer and AI Red Teamer, Director and Co-founder of
[Cyber Legends](https://cyberlegends.org), Lahore. This tool grew out
of SOC triage work: reading Windows event logs by hand after
incidents, and wanting the first pass to take seconds instead of an
afternoon.
