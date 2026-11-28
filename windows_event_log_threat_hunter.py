#!/usr/bin/env python3
"""Windows Event Log Threat Hunter.

Read Windows Security / System / PowerShell event logs exported as
JSON lines or CSV, check them against known attacker techniques, and
grade the log A-F with a plain-language explanation and fix for every
finding. The log is only read, never executed or modified.

Typical export: open Event Viewer, filter the Security log, choose
"Save Filtered Log File As..." and export as CSV, or use
``wevtutil qe Security /f:json`` / PowerShell ``Get-WinEvent`` and save
one JSON object per line. Sysmon and forwarded-event (WEF) exports in
the same shapes work too.

Usage:
    python windows_event_log_threat_hunter.py events.jsonl
    python windows_event_log_threat_hunter.py events.csv --json
    python windows_event_log_threat_hunter.py events.jsonl --min-severity medium
    python windows_event_log_threat_hunter.py events.jsonl --fail-on high

Exit codes: 0 = pass, 1 = findings at or above --fail-on, 2 = usage/input
error. Exit code 1 is the triage gate firing, not a crash.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

__version__ = "1.0.0"

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2}
SEVERITY_COST = {"high": 25, "medium": 10, "low": 3}
BRUTE_FORCE_THRESHOLD = 5          # failed logons...
BRUTE_FORCE_WINDOW = timedelta(minutes=10)   # ...inside this window
SUCCESS_AFTER_FAILURE_WINDOW = timedelta(minutes=15)
BUSINESS_HOURS_START = 7           # 07:00 local
BUSINESS_HOURS_END = 19            # 19:00 local (exclusive)


# ---------------------------------------------------------------------------
# Event model
# ---------------------------------------------------------------------------

@dataclass
class Event:
    """One normalised Windows event log record."""

    index: int                       # 1-based line/row number in the input
    event_id: int | None
    time: datetime | None
    computer: str = ""
    channel: str = ""
    account: str = ""                # TargetUserName / SubjectUserName
    source_ip: str = ""
    logon_type: str = ""
    process: str = ""
    parent_process: str = ""
    command_line: str = ""
    task_name: str = ""
    service_name: str = ""
    service_file: str = ""
    target: str = ""                 # TargetUserName for account changes
    group: str = ""
    script_block: str = ""
    raw: dict = field(default_factory=dict)

    def field(self, *names: str) -> str:
        """First non-empty value among the raw record's keys (any case)."""
        lowered = {str(k).lower(): v for k, v in self.raw.items()}
        for name in names:
            value = lowered.get(name.lower())
            if value not in (None, ""):
                return str(value)
        return ""


# Key aliases accepted for each field, so exports from Event Viewer,
# wevtutil, Get-WinEvent, Sysmon and WEF collectors all parse.
_FIELD_ALIASES = {
    "event_id": ["eventid", "event id", "id"],
    "time": ["timecreated", "time created", "timegenerated",
             "time generated", "timestamp", "dateandtime", "utc_time"],
    "computer": ["computer", "computername", "machine", "hostname"],
    "channel": ["channel", "logname", "log name"],
    "account": ["targetusername", "target user name", "accountname",
                "account name", "username", "user", "subjectusername",
                "subject user name"],
    "source_ip": ["sourcenetworkaddress", "source network address",
                  "ipaddress", "ip address", "clientaddress",
                  "sourceaddress"],
    "logon_type": ["logontype", "logon type"],
    "process": ["newprocessname", "new process name", "processname",
                "process name", "image", "process"],
    "parent_process": ["creatorprocessname", "creator process name",
                       "parentprocessname", "parent process name",
                       "parentimage"],
    "command_line": ["commandline", "command line", "processcommandline",
                     "process command line"],
    "task_name": ["taskname", "task name", "scheduledtaskname"],
    "service_name": ["servicename", "service name"],
    "service_file": ["servicefilename", "service file name",
                     "servicefile", "binarypathname", "imagepath",
                     "image path"],
    "target": ["membername", "member name", "targetusername",
               "target user name", "targetaccountname"],
    "group": ["targetgroupname", "target group name", "groupname",
              "group name"],
    "script_block": ["scriptblocktext", "script block text",
                     "scriptblock", "script block", "message"],
}

_TIME_FORMATS = (
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%m/%d/%Y %I:%M:%S %p",
    "%m/%d/%Y %H:%M:%S",
    "%d/%m/%Y %H:%M:%S",
)


def parse_time(value: str) -> datetime | None:
    """Parse the many timestamp shapes Windows exports produce."""
    value = value.strip()
    if not value:
        return None
    text = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
        return parsed.replace(tzinfo=None)
    except ValueError:
        pass
    for fmt in _TIME_FORMATS:
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    return None


def normalise_event(index: int, raw: dict) -> Event:
    """Map a raw record (any key casing) onto the Event model."""
    lowered = {str(k).strip().lower(): v for k, v in raw.items()}

    def pick(field: str) -> str:
        for alias in _FIELD_ALIASES[field]:
            value = lowered.get(alias)
            if value not in (None, ""):
                return str(value)
        return ""

    event_id_raw = pick("event_id")
    try:
        event_id = int(str(event_id_raw).strip())
    except (TypeError, ValueError):
        event_id = None
    return Event(
        index=index,
        event_id=event_id,
        time=parse_time(pick("time")),
        computer=pick("computer"),
        channel=pick("channel"),
        account=pick("account"),
        source_ip=pick("source_ip"),
        logon_type=pick("logon_type"),
        process=pick("process"),
        parent_process=pick("parent_process"),
        command_line=pick("command_line"),
        task_name=pick("task_name"),
        service_name=pick("service_name"),
        service_file=pick("service_file"),
        target=pick("target"),
        group=pick("group"),
        script_block=pick("script_block"),
        raw={str(k): v for k, v in raw.items()},
    )


# ---------------------------------------------------------------------------
# Input loading
# ---------------------------------------------------------------------------

def load_jsonl(text: str) -> list[dict]:
    """Parse one JSON object per line; blank lines are skipped."""
    records: list[dict] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"line {line_no}: not valid JSON ({exc})") from exc
        if not isinstance(record, dict):
            raise ValueError(f"line {line_no}: expected a JSON object")
        records.append(record)
    return records


def load_csv(text: str) -> list[dict]:
    """Parse an Event Viewer / wevtutil CSV export."""
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None:
        raise ValueError("empty CSV input")
    return [dict(row) for row in reader if any(
        value not in (None, "") for value in row.values())]


def load_events(text: str, fmt: str) -> list[Event]:
    """Load events from text in the requested (or auto-detected) format."""
    if fmt == "auto":
        stripped = text.lstrip()
        fmt = "jsonl" if stripped.startswith("{") else "csv"
    if fmt == "jsonl":
        records = load_jsonl(text)
    elif fmt == "csv":
        records = load_csv(text)
    else:
        raise ValueError(f"unknown format: {fmt}")
    return [normalise_event(i + 1, record) for i, record in enumerate(records)]


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str                    # low | medium | high
    category: str
    event_ids: list[int]
    explanation: str
    fix: str
    mitre: str = ""
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "event_ids": self.event_ids,
            "mitre_attck": self.mitre,
            "explanation": self.explanation,
            "fix": self.fix,
            "evidence": self.evidence,
        }


# ---------------------------------------------------------------------------
# Detection rules
# ---------------------------------------------------------------------------

OFFICE_PROCESSES = ("winword.exe", "excel.exe", "powerpnt.exe",
                    "outlook.exe", "msaccess.exe", "onenote.exe")
SCRIPT_HOSTS = ("wscript.exe", "cscript.exe", "mshta.exe",
                "powershell.exe", "pwsh.exe", "cmd.exe")
LOLBIN_NAMES = ("rundll32.exe", "regsvr32.exe", "mshta.exe",
                "certutil.exe", "bitsadmin.exe", "regasm.exe",
                "regsvcs.exe", "installutil.exe", "msbuild.exe")
DOWNLOAD_KEYWORDS = ("invoke-webrequest", "iwr ", "invoke-restmethod",
                     "downloadstring", "downloadfile", "net.webclient",
                     "bits transfer", "certutil", "-urlcache",
                     "start-bitstransfer")
CREDENTIAL_KEYWORDS = ("mimikatz", "sekurlsa", "lsass", "credential",
                       "dcsync", "ntds.dit", "shadow copy",
                       "vssadmin", "invoke-mimikatz",
                       "get-aduser", "dump credentials")
ENCODED_PATTERNS = (re.compile(r"-e(?:ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}",
                               re.IGNORECASE),
                    re.compile(r"frombase64string", re.IGNORECASE),
                    re.compile(r"\$env:.*\+.*\[char\]", re.IGNORECASE))
SUSPICIOUS_PATHS = ("\\users\\public\\", "\\programdata\\", "\\temp\\",
                    "\\appdata\\local\\temp\\", "\\appdata\\roaming\\",
                    "\\recycle", "\\perflogs\\")
PRIVILEGED_GROUPS = ("administrators", "domain admins",
                     "enterprise admins", "schema admins",
                     "account operators", "backup operators",
                     "server operators", "print operators")


def _basename(path: str) -> str:
    return path.replace("/", "\\").rsplit("\\", 1)[-1].lower()


def _contains(haystack: str, *needles: str) -> bool:
    lowered = haystack.lower()
    return any(needle in lowered for needle in needles)


def _is_private_ip(ip: str) -> bool:
    ip = ip.strip()
    return (ip.startswith("10.") or ip.startswith("192.168.")
            or ip.startswith("172.16.") or ip.startswith("172.17.")
            or ip.startswith("172.18.") or ip.startswith("172.19.")
            or ip.startswith("172.2") or ip.startswith("172.30.")
            or ip.startswith("172.31.") or ip in ("127.0.0.1", "::1")
            or ip.startswith("::ffff:10.") or ip.startswith("::ffff:192.168.")
            or ip == "-" or ip == "")


def rule_rdp_logon(event: Event) -> Finding | None:
    """4624 Type 10: an interactive RDP logon (T1021.001)."""
    if event.event_id != 4624 or event.logon_type.strip() != "10":
        return None
    severity = "high" if event.source_ip and not _is_private_ip(event.source_ip) else "medium"
    return Finding(
        rule_id="RDP-LOGON",
        title="Remote Desktop (RDP) logon",
        severity=severity,
        category="remote-access",
        event_ids=[event.index],
        mitre="T1021.001",
        explanation=(f"Account {event.account or 'unknown'} logged on over RDP"
                     + (f" from {event.source_ip}" if event.source_ip else "")
                     + (f" on {event.computer}" if event.computer else "")
                     + ". RDP is the most common initial-access path for"
                       " ransomware affiliates."),
        fix=("Confirm the logon was expected, restrict RDP to a VPN or"
             " gateway, require MFA, and check the source for other"
             " failed logons around the same time."),
        evidence=[f"Event 4624, Logon Type 10, account {event.account or '?'}"
                  + (f", source {event.source_ip}" if event.source_ip else "")],
    )


def rule_new_logon_type(event: Event) -> Finding | None:
    """4648: logon with explicit credentials (runas / stored creds)."""
    if event.event_id != 4648:
        return None
    return Finding(
        rule_id="EXPLICIT-CREDENTIALS",
        title="Logon attempted with explicit credentials",
        severity="medium",
        category="credential-access",
        event_ids=[event.index],
        mitre="T1078",
        explanation=(f"Account {event.account or 'unknown'} used explicit"
                     " credentials (runas or a stored credential) to log on"
                     " as another account. Attackers use this after stealing"
                     " a password to move laterally without logging on"
                     " interactively."),
        fix=("Check whether the user ran a legitimate admin task; if not,"
             " reset both accounts' passwords and look for the source"
             " process in event 4688."),
        evidence=[f"Event 4648, account {event.account or '?'}"],
    )


def rule_special_privileges(event: Event) -> Finding | None:
    """4672: special privileges assigned to a new logon."""
    if event.event_id != 4672:
        return None
    return Finding(
        rule_id="SPECIAL-PRIVILEGES",
        title="Special (admin-equivalent) privileges assigned at logon",
        severity="medium",
        category="privilege-escalation",
        event_ids=[event.index],
        mitre="T1078",
        explanation=(f"Account {event.account or 'unknown'} was assigned"
                     " administrator-equivalent privileges at logon. On a"
                     " workstation this is normal for admins; on a server,"
                     " or for a service account, it deserves a check."),
        fix=("Confirm the account is supposed to hold admin rights; remove"
             " standing admin rights where the job does not need them."),
        evidence=[f"Event 4672, account {event.account or '?'}"],
    )


def rule_account_created(event: Event) -> Finding | None:
    """4720: a user account was created (T1136)."""
    if event.event_id != 4720:
        return None
    return Finding(
        rule_id="ACCOUNT-CREATED",
        title="New user account created",
        severity="medium",
        category="persistence",
        event_ids=[event.index],
        mitre="T1136",
        explanation=(f"Account {event.target or event.account or 'unknown'}"
                     " was created. New accounts outside a joiner/change"
                     " process are a classic persistence technique."),
        fix=("Confirm the account was requested through the normal process;"
             " if not, disable it, check who created it, and audit its"
             " group memberships."),
        evidence=[f"Event 4720, new account {event.target or event.account or '?'}"],
    )


def rule_added_to_privileged_group(event: Event) -> Finding | None:
    """4728 / 4732 / 4756: member added to a privileged group."""
    if event.event_id not in (4728, 4732, 4756):
        return None
    group = event.group or event.raw.get("TargetGroupName", "")
    if group and group.lower() not in PRIVILEGED_GROUPS:
        return None
    return Finding(
        rule_id="PRIVILEGED-GROUP-ADD",
        title="Account added to a privileged group",
        severity="high",
        category="persistence",
        event_ids=[event.index],
        mitre="T1098",
        explanation=(f"Account {event.target or event.account or 'unknown'}"
                     f" was added to {group or 'a security group'}. This"
                     " turns a normal account into an admin account."),
        fix=("Confirm the change was authorised; if not, remove the"
             " account from the group immediately, reset its password,"
             " and find out who made the change."),
        evidence=[f"Event {event.event_id}, member {event.target or event.account or '?'}"
                  + (f", group {group}" if group else "")],
    )


def rule_account_locked(event: Event) -> Finding | None:
    """4740: an account was locked out (password spraying / brute force)."""
    if event.event_id != 4740:
        return None
    return Finding(
        rule_id="ACCOUNT-LOCKED",
        title="Account locked out after failed logons",
        severity="medium",
        category="credential-access",
        event_ids=[event.index],
        mitre="T1110",
        explanation=(f"Account {event.target or event.account or 'unknown'}"
                     " was locked out. Lockouts usually follow password"
                     " guessing; check whether the source also tried other"
                     " accounts."),
        fix=("Check the failed-logon events before the lockout, confirm the"
             " source, and review the lockout threshold if this happens"
             " often."),
        evidence=[f"Event 4740, account {event.target or event.account or '?'}"],
    )


def rule_audit_policy_changed(event: Event) -> Finding | None:
    """4719: system audit policy was changed (T1562.002)."""
    if event.event_id != 4719:
        return None
    return Finding(
        rule_id="AUDIT-POLICY-CHANGED",
        title="System audit policy changed",
        severity="medium",
        category="defense-evasion",
        event_ids=[event.index],
        mitre="T1562.002",
        explanation=("The audit policy was changed. Attackers lower auditing"
                     " so their later actions leave no trail."),
        fix=("Compare the policy against the baseline and restore it;"
             " find out who made the change and why."),
        evidence=[f"Event 4719 on {event.computer or 'unknown host'}"],
    )


def rule_log_cleared(event: Event) -> Finding | None:
    """1102 / 104: an event log was cleared (T1070.001)."""
    if event.event_id not in (1102, 104):
        return None
    return Finding(
        rule_id="LOG-CLEARED",
        title="Event log cleared",
        severity="high",
        category="defense-evasion",
        event_ids=[event.index],
        mitre="T1070.001",
        explanation=(f"The {event.channel or 'event'} log was cleared on"
                     f" {event.computer or 'unknown host'}. Clearing logs is"
                     " one of the clearest signs an intruder was there and"
                     " wanted to hide it."),
        fix=("Treat this as an incident: preserve any forwarded copies of"
             " the log, check for other signs of compromise on the host,"
             " and find out who cleared the log."),
        evidence=[f"Event {event.event_id}, log {event.channel or '?'}"
                  + (f", host {event.computer}" if event.computer else "")],
    )


def rule_scheduled_task(event: Event) -> Finding | None:
    """4698: a scheduled task was created (T1053.005)."""
    if event.event_id != 4698:
        return None
    return Finding(
        rule_id="SCHEDULED-TASK-CREATED",
        title="Scheduled task created",
        severity="medium",
        category="persistence",
        event_ids=[event.index],
        mitre="T1053.005",
        explanation=(f"A scheduled task {event.task_name or 'with no name'}"
                     " was created. Scheduled tasks are a common way to"
                     " keep access after a reboot."),
        fix=("Check the task's action and trigger: a task that runs a"
             " script from a temp folder or at every logon is suspicious;"
             " remove unauthorised tasks."),
        evidence=[f"Event 4698" + (f", task {event.task_name}" if event.task_name else "")],
    )


def rule_service_installed(event: Event) -> Finding | None:
    """4697 / 7045: a service was installed (T1543.003)."""
    if event.event_id not in (4697, 7045):
        return None
    binary = event.service_file or event.command_line
    suspicious = _contains(binary, *SUSPICIOUS_PATHS) or _contains(
        binary, "powershell", "cmd.exe", "rundll32", "mshta")
    return Finding(
        rule_id="SERVICE-INSTALLED",
        title="Service installed" + (" from a suspicious location" if suspicious else ""),
        severity="high" if suspicious else "medium",
        category="persistence",
        event_ids=[event.index],
        mitre="T1543.003",
        explanation=(f"Service {event.service_name or 'unnamed'} was"
                     f" installed{f' running {binary}' if binary else ''}."
                     " Attackers install services to run code as SYSTEM"
                     " and survive reboots."),
        fix=("Check the service binary: a service pointing at a script,"
             " a temp folder, or a LOLBin is not normal. Stop and remove"
             " unauthorised services."),
        evidence=[f"Event {event.event_id}, service {event.service_name or '?'}"
                  + (f", binary {binary}" if binary else "")],
    )


def rule_office_spawned_shell(event: Event) -> Finding | None:
    """4688: an Office app spawned a shell or script host (T1204.002)."""
    if event.event_id != 4688:
        return None
    parent = _basename(event.parent_process)
    child = _basename(event.process)
    if parent in OFFICE_PROCESSES and child in SCRIPT_HOSTS:
        return Finding(
            rule_id="OFFICE-SPAWNED-SHELL",
            title="Office application spawned a shell or script host",
            severity="high",
            category="execution",
            event_ids=[event.index],
            mitre="T1204.002",
            explanation=(f"{event.parent_process} started {event.process}."
                         " Documents do not normally launch shells; this is"
                         " how macro and phishing-document attacks run."),
            fix=("Isolate the host, find the document that was opened, and"
                 " check whether anything was downloaded or executed"
                 " afterwards."),
            evidence=[f"Event 4688, parent {event.parent_process}, child {event.process}"
                      + (f", command: {event.command_line}" if event.command_line else "")],
        )
    return None


def rule_lolbin_execution(event: Event) -> Finding | None:
    """4688: a living-off-the-land binary ran with suspicious arguments."""
    if event.event_id != 4688:
        return None
    child = _basename(event.process)
    if child not in LOLBIN_NAMES:
        return None
    command = event.command_line.lower()
    suspicious = (
        _contains(command, "http", "javascript:", "vbscript:", "shell",
                  "download", "urlcache", "bits", "regsvr32",
                  "-i ", "mshta")
        or _contains(event.process.lower(), *SUSPICIOUS_PATHS)
    )
    if not suspicious and child not in ("certutil.exe", "bitsadmin.exe", "mshta.exe"):
        return None
    return Finding(
        rule_id="LOLBIN-EXECUTION",
        title=f"Living-off-the-land binary executed: {child}",
        severity="high",
        category="defense-evasion",
        event_ids=[event.index],
        mitre="T1218",
        explanation=(f"{child} ran{f' with arguments: {event.command_line}' if event.command_line else ''}."
                     " These signed Windows tools are routinely abused to"
                     " download payloads and run code without dropping a"
                     " new executable."),
        fix=("Check the command line against the business need; block or"
             " alert on certutil / bitsadmin / mshta where they are not"
             " used legitimately."),
        evidence=[f"Event 4688, process {event.process}"
                  + (f", command: {event.command_line}" if event.command_line else "")],
    )


def rule_encoded_powershell(event: Event) -> Finding | None:
    """4688 / 4104: encoded or obfuscated PowerShell (T1140)."""
    text = f"{event.command_line} {event.script_block}"
    if event.event_id not in (4688, 4104):
        return None
    if not any(pattern.search(text) for pattern in ENCODED_PATTERNS):
        return None
    return Finding(
        rule_id="ENCODED-POWERSHELL",
        title="Encoded or obfuscated PowerShell",
        severity="high",
        category="defense-evasion",
        event_ids=[event.index],
        mitre="T1140",
        explanation=("PowerShell ran with an encoded command or a base64"
                     " payload. Encoding hides what the code actually does"
                     " from anyone reading the log."),
        fix=("Decode the payload in a sandbox (never run it) and read what"
             " it does; check the host for downloads, persistence, and"
             " other 4688 events nearby."),
        evidence=[f"Event {event.event_id}"
                  + (f", command: {event.command_line[:160]}" if event.command_line else "")
                  + (f", script block preview: {event.script_block[:160]}" if event.script_block else "")],
    )


def rule_download_cradle(event: Event) -> Finding | None:
    """4688 / 4104: a download cradle in a process or script block."""
    if event.event_id not in (4688, 4104):
        return None
    text = f"{event.command_line} {event.script_block}"
    if not _contains(text, *DOWNLOAD_KEYWORDS):
        return None
    return Finding(
        rule_id="DOWNLOAD-CRADLE",
        title="Download cradle in command line or script block",
        severity="high",
        category="command-and-control",
        event_ids=[event.index],
        mitre="T1105",
        explanation=("A command or script tried to download a file from the"
                     " network. Download cradles are how payloads arrive"
                     " after the first foothold."),
        fix=("Find the URL in the command, check whether the download"
             " succeeded, and look for the downloaded file on disk."),
        evidence=[f"Event {event.event_id}"
                  + (f", command: {event.command_line[:160]}" if event.command_line else "")],
    )


def rule_credential_keywords(event: Event) -> Finding | None:
    """4104 / 4688: credential-theft keywords (T1003)."""
    if event.event_id not in (4104, 4688):
        return None
    text = f"{event.command_line} {event.script_block}"
    if not _contains(text, *CREDENTIAL_KEYWORDS):
        return None
    return Finding(
        rule_id="CREDENTIAL-THEFT-KEYWORDS",
        title="Credential-theft keywords in script or command",
        severity="high",
        category="credential-access",
        event_ids=[event.index],
        mitre="T1003.001",
        explanation=("A script or command references credential dumping"
                     " (LSASS, Mimikatz, DCSync, NTDS). This is the step"
                     " attackers take before moving to other machines."),
        fix=("Assume the credentials on this host are exposed: reset the"
             " affected passwords, enable Credential Guard, and check for"
             " lateral movement."),
        evidence=[f"Event {event.event_id}"
                  + (f", script preview: {event.script_block[:160]}" if event.script_block else "")
                  + (f", command: {event.command_line[:160]}" if event.command_line else "")],
    )


def rule_lsass_access(event: Event) -> Finding | None:
    """4656 / 4663: a process opened LSASS (T1003.001)."""
    if event.event_id not in (4656, 4663):
        return None
    target = event.field("objectname", "object name", "processname",
                         "process name")
    if "lsass" not in target.lower():
        return None
    return Finding(
        rule_id="LSASS-ACCESS",
        title="Process accessed LSASS memory",
        severity="high",
        category="credential-access",
        event_ids=[event.index],
        mitre="T1003.001",
        explanation=(f"{event.process or 'A process'} opened LSASS"
                     " (the process that holds logon credentials). Only"
                     " security tools should touch LSASS."),
        fix=("Identify the process; if it is not an approved security"
             " product, isolate the host and reset the credentials that"
             " were in memory."),
        evidence=[f"Event {event.event_id}, process {event.process or '?'}"
                  + (f", object {target}" if target else "")],
    )


def rule_admin_share_access(event: Event) -> Finding | None:
    """5140 / 5145: access to an admin share (T1021.002)."""
    if event.event_id not in (5140, 5145):
        return None
    share = event.field("sharename", "share name", "objectname",
                        "object name")
    if not _contains(share, "admin$", "c$", "ipc$"):
        return None
    return Finding(
        rule_id="ADMIN-SHARE-ACCESS",
        title="Administrative share accessed",
        severity="medium",
        category="lateral-movement",
        event_ids=[event.index],
        mitre="T1021.002",
        explanation=(f"Account {event.account or 'unknown'} accessed the"
                     f" {share or 'admin'} share"
                     + (f" from {event.source_ip}" if event.source_ip else "")
                     + ". Admin shares are how attackers copy tools and"
                       " move between machines."),
        fix=("Confirm the access was a legitimate admin task; otherwise"
             " check the source host for compromise."),
        evidence=[f"Event {event.event_id}, share {share or '?'}"
                  + (f", account {event.account}" if event.account else "")],
    )


def rule_off_hours_logon(event: Event) -> Finding | None:
    """4624: successful logon outside business hours."""
    if event.event_id != 4624 or event.time is None:
        return None
    if BUSINESS_HOURS_START <= event.time.hour < BUSINESS_HOURS_END:
        return None
    if event.time.weekday() >= 5:      # weekend logons are routine for some
        return None
    return Finding(
        rule_id="OFF-HOURS-LOGON",
        title="Successful logon outside business hours",
        severity="low",
        category="initial-access",
        event_ids=[event.index],
        mitre="T1078",
        explanation=(f"Account {event.account or 'unknown'} logged on at"
                     f" {event.time.strftime('%H:%M')} (type"
                     f" {event.logon_type or 'unknown'}). Off-hours logons"
                     " are worth a glance, especially for service accounts."),
        fix=("Confirm the logon matches real work; repeated off-hours"
             " logons from one account deserve a closer look."),
        evidence=[f"Event 4624 at {event.time.isoformat()}"
                  + (f", account {event.account}" if event.account else "")],
    )


PER_EVENT_RULES = (
    rule_rdp_logon,
    rule_new_logon_type,
    rule_special_privileges,
    rule_account_created,
    rule_added_to_privileged_group,
    rule_account_locked,
    rule_audit_policy_changed,
    rule_log_cleared,
    rule_scheduled_task,
    rule_service_installed,
    rule_office_spawned_shell,
    rule_lolbin_execution,
    rule_encoded_powershell,
    rule_download_cradle,
    rule_credential_keywords,
    rule_lsass_access,
    rule_admin_share_access,
    rule_off_hours_logon,
)


# ---------------------------------------------------------------------------
# Correlation rules (need more than one event)
# ---------------------------------------------------------------------------

def rule_brute_force(events: list[Event]) -> list[Finding]:
    """4625 bursts: 5+ failed logons for one account in 10 minutes."""
    failures = [e for e in events if e.event_id == 4625 and e.time is not None]
    by_key: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for event in failures:
        by_key[(event.account.lower(), event.source_ip)].append(event)
    findings: list[Finding] = []
    for (account, source_ip), group in by_key.items():
        group.sort(key=lambda e: e.time)
        for start in range(len(group)):
            window = [e for e in group[start:]
                      if e.time - group[start].time <= BRUTE_FORCE_WINDOW]
            if len(window) >= BRUTE_FORCE_THRESHOLD:
                findings.append(Finding(
                    rule_id="BRUTE-FORCE",
                    title="Password brute force: repeated failed logons",
                    severity="high",
                    category="credential-access",
                    event_ids=[e.index for e in window],
                    mitre="T1110.001",
                    explanation=(f"{len(window)} failed logons for account"
                                 f" {account or 'unknown'}"
                                 + (f" from {source_ip}" if source_ip else "")
                                 + f" within {BRUTE_FORCE_WINDOW.seconds // 60}"
                                   " minutes. This is password guessing, not"
                                   " typos."),
                    fix=("Block or rate-limit the source, reset the account"
                         " password if any attempt succeeded, and check"
                         " whether other accounts were tried from the same"
                         " source."),
                    evidence=[f"{len(window)} x Event 4625, account {account or '?'}"
                              + (f", source {source_ip}" if source_ip else "")
                              + f", {window[0].time.isoformat()} to "
                              + f"{window[-1].time.isoformat()}"],
                ))
                break
    return findings


def rule_success_after_brute_force(events: list[Event]) -> list[Finding]:
    """4624 success for an account that just failed repeatedly (T1110)."""
    failures = [e for e in events if e.event_id == 4625 and e.time is not None]
    successes = [e for e in events if e.event_id == 4624 and e.time is not None]
    findings: list[Finding] = []
    for success in successes:
        prior = [f for f in failures
                 if f.account.lower() == success.account.lower()
                 and timedelta(0) <= success.time - f.time
                 <= SUCCESS_AFTER_FAILURE_WINDOW]
        if len(prior) >= BRUTE_FORCE_THRESHOLD:
            findings.append(Finding(
                rule_id="SUCCESS-AFTER-BRUTE-FORCE",
                title="Successful logon after repeated failures: password guessed",
                severity="high",
                category="credential-access",
                event_ids=[success.index] + [f.index for f in prior],
                mitre="T1110.001",
                explanation=(f"Account {success.account} logged on"
                             f" successfully at {success.time.isoformat()}"
                             f" after {len(prior)} failed attempts in the"
                             " previous 15 minutes. The password was most"
                             " likely guessed."),
                fix=("Treat this as a compromise: reset the password, end"
                     " the session, check what the account did after the"
                     " logon, and block the source."),
                evidence=[f"Event 4624 at {success.time.isoformat()}, account {success.account}"
                          + (f", source {success.source_ip}" if success.source_ip else "")
                          + f", after {len(prior)} failed logons"],
            ))
    return findings


def rule_repeated_failures_different_accounts(events: list[Event]) -> list[Finding]:
    """4625: many failures from one source across many accounts (spraying)."""
    failures = [e for e in events if e.event_id == 4625 and e.time is not None
                and e.source_ip]
    by_source: dict[str, list[Event]] = defaultdict(list)
    for event in failures:
        by_source[event.source_ip].append(event)
    findings: list[Finding] = []
    for source_ip, group in by_source.items():
        accounts = {e.account.lower() for e in group if e.account}
        if len(accounts) >= 5 and len(group) >= 10:
            findings.append(Finding(
                rule_id="PASSWORD-SPRAYING",
                title="Password spraying: one source tried many accounts",
                severity="high",
                category="credential-access",
                event_ids=[e.index for e in group],
                mitre="T1110.003",
                explanation=(f"Source {source_ip} produced {len(group)}"
                             f" failed logons across {len(accounts)}"
                             " different accounts. Spraying one common"
                             " password across many accounts avoids lockouts."),
                fix=("Block the source, review the accounts that were"
                     " tried, and force password resets for any that later"
                     " logged on successfully."),
                evidence=[f"{len(group)} x Event 4625 from {source_ip}, "
                          f"{len(accounts)} accounts targeted"],
            ))
    return findings


CORRELATION_RULES = (
    rule_brute_force,
    rule_success_after_brute_force,
    rule_repeated_failures_different_accounts,
)


# ---------------------------------------------------------------------------
# Analysis and scoring
# ---------------------------------------------------------------------------

@dataclass
class Report:
    events_total: int
    events_by_id: dict[int, int]
    findings: list[Finding]
    score: int
    grade: str
    categories: Counter = field(default_factory=Counter)
    severities: Counter = field(default_factory=Counter)

    def to_dict(self) -> dict:
        return {
            "tool": "windows-event-log-threat-hunter",
            "version": __version__,
            "events_analysed": self.events_total,
            "events_by_id": {str(k): v for k, v in sorted(self.events_by_id.items())},
            "score": self.score,
            "grade": self.grade,
            "findings": [f.to_dict() for f in self.findings],
            "summary": {
                "by_severity": dict(self.severities),
                "by_category": dict(self.categories),
            },
        }


def grade_for(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def analyse(events: list[Event], min_severity: str = "low",
             categories: set[str] | None = None) -> Report:
    """Run every rule over the events and build the report."""
    findings: list[Finding] = []
    for event in events:
        for rule in PER_EVENT_RULES:
            finding = rule(event)
            if finding is not None:
                findings.append(finding)
    for rule in CORRELATION_RULES:
        findings.extend(rule(events))

    min_level = SEVERITY_ORDER[min_severity]
    findings = [f for f in findings
                if SEVERITY_ORDER[f.severity] >= min_level]
    if categories:
        findings = [f for f in findings if f.category in categories]

    # Highest severity first, then rule, then first event.
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.rule_id,
                                 f.event_ids[0] if f.event_ids else 0))

    total_cost = sum(SEVERITY_COST[f.severity] for f in findings)
    score = max(0, 100 - total_cost)
    return Report(
        events_total=len(events),
        events_by_id=dict(sorted(Counter(
            e.event_id for e in events if e.event_id is not None).items())),
        findings=findings,
        score=score,
        grade=grade_for(score),
        categories=Counter(f.category for f in findings),
        severities=Counter(f.severity for f in findings),
    )


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

GRADE_VERDICT = {
    "A": "Clean. No significant attacker behaviour in this log.",
    "B": "Mostly clean. Review the low and medium findings below.",
    "C": "Suspicious activity present. Investigate the medium findings.",
    "D": "Concerning. Treat the high findings as a possible incident.",
    "F": "Compromise indicators present. Treat as an incident now.",
}


def render_text(report: Report) -> str:
    lines = [
        "Windows Event Log Threat Hunter",
        "=" * 33,
        "",
        f"Events analysed: {report.events_total}",
        f"Score: {report.score}/100  Grade: {report.grade}",
        GRADE_VERDICT[report.grade],
        "",
    ]
    if report.events_by_id:
        summary = ", ".join(f"{eid}: {count}"
                            for eid, count in report.events_by_id.items())
        lines.append(f"Events by ID: {summary}")
        lines.append("")
    if not report.findings:
        lines.append("No findings. Nothing in this log matched a known"
                     " attacker technique.")
        return "\n".join(lines) + "\n"
    for finding in report.findings:
        lines.append(f"[{finding.severity.upper()}] {finding.title}")
        lines.append(f"  Rule: {finding.rule_id}"
                     + (f"  MITRE ATT&CK: {finding.mitre}" if finding.mitre else ""))
        lines.append(f"  Category: {finding.category}"
                     f"  Events: {', '.join(str(i) for i in finding.event_ids)}")
        lines.append(f"  What it means: {finding.explanation}")
        lines.append(f"  What to do: {finding.fix}")
        for evidence in finding.evidence:
            lines.append(f"  Evidence: {evidence}")
        lines.append("")
    return "\n".join(lines)


def render_csv(report: Report) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["rule_id", "title", "severity", "category",
                     "mitre_attck", "event_ids", "explanation", "fix",
                     "evidence"])
    for finding in report.findings:
        writer.writerow([
            finding.rule_id, finding.title, finding.severity,
            finding.category, finding.mitre,
            ";".join(str(i) for i in finding.event_ids),
            finding.explanation, finding.fix,
            " | ".join(finding.evidence),
        ])
    return buffer.getvalue()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="windows_event_log_threat_hunter.py",
        description="Grade a Windows event log export for attacker"
                    " techniques. The log is only read, never executed.",
    )
    parser.add_argument("input", nargs="?", default="-",
                        help="event log file (.jsonl or .csv); '-' reads stdin")
    parser.add_argument("--format", choices=["auto", "jsonl", "csv"],
                        default="auto", help="input format (default: auto)")
    parser.add_argument("--json", action="store_true",
                        help="print the full report as JSON")
    parser.add_argument("--csv", action="store_true",
                        help="print one row per finding as CSV")
    parser.add_argument("--min-severity", choices=["low", "medium", "high"],
                        default="low", help="lowest severity to report")
    parser.add_argument("--category", action="append", default=[],
                        help="only report this category (repeatable)")
    parser.add_argument("--fail-on", choices=["high", "medium", "low", "none"],
                        default="none",
                        help="exit 1 when findings at or above this severity"
                             " are found (default: none)")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.input == "-":
            text = sys.stdin.read()
        else:
            with open(args.input, encoding="utf-8-sig") as handle:
                text = handle.read()
    except OSError as exc:
        print(f"error: cannot read input: {exc}", file=sys.stderr)
        return 2
    if not text.strip():
        print("error: input is empty", file=sys.stderr)
        return 2
    try:
        events = load_events(text, args.format)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not events:
        print("error: no events found in input", file=sys.stderr)
        return 2

    report = analyse(events, min_severity=args.min_severity,
                     categories=set(args.category) or None)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    elif args.csv:
        print(render_csv(report), end="")
    else:
        print(render_text(report), end="")

    if args.fail_on != "none":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] >= threshold for f in report.findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
