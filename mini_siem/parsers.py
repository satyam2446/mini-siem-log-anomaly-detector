from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import List

from .models import AuthEvent, WebEvent

# Example: Dec  8 09:12:01 prod-web sshd[1024]: Failed password for invalid user admin from 198.51.100.42 port 51234 ssh2
SSH_FAILED_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"\S+\s+sshd\[\d+\]:\s+Failed password for (?:invalid user )?(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)"
)

SSH_ACCEPTED_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"\S+\s+sshd\[\d+\]:\s+Accepted (?:password|publickey) for (?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)"
)

SUDO_FAIL_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"\S+\s+sudo:.*?(?P<user>\S+)\s*:.*?(?:authentication failure|incorrect password attempts)"
)

# Combined Log Format: 203.0.113.15 - - [08/Dec/2026:09:15:10 +0000] "GET /admin HTTP/1.1" 404 162 "-" "sqlmap/1.8"
WEB_LOG_RE = re.compile(
    r'^(?P<ip>[0-9a-fA-F:.]+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+HTTP/[0-9.]+"\s+(?P<status>\d{3})\s+\S+\s+"[^"]*"\s+"(?P<ua>[^"]*)"'
)


def _parse_syslog_ts(month: str, day: str, time_str: str, year: int) -> datetime:
    return datetime.strptime(f"{year} {month} {int(day):02d} {time_str}", "%Y %b %d %H:%M:%S")


def parse_auth_log(path: Path, default_year: int = 2026) -> List[AuthEvent]:
    events: List[AuthEvent] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        m = SSH_FAILED_RE.match(line)
        if m:
            ts = _parse_syslog_ts(m.group("month"), m.group("day"), m.group("time"), default_year)
            events.append(AuthEvent(ts, "FAILED_LOGIN", m.group("user"), m.group("ip"), line))
            continue
        m = SSH_ACCEPTED_RE.match(line)
        if m:
            ts = _parse_syslog_ts(m.group("month"), m.group("day"), m.group("time"), default_year)
            events.append(AuthEvent(ts, "ACCEPTED_LOGIN", m.group("user"), m.group("ip"), line))
            continue
        m = SUDO_FAIL_RE.match(line)
        if m:
            ts = _parse_syslog_ts(m.group("month"), m.group("day"), m.group("time"), default_year)
            events.append(AuthEvent(ts, "SUDO_FAILURE", m.group("user"), "local", line))
    return events


def parse_web_log(path: Path) -> List[WebEvent]:
    events: List[WebEvent] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        m = WEB_LOG_RE.match(line)
        if not m:
            continue
        ts_raw = m.group("ts").split()[0]
        ts = datetime.strptime(ts_raw, "%d/%b/%Y:%H:%M:%S")
        events.append(
            WebEvent(
                timestamp=ts,
                source_ip=m.group("ip"),
                method=m.group("method"),
                path=m.group("path"),
                status_code=int(m.group("status")),
                user_agent=m.group("ua"),
                raw_line=line,
            )
        )
    return events
