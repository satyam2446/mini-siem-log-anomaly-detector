from __future__ import annotations

import dataclasses
from datetime import datetime
from typing import Dict, List


@dataclasses.dataclass(frozen=True)
class AuthEvent:
    timestamp: datetime
    event_type: str  # FAILED_LOGIN, ACCEPTED_LOGIN, SUDO_FAILURE
    username: str
    source_ip: str
    raw_line: str


@dataclasses.dataclass(frozen=True)
class WebEvent:
    timestamp: datetime
    source_ip: str
    method: str
    path: str
    status_code: int
    user_agent: str
    raw_line: str


@dataclasses.dataclass(frozen=True)
class SecurityAlert:
    rule_id: str
    title: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    source_ip: str
    event_count: int
    first_seen: str
    last_seen: str
    summary: str
    sample_evidence: List[str]

    def to_dict(self) -> Dict[str, object]:
        return dataclasses.asdict(self)
