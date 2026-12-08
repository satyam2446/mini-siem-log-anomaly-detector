from __future__ import annotations

import re
from collections import defaultdict, deque
from datetime import timedelta
from typing import Deque, Dict, List

from .models import AuthEvent, SecurityAlert, WebEvent

WEB_INJECTION_PATTERNS = [
    ("SQLi", re.compile(r"(?i)(union\s+select|or\s+1=1|'\s*or\s*'|--|%27|%20or%20|sleep\()")),
    ("XSS", re.compile(r"(?i)(<script|%3cscript|onerror=|onload=|javascript:)")),
    ("PathTraversal", re.compile(r"(?i)(\.\./|%2e%2e%2f|/etc/passwd|boot\.ini)")),
]


def detect_auth_anomalies(
    events: List[AuthEvent],
    brute_force_threshold: int = 5,
    window_minutes: int = 5,
    enum_user_threshold: int = 4,
) -> List[SecurityAlert]:
    alerts: List[SecurityAlert] = []
    failed_by_ip: Dict[str, List[AuthEvent]] = defaultdict(list)
    accepted_by_ip: Dict[str, List[AuthEvent]] = defaultdict(list)
    sudo_fails: List[AuthEvent] = []

    for ev in sorted(events, key=lambda e: e.timestamp):
        if ev.event_type == "FAILED_LOGIN":
            failed_by_ip[ev.source_ip].append(ev)
        elif ev.event_type == "ACCEPTED_LOGIN":
            accepted_by_ip[ev.source_ip].append(ev)
        elif ev.event_type == "SUDO_FAILURE":
            sudo_fails.append(ev)

    brute_force_ips = set()
    window = timedelta(minutes=window_minutes)

    for ip, fails in failed_by_ip.items():
        # 1. Sliding-window brute-force detection
        q: Deque[AuthEvent] = deque()
        peak_cluster: List[AuthEvent] = []
        for ev in fails:
            q.append(ev)
            while q and (ev.timestamp - q[0].timestamp) > window:
                q.popleft()
            if len(q) > len(peak_cluster):
                peak_cluster = list(q)

        if len(peak_cluster) >= brute_force_threshold:
            brute_force_ips.add(ip)
            alerts.append(
                SecurityAlert(
                    rule_id="SIEM-AUTH-001",
                    title="SSH Brute-Force Attack Detected",
                    severity="HIGH",
                    source_ip=ip,
                    event_count=len(peak_cluster),
                    first_seen=peak_cluster[0].timestamp.isoformat(),
                    last_seen=peak_cluster[-1].timestamp.isoformat(),
                    summary=f"{len(peak_cluster)} failed SSH logins within {window_minutes} minutes from {ip}.",
                    sample_evidence=[e.raw_line for e in peak_cluster[:3]],
                )
            )

        # 2. Username enumeration / credential spraying
        distinct_users = sorted({e.username for e in fails})
        if len(distinct_users) >= enum_user_threshold:
            alerts.append(
                SecurityAlert(
                    rule_id="SIEM-AUTH-002",
                    title="Account Enumeration / Password Spraying",
                    severity="MEDIUM",
                    source_ip=ip,
                    event_count=len(fails),
                    first_seen=fails[0].timestamp.isoformat(),
                    last_seen=fails[-1].timestamp.isoformat(),
                    summary=f"IP {ip} targeted {len(distinct_users)} distinct usernames ({', '.join(distinct_users[:5])}).",
                    sample_evidence=[e.raw_line for e in fails[:3]],
                )
            )

    # 3. Compromise correlation: successful login after brute-force from same IP
    for ip in brute_force_ips:
        if ip in accepted_by_ip:
            first_brute = failed_by_ip[ip][0].timestamp
            suspicious_successes = [e for e in accepted_by_ip[ip] if e.timestamp >= first_brute]
            if suspicious_successes:
                alerts.append(
                    SecurityAlert(
                        rule_id="SIEM-AUTH-003",
                        title="Potential Account Compromise (Login After Brute-Force)",
                        severity="CRITICAL",
                        source_ip=ip,
                        event_count=len(suspicious_successes),
                        first_seen=suspicious_successes[0].timestamp.isoformat(),
                        last_seen=suspicious_successes[-1].timestamp.isoformat(),
                        summary=f"IP {ip} succeeded in authenticating as '{suspicious_successes[0].username}' after brute-force activity.",
                        sample_evidence=[e.raw_line for e in suspicious_successes[:3]],
                    )
                )

    # 4. Repeated sudo privilege escalation failures
    if len(sudo_fails) >= 3:
        alerts.append(
            SecurityAlert(
                rule_id="SIEM-PRIV-001",
                title="Repeated Sudo Authentication Failures",
                severity="MEDIUM",
                source_ip="local",
                event_count=len(sudo_fails),
                first_seen=sudo_fails[0].timestamp.isoformat(),
                last_seen=sudo_fails[-1].timestamp.isoformat(),
                summary=f"{len(sudo_fails)} failed sudo attempts recorded on host.",
                sample_evidence=[e.raw_line for e in sudo_fails[:3]],
            )
        )

    return alerts


def detect_web_anomalies(
    events: List[WebEvent],
    scan_404_threshold: int = 6,
) -> List[SecurityAlert]:
    alerts: List[SecurityAlert] = []
    not_found_by_ip: Dict[str, List[WebEvent]] = defaultdict(list)
    injections_by_ip: Dict[str, List[tuple[str, WebEvent]]] = defaultdict(list)

    for ev in sorted(events, key=lambda e: e.timestamp):
        if ev.status_code == 404:
            not_found_by_ip[ev.source_ip].append(ev)
        for label, pattern in WEB_INJECTION_PATTERNS:
            if pattern.search(ev.path):
                injections_by_ip[ev.source_ip].append((label, ev))
                break

    for ip, misses in not_found_by_ip.items():
        if len(misses) >= scan_404_threshold:
            alerts.append(
                SecurityAlert(
                    rule_id="SIEM-WEB-001",
                    title="Web Directory Reconnaissance / 404 Scanning",
                    severity="MEDIUM",
                    source_ip=ip,
                    event_count=len(misses),
                    first_seen=misses[0].timestamp.isoformat(),
                    last_seen=misses[-1].timestamp.isoformat(),
                    summary=f"IP {ip} generated {len(misses)} HTTP 404 responses probing hidden endpoints.",
                    sample_evidence=[e.raw_line for e in misses[:3]],
                )
            )

    for ip, hits in injections_by_ip.items():
        labels = sorted({lbl for lbl, _ in hits})
        evs = [e for _, e in hits]
        alerts.append(
            SecurityAlert(
                rule_id="SIEM-WEB-002",
                title=f"Web Injection / Exploitation Probe ({', '.join(labels)})",
                severity="HIGH",
                source_ip=ip,
                event_count=len(evs),
                first_seen=evs[0].timestamp.isoformat(),
                last_seen=evs[-1].timestamp.isoformat(),
                summary=f"IP {ip} sent {len(evs)} malicious payload(s) matching {', '.join(labels)} signatures.",
                sample_evidence=[e.raw_line for e in evs[:3]],
            )
        )

    return alerts
