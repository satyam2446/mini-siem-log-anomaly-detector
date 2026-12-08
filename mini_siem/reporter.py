from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Dict, List

from .models import SecurityAlert

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def sort_alerts(alerts: List[SecurityAlert]) -> List[SecurityAlert]:
    return sorted(alerts, key=lambda a: (SEVERITY_ORDER.get(a.severity, 99), a.rule_id, a.source_ip))


def write_json_report(alerts: List[SecurityAlert], out_path: Path) -> None:
    ordered = sort_alerts(alerts)
    counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for a in ordered:
        counts[a.severity] = counts.get(a.severity, 0) + 1
    payload = {
        "total_alerts": len(ordered),
        "severity_counts": counts,
        "alerts": [a.to_dict() for a in ordered],
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def render_html_report(alerts: List[SecurityAlert]) -> str:
    """
    Renders an incident report while strictly escaping every untrusted log field
    with html.escape() to prevent stored XSS from attacker-crafted log entries.
    """
    ordered = sort_alerts(alerts)
    sev_colors = {
        "CRITICAL": "#991b1b",
        "HIGH": "#c2410c",
        "MEDIUM": "#a16207",
        "LOW": "#1d4ed8",
    }
    cards = []
    for a in ordered:
        color = sev_colors.get(a.severity, "#374151")
        evidence_items = "".join(
            f"<li><code>{html.escape(line, quote=True)}</code></li>" for line in a.sample_evidence
        )
        cards.append(
            f"<section class='card'>"
            f"<h2><span class='badge' style='background:{color}'>{html.escape(a.severity)}</span> "
            f"{html.escape(a.rule_id)} — {html.escape(a.title)}</h2>"
            f"<p><strong>Source IP:</strong> <code>{html.escape(a.source_ip)}</code> | "
            f"<strong>Events:</strong> {a.event_count} | "
            f"<strong>Window:</strong> {html.escape(a.first_seen)} to {html.escape(a.last_seen)}</p>"
            f"<p>{html.escape(a.summary)}</p>"
            f"<ul>{evidence_items}</ul>"
            f"</section>"
        )
    body_content = "".join(cards) if cards else "<p>No security anomalies detected.</p>"
    return (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        "<title>Mini-SIEM Incident Report</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;color:#111;padding:0 1rem}"
        ".card{border:1px solid #d1d5db;border-radius:8px;padding:1rem;margin-bottom:1rem;background:#fff}"
        ".badge{color:#fff;padding:2px 8px;border-radius:4px;font-size:0.8rem;margin-right:6px}"
        "code{background:#f3f4f6;padding:2px 4px;border-radius:3px;word-break:break-all}</style></head><body>"
        f"<h1>Mini-SIEM Security Incident Report</h1>"
        f"<p><strong>Total Alerts:</strong> {len(ordered)}</p>"
        f"{body_content}</body></html>"
    )


def write_html_report(alerts: List[SecurityAlert], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(render_html_report(alerts), encoding="utf-8")
