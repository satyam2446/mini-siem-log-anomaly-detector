from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List

from .detectors import detect_auth_anomalies, detect_web_anomalies
from .models import SecurityAlert
from .parsers import parse_auth_log, parse_web_log
from .reporter import sort_alerts, write_html_report, write_json_report


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Mini-SIEM CLI Log Anomaly Detector")
    parser.add_argument("--auth-log", type=Path, help="Path to Linux SSH/sudo auth.log file")
    parser.add_argument("--web-log", type=Path, help="Path to Nginx/Apache combined access.log file")
    parser.add_argument("--out-dir", type=Path, default=Path("reports"), help="Output directory for JSON & HTML reports")
    parser.add_argument("--brute-threshold", type=int, default=5, help="Failed SSH attempts threshold within window")
    parser.add_argument("--window-minutes", type=int, default=5, help="Sliding window in minutes for brute-force detection")
    parser.add_argument("--scan-threshold", type=int, default=6, help="404 count threshold for directory scanning")
    args = parser.parse_args(argv)

    if not args.auth_log and not args.web_log:
        parser.error("Provide at least one of --auth-log or --web-log.")

    alerts: List[SecurityAlert] = []
    if args.auth_log:
        auth_events = parse_auth_log(args.auth_log)
        alerts.extend(
            detect_auth_anomalies(
                auth_events,
                brute_force_threshold=args.brute_threshold,
                window_minutes=args.window_minutes,
            )
        )

    if args.web_log:
        web_events = parse_web_log(args.web_log)
        alerts.extend(detect_web_anomalies(web_events, scan_404_threshold=args.scan_threshold))

    ordered = sort_alerts(alerts)
    write_json_report(ordered, args.out_dir / "incidents.json")
    write_html_report(ordered, args.out_dir / "incidents.html")

    print(f"=== Mini-SIEM Analysis Complete: {len(ordered)} alert(s) found ===")
    for alert in ordered:
        print(f"[{alert.severity}] {alert.rule_id} | {alert.source_ip} | {alert.title}: {alert.summary}")
    print(f"Reports written to: {args.out_dir}/incidents.json and {args.out_dir}/incidents.html")
    return 0


if __name__ == "__main__":
    sys.exit(main())
