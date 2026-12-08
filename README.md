# Mini-SIEM Log Anomaly Detector CLI

A **zero-dependency Python 3** modular security log analysis CLI that ingests Linux SSH/sudo auth logs and Nginx/Apache web access logs, correlates attack patterns, and generates structured JSON and XSS-safe HTML incident reports.

## Detection Rules

| Rule ID | Severity | Detection Logic |
| :--- | :--- | :--- |
| `SIEM-AUTH-001` | HIGH | Sliding-window SSH brute-force detection (>=5 failures within 5 minutes per IP) |
| `SIEM-AUTH-002` | MEDIUM | Account enumeration / password spraying (>=4 distinct usernames probed by one IP) |
| `SIEM-AUTH-003` | CRITICAL | Potential compromise correlation (successful SSH login from an IP following brute-force activity) |
| `SIEM-PRIV-001` | MEDIUM | Repeated local `sudo` privilege escalation authentication failures |
| `SIEM-WEB-001` | MEDIUM | Web directory reconnaissance / 404 endpoint scanning bursts |
| `SIEM-WEB-002` | HIGH | Web exploitation probes (SQL injection, XSS, and path traversal signatures) |

## Security-by-Design Highlights

* **Stored-XSS Prevention:** Attackers routinely inject `<script>` payloads into HTTP User-Agent or query strings hoping to execute inside SOC dashboards. Every untrusted log field is escaped via `html.escape(..., quote=True)` before rendering `incidents.html`.
* **Zero Third-Party Dependencies:** Runs on any standard Python 3.10+ environment without external packages, eliminating supply-chain bloat.
* **Automated Verification:** Covered by `unittest` suites testing sliding windows, correlation logic, CLI output, and XSS neutralization, automated via GitHub Actions CI.

## Quick Start

```bash
# 1. Run unit tests
python3 -m unittest discover -s tests -v

# 2. Analyze sample auth + web logs and output JSON & HTML reports
python3 -m mini_siem --auth-log sample_logs/auth.log --web-log sample_logs/access.log --out-dir reports
```
