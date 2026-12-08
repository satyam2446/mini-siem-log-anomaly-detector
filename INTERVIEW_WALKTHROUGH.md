# Project 2 Interview Walkthrough
## Mini-SIEM Log Anomaly Detector CLI (Python)

### 45-Second Pitch
> "I built a zero-dependency Python Mini-SIEM CLI that parses Linux SSH/sudo auth logs and web server access logs to flag brute-force attacks, credential spraying, post-brute-force compromises, 404 directory scans, and SQLi/XSS/path-traversal probes. It uses a sliding time window (`collections.deque`) for O(n) brute-force correlation, escapes all untrusted log strings with `html.escape()` to prevent stored XSS in the HTML incident report, and runs full `unittest` checks in GitHub Actions CI."

### Key Viva & Interview Points
1. **Why a sliding time window instead of total failure counts?** Total counts create false positives over days of normal typos; a `deque` sliding window isolates concentrated bursts in linear O(n) time.
2. **Why escape logs in the HTML report?** Log injection / stored XSS is a classic real-world attack against security dashboards when raw HTTP paths or User-Agents contain `<script>` tags.
3. **Why correlate `SIEM-AUTH-003` (Critical)?** Failed brute-force noise is common on the internet, but a successful login from that exact IP afterward indicates active compromise and warrants immediate triage.
