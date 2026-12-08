import json
import tempfile
import unittest
from pathlib import Path

from mini_siem.cli import main
from mini_siem.detectors import detect_auth_anomalies, detect_web_anomalies
from mini_siem.parsers import parse_auth_log, parse_web_log
from mini_siem.reporter import render_html_report

ROOT = Path(__file__).resolve().parent.parent


class MiniSiemTests(unittest.TestCase):
    def test_auth_detectors_catch_brute_force_enum_compromise_and_sudo(self):
        events = parse_auth_log(ROOT / "sample_logs" / "auth.log")
        alerts = detect_auth_anomalies(events)
        rule_ids = {a.rule_id for a in alerts}
        self.assertIn("SIEM-AUTH-001", rule_ids)
        self.assertIn("SIEM-AUTH-002", rule_ids)
        self.assertIn("SIEM-AUTH-003", rule_ids)
        self.assertIn("SIEM-PRIV-001", rule_ids)

    def test_web_detectors_catch_404_scanning_and_injection_probes(self):
        events = parse_web_log(ROOT / "sample_logs" / "access.log")
        alerts = detect_web_anomalies(events)
        rule_ids = {a.rule_id for a in alerts}
        self.assertIn("SIEM-WEB-001", rule_ids)
        self.assertIn("SIEM-WEB-002", rule_ids)

    def test_html_reporter_neutralizes_xss_payloads_from_logs(self):
        events = parse_web_log(ROOT / "sample_logs" / "access.log")
        alerts = detect_web_anomalies(events)
        html_doc = render_html_report(alerts)
        self.assertNotIn("<script>alert('xss')</script>", html_doc)
        self.assertIn("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;", html_doc)

    def test_cli_generates_json_and_html_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            rc = main([
                "--auth-log", str(ROOT / "sample_logs" / "auth.log"),
                "--web-log", str(ROOT / "sample_logs" / "access.log"),
                "--out-dir", str(out_dir),
            ])
            self.assertEqual(rc, 0)
            json_data = json.loads((out_dir / "incidents.json").read_text(encoding="utf-8"))
            self.assertGreaterEqual(json_data["total_alerts"], 6)
            self.assertTrue((out_dir / "incidents.html").exists())


if __name__ == "__main__":
    unittest.main()
