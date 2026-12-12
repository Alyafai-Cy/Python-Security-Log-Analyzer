import unittest
from datetime import datetime

from security_analyzer.reporter import generate_report


class TestReportGenerator(unittest.TestCase):

    def test_generate_report(self):
        events = [
            {
                "timestamp": datetime(2026, 12, 12, 10, 0, 0),
                "ip_address": "192.168.1.10",
                "status": "FAILED"
            },
            {
                "timestamp": datetime(2026, 12, 12, 10, 0, 10),
                "ip_address": "192.168.1.10",
                "status": "FAILED"
            },
            {
                "timestamp": datetime(2026, 12, 12, 10, 0, 20),
                "ip_address": "192.168.1.20",
                "status": "SUCCESS"
            }
        ]

        alerts = [
            {
                "ip_address": "192.168.1.10",
                "failed_attempts": 2,
                "window_seconds": 60,
                "alert_type": "BRUTE_FORCE"
            }
        ]

        report = generate_report(events, alerts, 1)

        self.assertIn("Total attempts: 3", report)
        self.assertIn("Failed attempts: 2", report)
        self.assertIn("Successful attempts: 1", report)
        self.assertIn("Unique IP addresses: 2", report)
        self.assertIn("Invalid log lines: 1", report)
        self.assertIn("BRUTE_FORCE", report)
        self.assertIn("192.168.1.10", report)

    def test_no_alerts(self):
        report = generate_report([], [], 0)

        self.assertIn(
            "No suspicious activity detected.",
            report
        )


if __name__ == "__main__":
    unittest.main()