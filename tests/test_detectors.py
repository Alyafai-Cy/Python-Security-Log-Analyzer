
import unittest
from datetime import datetime, timedelta

from security_analyzer.detectors import detect_brute_force


class TestBruteForceDetection(unittest.TestCase):

    def test_detect_brute_force(self):
        start = datetime(2026, 12, 12, 10, 0, 0)

        events = [
            {
                "ip_address": "192.168.1.10",
                "timestamp": start,
                "status": "FAILED"
            },
            {
                "ip_address": "192.168.1.10",
                "timestamp": start + timedelta(seconds=15),
                "status": "FAILED"
            },
            {
                "ip_address": "192.168.1.10",
                "timestamp": start + timedelta(seconds=30),
                "status": "FAILED"
            }
        ]

        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["ip_address"], "192.168.1.10")

    def test_no_alert_for_spread_attempts(self):
        start = datetime(2026, 12, 12, 10, 0, 0)

        events = [
            {
                "ip_address": "192.168.1.20",
                "timestamp": start,
                "status": "FAILED"
            },
            {
                "ip_address": "192.168.1.20",
                "timestamp": start + timedelta(seconds=90),
                "status": "FAILED"
            },
            {
                "ip_address": "192.168.1.20",
                "timestamp": start + timedelta(seconds=180),
                "status": "FAILED"
            }
        ]

        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 0)


    def test_exact_time_window_boundary(self):
        start = datetime(2026, 12, 12, 10, 0, 0)

        events = [
            {
                "ip_address": "192.168.1.30",
                "timestamp": start,
                "status": "FAILED"
            },
            {
                "ip_address": "192.168.1.30",
                "timestamp": start + timedelta(seconds=30),
                "status": "FAILED"
            },
            {
                "ip_address": "192.168.1.30",
                "timestamp": start + timedelta(seconds=60),
                "status": "FAILED"
            }
        ]

        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 1)

    def test_multiple_ips_are_independent(self):
        start = datetime(2026, 12, 12, 10, 0, 0)

        events = []

        for ip in ["192.168.1.10", "192.168.1.20"]:
            for seconds in [0, 10, 20]:
                events.append({
                    "ip_address": ip,
                    "timestamp": start + timedelta(seconds=seconds),
                    "status": "FAILED"
                })

        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 2)

    def test_success_attempts_are_ignored(self):
        start = datetime(2026, 12, 12, 10, 0, 0)

        events = [
            {
                "ip_address": "192.168.1.40",
                "timestamp": start,
                "status": "FAILED"
            },
            {
                "ip_address": "192.168.1.40",
                "timestamp": start + timedelta(seconds=10),
                "status": "SUCCESS"
            },
            {
                "ip_address": "192.168.1.40",
                "timestamp": start + timedelta(seconds=20),
                "status": "FAILED"
            }
        ]

        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 0)

    def test_reports_all_attempts_in_detection_window(self):
        start = datetime(2026, 12, 12, 10, 0, 0)

        events = [
            {
                "ip_address": "192.168.1.40",
                "timestamp": start + timedelta(seconds=seconds),
                "status": "FAILED"
            }
            for seconds in [0, 5, 10, 15]
        ]

        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["failed_attempts"], 4)




if __name__ == "__main__":
    unittest.main()
