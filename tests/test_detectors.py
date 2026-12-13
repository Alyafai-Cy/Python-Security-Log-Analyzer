
import unittest
from datetime import datetime, timedelta

from security_analyzer.detectors import (
    detect_brute_force,
    detect_password_spraying
)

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


class TestPasswordSprayingDetection(unittest.TestCase):


    def test_best_window_updates_attempt_count_when_account_count_ties(self):
        start = datetime(2026, 12, 13, 10, 0, 0)

        events = [
            {
                "ip_address": "192.168.1.50",
                "username": username,
                "timestamp": start + timedelta(seconds=seconds),
                "status": "FAILED"
            }
            for username, seconds in [
                ("admin", 0),
                ("ahmed", 10),
                ("sara", 20),
                ("admin", 100),
                ("ahmed", 110),
                ("sara", 120),
                ("admin", 130),
            ]
        ]

        alerts = detect_password_spraying(
            events,
            threshold=3,
            window_seconds=60
        )

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["targeted_accounts"], 3)
        self.assertEqual(alerts[0]["failed_attempts"], 4)


    def test_detect_password_spraying(self):
        start = datetime(2026, 12, 13, 10, 0, 0)

        usernames = ["admin", "ahmed", "sara", "mohammed", "khalid"]

        events = [
            {
                "ip_address": "192.168.1.50",
                "username": username,
                "timestamp": start + timedelta(seconds=i * 30),
                "status": "FAILED"
            }
            for i, username in enumerate(usernames)
        ]

        alerts = detect_password_spraying(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0]["alert_type"],
            "PASSWORD_SPRAYING"
        )
        self.assertEqual(alerts[0]["targeted_accounts"], 5)

    def test_no_alert_below_threshold(self):
        start = datetime(2026, 12, 13, 10, 0, 0)

        events = [
            {
                "ip_address": "192.168.1.50",
                "username": username,
                "timestamp": start + timedelta(seconds=i * 30),
                "status": "FAILED"
            }
            for i, username in enumerate(["admin", "ahmed", "sara", "khalid"])
        ]

        alerts = detect_password_spraying(events)

        self.assertEqual(len(alerts), 0)

    def test_success_attempts_are_ignored(self):
        start = datetime(2026, 12, 13, 10, 0, 0)

        events = [
            {
                "ip_address": "192.168.1.50",
                "username": f"user{i}",
                "timestamp": start + timedelta(seconds=i * 10),
                "status": "SUCCESS"
            }
            for i in range(6)
        ]

        alerts = detect_password_spraying(events)

        self.assertEqual(len(alerts), 0)

    def test_unknown_usernames_are_ignored(self):
        start = datetime(2026, 12, 13, 10, 0, 0)

        events = [
            {
                "ip_address": "192.168.1.50",
                "username": "UNKNOWN",
                "timestamp": start + timedelta(seconds=i * 10),
                "status": "FAILED"
            }
            for i in range(6)
        ]

        alerts = detect_password_spraying(events)

        self.assertEqual(len(alerts), 0)

    def test_multiple_ips_are_independent(self):
        start = datetime(2026, 12, 13, 10, 0, 0)

        events = []

        for ip in ["192.168.1.50", "192.168.1.60"]:
            for i in range(5):
                events.append({
                    "ip_address": ip,
                    "username": f"user{i}",
                    "timestamp": start + timedelta(seconds=i * 10),
                    "status": "FAILED"
                })

        alerts = detect_password_spraying(events)

        self.assertEqual(len(alerts), 2)

    def test_attempts_outside_time_window(self):
        start = datetime(2026, 12, 13, 10, 0, 0)

        events = [
            {
                "ip_address": "192.168.1.50",
                "username": f"user{i}",
                "timestamp": start + timedelta(seconds=i * 400),
                "status": "FAILED"
            }
            for i in range(5)
        ]

        alerts = detect_password_spraying(events)

        self.assertEqual(len(alerts), 0)


    def test_legacy_events_without_username_are_ignored(self):
        start = datetime(2026, 12, 13, 10, 0, 0)

        events = [
            {
                "ip_address": "192.168.1.50",
                "timestamp": start + timedelta(seconds=i * 10),
                "status": "FAILED"
            }
            for i in range(6)
        ]

        alerts = detect_password_spraying(events)

        self.assertEqual(alerts, [])


    def test_best_window_tracks_highest_attempt_count(self):
        start = datetime(2026, 12, 13, 10, 0, 0)

        events = [
            {
                "ip_address": "192.168.1.50",
                "username": username,
                "timestamp": start + timedelta(seconds=seconds),
                "status": "FAILED"
            }
            for username, seconds in [
                ("admin", 0),
                ("ahmed", 10),
                ("sara", 20),
                ("admin", 30),
                ("ahmed", 40),
                ("sara", 50),
                ("admin", 60),
            ]
        ]

        alerts = detect_password_spraying(
            events,
            threshold=3,
            window_seconds=300
        )

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["targeted_accounts"], 3)
        self.assertEqual(alerts[0]["failed_attempts"], 7)



if __name__ == "__main__":
    unittest.main()
