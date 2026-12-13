

import unittest
from datetime import datetime

from security_analyzer.parser import parse_log_line


class TestLogParser(unittest.TestCase):

    def test_valid_log_line(self):
        line = "2026-12-11 10:00:01,192.168.1.10,FAILED"

        result = parse_log_line(line)

        self.assertIsNotNone(result)
        self.assertEqual(result["ip_address"], "192.168.1.10")
        self.assertEqual(result["username"], "UNKNOWN")
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(
            result["timestamp"],
            datetime(2026, 12, 11, 10, 0, 1)
        )

    def test_valid_version_4_log_line(self):
        line = "2026-12-11 10:00:01,192.168.1.10,admin,FAILED"

        result = parse_log_line(line)

        self.assertIsNotNone(result)
        self.assertEqual(result["username"], "admin")
        self.assertEqual(result["ip_address"], "192.168.1.10")
        self.assertEqual(result["status"], "FAILED")

    def test_invalid_username_empty(self):
        line = "2026-12-11 10:00:01,192.168.1.10,,FAILED"

        self.assertIsNone(parse_log_line(line))

    def test_invalid_username_special_characters(self):
        line = "2026-12-11 10:00:01,192.168.1.10,admin@123,FAILED"

        self.assertIsNone(parse_log_line(line))

    def test_invalid_ip(self):
        line = "2026-12-11 10:00:01,999.999.1.1,FAILED"

        self.assertIsNone(parse_log_line(line))

    def test_invalid_timestamp(self):
        line = "not-a-date,192.168.1.10,FAILED"

        self.assertIsNone(parse_log_line(line))

    def test_invalid_status(self):
        line = "2026-12-11 10:00:01,192.168.1.10,UNKNOWN"

        self.assertIsNone(parse_log_line(line))

    def test_incomplete_line(self):
        line = "2026-12-11 10:00:01,192.168.1.10"

        self.assertIsNone(parse_log_line(line))

    def test_empty_lines_are_ignored(self):
        import tempfile
        import os

        content = (
            "2026-12-11 10:00:01,192.168.1.10,FAILED\n"
            "\n"
            "2026-12-11 10:00:05,192.168.1.20,SUCCESS\n"
            "\n"
        )

        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            delete=False
        ) as temp_file:
            temp_file.write(content)
            temp_filename = temp_file.name

        try:
            from security_analyzer.parser import parse_log_file

            events, invalid_lines = parse_log_file(temp_filename)

            self.assertEqual(len(events), 2)
            self.assertEqual(invalid_lines, 0)

        finally:
            os.remove(temp_filename)


if __name__ == "__main__":
    unittest.main()
