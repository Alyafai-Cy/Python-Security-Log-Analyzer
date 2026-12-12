
import unittest
import os

from main import is_valid_ip, analyze_logs


class TestSecurityAnalyzer(unittest.TestCase):

    def setUp(self):
        self.test_file = "test_security.log"

        with open(self.test_file, "w") as file:
            file.write("2026-12-11 10:00:01,192.168.1.10,FAILED\n")
            file.write("2026-12-11 10:00:05,192.168.1.10,FAILED\n")
            file.write("2026-12-11 10:00:09,192.168.1.10,FAILED\n")
            file.write("2026-12-11 10:01:15,192.168.1.20,SUCCESS\n")
            file.write("2026-12-11 10:02:10,999.999.1.1,FAILED\n")

    def tearDown(self):
        if os.path.exists(self.test_file):
            os.remove(self.test_file)

    def test_valid_ip(self):
        self.assertTrue(is_valid_ip("192.168.1.10"))

    def test_invalid_ip(self):
        self.assertFalse(is_valid_ip("999.999.1.1"))

    def test_analyze_logs(self):
        failed, successful = analyze_logs(self.test_file)

        self.assertEqual(failed["192.168.1.10"], 3)
        self.assertEqual(successful["192.168.1.20"], 1)
        self.assertEqual(len(failed), 1)


if __name__ == "__main__":
    unittest.main()
