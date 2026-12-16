"""Automatic tests for validation, authentication, parsing and analysis."""
import tempfile
import unittest
from pathlib import Path

from models.log_model import LogRecord
from security.analyser import LogAnalyser
from security.authentication import Authenticator
from security.validator import validate_ip
from storage.file_storage import FileStorage
from storage.log_reader import parse_log_line


class SecurityLogAnalyserTests(unittest.TestCase):
    """Check the core features of the Security Log Analyser."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.storage = FileStorage(self.temp_dir.name)
        self.auth = Authenticator(self.storage)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_valid_ipv4_is_accepted(self):
        self.assertTrue(validate_ip("192.0.2.1"))

    def test_invalid_ip_is_rejected(self):
        self.assertFalse(validate_ip("999.999.1.1"))

    def test_failed_login_is_counted(self):
        records = [
            LogRecord(__import__("datetime").datetime.now(), "192.0.2.1", "LOGIN", "FAILED"),
            LogRecord(__import__("datetime").datetime.now(), "192.0.2.1", "LOGIN", "FAILED"),
        ]
        result = LogAnalyser(threshold=2).analyse(records)
        self.assertEqual(result["failed_logins"], 2)
        self.assertEqual(result["suspicious_ips"]["192.0.2.1"], 2)

    def test_successful_login_is_counted(self):
        record = LogRecord(__import__("datetime").datetime.now(), "192.0.2.2", "LOGIN", "SUCCESS")
        result = LogAnalyser().analyse([record])
        self.assertEqual(result["successful_logins"], 1)

    def test_suspicious_ip_requires_threshold(self):
        records = [
            LogRecord(__import__("datetime").datetime.now(), "192.0.2.3", "LOGIN", "FAILED")
            for _ in range(4)
        ]
        result = LogAnalyser(threshold=5).analyse(records)
        self.assertNotIn("192.0.2.3", result["suspicious_ips"])

    def test_password_is_hashed_and_login_works(self):
        self.auth.create_user("tester", "A-strong-test-pass")
        stored = self.storage.load_users()["tester"]
        self.assertNotEqual(stored["password_hash"], "A-strong-test-pass")
        self.assertTrue(self.auth.authenticate("tester", "A-strong-test-pass"))
        self.assertFalse(self.auth.authenticate("tester", "wrong-password"))

    def test_log_line_parses(self):
        record = parse_log_line("2026-12-16 08:30:00,192.0.2.10,LOGIN,FAILED")
        self.assertEqual(record.ip_address, "192.0.2.10")
        self.assertEqual(record.status, "FAILED")

    def test_bad_log_line_raises_error(self):
        with self.assertRaises(ValueError):
            parse_log_line("not,a,valid,line")

if __name__ == "__main__":
    unittest.main()
