import logging
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scanner.logging_config import LOGGER_NAME, configure_logging, console_level
from scanner.models import PortResult, PortState, Protocol, ScanConfig
from scanner.scanner import ScanEngine
from scanner.utils import Target


class LoggingTests(unittest.TestCase):
    def tearDown(self):
        configure_logging(log_file=None)  # release file handles

    def test_console_levels(self):
        self.assertEqual(console_level(0, False), logging.WARNING)
        self.assertEqual(console_level(1, False), logging.INFO)
        self.assertEqual(console_level(2, False), logging.DEBUG)
        self.assertEqual(console_level(2, True), logging.ERROR)

    def test_scan_is_recorded_in_the_log_file(self):
        def open_port(host, port, timeout, retries):
            return PortResult(host, port, Protocol.TCP, PortState.OPEN, "canned")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scan.log"
            configure_logging(log_file=path)
            with mock.patch("scanner.scanner.connect_scan", side_effect=open_port):
                ScanEngine(ScanConfig(ports=(80,))).run([Target("192.0.2.1")], "192.0.2.1", "80")
            logging.getLogger(LOGGER_NAME).handlers[-1].flush()
            text = path.read_text()
            configure_logging(log_file=None)
        self.assertIn("scan started", text)
        self.assertIn("192.0.2.1:80/tcp open", text)
        self.assertIn("scan finished", text)

    def test_unwritable_log_file_does_not_crash(self):
        configure_logging(log_file=Path("/nonexistent-dir/x.log"))  # must only warn

    def test_reconfiguring_does_not_duplicate_handlers(self):
        configure_logging()
        configure_logging()
        self.assertEqual(len(logging.getLogger(LOGGER_NAME).handlers), 1)


if __name__ == "__main__":
    unittest.main()
