import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from scanner import __version__
from scanner.cli import EXIT_OK, EXIT_USAGE, main

from .helpers import LocalTcpServer, free_port


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main([*argv, "--no-log-file"])
    return code, out.getvalue(), err.getvalue()


class CliErrors(unittest.TestCase):
    def test_bad_ports(self):
        code, _, err = run("127.0.0.1", "-p", "70000")
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("out of range", err)

    def test_bad_target(self):
        for target in ["300.1.1.1", "10.0.0.0/33", "bad_host"]:
            with self.subTest(target=target):
                self.assertEqual(run(target, "-p", "80")[0], EXIT_USAGE)

    def test_bad_numeric_options(self):
        for flags in (["--timeout", "0"], ["--retries", "-1"], ["--workers", "0"]):
            with self.subTest(flags=flags):
                self.assertEqual(run("127.0.0.1", "-p", "80", *flags)[0], EXIT_USAGE)

    def test_unwritable_output_path(self):
        code, _, err = run("127.0.0.1", "-p", str(free_port()), "-o", "/nonexistent-dir/out.json", "-f", "json")
        self.assertEqual(code, 1)
        self.assertIn("cannot write output", err)

    def test_version(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as ctx:
            main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn(__version__, out.getvalue())


class CliScans(unittest.TestCase):
    def test_json_to_stdout_is_pure_json(self):
        with LocalTcpServer(lambda conn: None) as server:
            code, out, _ = run("127.0.0.1", "-p", str(server.port), "-f", "json", "-q", "-r", "0")
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(json.loads(out)["summary"]["open"], 1)

    def test_output_file_written(self):
        with LocalTcpServer(lambda conn: None) as server, tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scan.csv"
            code, _, _ = run("127.0.0.1", "-p", str(server.port), "-f", "csv", "-o", str(path), "-q")
            self.assertEqual(code, EXIT_OK)
            self.assertIn("open", path.read_text())

    def test_text_report(self):
        code, out, err = run("127.0.0.1", "-p", str(free_port()), "-r", "0")
        self.assertEqual(code, EXIT_OK)
        self.assertIn("Scan duration", out)
        self.assertIn("permission", err)  # authorisation reminder


if __name__ == "__main__":
    unittest.main()
