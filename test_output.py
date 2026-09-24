import csv
import io
import json
import unittest

from scanner import __version__
from scanner.models import HostResult, PortResult, PortState, Protocol
from scanner.output import ProgressBar, render_bar, render_terminal, to_csv, to_json

from .helpers import make_report


class TerminalOutput(unittest.TestCase):
    def test_contains_expected_sections(self):
        text = render_terminal(make_report())
        for expected in ["PYTHON NETWORK SCANNER", "Target: 192.0.2.10", "TCP Connect",
                         "22/tcp", "OPEN", "ssh", "OpenSSH 9.6p1", "nginx 1.24.0",
                         "Hosts scanned : 1", "Ports scanned : 4", "Open ports    : 2",
                         "Closed ports  : 1", "Filtered ports: 1", "Scan duration : 3.82s",
                         "router.lan", 'HTTP/1.1 200 - "Welcome"']:  # fmt: skip
            self.assertIn(expected, text)

    def test_closed_ports_hidden_by_default_but_counted(self):
        text = render_terminal(make_report())
        self.assertNotIn("3306/tcp", text)
        self.assertIn("1 closed", text)

    def test_show_all_lists_closed(self):
        self.assertIn("3306/tcp", render_terminal(make_report(), show_all=True))

    def test_many_filtered_ports_are_collapsed(self):
        report = make_report()
        report.hosts[0].results += [
            PortResult("192.0.2.10", 2000 + i, Protocol.TCP, PortState.FILTERED) for i in range(100)
        ]
        text = render_terminal(report)
        self.assertNotIn("2050/tcp", text)
        self.assertIn("101 filtered", text)

    def test_banner_can_be_suppressed(self):
        self.assertNotIn("PYTHON NETWORK SCANNER", render_terminal(make_report(), banner=False))

    def test_ascii_fallback_has_no_unicode(self):
        text = render_terminal(make_report(), unicode=False)
        text.encode("ascii")

    def test_interrupted_scan_is_flagged(self):
        self.assertIn("interrupted", render_terminal(make_report(interrupted=True)))

    def test_notes_are_displayed(self):
        self.assertIn("Note: fell back", render_terminal(make_report(notes=["fell back"])))

    def test_color_wraps_states(self):
        self.assertIn("\033[32m", render_terminal(make_report(), color=True))
        self.assertNotIn("\033[", render_terminal(make_report(), color=False))

    def test_down_hosts_are_not_listed(self):
        report = make_report()
        report.hosts.append(HostResult("192.0.2.99", is_up=False))
        text = render_terminal(report)
        self.assertNotIn("192.0.2.99", text)
        self.assertIn("1 down", text)

    def test_hostile_hostname_is_sanitised(self):
        report = make_report()
        report.hosts[0].hostname = "evil\x1b[2Jhost"
        self.assertNotIn("\x1b", render_terminal(report))

    def test_no_open_ports_message(self):
        report = make_report()
        report.hosts[0].results = report.hosts[0].results[2:3]
        self.assertIn("no open ports", render_terminal(report))


class JsonOutput(unittest.TestCase):
    def test_round_trips_and_has_expected_shape(self):
        data = json.loads(to_json(make_report()))
        self.assertEqual(data["tool"]["version"], __version__)
        self.assertEqual(data["scan"]["scan_type"], "connect")
        self.assertEqual(data["summary"]["open"], 2)
        ports = data["hosts"][0]["ports"]
        self.assertEqual([p["port"] for p in ports], [22, 80, 3306, 8080])
        self.assertEqual(ports[0]["service"], "ssh")
        self.assertEqual(ports[1]["details"]["title"], "Welcome")
        self.assertEqual(ports[3]["state"], "filtered")

    def test_port_only_service_names_fall_back_to_database(self):
        data = json.loads(to_json(make_report()))
        self.assertEqual(data["hosts"][0]["ports"][2]["service"], "mysql")


class CsvOutput(unittest.TestCase):
    def rows(self, report):
        return list(csv.DictReader(io.StringIO(to_csv(report))))

    def test_header_and_rows(self):
        rows = self.rows(make_report())
        self.assertEqual(len(rows), 4)
        self.assertEqual(rows[0]["host"], "192.0.2.10")
        self.assertEqual((rows[0]["port"], rows[0]["state"], rows[0]["service"]), ("22", "open", "ssh"))
        self.assertEqual(rows[0]["product"], "OpenSSH")

    def test_formula_injection_is_neutralised(self):
        report = make_report()
        report.hosts[0].hostname = '=HYPERLINK("http://evil","x")'
        self.assertTrue(self.rows(report)[0]["hostname"].startswith("'="))

    def test_commas_and_quotes_survive(self):
        report = make_report()
        report.hosts[0].results[0].service.product = 'Foo, "Bar"'
        self.assertEqual(self.rows(report)[0]["product"], 'Foo, "Bar"')


class ProgressRendering(unittest.TestCase):
    def test_bar_fractions(self):
        self.assertIn("  0%", render_bar(0, 10))
        self.assertIn(" 50%", render_bar(5, 10))
        self.assertIn("100%", render_bar(10, 10))
        self.assertEqual(render_bar(3, 0).count("█"), 28)

    def test_ascii_bar(self):
        self.assertNotIn("█", render_bar(5, 10, unicode=False))

    def test_disabled_when_not_a_tty(self):
        stream = io.StringIO()
        bar = ProgressBar(stream, enabled=True)
        bar(5, 10)
        bar.finish()
        self.assertEqual(stream.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
