import errno
import socket
import struct
import unittest
from unittest import mock

from scanner import tcp, udp
from scanner.dns import DNSResolutionError
from scanner.models import (
    PortResult, PortState, Protocol, ScanConfig, ScanType,
)  # fmt: skip
from scanner.scanner import ScanEngine
from scanner.utils import Target, TargetError, expand_target, sanitize_text

from .helpers import LocalTcpServer, free_port, send_banner


def fake_resolver(mapping):
    def resolve(name):
        try:
            return mapping[name]
        except KeyError:
            raise DNSResolutionError(f"cannot resolve {name!r}") from None
    return resolve


class TargetParsing(unittest.TestCase):
    def test_single_ipv4(self):
        self.assertEqual(expand_target("192.168.1.10"), [Target("192.168.1.10")])

    def test_single_ipv6(self):
        self.assertEqual(expand_target("::1"), [Target("::1")])

    def test_cidr_excludes_network_and_broadcast(self):
        targets = expand_target("192.168.1.0/30")
        self.assertEqual([t.address for t in targets], ["192.168.1.1", "192.168.1.2"])

    def test_cidr_slash_24_has_254_hosts(self):
        self.assertEqual(len(expand_target("192.168.1.0/24")), 254)

    def test_cidr_slash_32_is_single_host(self):
        self.assertEqual([t.address for t in expand_target("10.0.0.7/32")], ["10.0.0.7"])

    def test_cidr_with_host_bits_is_accepted(self):
        self.assertEqual(len(expand_target("192.168.1.77/30")), 2)

    def test_cidr_too_large_is_refused_before_expansion(self):
        with self.assertRaisesRegex(TargetError, "max-hosts"):
            expand_target("10.0.0.0/8")
        with self.assertRaisesRegex(TargetError, "max-hosts"):
            expand_target("2001:db8::/32")

    def test_max_hosts_can_be_raised_deliberately(self):
        self.assertEqual(len(expand_target("10.0.0.0/22", max_hosts=2000)), 1022)

    def test_invalid_cidr(self):
        for spec in ["192.168.1.0/33", "192.168.1.0/", "999.1.1.0/24", "abc/24"]:
            with self.subTest(spec=spec), self.assertRaisesRegex(TargetError, "CIDR"):
                expand_target(spec)

    def test_invalid_ip_addresses(self):
        for spec in ["300.1.1.1", "1.2.3", "1.2.3.4.5", "256.256.256.256"]:
            with self.subTest(spec=spec), self.assertRaisesRegex(TargetError, "invalid IP"):
                expand_target(spec)

    def test_invalid_hostnames(self):
        for spec in ["bad_host", "-lead.example.com", "trail-.example.com", "a..b", "x" * 64 + ".com",
                     "exa mple.com", "http://example.com"]:  # fmt: skip
            with self.subTest(spec=spec), self.assertRaises(TargetError):
                expand_target(spec)

    def test_empty_target(self):
        for spec in ["", "   ", None]:
            with self.subTest(spec=spec), self.assertRaises(TargetError):
                expand_target(spec)

    def test_hostname_is_resolved_and_remembered(self):
        resolver = fake_resolver({"example.test": "192.0.2.5"})
        self.assertEqual(expand_target("example.test", resolver=resolver),
                         [Target("192.0.2.5", hostname="example.test")])  # fmt: skip

    def test_dns_failure_becomes_target_error(self):
        with self.assertRaisesRegex(TargetError, "cannot resolve"):
            expand_target("nope.test", resolver=fake_resolver({}))

    def test_sanitize_strips_control_characters(self):
        self.assertEqual(sanitize_text("hi\x1b[31mred\x00"), "hi.[31mred.")
        self.assertEqual(len(sanitize_text("a" * 500, limit=50)), 50)


class ConnectScanWithMocks(unittest.TestCase):
    def scan(self, codes, retries=2):
        with mock.patch.object(tcp, "_try_connect", side_effect=codes) as fake:
            result = tcp.connect_scan("192.0.2.1", 80, timeout=0.1, retries=retries)
        return result, fake.call_count

    def test_open(self):
        result, calls = self.scan([0])
        self.assertEqual((result.state, calls), (PortState.OPEN, 1))

    def test_refused_is_closed_without_retry(self):
        result, calls = self.scan([errno.ECONNREFUSED])
        self.assertEqual((result.state, calls), (PortState.CLOSED, 1))

    def test_timeouts_retry_then_filtered(self):
        result, calls = self.scan([errno.ETIMEDOUT] * 3, retries=2)
        self.assertEqual((result.state, calls), (PortState.FILTERED, 3))

    def test_retry_can_succeed(self):
        result, calls = self.scan([errno.ETIMEDOUT, 0])
        self.assertEqual((result.state, calls), (PortState.OPEN, 2))

    def test_zero_retries_means_one_attempt(self):
        result, calls = self.scan([errno.ETIMEDOUT], retries=0)
        self.assertEqual((result.state, calls), (PortState.FILTERED, 1))

    def test_network_unreachable_is_filtered_without_retry(self):
        result, calls = self.scan([errno.ENETUNREACH])
        self.assertEqual((result.state, calls), (PortState.FILTERED, 1))
        self.assertIn("unreachable", result.reason)

    def test_local_resource_error_is_reported_not_misclassified(self):
        result, _ = self.scan([errno.EMFILE])
        self.assertEqual(result.state, PortState.FILTERED)
        self.assertIn("socket error", result.reason)

    def test_try_connect_translates_socket_exceptions(self):
        with mock.patch.object(tcp.socket, "socket") as sock_cls:
            sock = sock_cls.return_value.__enter__.return_value
            sock.connect_ex.side_effect = socket.timeout()
            self.assertEqual(tcp._try_connect(socket.AF_INET, "192.0.2.1", 1, 0.1), errno.ETIMEDOUT)
            sock.connect_ex.side_effect = OSError(errno.ENETUNREACH, "unreachable")
            self.assertEqual(tcp._try_connect(socket.AF_INET, "192.0.2.1", 1, 0.1), errno.ENETUNREACH)
            sock_cls.side_effect = OSError(errno.EMFILE, "too many open files")
            self.assertEqual(tcp._try_connect(socket.AF_INET, "192.0.2.1", 1, 0.1), errno.EMFILE)


class ConnectScanOnLoopback(unittest.TestCase):
    def test_open_and_closed_ports(self):
        with LocalTcpServer(lambda conn: None) as server:
            self.assertEqual(tcp.connect_scan("127.0.0.1", server.port, 1, 0).state, PortState.OPEN)
        self.assertEqual(tcp.connect_scan("127.0.0.1", free_port(), 1, 0).state, PortState.CLOSED)


class SynPacketTests(unittest.TestCase):
    def test_packet_layout_and_checksum(self):
        packet = tcp.build_syn_packet("192.0.2.1", "192.0.2.2", 40000, 80, seq=1234)
        self.assertEqual(len(packet), 20)
        sport, dport, seq, ack, offset, flags = struct.unpack("!HHIIBB", packet[:14])
        self.assertEqual((sport, dport, seq, ack, offset >> 4, flags), (40000, 80, 1234, 0, 5, 0x02))
        pseudo = socket.inet_aton("192.0.2.1") + socket.inet_aton("192.0.2.2") + struct.pack("!BBH", 0, 6, 20)
        self.assertEqual(tcp._checksum(pseudo + packet), 0)  # valid checksums fold to zero

    def _ip_packet(self, flags, proto=socket.IPPROTO_TCP, ihl=5):
        ip = bytearray(ihl * 4)
        ip[0] = 0x40 | ihl
        ip[9] = proto
        ip[12:16] = socket.inet_aton("192.0.2.9")
        tcp_header = struct.pack("!HHIIBBHHH", 80, 40001, 0, 0, 5 << 4, flags, 0, 0, 0)
        return bytes(ip) + tcp_header

    def test_parse_reply(self):
        self.assertEqual(tcp.parse_tcp_reply(self._ip_packet(0x12)), ("192.0.2.9", 80, 40001, 0x12))

    def test_parse_reply_with_ip_options(self):
        self.assertEqual(tcp.parse_tcp_reply(self._ip_packet(0x04, ihl=6))[3], 0x04)

    def test_parse_rejects_garbage(self):
        self.assertIsNone(tcp.parse_tcp_reply(b"short"))
        self.assertIsNone(tcp.parse_tcp_reply(self._ip_packet(0x12, proto=socket.IPPROTO_UDP)))

    def test_syn_scanner_requires_privileges(self):
        with mock.patch.object(tcp.socket, "socket", side_effect=PermissionError(errno.EPERM, "denied")):
            with self.assertRaises(PermissionError):
                tcp.SynScanner(1, 0).open()


class UdpScanWithMocks(unittest.TestCase):
    def scan(self, *, recv=None, send=None, connect=None, retries=1, port=9999):
        with mock.patch.object(udp.socket, "socket") as sock_cls:
            sock = sock_cls.return_value.__enter__.return_value
            if recv is not None:
                sock.recv.side_effect = recv
            if send is not None:
                sock.send.side_effect = send
            if connect is not None:
                sock.connect.side_effect = connect
            result = udp.udp_scan("192.0.2.1", port, timeout=0.1, retries=retries)
            return result, sock

    def test_reply_means_open(self):
        result, _ = self.scan(recv=[b"reply"])
        self.assertEqual(result.state, PortState.OPEN)

    def test_icmp_port_unreachable_means_closed(self):
        result, _ = self.scan(recv=ConnectionRefusedError(errno.ECONNREFUSED, "refused"))
        self.assertEqual(result.state, PortState.CLOSED)

    def test_silence_is_open_or_filtered_never_open(self):
        result, sock = self.scan(recv=socket.timeout(), retries=2)
        self.assertEqual(result.state, PortState.OPEN_FILTERED)
        self.assertEqual(sock.recv.call_count, 3)

    def test_other_icmp_unreachable_is_filtered(self):
        result, _ = self.scan(recv=OSError(errno.EHOSTUNREACH, "no route"))
        self.assertEqual(result.state, PortState.FILTERED)

    def test_refusal_reported_at_send_time_is_closed(self):
        result, _ = self.scan(send=OSError(errno.ECONNREFUSED, "refused"))
        self.assertEqual(result.state, PortState.CLOSED)

    def test_protocol_probes_used_for_known_ports(self):
        _, sock = self.scan(recv=[b"x"], port=53)
        sock.send.assert_called_once_with(udp.UDP_PROBES[53])
        self.assertEqual(udp.probe_for(9999), b"")

    def test_loopback_responder_is_open_and_silent_port_is_closed(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
            server.bind(("127.0.0.1", 0))
            server.settimeout(2)
            port = server.getsockname()[1]
            import threading
            threading.Thread(target=lambda: server.sendto(b"pong", server.recvfrom(64)[1]), daemon=True).start()
            self.assertEqual(udp.udp_scan("127.0.0.1", port, 1, 0).state, PortState.OPEN)
        self.assertEqual(udp.udp_scan("127.0.0.1", port, 1, 0).state, PortState.CLOSED)


def canned(host, port, timeout, retries):
    state = PortState.OPEN if port % 2 == 0 else PortState.CLOSED
    return PortResult(host, port, Protocol.TCP, state, "canned")


class EngineTests(unittest.TestCase):
    def engine(self, ports=(1, 2, 3, 4), **kw):
        progress = kw.pop("progress", None)
        return ScanEngine(ScanConfig(ports=ports, workers=4, **kw), progress=progress)

    def test_results_are_complete_and_sorted(self):
        with mock.patch("scanner.scanner.connect_scan", side_effect=canned):
            report = self.engine(ports=tuple(range(1, 41))).run([Target("192.0.2.1")], "x", "1-40")
        ports = [r.port for r in report.hosts[0].results]
        self.assertEqual(ports, list(range(1, 41)))
        summary = report.summary
        self.assertEqual((summary.ports_scanned, summary.open, summary.closed), (40, 20, 20))
        self.assertFalse(report.interrupted)

    def test_progress_reaches_total(self):
        calls = []
        with mock.patch("scanner.scanner.connect_scan", side_effect=canned):
            self.engine(progress=lambda d, t: calls.append((d, t))).run([Target("192.0.2.1")], "x", "1-4")
        self.assertEqual(calls[0], (0, 4))
        self.assertEqual(calls[-1], (4, 4))

    def test_multiple_hosts_use_discovery_and_skip_down_hosts(self):
        def fake_up(address, timeout, *args):
            return (address == "192.0.2.1", "tcp")
        with mock.patch("scanner.scanner.connect_scan", side_effect=canned), \
             mock.patch("scanner.scanner.is_host_up", side_effect=fake_up):
            report = self.engine().run([Target("192.0.2.1"), Target("192.0.2.2")], "net", "1-4")
        self.assertEqual([h.is_up for h in report.hosts], [True, False])
        self.assertEqual(report.hosts[1].results, [])
        self.assertEqual((report.summary.hosts_total, report.summary.hosts_scanned), (2, 1))

    def test_single_target_skips_discovery_by_default(self):
        with mock.patch("scanner.scanner.connect_scan", side_effect=canned), \
             mock.patch("scanner.scanner.is_host_up") as discovery:
            self.engine().run([Target("192.0.2.1")], "x", "1-4")
        discovery.assert_not_called()

    def test_syn_falls_back_to_connect_without_privileges(self):
        with mock.patch("scanner.scanner.SynScanner") as syn_cls, \
             mock.patch("scanner.scanner.connect_scan", side_effect=canned):
            syn_cls.return_value.open.side_effect = PermissionError(errno.EPERM, "Operation not permitted")
            report = self.engine(scan_type=ScanType.SYN).run([Target("192.0.2.1")], "x", "1-4")
        self.assertEqual(report.effective_scan_type, ScanType.CONNECT)
        self.assertTrue(any("fell back" in note for note in report.notes))
        self.assertEqual(report.summary.ports_scanned, 4)

    def test_syn_on_ipv6_only_falls_back(self):
        with mock.patch("scanner.scanner.connect_scan", side_effect=canned):
            report = self.engine(scan_type=ScanType.SYN).run([Target("2001:db8::1")], "x", "1-4")
        self.assertEqual(report.effective_scan_type, ScanType.CONNECT)

    def test_probe_exception_is_recorded_not_fatal(self):
        def boom(host, port, timeout, retries):
            if port == 2:
                raise RuntimeError("kaboom")
            return canned(host, port, timeout, retries)
        with mock.patch("scanner.scanner.connect_scan", side_effect=boom):
            report = self.engine().run([Target("192.0.2.1")], "x", "1-4")
        broken = next(r for r in report.hosts[0].results if r.port == 2)
        self.assertEqual(broken.state, PortState.FILTERED)
        self.assertIn("kaboom", broken.reason)
        self.assertEqual(report.summary.ports_scanned, 4)

    def test_cancel_stops_early_and_flags_report(self):
        holder = {}
        def progress(done, total):
            if done == 5:
                holder["engine"].cancel()
        engine = self.engine(ports=tuple(range(1, 2001)), progress=progress)
        holder["engine"] = engine
        with mock.patch("scanner.scanner.connect_scan", side_effect=canned):
            report = engine.run([Target("192.0.2.1")], "x", "1-2000")
        self.assertTrue(report.interrupted)
        self.assertLess(report.summary.ports_scanned, 2000)

    def test_keyboard_interrupt_yields_partial_report(self):
        def progress(done, total):
            if done == 3:
                raise KeyboardInterrupt
        with mock.patch("scanner.scanner.connect_scan", side_effect=canned):
            report = self.engine(ports=tuple(range(1, 500)), progress=progress).run(
                [Target("192.0.2.1")], "x", "1-499")
        self.assertTrue(report.interrupted)

    def test_service_detection_runs_only_for_open_ports(self):
        with mock.patch("scanner.scanner.connect_scan", side_effect=canned), \
             mock.patch("scanner.scanner.detect_service") as detect:
            detect.return_value.name = "fake"
            self.engine(service_detection=True).run([Target("192.0.2.1")], "x", "1-4")
        self.assertEqual(detect.call_count, 2)  # ports 2 and 4

    def test_end_to_end_on_loopback(self):
        with LocalTcpServer(send_banner(b"SSH-2.0-OpenSSH_9.6\r\n")) as server:
            config = ScanConfig(ports=(server.port, free_port()), timeout=1, retries=0,
                                service_detection=True, workers=2)  # fmt: skip
            report = ScanEngine(config).run([Target("127.0.0.1")], "127.0.0.1", "x")
        by_state = {r.state: r for r in report.hosts[0].results}
        self.assertEqual(by_state[PortState.OPEN].service.name, "ssh")
        self.assertIn(PortState.CLOSED, by_state)


class ConfigValidation(unittest.TestCase):
    def test_rejects_bad_values(self):
        for kwargs in [dict(ports=()), dict(ports=(80,), timeout=0), dict(ports=(80,), timeout=-1),
                       dict(ports=(80,), retries=-1), dict(ports=(80,), retries=99),
                       dict(ports=(80,), workers=0), dict(ports=(80,), workers=100000)]:  # fmt: skip
            with self.subTest(**kwargs), self.assertRaises(ValueError):
                ScanConfig(**kwargs)


if __name__ == "__main__":
    unittest.main()
