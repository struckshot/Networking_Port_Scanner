import struct
import unittest

from scanner.models import Protocol
from scanner.service_detection import (
    detect_service, identify_banner, parse_http_response, service_name_for_port,
)  # fmt: skip

from .helpers import LocalTcpServer, free_port, send_banner


class BannerIdentification(unittest.TestCase):
    def test_ssh(self):
        info = identify_banner(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")
        self.assertEqual((info.name, info.product, info.version), ("ssh", "OpenSSH", "9.6p1"))

    def test_dropbear(self):
        info = identify_banner(b"SSH-2.0-dropbear_2022.83\r\n")
        self.assertEqual((info.product, info.version), ("dropbear", "2022.83"))

    def test_ftp(self):
        info = identify_banner(b"220 (vsFTPd 3.0.5)\r\n")
        self.assertEqual((info.name, info.product, info.version), ("ftp", "vsFTPd", "3.0.5"))

    def test_smtp(self):
        info = identify_banner(b"220 mail.example.com ESMTP Postfix (Ubuntu)\r\n")
        self.assertEqual((info.name, info.product), ("smtp", "Postfix"))

    def test_220_disambiguated_by_port_hint(self):
        self.assertEqual(identify_banner(b"220 ready\r\n", port_hint=21).name, "ftp")
        self.assertEqual(identify_banner(b"220 ready\r\n", port_hint=25).name, "smtp")

    def test_pop3_and_imap(self):
        self.assertEqual(identify_banner(b"+OK Dovecot ready.\r\n").name, "pop3")
        imap = identify_banner(b"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n")
        self.assertEqual((imap.name, imap.product), ("imap", "Dovecot"))

    def test_mysql_and_mariadb_handshake(self):
        def packet(version):
            body = b"\x0a" + version + b"\x00" + b"\x00" * 20
            return struct.pack("<I", len(body))[:3] + b"\x00" + body
        mysql = identify_banner(packet(b"8.0.36-0ubuntu0.22.04.1"))
        self.assertEqual((mysql.name, mysql.product, mysql.version), ("mysql", "MySQL", "8.0.36"))
        self.assertEqual(identify_banner(packet(b"5.5.5-10.11.6-MariaDB")).product, "MariaDB")

    def test_vnc_and_telnet(self):
        self.assertEqual(identify_banner(b"RFB 003.008\n").name, "vnc")
        self.assertEqual(identify_banner(b"\xff\xfd\x18").name, "telnet")

    def test_unknown_and_empty(self):
        self.assertIsNone(identify_banner(b""))
        self.assertIsNone(identify_banner(b"\x00\x01\x02 hello"))

    def test_hostile_banner_is_sanitised(self):
        info = identify_banner(b"SSH-2.0-Evil\x1b[2J_1.0\r\n")
        self.assertNotIn("\x1b", info.banner)
        self.assertNotIn("\x1b", info.product + (info.version or ""))


class HttpParsing(unittest.TestCase):
    RESPONSE = (b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0 (Ubuntu)\r\nContent-Type: text/html\r\n\r\n"
                b"<html><head><title>\n  Welcome &amp; hello </title></head></html>")  # fmt: skip

    def test_full_response(self):
        info = parse_http_response(self.RESPONSE)
        self.assertEqual((info.name, info.product, info.version), ("http", "nginx", "1.24.0"))
        self.assertEqual(info.details["status"], "200")
        self.assertEqual(info.details["http_version"], "1.1")
        self.assertEqual(info.details["title"], "Welcome & hello")

    def test_tls_marks_service_https(self):
        info = parse_http_response(self.RESPONSE, tls_version="TLSv1.3")
        self.assertEqual((info.name, info.details["tls"]), ("https", "TLSv1.3"))

    def test_http_10_without_server_or_title(self):
        info = parse_http_response(b"HTTP/1.0 404 Not Found\r\n\r\n")
        self.assertEqual(info.details["status"], "404")
        self.assertIsNone(info.product)
        self.assertNotIn("title", info.details)

    def test_not_http(self):
        self.assertIsNone(parse_http_response(b"SSH-2.0-foo\r\n"))
        self.assertIsNone(parse_http_response(b""))

    def test_malicious_title_is_sanitised(self):
        info = parse_http_response(b"HTTP/1.1 200 OK\r\n\r\n<title>\x1b]0;pwn\x07</title>")
        self.assertNotIn("\x1b", info.details["title"])
        self.assertNotIn("\x07", info.details["title"])


class PortDatabase(unittest.TestCase):
    def test_known_and_unknown(self):
        self.assertEqual(service_name_for_port(22), "ssh")
        self.assertEqual(service_name_for_port(8080), "http-alt")
        self.assertEqual(service_name_for_port(123, Protocol.UDP), "ntp")
        self.assertEqual(service_name_for_port(54321), "unknown")


class LiveDetectionOnLoopback(unittest.TestCase):
    """Detection against throw-away local servers (no external network)."""

    T = 0.5

    def test_ssh_on_a_nonstandard_port_is_still_ssh(self):
        with LocalTcpServer(send_banner(b"SSH-2.0-OpenSSH_9.6\r\n")) as server:
            self.assertEqual(detect_service("127.0.0.1", server.port, self.T).name, "ssh")

    def test_http_on_a_nonstandard_port(self):
        def handler(conn):
            conn.recv(2048)
            conn.sendall(b"HTTP/1.1 200 OK\r\nServer: TestSrv/1.0\r\n\r\n<title>Hi</title>")
        with LocalTcpServer(handler) as server:
            info = detect_service("127.0.0.1", server.port, self.T)
        self.assertEqual((info.name, info.product, info.details["title"]), ("http", "TestSrv", "Hi"))

    def test_http_probe_is_a_plain_get_without_body(self):
        seen = []
        def handler(conn):
            seen.append(conn.recv(2048))
            conn.sendall(b"HTTP/1.0 200 OK\r\n\r\n")
        with LocalTcpServer(handler) as server:
            detect_service("127.0.0.1", server.port, self.T, hostname="host.test")
        request = next(data for data in seen if data).decode()  # first connection is the banner grab
        self.assertTrue(request.startswith("GET / HTTP/1.0\r\n"))
        self.assertIn("Host: host.test", request)

    def test_redis_ping(self):
        def handler(conn):
            if conn.recv(64).startswith(b"PING"):
                conn.sendall(b"-NOAUTH Authentication required.\r\n")
        with LocalTcpServer(handler) as server:
            # Not port 6379 here, so the generic path runs; exercise the redis probe directly.
            from scanner.service_detection import _redis_probe
            info = _redis_probe("127.0.0.1", server.port, self.T, None)
        self.assertEqual((info.name, info.details["auth"]), ("redis", "required"))

    def test_postgres_ssl_request(self):
        received = []
        def handler(conn):
            received.append(conn.recv(16))
            conn.sendall(b"N")
        with LocalTcpServer(handler) as server:
            from scanner.service_detection import _postgres_probe
            info = _postgres_probe("127.0.0.1", server.port, self.T, None)
        self.assertEqual(received[0], struct.pack("!II", 8, 80877103))
        self.assertEqual((info.name, info.details["ssl"]), ("postgresql", "not supported"))

    def test_silent_unknown_service_is_unknown(self):
        with LocalTcpServer(lambda conn: conn.recv(1024)) as server:
            info = detect_service("127.0.0.1", server.port, 0.3)
        self.assertEqual(info.name, "unknown")

    def test_unrecognised_banner_is_kept_but_sanitised(self):
        with LocalTcpServer(send_banner(b"\x01weird\x1b[0m protocol\n")) as server:
            info = detect_service("127.0.0.1", server.port, self.T)
        self.assertEqual(info.name, "unknown")
        self.assertNotIn("\x1b", info.banner)

    def test_closed_port_does_not_raise(self):
        self.assertEqual(detect_service("127.0.0.1", free_port(), 0.3).name, "unknown")


if __name__ == "__main__":
    unittest.main()
