"""Safe service identification: passive banner reads plus protocol-correct probes.

Only harmless, read-only probes are ever sent (HTTP GET /, Redis PING,
PostgreSQL SSLRequest, a TLS handshake). No authentication is attempted and no
vulnerability checks are made. All remote text is sanitised before storage.
"""

from __future__ import annotations

import html
import logging
import re
import socket
import ssl
import struct
from collections.abc import Callable
from contextlib import closing

from . import __version__
from .models import Protocol, ServiceInfo
from .utils import sanitize_text

log = logging.getLogger(__name__)

MAX_READ = 16384
USER_AGENT = f"network-port-scanner/{__version__} (defensive; +authorized-scan)"

# Local service database: well-known port -> service name. Used as a hint and
# as a fallback label; detection never trusts it over what the service says.
COMMON_TCP_SERVICES: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    443: "https", 445: "microsoft-ds", 465: "smtps", 587: "submission", 993: "imaps",
    995: "pop3s", 1433: "ms-sql-s", 1521: "oracle", 3306: "mysql", 3389: "ms-wbt-server",
    5432: "postgresql", 5900: "vnc", 6379: "redis", 8000: "http-alt", 8080: "http-alt",
    8443: "https-alt", 8888: "http-alt", 9200: "elasticsearch", 27017: "mongodb",
}  # fmt: skip
COMMON_UDP_SERVICES: dict[int, str] = {
    53: "domain", 67: "dhcps", 68: "dhcpc", 69: "tftp", 123: "ntp", 137: "netbios-ns",
    161: "snmp", 500: "isakmp", 514: "syslog", 1900: "ssdp", 5353: "mdns",
}  # fmt: skip
TLS_PORTS = frozenset({443, 465, 636, 993, 995, 8443})
#: Ports whose services normally wait for the client to speak first; we only
#: listen briefly for a banner there so silent servers don't cost a full second.
CLIENT_FIRST_PORTS = frozenset({80, 443, 5432, 6379, 8000, 8080, 8443, 8888, 9200})
BANNER_WAIT = 1.0
BANNER_WAIT_CLIENT_FIRST = 0.3
HTTP_TLS_PORTS = frozenset({443, 8443})


def service_name_for_port(port: int, protocol: Protocol = Protocol.TCP) -> str:
    table = COMMON_UDP_SERVICES if protocol is Protocol.UDP else COMMON_TCP_SERVICES
    return table.get(port, "unknown")


# --------------------------------------------------------------------------- parsing
def _split_product(text: str | None) -> tuple[str | None, str | None]:
    """``nginx/1.24.0 (Ubuntu)`` -> ``("nginx", "1.24.0")``."""
    if not text:
        return None, None
    match = re.match(r"([^/\s]+)(?:/(\S+))?", text)
    if not match:
        return None, None
    return sanitize_text(match.group(1), 60), sanitize_text(match.group(2) or "", 40) or None


def _extract_title(body: str) -> str | None:
    match = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
    if not match:
        return None
    title = " ".join(html.unescape(match.group(1)).split())
    return sanitize_text(title, 100) or None


def parse_http_response(data: bytes, tls_version: str | None = None) -> ServiceInfo | None:
    """Parse an HTTP response into a :class:`ServiceInfo`, or ``None`` if not HTTP."""
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status_line = re.match(r"HTTP/(\d(?:\.\d)?) (\d{3})", lines[0])
    if not status_line:
        return None
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers.setdefault(name.strip().lower(), value.strip())

    server = headers.get("server")
    product, version = _split_product(server)
    details = {"http_version": status_line.group(1), "status": status_line.group(2)}
    if server:
        details["server"] = sanitize_text(server)
    if title := _extract_title(body.decode("utf-8", errors="replace")):
        details["title"] = title
    if tls_version:
        details["tls"] = tls_version
    return ServiceInfo(
        name="https" if tls_version else "http",
        product=product,
        version=version,
        banner=sanitize_text(lines[0]),
        method="probe",
        details=details,
    )


_SSH = re.compile(r"^SSH-(\d\.\d+)-(\S+)")
_FTP_PRODUCT = re.compile(r"(vsFTPd|ProFTPD|Pure-FTPd|FileZilla Server)\s*v?([\d][\w.]*)?", re.I)
_SMTP_PRODUCT = re.compile(r"(Postfix|Exim|Sendmail|Microsoft ESMTP|OpenSMTPD)\s*v?([\d][\w.]*)?", re.I)
_MAIL_PRODUCT = re.compile(r"(Dovecot|Cyrus|Courier)", re.I)


def _info(name: str, banner: bytes | str, product: str | None = None,
          version: str | None = None, **details: str) -> ServiceInfo:  # fmt: skip
    text = banner.decode("latin-1") if isinstance(banner, bytes) else banner
    first_line = text.splitlines()[0] if text.strip() else ""
    return ServiceInfo(
        name=name,
        product=sanitize_text(product, 60) if product else None,
        version=sanitize_text(version, 40) if version else None,
        banner=sanitize_text(first_line),
        method="banner",
        details={k: sanitize_text(v) for k, v in details.items()},
    )


def identify_banner(banner: bytes, port_hint: int | None = None) -> ServiceInfo | None:
    """Identify a service from the bytes it volunteers on connect."""
    if not banner:
        return None
    text = banner.decode("latin-1")
    first = text.splitlines()[0] if text.strip() else ""

    if match := _SSH.match(first):
        software = match.group(2)
        prod = re.match(r"([A-Za-z]+)[_-](\S+)", software)
        product, version = (prod.group(1), prod.group(2)) if prod else (software, None)
        return _info("ssh", banner, product, version, protocol=match.group(1))
    if first.startswith("HTTP/"):
        return parse_http_response(banner)
    if first.startswith("220"):
        if re.search(r"SMTP", first, re.I) or _SMTP_PRODUCT.search(first) or port_hint in (25, 465, 587):
            prod = _SMTP_PRODUCT.search(first)
            return _info("smtp", banner, prod and prod.group(1), prod and prod.group(2))
        prod = _FTP_PRODUCT.search(first)
        if prod or re.search(r"FTP", first, re.I) or port_hint == 21:
            return _info("ftp", banner, prod and prod.group(1), prod and prod.group(2))
    if first.startswith("+OK"):
        prod = _MAIL_PRODUCT.search(first)
        return _info("pop3", banner, prod and prod.group(1))
    if re.match(r"\* (OK|PREAUTH|BYE)", first):
        prod = _MAIL_PRODUCT.search(first)
        return _info("imap", banner, prod and prod.group(1))
    if re.match(r"RFB \d{3}\.\d{3}", first):
        return _info("vnc", banner, "VNC", first[4:11])
    if banner[:1] == b"\xff" and banner[1:2] in (b"\xfb", b"\xfc", b"\xfd", b"\xfe"):
        return _info("telnet", "telnet option negotiation")
    if len(banner) > 5 and banner[4] == 0x0A:  # MySQL/MariaDB initial handshake packet
        version_text = banner[5:].split(b"\x00", 1)[0].decode("latin-1")
        if re.match(r"\d+\.\d+", version_text):
            product = "MariaDB" if "mariadb" in version_text.lower() else "MySQL"
            number = re.match(r"[\d.]+", version_text)
            return _info("mysql", version_text, product, number.group(0) if number else None)
    return None


# --------------------------------------------------------------------------- network probes
def _connect(host: str, port: int, timeout: float) -> socket.socket:
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    return sock


def _recv_some(sock: socket.socket, limit: int = 4096) -> bytes:
    try:
        return sock.recv(limit)
    except OSError:  # includes socket.timeout
        return b""


def _recv_all(sock: socket.socket, limit: int = MAX_READ) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while total < limit:
        chunk = _recv_some(sock, min(4096, limit - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def _tls_context() -> ssl.SSLContext:
    # Certificate verification is intentionally disabled: we are *identifying* a
    # service on a host we were asked to scan, not trusting or sending secrets to it.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _grab_banner(host: str, port: int, timeout: float) -> bytes:
    wait = BANNER_WAIT_CLIENT_FIRST if port in CLIENT_FIRST_PORTS else BANNER_WAIT
    try:
        with closing(_connect(host, port, timeout)) as sock:
            sock.settimeout(min(timeout, wait))
            return _recv_some(sock)
    except OSError:
        return b""


def _http_probe(host: str, port: int, timeout: float, hostname: str | None,
                tls: bool = False) -> ServiceInfo | None:  # fmt: skip
    request = (
        f"GET / HTTP/1.0\r\nHost: {hostname or host}\r\n"
        f"User-Agent: {USER_AGENT}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    ).encode("ascii", errors="replace")
    try:
        with closing(_connect(host, port, timeout)) as raw:
            if tls:
                with _tls_context().wrap_socket(raw, server_hostname=hostname) as secure:
                    secure.sendall(request)
                    return parse_http_response(_recv_all(secure), secure.version())
            raw.sendall(request)
            return parse_http_response(_recv_all(raw))
    except OSError as exc:  # includes ssl.SSLError and timeouts
        log.debug("HTTP%s probe %s:%d failed: %s", "S" if tls else "", host, port, exc)
        return None


def _tls_probe(host: str, port: int, timeout: float, hostname: str | None) -> ServiceInfo | None:
    """Complete a TLS handshake and read any post-handshake banner (IMAPS, POP3S, SMTPS)."""
    try:
        with closing(_connect(host, port, timeout)) as raw:
            with _tls_context().wrap_socket(raw, server_hostname=hostname) as secure:
                info = identify_banner(_recv_some(secure), port)
                tls_version = secure.version() or "unknown"
    except OSError as exc:
        log.debug("TLS probe %s:%d failed: %s", host, port, exc)
        return None
    if info is None:
        name = COMMON_TCP_SERVICES.get(port)
        info = ServiceInfo(name=f"ssl/{name}" if name else "ssl/tls", method="probe")
    info.details["tls"] = tls_version
    return info


def _redis_probe(host: str, port: int, timeout: float, hostname: str | None) -> ServiceInfo | None:
    try:
        with closing(_connect(host, port, timeout)) as sock:
            sock.sendall(b"PING\r\n")
            reply = _recv_some(sock, 256)
    except OSError:
        return None
    if reply.startswith(b"+PONG"):
        return ServiceInfo("redis", banner="+PONG", method="probe", details={"auth": "not required"})
    if reply.startswith((b"-NOAUTH", b"-DENIED", b"-ERR")):
        return ServiceInfo("redis", banner=sanitize_text(reply.decode("latin-1")),
                           method="probe", details={"auth": "required"})  # fmt: skip
    return None


def _postgres_probe(host: str, port: int, timeout: float, hostname: str | None) -> ServiceInfo | None:
    """PostgreSQL SSLRequest: a harmless 8-byte message answered with ``S``/``N``."""
    try:
        with closing(_connect(host, port, timeout)) as sock:
            sock.sendall(struct.pack("!II", 8, 80877103))
            reply = _recv_some(sock, 1)
    except OSError:
        return None
    if reply in (b"S", b"N"):
        return ServiceInfo("postgresql", method="probe",
                           details={"ssl": "supported" if reply == b"S" else "not supported"})  # fmt: skip
    return None


Probe = Callable[[str, int, float, "str | None"], "ServiceInfo | None"]


def _probes_for(port: int) -> list[Probe]:
    """Ordered active probes to try against a service that sends no banner."""
    if port in HTTP_TLS_PORTS:
        return [lambda h, p, t, n: _http_probe(h, p, t, n, tls=True)]
    if port in TLS_PORTS:
        return [_tls_probe]
    if port == 6379:
        return [_redis_probe]
    if port == 5432:
        return [_postgres_probe]
    # Unknown or HTTP-ish port: don't trust the number, just ask politely.
    return [
        lambda h, p, t, n: _http_probe(h, p, t, n),
        lambda h, p, t, n: _http_probe(h, p, t, n, tls=True),
    ]


def detect_service(host: str, port: int, timeout: float, hostname: str | None = None) -> ServiceInfo:
    """Identify the TCP service on an already-open port."""
    hint = COMMON_TCP_SERVICES.get(port)
    banner = _grab_banner(host, port, timeout)
    if banner:
        if info := identify_banner(banner, port):
            return info
        return ServiceInfo(
            name=hint or "unknown",
            banner=sanitize_text(banner.decode("latin-1")),
            method="banner",
        )
    for probe in _probes_for(port):
        if info := probe(host, port, timeout, hostname):
            return info
    return ServiceInfo(name=hint or "unknown", method="port-db" if hint else "none")
