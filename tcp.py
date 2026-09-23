"""TCP scanning: portable connect scan and a raw-socket SYN scan.

The SYN scanner is the classic "half-open" technique: send one SYN, read the
reply (SYN/ACK = open, RST = closed, silence = filtered) and never complete the
handshake. It needs raw-socket privileges; callers fall back to
:func:`connect_scan` when :class:`SynScanner` cannot be opened.
"""

from __future__ import annotations

import errno
import logging
import os
import random
import socket
import struct
import threading
import time
from dataclasses import dataclass, field

from .models import PortResult, PortState, Protocol
from .utils import address_family

log = logging.getLogger(__name__)

# errno values, including the Windows Winsock equivalents.
_REFUSED = {errno.ECONNREFUSED, errno.ECONNRESET, 10061}
_TIMEOUT = {errno.EAGAIN, errno.EWOULDBLOCK, errno.ETIMEDOUT, errno.EINPROGRESS, 10060, 10035}
_UNREACHABLE = {
    errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN, errno.EHOSTDOWN,
    errno.EACCES, errno.EPERM, 10051, 10065,
}  # fmt: skip


# --------------------------------------------------------------------------- connect scan
def _try_connect(family: int, host: str, port: int, timeout: float) -> int:
    """Attempt one TCP connection; return an errno-style code (0 = success)."""
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            return sock.connect_ex((host, port))
    except socket.timeout:
        return errno.ETIMEDOUT
    except OSError as exc:
        return exc.errno or errno.EIO


def connect_scan(host: str, port: int, timeout: float, retries: int) -> PortResult:
    """Full-handshake scan using the OS TCP stack. Needs no privileges."""
    family = address_family(host)
    reason = "no response (timeout)"
    for attempt in range(retries + 1):
        started = time.perf_counter()
        code = _try_connect(family, host, port, timeout)
        latency = (time.perf_counter() - started) * 1000

        if code == 0:
            return PortResult(host, port, Protocol.TCP, PortState.OPEN,
                              "connection established", latency)  # fmt: skip
        if code in _REFUSED:
            return PortResult(host, port, Protocol.TCP, PortState.CLOSED,
                              "connection refused", latency)  # fmt: skip
        if code in _UNREACHABLE:
            name = errno.errorcode.get(code, str(code))
            return PortResult(host, port, Protocol.TCP, PortState.FILTERED, f"unreachable ({name})")
        if code in _TIMEOUT:
            log.debug("%s:%d timeout (attempt %d/%d)", host, port, attempt + 1, retries + 1)
            continue
        # Anything else (e.g. EMFILE: we ran out of local descriptors) is *our* problem,
        # not evidence about the target; report it honestly instead of guessing.
        reason = f"socket error: {os.strerror(code)}"
        log.warning("%s:%d unexpected socket error %s", host, port, reason)
        break
    return PortResult(host, port, Protocol.TCP, PortState.FILTERED, reason)


# --------------------------------------------------------------------------- SYN scan
_FLAG_SYN = 0x02
_FLAG_RST = 0x04
_FLAG_ACK = 0x10


def _checksum(data: bytes) -> int:
    """RFC 1071 Internet checksum."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def build_syn_packet(src_ip: str, dst_ip: str, src_port: int, dst_port: int, seq: int) -> bytes:
    """Build a bare 20-byte TCP SYN segment (the kernel adds the IP header)."""
    header = struct.pack("!HHIIBBHHH", src_port, dst_port, seq, 0, 5 << 4, _FLAG_SYN, 1024, 0, 0)
    pseudo = (
        socket.inet_aton(src_ip)
        + socket.inet_aton(dst_ip)
        + struct.pack("!BBH", 0, socket.IPPROTO_TCP, len(header))
    )
    return header[:16] + struct.pack("!H", _checksum(pseudo + header)) + header[18:]


def parse_tcp_reply(packet: bytes) -> tuple[str, int, int, int] | None:
    """Extract ``(src_ip, src_port, dst_port, flags)`` from a raw IPv4/TCP packet."""
    if len(packet) < 20:
        return None
    ihl = (packet[0] & 0x0F) * 4
    if len(packet) < ihl + 20 or packet[9] != socket.IPPROTO_TCP:
        return None
    src_ip = socket.inet_ntoa(packet[12:16])
    src_port, dst_port = struct.unpack("!HH", packet[ihl : ihl + 4])
    return src_ip, src_port, dst_port, packet[ihl + 13]


@dataclass(slots=True)
class _Pending:
    event: threading.Event = field(default_factory=threading.Event)
    flags: int = 0


class SynScanner:
    """Thread-safe SYN scanner: many workers send, one thread receives.

    Replies are demultiplexed by ``(target ip, target port, our source port)``.
    The kernel will answer the target's SYN/ACK with its own RST because it has
    no socket for our source port; that is normal half-open behaviour.

    Raises :class:`PermissionError` from :meth:`open` without raw-socket rights.
    """

    _PORT_LOW = 40000
    _PORT_HIGH = 60000

    def __init__(self, timeout: float, retries: int) -> None:
        self._timeout = timeout
        self._retries = retries
        self._lock = threading.Lock()
        self._pending: dict[tuple[str, int, int], _Pending] = {}
        self._stop = threading.Event()
        self._send_sock: socket.socket | None = None
        self._recv_sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._next_sport = random.randint(self._PORT_LOW, self._PORT_HIGH)
        self._sources: dict[str, str] = {}

    def __enter__(self) -> SynScanner:
        self.open()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def open(self) -> None:
        self._send_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        try:
            self._recv_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            self._recv_sock.settimeout(0.25)
        except OSError:
            self._send_sock.close()
            raise
        self._thread = threading.Thread(target=self._receive_loop, name="syn-recv", daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
        for sock in (self._send_sock, self._recv_sock):
            if sock is not None:
                sock.close()

    def _receive_loop(self) -> None:
        assert self._recv_sock is not None
        while not self._stop.is_set():
            try:
                packet = self._recv_sock.recv(65535)
            except socket.timeout:
                continue
            except OSError as exc:
                if not self._stop.is_set():
                    log.error("SYN receiver stopped: %s", exc)
                return
            parsed = parse_tcp_reply(packet)
            if parsed is None:
                continue
            src_ip, src_port, dst_port, flags = parsed
            is_synack = flags & (_FLAG_SYN | _FLAG_ACK) == (_FLAG_SYN | _FLAG_ACK)
            if not (is_synack or flags & _FLAG_RST):
                continue
            with self._lock:
                pending = self._pending.get((src_ip, src_port, dst_port))
            if pending is not None:
                pending.flags = flags
                pending.event.set()

    def _source_for(self, dst_ip: str) -> str:
        cached = self._sources.get(dst_ip)
        if cached is None:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.connect((dst_ip, 9))  # UDP connect sends nothing; it only picks a route
                cached = probe.getsockname()[0]
            self._sources[dst_ip] = cached
        return cached

    def _register(self, host: str, port: int) -> tuple[int, tuple[str, int, int], _Pending]:
        with self._lock:
            span = self._PORT_HIGH - self._PORT_LOW + 1
            for _ in range(span):
                sport = self._next_sport
                self._next_sport = self._PORT_LOW if sport >= self._PORT_HIGH else sport + 1
                if (host, port, sport) not in self._pending:
                    break
            pending = _Pending()
            key = (host, port, sport)
            self._pending[key] = pending
        return sport, key, pending

    def scan_port(self, host: str, port: int) -> PortResult:
        """Probe one TCP port with SYN packets (IPv4 only)."""
        assert self._send_sock is not None, "SynScanner.open() was not called"
        try:
            src_ip = self._source_for(host)
        except OSError as exc:
            reason = f"unreachable ({exc.strerror or exc})"
            return PortResult(host, port, Protocol.TCP, PortState.FILTERED, reason)

        for _ in range(self._retries + 1):
            sport, key, pending = self._register(host, port)
            try:
                packet = build_syn_packet(src_ip, host, sport, port, random.getrandbits(32))
                started = time.perf_counter()
                try:
                    self._send_sock.sendto(packet, (host, 0))
                except OSError as exc:
                    reason = f"send failed: {exc.strerror or exc}"
                    return PortResult(host, port, Protocol.TCP, PortState.FILTERED, reason)
                if pending.event.wait(self._timeout):
                    latency = (time.perf_counter() - started) * 1000
                    if pending.flags & _FLAG_RST:
                        return PortResult(host, port, Protocol.TCP, PortState.CLOSED,
                                          "RST received", latency)  # fmt: skip
                    return PortResult(host, port, Protocol.TCP, PortState.OPEN,
                                      "SYN/ACK received", latency)  # fmt: skip
            finally:
                with self._lock:
                    self._pending.pop(key, None)
        return PortResult(host, port, Protocol.TCP, PortState.FILTERED, "no response (timeout)")
