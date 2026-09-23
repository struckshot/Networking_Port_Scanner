"""Lightweight host discovery: ICMP echo when permitted, TCP ping otherwise."""

from __future__ import annotations

import logging
import os
import socket
import struct
import time

from .tcp import _REFUSED, _try_connect
from .utils import address_family, is_ipv6

log = logging.getLogger(__name__)

#: A host that answers (SYN/ACK) *or* actively refuses (RST) on any of these is alive.
DEFAULT_PROBE_PORTS: tuple[int, ...] = (80, 443, 22, 445)


def _icmp_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def build_echo_request(identifier: int, sequence: int) -> bytes:
    """ICMP echo request with a small fixed payload."""
    header = struct.pack("!BBHHH", 8, 0, 0, identifier, sequence)
    payload = b"netscan-discovery"
    checksum = _icmp_checksum(header + payload)
    return struct.pack("!BBHHH", 8, 0, checksum, identifier, sequence) + payload


def icmp_ping(host: str, timeout: float) -> bool | None:
    """Send one ICMP echo request.

    Returns ``True`` on reply, ``False`` on no reply, and ``None`` when ICMP is
    unavailable (no permission, IPv6 target, unsupported platform).
    """
    if is_ipv6(host):
        return None
    sock = None
    raw = False
    try:
        try:  # unprivileged ICMP sockets (Linux with ping_group_range, macOS)
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
        except (PermissionError, OSError):
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            raw = True
    except (PermissionError, OSError) as exc:
        log.debug("ICMP unavailable: %s", exc)
        return None

    identifier = os.getpid() & 0xFFFF
    try:
        with sock:
            sock.settimeout(timeout)
            sock.sendto(build_echo_request(identifier, 1), (host, 0))
            deadline = time.monotonic() + timeout
            while (remaining := deadline - time.monotonic()) > 0:
                sock.settimeout(remaining)
                data, (source, _) = sock.recvfrom(1024)
                if source != host:
                    continue
                offset = (data[0] & 0x0F) * 4 if raw else 0
                if len(data) > offset and data[offset] == 0:  # type 0 = echo reply
                    return True
    except socket.timeout:
        return False
    except OSError as exc:
        log.debug("ICMP ping to %s failed: %s", host, exc)
        return False
    return False


def tcp_ping(host: str, timeout: float, ports: tuple[int, ...] = DEFAULT_PROBE_PORTS) -> bool:
    """Treat a completed handshake or an RST as proof the host is up."""
    family = address_family(host)
    for port in ports:
        code = _try_connect(family, host, port, timeout)
        if code == 0 or code in _REFUSED:
            return True
    return False


def is_host_up(
    host: str, timeout: float, ports: tuple[int, ...] = DEFAULT_PROBE_PORTS
) -> tuple[bool, str]:
    """Return ``(alive, method)``; ICMP first, TCP fallback."""
    icmp = icmp_ping(host, timeout)
    if icmp:
        return True, "icmp"
    if tcp_ping(host, timeout, ports):
        return True, "tcp"
    return False, "icmp+tcp" if icmp is False else "tcp"
