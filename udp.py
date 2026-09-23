"""UDP scanning with honest classification.

UDP has no handshake, so the evidence available is weak:

* A reply datagram           -> ``open`` (a service demonstrably answered).
* ICMP port unreachable      -> ``closed`` (surfaced by the OS as ECONNREFUSED).
* Other ICMP unreachable     -> ``filtered`` (e.g. administratively prohibited).
* Silence after all retries  -> ``open|filtered`` (we cannot tell which).
"""

from __future__ import annotations

import errno
import logging
import socket
import time

from .models import PortResult, PortState, Protocol
from .utils import address_family

log = logging.getLogger(__name__)

# Harmless, protocol-correct probes. Services ignore empty datagrams, so ports
# with a known protocol get a real request to give them a chance to respond.
_DNS_PROBE = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01"  # NS for "."
_NTP_PROBE = b"\x1b" + b"\x00" * 47  # client-mode NTP v3 request
UDP_PROBES: dict[int, bytes] = {53: _DNS_PROBE, 123: _NTP_PROBE}

_UNREACHABLE = {
    errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN, errno.EHOSTDOWN,
    errno.EACCES, errno.EPERM, 10051, 10065,
}  # fmt: skip
_REFUSED = {errno.ECONNREFUSED, 10054}  # 10054 = WSAECONNRESET (how Windows reports ICMP port-unreachable)


def probe_for(port: int) -> bytes:
    """Payload to send to *port* (empty datagram when no protocol probe exists)."""
    return UDP_PROBES.get(port, b"")


def udp_scan(host: str, port: int, timeout: float, retries: int) -> PortResult:
    """Probe one UDP port; see module docstring for the classification rules."""
    payload = probe_for(port)
    for attempt in range(retries + 1):
        started = time.perf_counter()
        try:
            with socket.socket(address_family(host), socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                # connect() makes the kernel deliver ICMP errors for this peer to us.
                sock.connect((host, port))
                sock.send(payload)
                sock.recv(4096)
        except socket.timeout:
            log.debug("%s:%d/udp no reply (attempt %d/%d)", host, port, attempt + 1, retries + 1)
            continue
        except OSError as exc:
            code = exc.errno or 0
            if code in _REFUSED:
                return PortResult(host, port, Protocol.UDP, PortState.CLOSED,
                                  "ICMP port unreachable")  # fmt: skip
            if code in _UNREACHABLE:
                name = errno.errorcode.get(code, str(code))
                return PortResult(host, port, Protocol.UDP, PortState.FILTERED,
                                  f"ICMP unreachable ({name})")  # fmt: skip
            log.warning("%s:%d/udp socket error: %s", host, port, exc)
            return PortResult(host, port, Protocol.UDP, PortState.FILTERED, f"socket error: {exc}")
        latency = (time.perf_counter() - started) * 1000
        return PortResult(host, port, Protocol.UDP, PortState.OPEN, "UDP reply received", latency)
    return PortResult(host, port, Protocol.UDP, PortState.OPEN_FILTERED,
                      "no response (open or filtered by firewall)")  # fmt: skip
