"""Forward and reverse DNS helpers with uniform error handling."""

from __future__ import annotations

import logging
import socket

log = logging.getLogger(__name__)


class DNSResolutionError(Exception):
    """A hostname could not be resolved."""


def resolve_hostname(hostname: str) -> str:
    """Resolve *hostname* to one IP address string (IPv4 preferred)."""
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise DNSResolutionError(f"cannot resolve {hostname!r}: {exc.strerror or exc}") from exc
    except UnicodeError as exc:  # e.g. over-long IDNA labels
        raise DNSResolutionError(f"invalid hostname {hostname!r}: {exc}") from exc
    if not infos:
        raise DNSResolutionError(f"no addresses found for {hostname!r}")
    infos.sort(key=lambda info: info[0] != socket.AF_INET)  # stable: IPv4 first
    return str(infos[0][4][0])


def reverse_lookup(address: str) -> str | None:
    """Return the PTR name for *address*, or ``None`` when there is none.

    Never raises: reverse DNS is best-effort decoration, not a scan requirement.
    """
    try:
        return socket.gethostbyaddr(address)[0]
    except (socket.herror, socket.gaierror):
        log.debug("no PTR record for %s", address)
    except OSError as exc:
        log.debug("reverse lookup failed for %s: %s", address, exc)
    return None
