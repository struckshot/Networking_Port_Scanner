"""Target parsing and small shared helpers."""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable
from dataclasses import dataclass

from .dns import DNSResolutionError, resolve_hostname

DEFAULT_MAX_HOSTS = 1024

_HOST_LABEL = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")
_NUMERIC_LIKE = re.compile(r"^[0-9.]+$")
_CONTROL = re.compile(r"[^\x20-\x7e]")


class TargetError(ValueError):
    """Raised for an invalid IP, hostname or CIDR target."""


@dataclass(frozen=True, slots=True)
class Target:
    address: str
    hostname: str | None = None


def address_family(address: str) -> int:
    """Socket family matching the textual IP *address*."""
    return socket.AF_INET6 if ":" in address else socket.AF_INET


def is_ipv6(address: str) -> bool:
    return ":" in address


def is_valid_hostname(name: str) -> bool:
    name = name.rstrip(".")
    if not name or len(name) > 253:
        return False
    return all(_HOST_LABEL.match(label) for label in name.split("."))


def sanitize_text(value: str, limit: int = 120) -> str:
    """Make untrusted remote text safe to print or store.

    Replaces control and non-ASCII characters (which could carry terminal
    escape sequences) with ``.`` and truncates long values.
    """
    cleaned = _CONTROL.sub(".", value).strip()
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 3] + "..."


def _expand_cidr(spec: str, max_hosts: int) -> list[Target]:
    try:
        network = ipaddress.ip_network(spec, strict=False)
    except ValueError as exc:
        raise TargetError(f"invalid CIDR range {spec!r}: {exc}") from exc
    # Check size *before* materialising the list (an IPv6 /64 would exhaust memory).
    if network.num_addresses > max_hosts + 2:
        raise TargetError(
            f"{spec} contains {network.num_addresses} addresses, above the "
            f"--max-hosts limit of {max_hosts}. Narrow the range or raise the limit deliberately."
        )
    return [Target(str(ip)) for ip in network.hosts()]


def expand_target(
    spec: str,
    max_hosts: int = DEFAULT_MAX_HOSTS,
    resolver: Callable[[str], str] = resolve_hostname,
) -> list[Target]:
    """Turn a user-supplied target into concrete scan targets.

    Accepts an IP address, a hostname (resolved with *resolver*) or a CIDR block.
    """
    spec = (spec or "").strip()
    if not spec:
        raise TargetError("target must not be empty")
    if "/" in spec:
        return _expand_cidr(spec, max_hosts)
    try:
        return [Target(str(ipaddress.ip_address(spec)))]
    except ValueError:
        pass
    if _NUMERIC_LIKE.match(spec):
        raise TargetError(f"invalid IP address: {spec!r}")
    if not is_valid_hostname(spec):
        raise TargetError(f"invalid hostname: {spec!r}")
    try:
        return [Target(resolver(spec), hostname=spec.rstrip("."))]
    except DNSResolutionError as exc:
        raise TargetError(str(exc)) from exc
