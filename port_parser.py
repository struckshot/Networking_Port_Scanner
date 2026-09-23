"""Parse port specifications such as ``22,80,1000-2000``."""

from __future__ import annotations

MIN_PORT = 1
MAX_PORT = 65535


class PortParseError(ValueError):
    """Raised when a port specification is malformed or out of range."""


def _parse_number(token: str, spec: str) -> int:
    token = token.strip()
    if not token.isascii() or not token.isdigit():
        raise PortParseError(f"invalid port {token!r} in {spec!r}")
    value = int(token)
    if not MIN_PORT <= value <= MAX_PORT:
        raise PortParseError(f"port {value} out of range ({MIN_PORT}-{MAX_PORT})")
    return value


def parse_ports(spec: str) -> tuple[int, ...]:
    """Return a sorted, de-duplicated tuple of ports.

    Accepts single ports, comma lists and inclusive ranges, freely mixed:
    ``80``, ``22,80,443``, ``1-1024``, ``1-1024,3306,8080``.
    """
    if spec is None or not spec.strip():
        raise PortParseError("port specification must not be empty")

    ports: set[int] = set()
    for token in spec.split(","):
        token = token.strip()
        if not token:
            raise PortParseError(f"empty entry in port specification {spec!r}")
        if "-" in token:
            start_text, _, end_text = token.partition("-")
            if not start_text.strip() or not end_text.strip() or "-" in end_text:
                raise PortParseError(f"invalid port range {token!r}")
            start = _parse_number(start_text, spec)
            end = _parse_number(end_text, spec)
            if start > end:
                raise PortParseError(f"range {token!r} is reversed (start > end)")
            ports.update(range(start, end + 1))
        else:
            ports.add(_parse_number(token, spec))
    return tuple(sorted(ports))
