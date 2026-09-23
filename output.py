"""Rendering of a :class:`ScanReport` as terminal text, JSON or CSV."""

from __future__ import annotations

import csv
import io
import json
import sys
from typing import TextIO

from . import __version__
from .models import HostResult, PortResult, PortState, ScanReport
from .service_detection import service_name_for_port
from .utils import sanitize_text

_COLORS = {
    PortState.OPEN: "\033[32m",
    PortState.CLOSED: "\033[31m",
    PortState.FILTERED: "\033[33m",
    PortState.OPEN_FILTERED: "\033[36m",
}
_RESET = "\033[0m"
_MAX_HIDDEN_ROWS = 25  # filtered / open|filtered rows shown before collapsing to a count
_CSV_FIELDS = ["host", "hostname", "port", "protocol", "state", "service", "product",
               "version", "reason", "latency_ms"]  # fmt: skip


def supports_unicode(stream: TextIO) -> bool:
    try:
        "█═║╔╗╚╝─".encode(getattr(stream, "encoding", None) or "ascii")
    except (UnicodeEncodeError, LookupError):
        return False
    return True


# --------------------------------------------------------------------------- progress
def render_bar(done: int, total: int, width: int = 28, unicode: bool = True) -> str:
    fraction = 1.0 if total <= 0 else min(done / total, 1.0)
    filled = int(width * fraction)
    full, empty = ("█", "░") if unicode else ("#", "-")
    return f"[{full * filled}{empty * (width - filled)}] {int(fraction * 100):3d}%"


class ProgressBar:
    """Callable progress reporter drawing a single self-overwriting line."""

    def __init__(self, stream: TextIO = sys.stderr, enabled: bool = True) -> None:
        self._stream = stream
        self._enabled = enabled and stream.isatty()
        self._unicode = supports_unicode(stream)
        self._last = -1

    def __call__(self, done: int, total: int) -> None:
        if not self._enabled:
            return
        percent = 100 if total <= 0 else int(done * 100 / total)
        if percent == self._last and done != total:
            return
        self._last = percent
        self._stream.write("\r" + render_bar(done, total, unicode=self._unicode))
        self._stream.flush()

    def finish(self) -> None:
        if self._enabled and self._last >= 0:
            self._stream.write("\n")
            self._stream.flush()


# --------------------------------------------------------------------------- helpers
def _service_name(result: PortResult) -> str:
    if result.service is not None:
        return result.service.name
    return service_name_for_port(result.port, result.protocol)


def _version_text(result: PortResult) -> str:
    service = result.service
    if service is None:
        return ""
    return " ".join(part for part in (service.product, service.version) if part)


def _paint(text: str, state: PortState, color: bool) -> str:
    return f"{_COLORS[state]}{text}{_RESET}" if color else text


def _box(title: str, unicode: bool) -> list[str]:
    inner = 44
    if unicode:
        return ["╔" + "═" * inner + "╗", "║" + title.center(inner) + "║", "╚" + "═" * inner + "╝"]
    return ["+" + "=" * inner + "+", "|" + title.center(inner) + "|", "+" + "=" * inner + "+"]


def _visible_rows(host: HostResult, show_all: bool) -> tuple[list[PortResult], dict[str, int]]:
    """Choose which rows to print; everything else is summarised as a count."""
    if show_all:
        return list(host.results), {}
    rows = [r for r in host.results if r.state is PortState.OPEN]
    hidden: dict[str, int] = {}
    for state in (PortState.CLOSED, PortState.FILTERED, PortState.OPEN_FILTERED):
        group = [r for r in host.results if r.state is state]
        if state is not PortState.CLOSED and 0 < len(group) <= _MAX_HIDDEN_ROWS:
            rows.extend(group)
        elif group:
            hidden[state.value] = len(group)
    rows.sort(key=lambda r: r.port)
    return rows, hidden


# --------------------------------------------------------------------------- terminal
def render_terminal(
    report: ScanReport,
    *,
    show_all: bool = False,
    color: bool = False,
    banner: bool = True,
    unicode: bool = True,
) -> str:
    rule = ("─" if unicode else "-") * 60
    lines: list[str] = []
    if banner:
        lines += _box("PYTHON NETWORK SCANNER", unicode)
    lines += [
        f"Target: {report.target}",
        f"Scan:   {report.effective_scan_type.label}",
        f"Ports:  {report.ports_spec}",
        "",
    ]
    for note in report.notes:
        lines.append(f"Note: {note}")
    if report.notes:
        lines.append("")

    for host in report.hosts:
        if host.is_up is False:
            continue
        title = host.address + (f" ({sanitize_text(host.hostname)})" if host.hostname else "")
        lines.append(f"Host: {title}")
        rows, hidden = _visible_rows(host, show_all)
        lines += [f"{'PORT':<10}{'STATE':<15}{'SERVICE':<16}VERSION", rule]
        for result in rows:
            port = f"{result.port}/{result.protocol.value}"
            state = _paint(f"{result.state.value.upper():<15}", result.state, color)
            lines.append(
                f"{port:<10}{state}{_service_name(result):<16}{_version_text(result)}".rstrip()
            )
        if not rows:
            lines.append("(no open ports found)")
        lines.append(rule)
        if hidden:
            lines.append("Not shown: " + ", ".join(f"{n} {s}" for s, n in hidden.items())
                         + "  (use --show-all)")  # fmt: skip
        for result in rows:
            detail = _http_detail(result)
            if detail:
                lines.append(f"  {result.port}: {detail}")
        lines.append("")

    summary = report.summary
    down = summary.hosts_total - summary.hosts_up
    lines += [
        f"Hosts scanned : {summary.hosts_scanned}" + (f"  ({down} down, skipped)" if down else ""),
        f"Ports scanned : {summary.ports_scanned}",
        f"Open ports    : {summary.open}",
        f"Closed ports  : {summary.closed}",
        f"Filtered ports: {summary.filtered}",
    ]
    if summary.open_filtered:
        lines.append(f"Open|Filtered : {summary.open_filtered}")
    lines.append(f"Scan duration : {summary.duration:.2f}s")
    if report.interrupted:
        lines += ["", "WARNING: scan was interrupted; results above are incomplete."]
    return "\n".join(lines) + "\n"


def _http_detail(result: PortResult) -> str:
    service = result.service
    if service is None or "status" not in service.details:
        return ""
    info = f"HTTP/{service.details.get('http_version', '?')} {service.details['status']}"
    if title := service.details.get("title"):
        info += f' - "{title}"'
    return info


# --------------------------------------------------------------------------- JSON / CSV
def report_to_dict(report: ScanReport) -> dict[str, object]:
    summary = report.summary
    cfg = report.config
    return {
        "tool": {"name": "network-port-scanner", "version": __version__},
        "scan": {
            "target": report.target,
            "scan_type": report.effective_scan_type.value,
            "ports": report.ports_spec,
            "timeout_seconds": cfg.timeout,
            "retries": cfg.retries,
            "workers": cfg.workers,
            "service_detection": cfg.service_detection,
            "started_at": report.started_at.isoformat(),
            "duration_seconds": round(report.duration, 3),
            "interrupted": report.interrupted,
            "notes": report.notes,
        },
        "summary": {
            "hosts_total": summary.hosts_total,
            "hosts_up": summary.hosts_up,
            "hosts_scanned": summary.hosts_scanned,
            "ports_scanned": summary.ports_scanned,
            "open": summary.open,
            "closed": summary.closed,
            "filtered": summary.filtered,
            "open_filtered": summary.open_filtered,
        },
        "hosts": [_host_to_dict(host) for host in report.hosts],
    }


def _host_to_dict(host: HostResult) -> dict[str, object]:
    return {
        "address": host.address,
        "hostname": host.hostname,
        "up": host.is_up,
        "discovery_method": host.discovery_method,
        "ports": [_port_to_dict(r) for r in host.results],
    }


def _port_to_dict(result: PortResult) -> dict[str, object]:
    service = result.service
    return {
        "port": result.port,
        "protocol": result.protocol.value,
        "state": result.state.value,
        "reason": result.reason,
        "latency_ms": None if result.latency_ms is None else round(result.latency_ms, 2),
        "service": _service_name(result),
        "product": service.product if service else None,
        "version": service.version if service else None,
        "banner": service.banner if service else None,
        "details": service.details if service else {},
    }


def to_json(report: ScanReport, indent: int = 2) -> str:
    return json.dumps(report_to_dict(report), indent=indent, ensure_ascii=False) + "\n"


def _csv_safe(value: object) -> object:
    """Neutralise spreadsheet formula injection from attacker-controlled text."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def to_csv(report: ScanReport) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=_CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    for host in report.hosts:
        if host.is_up is False:
            continue
        for r in host.results:
            row = {
                "host": host.address,
                "hostname": host.hostname or "",
                "port": r.port,
                "protocol": r.protocol.value,
                "state": r.state.value,
                "service": _service_name(r),
                "product": (r.service.product if r.service else "") or "",
                "version": (r.service.version if r.service else "") or "",
                "reason": r.reason,
                "latency_ms": "" if r.latency_ms is None else f"{r.latency_ms:.2f}",
            }
            writer.writerow({k: _csv_safe(v) for k, v in row.items()})
    return buffer.getvalue()
