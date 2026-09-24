"""Shared test utilities: tiny local servers so no test touches the real network."""

from __future__ import annotations

import socket
import threading
from collections.abc import Callable
from datetime import datetime, timezone

from scanner.models import (
    HostResult, PortResult, PortState, Protocol, ScanConfig, ScanReport, ScanType, ServiceInfo,
)  # fmt: skip


class LocalTcpServer:
    """Accepts connections on 127.0.0.1:<ephemeral> and passes each to *handler*."""

    def __init__(self, handler: Callable[[socket.socket], None]) -> None:
        self._handler = handler
        self._stop = threading.Event()
        self._sock = socket.socket()
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.1)
        self.port: int = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (socket.timeout, OSError):
                continue
            threading.Thread(target=self._run, args=(conn,), daemon=True).start()

    def _run(self, conn: socket.socket) -> None:
        conn.settimeout(2)
        try:
            self._handler(conn)
        except OSError:
            pass
        finally:
            conn.close()

    def __enter__(self) -> LocalTcpServer:
        self._thread.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self._stop.set()
        self._thread.join(timeout=2)
        self._sock.close()


def send_banner(data: bytes) -> Callable[[socket.socket], None]:
    return lambda conn: conn.sendall(data)


def free_port() -> int:
    """A port that was free a moment ago (so almost certainly closed)."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def make_report(**overrides: object) -> ScanReport:
    """A small hand-built report used by the output tests."""
    host = HostResult(address="192.0.2.10", hostname="router.lan", is_up=True)
    host.results = [
        PortResult("192.0.2.10", 22, Protocol.TCP, PortState.OPEN, "syn-ack", 1.5,
                   ServiceInfo("ssh", "OpenSSH", "9.6p1", "SSH-2.0-OpenSSH_9.6p1", "banner")),
        PortResult("192.0.2.10", 80, Protocol.TCP, PortState.OPEN, "syn-ack", 2.0,
                   ServiceInfo("http", "nginx", "1.24.0", "HTTP/1.1 200 OK", "probe",
                               {"http_version": "1.1", "status": "200", "title": "Welcome"})),
        PortResult("192.0.2.10", 3306, Protocol.TCP, PortState.CLOSED, "refused"),
        PortResult("192.0.2.10", 8080, Protocol.TCP, PortState.FILTERED, "timeout"),
    ]  # fmt: skip
    values: dict[str, object] = dict(
        target="192.0.2.10", ports_spec="22,80,3306,8080",
        config=ScanConfig(ports=(22, 80, 3306, 8080)),
        effective_scan_type=ScanType.CONNECT,
        started_at=datetime(2026, 1, 1, tzinfo=timezone.utc), duration=3.82, hosts=[host],
    )  # fmt: skip
    values.update(overrides)
    return ScanReport(**values)  # type: ignore[arg-type]
