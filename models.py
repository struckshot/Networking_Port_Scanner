"""Core data models shared by every layer of the scanner.

These are plain dataclasses with no behaviour beyond validation and simple
aggregation, so scanners, detectors and output formatters stay decoupled.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

MAX_WORKERS = 500
MAX_RETRIES = 10


class PortState(str, Enum):
    """Classification of a probed port."""

    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"
    OPEN_FILTERED = "open|filtered"


class Protocol(str, Enum):
    TCP = "tcp"
    UDP = "udp"


class ScanType(str, Enum):
    SYN = "syn"
    CONNECT = "connect"
    UDP = "udp"

    @property
    def protocol(self) -> Protocol:
        return Protocol.UDP if self is ScanType.UDP else Protocol.TCP

    @property
    def label(self) -> str:
        return {
            ScanType.SYN: "TCP SYN (half-open)",
            ScanType.CONNECT: "TCP Connect",
            ScanType.UDP: "UDP",
        }[self]


@dataclass(frozen=True, slots=True)
class ScanConfig:
    """Immutable scan settings. Defaults are deliberately conservative."""

    ports: tuple[int, ...]
    scan_type: ScanType = ScanType.CONNECT
    timeout: float = 1.5
    retries: int = 1
    workers: int = 50
    service_detection: bool = False
    resolve_dns: bool = False
    #: ``None`` = automatic (discover hosts only when scanning several).
    discovery: bool | None = None

    def __post_init__(self) -> None:
        if not self.ports:
            raise ValueError("at least one port is required")
        if not 0 < self.timeout <= 60:
            raise ValueError("timeout must be between 0 and 60 seconds")
        if not 0 <= self.retries <= MAX_RETRIES:
            raise ValueError(f"retries must be between 0 and {MAX_RETRIES}")
        if not 1 <= self.workers <= MAX_WORKERS:
            raise ValueError(f"workers must be between 1 and {MAX_WORKERS}")


@dataclass(slots=True)
class ServiceInfo:
    """What we learned about the service behind an open port."""

    name: str
    product: str | None = None
    version: str | None = None
    banner: str | None = None
    #: How the name was derived: ``banner``, ``probe`` or ``port-db``.
    method: str = "port-db"
    details: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class PortResult:
    host: str
    port: int
    protocol: Protocol
    state: PortState
    reason: str = ""
    latency_ms: float | None = None
    service: ServiceInfo | None = None


@dataclass(slots=True)
class HostResult:
    address: str
    hostname: str | None = None
    #: ``None`` means discovery was not performed.
    is_up: bool | None = None
    discovery_method: str | None = None
    results: list[PortResult] = field(default_factory=list)

    def count(self, state: PortState) -> int:
        return sum(1 for r in self.results if r.state is state)


@dataclass(frozen=True, slots=True)
class ScanSummary:
    hosts_total: int
    hosts_up: int
    hosts_scanned: int
    ports_scanned: int
    open: int
    closed: int
    filtered: int
    open_filtered: int
    duration: float


@dataclass(slots=True)
class ScanReport:
    """Everything produced by one scan; input to every output formatter."""

    target: str
    ports_spec: str
    config: ScanConfig
    effective_scan_type: ScanType
    started_at: datetime
    duration: float
    hosts: list[HostResult]
    interrupted: bool = False
    notes: list[str] = field(default_factory=list)

    @property
    def summary(self) -> ScanSummary:
        scanned = [h for h in self.hosts if h.is_up is not False]
        results = [r for h in scanned for r in h.results]

        def count(state: PortState) -> int:
            return sum(1 for r in results if r.state is state)

        return ScanSummary(
            hosts_total=len(self.hosts),
            hosts_up=sum(1 for h in self.hosts if h.is_up is not False),
            hosts_scanned=len(scanned),
            ports_scanned=len(results),
            open=count(PortState.OPEN),
            closed=count(PortState.CLOSED),
            filtered=count(PortState.FILTERED),
            open_filtered=count(PortState.OPEN_FILTERED),
            duration=self.duration,
        )
