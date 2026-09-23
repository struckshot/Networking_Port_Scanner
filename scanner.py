"""Scan engine: orchestrates discovery, DNS, probing and service detection.

Concurrency model
-----------------
A single bounded :class:`~concurrent.futures.ThreadPoolExecutor` runs every
blocking network operation. At most ``workers * 4`` tasks are in flight, so a
/16 with 65k ports never materialises millions of futures. Worker threads only
*return* values; the coordinating thread alone mutates results, so no locks are
needed around scan data. Ctrl-C sets a cancellation event and yields a partial,
clearly-marked report instead of a traceback.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from typing import TypeVar

from .dns import reverse_lookup
from .host_discovery import is_host_up
from .models import (
    HostResult, PortResult, PortState, Protocol, ScanConfig, ScanReport, ScanType,
)  # fmt: skip
from .service_detection import detect_service
from .tcp import SynScanner, connect_scan
from .udp import udp_scan
from .utils import Target, is_ipv6

log = logging.getLogger(__name__)

T = TypeVar("T")
R = TypeVar("R")
ProgressCallback = Callable[[int, int], None]
_IN_FLIGHT_PER_WORKER = 4


class ScanEngine:
    def __init__(self, config: ScanConfig, progress: ProgressCallback | None = None) -> None:
        self._config = config
        self._progress = progress
        self._cancel = threading.Event()

    def cancel(self) -> None:
        """Request a graceful stop (safe to call from any thread)."""
        self._cancel.set()

    # ------------------------------------------------------------------ public API
    def run(self, targets: list[Target], target_label: str, ports_spec: str) -> ScanReport:
        started_at = datetime.now(timezone.utc)
        started = time.perf_counter()
        notes: list[str] = []
        hosts = [HostResult(address=t.address, hostname=t.hostname) for t in targets]
        interrupted = False
        syn: SynScanner | None = None
        scan_type = self._config.scan_type
        pool = ThreadPoolExecutor(max_workers=self._config.workers, thread_name_prefix="scan")
        cfg = self._config
        log.info(
            "scan started: target=%s hosts=%d ports=%d type=%s timeout=%.1fs retries=%d workers=%d",
            target_label, len(hosts), len(cfg.ports), cfg.scan_type.value,
            cfg.timeout, cfg.retries, cfg.workers,
        )  # fmt: skip
        try:
            syn, scan_type = self._prepare_syn(hosts, notes)
            self._discover(pool, hosts)
            live = [h for h in hosts if h.is_up is not False]
            self._resolve_names(pool, live)
            self._scan_ports(pool, live, syn, scan_type)
        except KeyboardInterrupt:
            self._cancel.set()
            interrupted = True
            log.warning("scan interrupted by user; returning partial results")
        finally:
            pool.shutdown(wait=True, cancel_futures=True)
            if syn is not None:
                syn.close()

        for host in hosts:
            host.results.sort(key=lambda r: r.port)
        report = ScanReport(
            target=target_label,
            ports_spec=ports_spec,
            config=self._config,
            effective_scan_type=scan_type,
            started_at=started_at,
            duration=time.perf_counter() - started,
            hosts=hosts,
            interrupted=interrupted or self._cancel.is_set(),
            notes=notes,
        )
        summary = report.summary
        log.info(
            "scan %s in %.2fs: hosts=%d ports=%d open=%d closed=%d filtered=%d open|filtered=%d",
            "interrupted" if report.interrupted else "finished", report.duration,
            summary.hosts_scanned, summary.ports_scanned, summary.open, summary.closed,
            summary.filtered, summary.open_filtered,
        )  # fmt: skip
        return report

    # ------------------------------------------------------------------ stages
    def _prepare_syn(
        self, hosts: list[HostResult], notes: list[str]
    ) -> tuple[SynScanner | None, ScanType]:
        """Open the raw-socket scanner, falling back to connect scan without privileges."""
        if self._config.scan_type is not ScanType.SYN:
            return None, self._config.scan_type
        if all(is_ipv6(h.address) for h in hosts):
            notes.append("SYN scan supports IPv4 only; used TCP connect scan instead.")
            return None, ScanType.CONNECT
        scanner = SynScanner(self._config.timeout, self._config.retries)
        try:
            scanner.open()
        except OSError as exc:  # PermissionError is a subclass
            notes.append(
                f"SYN scan needs raw-socket privileges ({exc.strerror or exc}); "
                "fell back to TCP connect scan."
            )
            log.warning("SYN scan unavailable, falling back to connect scan: %s", exc)
            return None, ScanType.CONNECT
        if any(is_ipv6(h.address) for h in hosts):
            notes.append("IPv6 targets were scanned with TCP connect (SYN is IPv4 only).")
        return scanner, ScanType.SYN

    def _discover(self, pool: ThreadPoolExecutor, hosts: list[HostResult]) -> None:
        enabled = self._config.discovery
        if enabled is None:
            enabled = len(hosts) > 1
        if not enabled:
            return
        by_address = {h.address: h for h in hosts}

        def probe(host: HostResult) -> tuple[bool, str]:
            return is_host_up(host.address, self._config.timeout)

        def done(host: HostResult, result: tuple[bool, str] | None, exc: BaseException | None) -> None:
            if exc is not None or result is None:
                log.error("discovery failed for %s: %s", host.address, exc)
                host.is_up = None  # unknown: scan it anyway rather than silently skip
                return
            host.is_up, host.discovery_method = result
            log.info("host %s is %s (%s)", host.address, "up" if result[0] else "down", result[1])

        self._bounded_map(pool, probe, list(by_address.values()), done)

    def _resolve_names(self, pool: ThreadPoolExecutor, live: list[HostResult]) -> None:
        if not self._config.resolve_dns:
            return
        pending = [h for h in live if h.hostname is None]

        def done(host: HostResult, name: str | None, exc: BaseException | None) -> None:
            if exc is None:
                host.hostname = name

        self._bounded_map(pool, lambda h: reverse_lookup(h.address), pending, done)

    def _scan_ports(
        self,
        pool: ThreadPoolExecutor,
        live: list[HostResult],
        syn: SynScanner | None,
        scan_type: ScanType,
    ) -> None:
        ports = self._config.ports
        total = len(live) * len(ports)
        protocol = scan_type.protocol
        completed = 0
        tasks = ((host, port) for host in live for port in ports)

        def work(task: tuple[HostResult, int]) -> PortResult | None:
            host, port = task
            if self._cancel.is_set():
                return None
            return self._probe(host, port, syn, scan_type)

        def done(
            task: tuple[HostResult, int], result: PortResult | None, exc: BaseException | None
        ) -> None:
            nonlocal completed
            host, port = task
            if exc is not None:
                log.error("probe of %s:%d failed: %s", host.address, port, exc, exc_info=exc)
                result = PortResult(host.address, port, protocol, PortState.FILTERED,
                                    f"internal error: {exc}")  # fmt: skip
            if result is None:  # cancelled before it ran
                return
            host.results.append(result)
            if result.state in (PortState.OPEN, PortState.OPEN_FILTERED):
                log.info("%s:%d/%s %s (%s)", result.host, result.port, result.protocol.value,
                         result.state.value, result.reason)  # fmt: skip
            completed += 1
            if self._progress is not None:
                self._progress(completed, total)

        if self._progress is not None and total:
            self._progress(0, total)
        self._bounded_map(pool, work, tasks, done)

    # ------------------------------------------------------------------ workers
    def _probe(
        self, host: HostResult, port: int, syn: SynScanner | None, scan_type: ScanType
    ) -> PortResult:
        cfg = self._config
        if scan_type is ScanType.UDP:
            return udp_scan(host.address, port, cfg.timeout, cfg.retries)
        if syn is not None and not is_ipv6(host.address):
            result = syn.scan_port(host.address, port)
        else:
            result = connect_scan(host.address, port, cfg.timeout, cfg.retries)
        if result.state is PortState.OPEN and cfg.service_detection:
            result.service = detect_service(host.address, port, cfg.timeout, host.hostname)
            log.info("%s:%d/%s identified as %s", host.address, port,
                     Protocol.TCP.value, result.service.name)  # fmt: skip
        return result

    # ------------------------------------------------------------------ plumbing
    def _bounded_map(
        self,
        pool: ThreadPoolExecutor,
        fn: Callable[[T], R],
        items: Iterable[T],
        on_done: Callable[[T, R | None, BaseException | None], None],
    ) -> None:
        """Run *fn* over *items* with a capped number of in-flight futures.

        *on_done* is always called on the calling thread.
        """
        limit = self._config.workers * _IN_FLIGHT_PER_WORKER
        iterator: Iterator[T] = iter(items)
        in_flight: dict[Future[R], T] = {}
        exhausted = False
        try:
            while True:
                while not exhausted and len(in_flight) < limit and not self._cancel.is_set():
                    try:
                        item = next(iterator)
                    except StopIteration:
                        exhausted = True
                        break
                    in_flight[pool.submit(fn, item)] = item
                if not in_flight:
                    return
                done, _ = wait(in_flight, timeout=0.2, return_when=FIRST_COMPLETED)
                for future in done:
                    item = in_flight.pop(future)
                    exc = future.exception()
                    on_done(item, None if exc else future.result(), exc)
        finally:
            for future in in_flight:
                future.cancel()
