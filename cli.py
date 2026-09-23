"""Command-line interface."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .logging_config import configure_logging
from .models import MAX_RETRIES, MAX_WORKERS, ScanConfig, ScanReport, ScanType
from .output import ProgressBar, render_terminal, supports_unicode, to_csv, to_json
from .port_parser import PortParseError, parse_ports
from .scanner import ScanEngine
from .utils import DEFAULT_MAX_HOSTS, TargetError, expand_target

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_INTERRUPTED = 130

DISCLAIMER = "Only scan systems you own or have explicit written permission to test."


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netscan",
        description="Educational, defensive TCP/UDP port scanner. " + DISCLAIMER,
        epilog="examples:\n"
        "  netscan 192.168.1.10 -p 1-1024\n"
        "  netscan 192.168.1.0/24 -p 22,80,443 --service-detection\n"
        "  netscan scanme.example.com --ports 1-1000 --timeout 1 -f json -o result.json\n"
        "  netscan 10.0.0.5 -s udp -p 53,123,161",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument("target", help="IP address, hostname, or CIDR block (e.g. 192.168.1.0/24)")

    scan = parser.add_argument_group("scan options")
    scan.add_argument("-p", "--ports", default="1-1024", metavar="SPEC",
                      help="ports to scan, e.g. 80 | 22,80,443 | 1-1024,3306 (default: 1-1024)")  # fmt: skip
    scan.add_argument("-s", "--scan-type", choices=[t.value for t in ScanType], default="connect",
                      help="syn (needs root/admin; falls back to connect), connect, or udp "
                      "(default: connect)")  # fmt: skip
    scan.add_argument("-t", "--timeout", type=float, default=1.5, metavar="SEC",
                      help="per-probe timeout in seconds (default: 1.5)")  # fmt: skip
    scan.add_argument("-r", "--retries", type=int, default=1, metavar="N",
                      help=f"retries after a timeout, 0-{MAX_RETRIES} (default: 1)")  # fmt: skip
    scan.add_argument("-w", "--workers", type=int, default=50, metavar="N",
                      help=f"concurrent workers, 1-{MAX_WORKERS} (default: 50)")  # fmt: skip
    scan.add_argument("--service-detection", "-sV", action="store_true",
                      help="identify services/versions on open TCP ports with safe probes")  # fmt: skip
    scan.add_argument("--dns", action="store_true", help="reverse-DNS lookup for live hosts")
    scan.add_argument("--skip-discovery", action="store_true",
                      help="scan every address in a CIDR block without checking if it is up first")  # fmt: skip
    scan.add_argument("--max-hosts", type=int, default=DEFAULT_MAX_HOSTS, metavar="N",
                      help=f"refuse CIDR blocks larger than N hosts (default: {DEFAULT_MAX_HOSTS})")  # fmt: skip

    out = parser.add_argument_group("output options")
    out.add_argument("-o", "--output", type=Path, metavar="FILE", help="write results to FILE")
    out.add_argument("-f", "--format", choices=["text", "json", "csv"], default="text",
                     help="output format (default: text)")  # fmt: skip
    out.add_argument("--show-all", action="store_true",
                     help="list closed/filtered ports too (text format)")  # fmt: skip
    out.add_argument("--no-color", action="store_true", help="disable coloured output")
    out.add_argument("--log-file", type=Path, default=Path("netscan.log"), metavar="FILE",
                     help="log file (default: netscan.log)")  # fmt: skip
    out.add_argument("--no-log-file", action="store_true", help="do not write a log file")
    out.add_argument("-v", "--verbose", action="count", default=0,
                     help="more console logging (-v info, -vv debug)")  # fmt: skip
    out.add_argument("-q", "--quiet", action="store_true", help="only print results and errors")
    out.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _write_file(path: Path, text: str) -> None:
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write(text)


def _render(report: ScanReport, args: argparse.Namespace, unicode: bool) -> str:
    if args.format == "json":
        return to_json(report)
    if args.format == "csv":
        return to_csv(report)
    color = (
        not args.no_color and not args.output and sys.stdout.isatty() and "NO_COLOR" not in os.environ
    )
    return render_terminal(report, show_all=args.show_all, color=color,
                           banner=not args.quiet, unicode=unicode)  # fmt: skip


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    configure_logging(
        verbosity=args.verbose,
        quiet=args.quiet,
        log_file=None if args.no_log_file else args.log_file,
    )

    try:
        ports = parse_ports(args.ports)
        config = ScanConfig(
            ports=ports,
            scan_type=ScanType(args.scan_type),
            timeout=args.timeout,
            retries=args.retries,
            workers=args.workers,
            service_detection=args.service_detection,
            resolve_dns=args.dns,
            discovery=False if args.skip_discovery else None,
        )
        targets = expand_target(args.target, args.max_hosts)
    except (PortParseError, TargetError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    if not args.quiet:
        print(f"[!] {DISCLAIMER}", file=sys.stderr)
    bar = ProgressBar(sys.stderr, enabled=not args.quiet)
    engine = ScanEngine(config, progress=bar)
    try:
        report = engine.run(targets, args.target, args.ports)
    except KeyboardInterrupt:  # e.g. a second Ctrl-C while workers were draining
        bar.finish()
        print("\ninterrupted", file=sys.stderr)
        return EXIT_INTERRUPTED
    bar.finish()

    unicode = supports_unicode(sys.stdout)
    try:
        text = _render(report, args, unicode)
        if args.output:
            _write_file(args.output, text)
            if not args.quiet:
                print(f"Results written to {args.output}", file=sys.stderr)
                if args.format != "text":  # still give the human a summary on screen
                    print(render_terminal(report, show_all=args.show_all, unicode=unicode))
        else:
            sys.stdout.write(text)
    except OSError as exc:
        print(f"error: cannot write output: {exc}", file=sys.stderr)
        return EXIT_ERROR
    return EXIT_INTERRUPTED if report.interrupted else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
