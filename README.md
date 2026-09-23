# network-port-scanner

A modular, dependency-free TCP/UDP port scanner written in Python 3.11+, built as an
**educational, defensive-security** project: it discovers hosts, classifies ports, and
identifies services with safe, read-only probes.

> ## ⚠️ Authorized use only
> Only scan systems you **own** or have **explicit written permission** to test.
> Unauthorized scanning may be illegal in your jurisdiction and can violate your ISP's or
> cloud provider's terms of service. The authors accept no liability for misuse.
> Scanning `127.0.0.1` or your own lab network is the recommended way to learn.

## Contents
[Features](#features) · [Architecture](#architecture) · [Installation](#installation) ·
[Usage](#usage) · [Scan types](#scan-types) · [Output](#output-examples) ·
[Performance](#performance-considerations) · [UDP limitations](#udp-limitations) ·
[Security](#security-and-ethical-usage) · [Testing](#testing) · [Roadmap](#future-improvements-and-roadmap)

## Features
- **Scan types:** TCP SYN (half-open, raw sockets) with automatic fallback to TCP connect; TCP connect; UDP
- **Targets:** single IP (v4/v6), hostname, or CIDR block (e.g. `192.168.1.0/24`)
- **Port specs:** `80`, `22,80,443`, `1-1024`, `1-1024,3306,8080`
- **Concurrency:** bounded thread pool (configurable workers), per-probe timeout and retries
- **Four honest states:** `open`, `closed`, `filtered`, `open|filtered`
- **Service detection:** passive banner reads plus protocol-correct probes (SSH, FTP, SMTP, POP3, IMAP,
  MySQL/MariaDB, PostgreSQL, Redis, HTTP/HTTPS incl. version, status, `Server` header and page title)
- **Host discovery:** ICMP echo when permitted, TCP-ping fallback; no root needed for basic use
- **Reverse DNS**, progress bar, summary statistics
- **Output:** terminal, JSON, CSV; rotating log file
- **Zero runtime dependencies** (standard library only)

## Architecture

```mermaid
flowchart TD
    A[Target: IP / hostname / CIDR] --> B[Host Discovery<br/>ICMP → TCP ping]
    B --> C[Port Parser]
    C --> D[Scanner Engine<br/>bounded thread pool]
    D --> E1[TCP<br/>connect / SYN]
    D --> E2[UDP]
    E1 --> F[Service Detection]
    E2 --> G[Result Aggregator<br/>ScanReport]
    F --> G
    G --> H[Terminal / JSON / CSV]
```

```
network-port-scanner/
├── scanner/
│   ├── cli.py                argparse front end, exit codes, output routing
│   ├── scanner.py            ScanEngine: stages, bounded concurrency, cancellation
│   ├── tcp.py                connect scan + raw-socket SYN scanner
│   ├── udp.py                UDP probing and classification
│   ├── service_detection.py  banner parsing, protocol probes, local service database
│   ├── host_discovery.py     ICMP echo + TCP ping
│   ├── dns.py                forward / reverse DNS with uniform errors
│   ├── models.py             dataclasses: ScanConfig, PortResult, HostResult, ScanReport …
│   ├── port_parser.py        "1-1024,3306" → sorted tuple of ports
│   ├── output.py             terminal / JSON / CSV rendering, progress bar
│   ├── logging_config.py     console + rotating file logging
│   └── utils.py              target/CIDR parsing, input sanitising
├── tests/                    116 unit tests, no external network needed
├── examples/                 demo servers + real sample output
└── pyproject.toml
```

**Design decisions**

| Decision | Why |
|---|---|
| Threads, not `asyncio` | Every probe is blocking socket I/O; `concurrent.futures` keeps the code simple, and raw-socket SYN scanning and `connect_ex` map naturally onto it. |
| Only the coordinating thread mutates results | Workers *return* values, so no locks are needed around scan data. The only lock guards the SYN scanner's pending-probe table. |
| Bounded submission (`workers × 4` futures in flight) | A `/16` with 65k ports never creates millions of futures or sockets. |
| Frozen `ScanConfig` validated at construction | Bad `--workers`/`--timeout` values are rejected once, at the boundary. |
| `python -m scanner` / `netscan` instead of `python scanner.py` | A top-level `scanner.py` would shadow the `scanner/` package on `sys.path`. |
| `unittest`, not pytest | Keeps the project genuinely dependency-free; pytest also runs these tests unchanged. |
| Connect scan is the default | Needs no privileges and is the least surprising behaviour; `-s syn` is opt-in. |

## Installation

Requires Python 3.11+. No third-party packages.

```bash
git clone https://github.com/<you>/network-port-scanner.git
cd network-port-scanner
python -m venv .venv && source .venv/bin/activate   # optional
pip install -e .            # installs the `netscan` command
# or run without installing:
python -m scanner --help
```

## Usage

```
netscan TARGET [-p PORTS] [-s {syn,connect,udp}] [-t SEC] [-r N] [-w N]
        [--service-detection] [--dns] [--skip-discovery] [--max-hosts N]
        [-o FILE] [-f {text,json,csv}] [--show-all] [--no-color]
        [--log-file FILE | --no-log-file] [-v] [-q] [--version] [--help]
```

| Option | Default | Meaning |
|---|---|---|
| `-p, --ports` | `1-1024` | Ports to scan |
| `-s, --scan-type` | `connect` | `syn` (needs root/admin, falls back to connect), `connect`, `udp` |
| `-t, --timeout` | `1.5` | Seconds to wait per probe |
| `-r, --retries` | `1` | Extra attempts after a timeout (0–10) |
| `-w, --workers` | `50` | Concurrent workers (1–500) |
| `-sV, --service-detection` | off | Identify services/versions on open TCP ports |
| `--dns` | off | Reverse-DNS live hosts |
| `--skip-discovery` | off | Skip the up/down check for CIDR targets |
| `--max-hosts` | `1024` | Refuse CIDR blocks larger than this |
| `-f, --format` / `-o, --output` | `text` / stdout | `text`, `json`, `csv`; optionally write to a file |
| `--show-all` | off | List closed/filtered ports too |
| `-v` / `-q` | | More logging (`-vv` = debug) / results only |

Structured formats print *only* data to stdout (banner, progress and warnings go to stderr), so
`netscan host -f json | jq` works. Exit codes: `0` ok, `1` runtime error, `2` bad input, `130` interrupted.

## CLI examples

```bash
netscan 192.168.1.10 -p 1-1024                       # TCP connect scan
netscan 192.168.1.0/24 -p 22,80,443 -sV              # subnet sweep with service detection
netscan lab.example.org --ports 1-1000 --timeout 1   # hostname
sudo netscan 192.168.1.10 -s syn -p 1-65535 -w 200   # SYN scan (falls back if not root)
netscan 192.168.1.1 -s udp -p 53,123,161 -r 2        # UDP scan
netscan 10.0.0.5 -p 1-1024 -f json -o result.json    # JSON report
netscan 10.0.0.5 -p 80,443 -f csv | column -s, -t    # CSV to stdout
```

## Scan types

| Type | How it works | Privileges | Notes |
|---|---|---|---|
| **connect** | Full TCP handshake via the OS (`connect_ex`) | none | Reliable and portable; the target's application may log the connection. |
| **syn** | Sends one raw SYN, reads the reply, never completes the handshake: SYN/ACK → open, RST → closed, silence → filtered | root / `CAP_NET_RAW` | IPv4 only. Developed and tested on Linux. Falls back to connect (with a printed note) when raw sockets are unavailable. |
| **udp** | Sends a datagram and interprets replies / ICMP errors | none | See [UDP limitations](#udp-limitations). |

**Port states:** `open` (a service answered) · `closed` (actively refused: RST / ICMP port-unreachable) ·
`filtered` (no answer or ICMP administratively prohibited — a firewall likely dropped it) ·
`open|filtered` (UDP only: silence is ambiguous).

## Output examples

Terminal (real output from the bundled demo servers, `python examples/demo_servers.py`):

```
╔════════════════════════════════════════════╗
║           PYTHON NETWORK SCANNER           ║
╚════════════════════════════════════════════╝
Target: 127.0.0.1
Scan:   TCP Connect
Ports:  18000-18100

Host: 127.0.0.1
PORT      STATE          SERVICE         VERSION
────────────────────────────────────────────────────────────
18022/tcp OPEN           ssh             OpenSSH 9.6p1
18025/tcp OPEN           smtp            Postfix
18080/tcp OPEN           http            nginx 1.24.0
────────────────────────────────────────────────────────────
Not shown: 98 closed  (use --show-all)
  18080: HTTP/1.1 200 - "Demo Site"

Hosts scanned : 1
Ports scanned : 101
Open ports    : 3
Closed ports  : 98
Filtered ports: 0
Scan duration : 1.01s
```

See [`examples/`](examples/) for complete JSON and CSV output. JSON contains tool/scan metadata, a
`summary` block and, per host, every scanned port with `state`, `reason`, `latency_ms`, `service`,
`product`, `version`, `banner` and protocol `details`.

## Performance considerations
- **Worker count** is the main dial. Defaults (50 workers, 1.5 s timeout, 1 retry) are polite; raise
  `-w` on a fast LAN, lower it across slow or rate-limited links.
- **Filtered ports dominate scan time**: each costs `timeout × (retries + 1)`. Lower `-t`/`-r` on
  reliable networks. Refused (closed) ports return instantly.
- **Down hosts are the slowest case** in a CIDR sweep: ICMP timeout plus up to four TCP-ping
  timeouts. Use `--skip-discovery` when you know the hosts are up.
- **Bounded resources:** at most `workers × 4` tasks are queued; at most `workers` sockets are open
  at once. The `--max-hosts` guard stops accidental `/8` scans.
- **Service detection** adds one to three extra connections per *open* port only. Servers that wait
  for the client (HTTP, Redis) are only listened to briefly before probing.

## UDP limitations

UDP has no handshake, so a UDP scan can only *infer* state, and this tool reports exactly the
evidence it has:

| Evidence | Reported as |
|---|---|
| A reply datagram | `open` |
| ICMP *port unreachable* | `closed` |
| Other ICMP unreachable (e.g. admin-prohibited) | `filtered` |
| **Nothing** after all retries | `open\|filtered` |

- Most UDP services ignore malformed or empty datagrams, so real open ports are frequently silent.
  That is why silence is *never* reported as `open`. Only DNS (53) and NTP (123) get protocol-correct probes.
- Firewalls that silently drop packets look identical to open-but-quiet services.
- Operating systems rate-limit ICMP errors (Linux: ~1/s per host), so a fast UDP scan of *closed*
  ports can produce false `open|filtered` results. Use fewer workers or more retries for accuracy.
- UDP scans are slow by nature; scan the ports you care about (`-p 53,67,123,161,500`) rather than ranges.
- Service detection is TCP-only.

## Security and ethical usage

This is a defensive tool. It deliberately does **not** implement exploitation, credential attacks,
brute forcing, stealth/evasion or IDS bypass, fragmentation tricks, spoofing, or DoS behaviour.

Built-in safeguards:
- Conservative defaults (50 workers, 1.5 s timeout, 1 retry); hard caps of 500 workers and 10 retries
- `--max-hosts` refuses huge CIDR blocks before expanding them
- An authorization reminder is printed on every run
- Service probes are read-only: HTTP `GET /`, Redis `PING`, PostgreSQL `SSLRequest`, a TLS handshake
- Remote data is treated as hostile: banners, headers and titles are sanitised (control characters
  stripped) before display, and CSV cells are guarded against spreadsheet formula injection
- TLS certificate verification is disabled **only** during identification handshakes; no data is sent
  beyond the probe

## Testing

```bash
python -m unittest discover -s tests -t .     # standard library only
python -m pytest                              # optional, after: pip install -e ".[dev]"
```

116 tests cover port parsing, CIDR/target validation, TCP connect (mocked and against loopback),
SYN packet construction and checksums, UDP classification, the concurrency engine (progress,
cancellation, fallback, failure isolation), service detection against local fake servers, output
formats, and CLI error handling. Nothing contacts an external host.

## Future improvements and roadmap

- [ ] **v1.1** – IPv6 SYN scanning; parse ICMP unreachable in the SYN scanner to separate `filtered` from "no response"
- [ ] **v1.1** – Optional `--top-ports N` and a bundled nmap-style service database (JSON) loaded at runtime
- [ ] **v1.2** – Rate limiting (`--max-rate`) and per-host concurrency caps
- [ ] **v1.2** – More UDP protocol probes (mDNS, SSDP) and UDP service identification
- [ ] **v1.3** – Scan diffing (`netscan diff old.json new.json`) for change detection
- [ ] **v2.0** – `asyncio` engine option; HTML report; Windows raw-socket support
- [ ] Multi-address hostnames (currently the first, IPv4-preferred address is scanned)

## License
MIT — see [LICENSE](LICENSE).
