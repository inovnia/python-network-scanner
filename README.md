# Python Network Scanner

A lightweight Python CLI tool to scan hosts and ports on a local network.

## Features

- Scan a single host, IP range, or CIDR block
- Fast multithreaded TCP connect scanning
- Optional host discovery (`ping`) before port scan
- Service name hints for common ports
- Simple text or JSON output

## Requirements

- Python 3.9+

## Quick start

```bash
python3 network_scanner.py --target 192.168.1.0/24 --ports 22,80,443
```

Scan a single host with default ports:

```bash
python3 network_scanner.py --target 192.168.1.10
```

Enable ping discovery first:

```bash
python3 network_scanner.py --target 192.168.1.0/24 --ping-first
```

JSON output:

```bash
python3 network_scanner.py --target 192.168.1.0/24 --json
```

## CLI options

```text
--target       Host/IP, range (e.g. 192.168.1.10-192.168.1.20), or CIDR
--ports        Comma list and/or ranges (e.g. 22,80,443,8000-8100)
--timeout      Socket timeout in seconds (default: 0.5)
--workers      Thread count (default: 200)
--ping-first   Ping hosts before scanning ports
--json         Print JSON instead of text
```

## Notes

- Use only on systems/networks you own or are authorized to test.
- `ping` behavior depends on your OS and permissions.
