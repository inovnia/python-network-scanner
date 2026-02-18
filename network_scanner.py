#!/usr/bin/env python3
import argparse
import ipaddress
import json
import platform
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, asdict
from typing import Dict, Iterable, List, Optional, Set, Tuple


DEFAULT_PORTS = [21, 22, 23, 25, 53, 80, 110, 123, 135, 137, 138, 139, 143, 161, 389, 443, 445, 3306, 3389, 5432, 8080]


@dataclass
class OpenPort:
    port: int
    service: str


@dataclass
class HostResult:
    host: str
    alive: bool
    open_ports: List[OpenPort]


def parse_ports(spec: Optional[str]) -> List[int]:
    if not spec:
        return DEFAULT_PORTS
    ports: Set[int] = set()
    for chunk in spec.split(","):
        token = chunk.strip()
        if not token:
            continue
        if "-" in token:
            start_str, end_str = token.split("-", 1)
            start = int(start_str)
            end = int(end_str)
            if start > end:
                raise ValueError(f"Invalid port range '{token}'")
            for p in range(start, end + 1):
                validate_port(p)
                ports.add(p)
        else:
            p = int(token)
            validate_port(p)
            ports.add(p)
    return sorted(ports)


def validate_port(port: int) -> None:
    if port < 1 or port > 65535:
        raise ValueError(f"Port out of range: {port}")


def parse_targets(spec: str) -> List[str]:
    spec = spec.strip()
    if not spec:
        raise ValueError("Target is empty")

    if "/" in spec:
        network = ipaddress.ip_network(spec, strict=False)
        return [str(ip) for ip in network.hosts()]

    if "-" in spec:
        return parse_ip_range(spec)

    return [spec]


def parse_ip_range(spec: str) -> List[str]:
    start_str, end_str = spec.split("-", 1)
    start_ip = ipaddress.ip_address(start_str.strip())
    end_ip = ipaddress.ip_address(end_str.strip())
    if start_ip.version != end_ip.version:
        raise ValueError("IP range start/end version mismatch")
    if int(start_ip) > int(end_ip):
        raise ValueError("IP range start must be <= end")
    return [str(ipaddress.ip_address(i)) for i in range(int(start_ip), int(end_ip) + 1)]


def ping_host(host: str, timeout: float) -> bool:
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), host]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), host]
    try:
        res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        return res.returncode == 0
    except Exception:
        return False


def scan_port(host: str, port: int, timeout: float) -> Optional[OpenPort]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        if sock.connect_ex((host, port)) == 0:
            try:
                service = socket.getservbyport(port, "tcp")
            except OSError:
                service = "unknown"
            return OpenPort(port=port, service=service)
        return None
    except OSError:
        return None
    finally:
        sock.close()


def scan_host(host: str, ports: List[int], timeout: float, workers: int, ping_first: bool) -> HostResult:
    alive = True
    if ping_first:
        alive = ping_host(host, timeout)
        if not alive:
            return HostResult(host=host, alive=False, open_ports=[])

    open_ports: List[OpenPort] = []
    with ThreadPoolExecutor(max_workers=min(workers, max(1, len(ports)))) as executor:
        futures = [executor.submit(scan_port, host, port, timeout) for port in ports]
        for future in as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)
    open_ports.sort(key=lambda p: p.port)
    return HostResult(host=host, alive=alive, open_ports=open_ports)


def scan_targets(targets: Iterable[str], ports: List[int], timeout: float, workers: int, ping_first: bool) -> List[HostResult]:
    target_list = list(targets)
    if not target_list:
        return []
    host_workers = min(workers, len(target_list))
    results: List[HostResult] = []
    with ThreadPoolExecutor(max_workers=host_workers) as executor:
        futures = [executor.submit(scan_host, t, ports, timeout, workers, ping_first) for t in target_list]
        for future in as_completed(futures):
            results.append(future.result())
    results.sort(key=lambda r: r.host)
    return results


def to_json(results: List[HostResult]) -> str:
    payload = []
    for r in results:
        payload.append(
            {
                "host": r.host,
                "alive": r.alive,
                "open_ports": [asdict(p) for p in r.open_ports],
            }
        )
    return json.dumps(payload, indent=2)


def to_text(results: List[HostResult], port_count: int) -> str:
    lines = [f"Scanned {len(results)} host(s) across {port_count} port(s)."]
    for r in results:
        status = "alive" if r.alive else "not responding to ping"
        lines.append(f"\nHost: {r.host} ({status})")
        if r.open_ports:
            for p in r.open_ports:
                lines.append(f"  - {p.port}/tcp ({p.service}) OPEN")
        else:
            lines.append("  - No open ports found")
    return "\n".join(lines)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Simple multithreaded Python network scanner")
    parser.add_argument("--target", required=True, help="Host/IP, CIDR, or range like 192.168.1.10-192.168.1.20")
    parser.add_argument("--ports", default=None, help="Port spec like 22,80,443,8000-8100")
    parser.add_argument("--timeout", type=float, default=0.5, help="Socket timeout in seconds")
    parser.add_argument("--workers", type=int, default=200, help="Thread worker count")
    parser.add_argument("--ping-first", action="store_true", help="Ping hosts before scanning ports")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.workers < 1:
        print("Error: --workers must be >= 1")
        return 2
    if args.timeout <= 0:
        print("Error: --timeout must be > 0")
        return 2

    try:
        targets = parse_targets(args.target)
        ports = parse_ports(args.ports)
    except ValueError as exc:
        print(f"Input error: {exc}")
        return 2

    results = scan_targets(targets, ports, args.timeout, args.workers, args.ping_first)
    if args.json:
        print(to_json(results))
    else:
        print(to_text(results, len(ports)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
