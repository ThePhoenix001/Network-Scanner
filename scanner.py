#!/usr/bin/env python3
"""Simple concurrent TCP port scanner.

Developer: ThePhoenix001

Usage examples:
  python3 scanner.py --host 127.0.0.1 --ports 22,80,443
  python3 scanner.py --host 192.168.1.0/24 --ports 22-1024 --workers 200

This script will try to set its own executable permission (chmod +x) on start.
If it cannot change permissions due to OS restrictions, it will print clear instructions
that you can run on your system.

Safety: Run only against hosts/networks you own or are authorized to test.
"""

from __future__ import annotations
import argparse
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from ipaddress import ip_network, ip_address
import sys
import os
from typing import List


def ensure_executable(path: str) -> None:
    """Try to make the script executable. If it fails, print instructions."""
    try:
        current = os.stat(path).st_mode
        # if already executable by owner, do nothing
        if current & 0o100:
            return
        os.chmod(path, current | 0o744)
        print(f"[i] Made {path} executable (chmod 744)")
    except PermissionError:
        print("[!] Permission denied while trying to change file mode.")
        print("    If you want to make the script executable, run:")
        print(f"      sudo chmod +x {path}")
        print("    Or change ownership to your user:")
        print(f"      sudo chown $USER:$USER {path}")
    except Exception as e:
        print(f"[!] Could not set executable permission: {e}")


def parse_ports(s: str) -> List[int]:
    ports = set()
    for part in s.split(','):
        part = part.strip()
        if not part:
            continue
        if '-' in part:
            a, b = part.split('-')
            ports.update(range(int(a), int(b) + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 0 < p < 65536)


def scan_port(host: str, port: int, timeout: float = 1.0) -> tuple[int, bool]:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            res = s.connect_ex((host, port))
            if res == 0:
                return port, True
    except Exception:
        pass
    return port, False


def scan_host(host: str, ports: List[int], workers: int = 200) -> List[int]:
    open_ports: List[int] = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(scan_port, host, p): p for p in ports}
        for fut in as_completed(futures):
            port, is_open = fut.result()
            if is_open:
                open_ports.append(port)
    return sorted(open_ports)


def expand_hosts(target: str) -> List[str]:
    try:
        if '/' in target:
            net = ip_network(target, strict=False)
            return [str(ip) for ip in net.hosts()]
        else:
            # validate single IP or hostname
            try:
                ip_address(target)
                return [target]
            except Exception:
                # may be a hostname, return as-is
                return [target]
    except Exception:
        return []


def main() -> None:
    # Attempt to make this script executable for convenience
    try:
        this_file = os.path.abspath(__file__)
        ensure_executable(this_file)
    except NameError:
        # __file__ may not be set in some environments (e.g. interactive)
        pass

    p = argparse.ArgumentParser(description='Concurrent TCP port scanner')
    p.add_argument('--host', help='single host or CIDR (e.g. 192.168.1.0/24)')
    p.add_argument('--hosts-file', help='file with one host/CIDR per line')
    p.add_argument('--ports', default='22-1024', help='ports like 22,80,443 or 1-1024')
    p.add_argument('--workers', type=int, default=200)
    p.add_argument('--timeout', type=float, default=1.0)
    args = p.parse_args()

    targets: List[str] = []
    if args.host:
        targets += expand_hosts(args.host)
    if args.hosts_file:
        try:
            with open(args.hosts_file) as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        targets += expand_hosts(line)
        except FileNotFoundError:
            print(f"[!] Hosts file not found: {args.hosts_file}")
            sys.exit(2)

    if not targets:
        print('No valid targets provided', file=sys.stderr)
        sys.exit(2)

    ports = parse_ports(args.ports)

    for t in targets:
        print(f'[*] Scanning {t} ...')
        opens = scan_host(t, ports, workers=args.workers)
        if opens:
            print(f'Open ports on {t}: {", ".join(map(str, opens))}')
        else:
            print(f'No open ports found on {t}')


if __name__ == '__main__':
    main()

