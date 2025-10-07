# Network Scanner

A small, educational Python TCP port scanner that supports CIDR expansion and concurrent scanning.

**Developer:** ThePhoenix001

> **Safety:** Only run this scanner against systems you own or are explicitly authorized to test. Unauthorized scanning may be illegal.

## Features
- Scan a single host or an entire CIDR range
- Specify port ranges (e.g., `1-1024`) or comma-separated lists (e.g., `22,80,443`)
- Concurrent scanning using `ThreadPoolExecutor`
- Minimal dependencies (built with Python stdlib)
- Attempts to set script executable permission automatically

## Usage
```bash
# scan common ports on a single host
python3 scanner.py --host 192.168.1.10 --ports 22,80,443

# scan a /24 network for ports 22-1024
python3 scanner.py --host 192.168.1.0/24 --ports 22-1024 --workers 300

# read multiple targets from file (one per line)
python3 scanner.py --hosts-file targets.txt --ports 22,80,443
