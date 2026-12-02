# reconkit: Multithreaded Port Scanner and Recon Toolkit

![CI](https://github.com/<your-username>/port-scanner-recon-toolkit/actions/workflows/ci.yml/badge.svg)

A fast TCP port scanner written in pure Python (standard library only). It scans with a pool of worker threads,
grabs service banners, identifies what is running (product + version where possible) and exports results as JSON.

> **Use responsibly.** Only scan systems you own or have explicit, written permission to test.
> Unauthorized scanning may be illegal. `reconkit` refuses to scan public IP addresses unless you pass
> `--authorized`, and it limits CIDR expansion to 1024 hosts.

## Features

- **Multithreaded TCP connect scanning** (`ThreadPoolExecutor`): about 1,400 localhost ports in ~0.6 s in my test run
- **Accurate port states**: `open`, `closed` (connection refused) and `filtered` (no answer / unreachable)
- **Banner grabbing**: reads server-first greetings (SSH, FTP, SMTP, MySQL...), sends an HTTP `HEAD` on web ports,
  and completes a TLS handshake on TLS ports (certificate is *not* validated: this is recon, not trust)
- **Service detection**: signature matching on banners (SSH, HTTP `Server:` header, FTP, SMTP, POP3, IMAP, VNC,
  MySQL/MariaDB handshake, Telnet, Redis) with a well-known-port fallback; each result records *how* it was detected
- **Multiple targets**: hostnames, IPs and CIDR blocks, with a quick TCP "ping" host-discovery pass for ranges
- **JSON export** for use in other tools, plus a readable console table
- **Safety rails**: authorization guard for public addresses, host-count cap, thread cap, clean Ctrl-C
- **No dependencies**: runs anywhere Python 3.10+ runs; no root or raw sockets needed

## Install

```bash
git clone https://github.com/<your-username>/port-scanner-recon-toolkit.git
cd port-scanner-recon-toolkit
pip install .                # installs the `reconkit` command (or run `python -m reconkit ...` without installing)
```

## Usage

```bash
reconkit 127.0.0.1                          # ports 1-1024 on localhost
reconkit 192.168.56.101 -p 1-65535 -t 300   # all ports, 300 threads
reconkit 192.168.56.101 --top -o scan.json  # 55 well-known service ports + JSON report
reconkit 10.0.0.0/28 -p 22,80,443           # sweep a small lab subnet
reconkit lab-vm.local -p 22,80 --no-banner  # plain connect scan
```

| Option | Description |
|--------|-------------|
| `targets` | One or more hostnames, IPs or CIDR blocks |
| `-p, --ports` | Ports, e.g. `22,80,443` or `1-65535` (default `1-1024`) |
| `--top` | Scan well-known service ports instead of a range |
| `-t, --threads` | Worker threads per host (default 100, max 1000) |
| `--timeout` | Connect timeout in seconds (default 1.0) |
| `--banner-wait` | Seconds to wait for a banner (default 1.0) |
| `--no-banner` | Skip banner grabbing |
| `--no-discovery` | Don't skip hosts that look down when scanning several hosts |
| `--include-closed` | Also list closed/filtered ports in table and JSON |
| `-o, --output FILE` | Write a JSON report |
| `-q, --quiet` | Suppress notice, progress and summary text |
| `--authorized` | Confirm you have permission to scan non-private addresses |

### Example output

Scanning a few throwaway fake services I ran on `localhost`:

```text
Scan report for 127.0.0.1
rDNS: localhost
PORT      STATE  SERVICE  VERSION         BANNER
2121/tcp  open   ftp      vsftpd 3.0.5    220 (vsFTPd 3.0.5)
2222/tcp  open   ssh      OpenSSH 9.6p1   SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13
3307/tcp  open   mysql    MySQL 8.0.36    J... | 8.0.36-0ubuntu0.22.04.1.....
8080/tcp  open   http     SimpleHTTP 0.6  HTTP/1.0 200 OK | Server: SimpleHTTP/0.6 Python/3.12.3 | ...
4 open, 1298 closed, 0 filtered
```

### JSON report (excerpt)

```json
{
  "tool": "reconkit",
  "version": "1.0.0",
  "started_at": "2026-01-15T10:00:00+00:00",
  "finished_at": "2026-01-15T10:00:01+00:00",
  "duration_seconds": 0.56,
  "options": {
    "ports": "2100-3400,8080",
    "timeout": 0.5,
    "threads": 100,
    "banner_grabbing": true
  },
  "hosts": [
    {
      "target": "127.0.0.1",
      "ip": "127.0.0.1",
      "reverse_dns": "localhost",
      "ports_scanned": 1302,
      "counts": {
        "open": 4,
        "closed": 1298,
        "filtered": 0
      },
      "results": [
        {
          "port": 2222,
          "state": "open",
          "service": "ssh",
          "product": "OpenSSH",
          "version": "9.6p1",
          "banner": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13",
          "tls": null,
          "detection": "banner",
          "latency_ms": 0.03
        }
      ]
    }
  ]
}
```

## How it works

1. **Connect**: each port is probed with a full TCP `connect()`. A refused connection (RST) means *closed*;
   a timeout or unreachable error means *filtered* (usually a firewall); success means *open*.
2. **Banner**: on open ports the same socket is reused. Services that speak first (SSH, FTP, SMTP, MySQL) are
   read passively; silent web ports get one `HEAD /` request; TLS ports are upgraded first.
3. **Identify**: the banner is matched against signatures to extract service, product and version. If nothing matches,
   the port number gives a best guess (`detection: "port"`), otherwise the service is `unknown`.
4. **Report**: results are sorted by port and rendered as a table and optional JSON.

## Limitations

- TCP only (no UDP), full-connect scan (no SYN/stealth scanning), no OS fingerprinting.
- Detection is heuristic: banners can be changed or spoofed, and services that wait for the client to speak
  first (on non-HTTP ports) may show as `unknown`.
- Scanning is noisy by design; it is not an evasion tool.

## Lab testing

Developed and tested only in my own lab (virtual machines and Cisco Packet Tracer) and on targets I am
authorized to test. <!-- Edit this paragraph to describe your real setup. -->

## Development

```bash
pip install -e ".[dev]"
pytest --cov=reconkit
ruff check .
```

The test suite starts small fake services on `127.0.0.1` (SSH/FTP/MySQL-style greetings, an HTTP server, a TLS
server with a throwaway self-signed certificate) and never touches the network. CI runs on every push.

## Project structure

```
reconkit/
  cli.py        argument parsing, authorization guard, orchestration
  scanner.py    threaded connect scanner, port states, host discovery
  banner.py     banner grabbing (passive read, HTTP probe, TLS)
  services.py   banner signatures and service identification
  ports.py      port-spec parsing and well-known port table
  targets.py    hostname / IP / CIDR handling
  report.py     console table and JSON export
tests/          pytest suite
```

## License

MIT
