"""Command-line interface for reconkit."""

from __future__ import annotations

import argparse
import sys
from typing import Optional, Sequence

from . import __version__
from .ports import COMMON_PORTS, parse_ports
from .report import build_report, host_entry, render_table, utc_now, write_json
from .scanner import discover_hosts, scan_host
from .targets import TargetError, is_safe_by_default, resolve_targets, reverse_lookup

LEGAL_NOTICE = (
    "reconkit: only scan systems you own or have explicit, written permission to test.\n"
    "Unauthorized scanning may be illegal."
)
MAX_THREADS = 1000


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reconkit",
        description="Multithreaded TCP port scanner with banner grabbing and service detection.",
        epilog="Examples:\n"
        "  reconkit 127.0.0.1 -p 1-1024\n"
        "  reconkit 192.168.56.101 --top -o results.json\n"
        "  reconkit 10.0.0.0/28 -p 22,80,443 --timeout 0.5\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("targets", nargs="+", help="hostname, IP address or CIDR block (e.g. 192.168.1.0/28)")
    ports = parser.add_mutually_exclusive_group()
    ports.add_argument(
        "-p", "--ports", default="1-1024", help="ports to scan, e.g. 22,80,443 or 1-65535 (default: 1-1024)"
    )
    ports.add_argument(
        "--top", action="store_true", help=f"scan {len(COMMON_PORTS)} well-known service ports instead of a range"
    )
    parser.add_argument("-t", "--threads", type=int, default=100, help="worker threads per host (default: 100)")
    parser.add_argument("--timeout", type=float, default=1.0, help="connect timeout in seconds (default: 1.0)")
    parser.add_argument("--banner-wait", type=float, default=1.0, help="seconds to wait for a banner (default: 1.0)")
    parser.add_argument("--no-banner", action="store_true", help="skip banner grabbing (connect scan only)")
    parser.add_argument(
        "--no-discovery", action="store_true", help="when scanning several hosts, don't skip hosts that look down"
    )
    parser.add_argument("--include-closed", action="store_true", help="also list closed/filtered ports in output")
    parser.add_argument("-o", "--output", metavar="FILE", help="write a JSON report to FILE")
    parser.add_argument("-q", "--quiet", action="store_true", help="suppress banner, progress and summary text")
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="confirm you have permission to scan non-private (public) addresses",
    )
    parser.add_argument("--version", action="version", version=f"reconkit {__version__}")
    return parser


def _progress_printer(label: str, enabled: bool):
    if not enabled:
        return None

    def show(done: int, total: int) -> None:
        sys.stderr.write(f"\r  {label}: {done}/{total} ports")
        if done == total:
            sys.stderr.write("\r" + " " * 60 + "\r")
        sys.stderr.flush()

    return show


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    def info(message: str = "") -> None:
        if not args.quiet:
            print(message, file=sys.stderr)

    # ---- validate input ---------------------------------------------------- #
    if args.threads < 1 or args.timeout <= 0 or args.banner_wait < 0:
        print("error: --threads must be >= 1, --timeout > 0 and --banner-wait >= 0", file=sys.stderr)
        return 2
    threads = min(args.threads, MAX_THREADS)
    try:
        ports = COMMON_PORTS if args.top else parse_ports(args.ports)
        targets = resolve_targets(args.targets)
    except (ValueError, TargetError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    # ---- authorization guard ------------------------------------------------ #
    public = [t for t in targets if not is_safe_by_default(t.ip)]
    if public and not args.authorized:
        shown = ", ".join(t.ip for t in public[:5]) + (" ..." if len(public) > 5 else "")
        print(
            f"error: refusing to scan non-private address(es): {shown}\n"
            "       Only scan systems you own or have written permission to test.\n"
            "       If you do, re-run with --authorized.",
            file=sys.stderr,
        )
        return 2

    info(LEGAL_NOTICE)
    info()

    started = utc_now()
    try:
        # ---- optional host discovery ------------------------------------------ #
        if len(targets) > 1 and not args.no_discovery:
            info(f"Discovering live hosts among {len(targets)} addresses...")
            live = discover_hosts(targets, timeout=min(args.timeout, 1.0), threads=threads)
            info(f"{len(live)} host(s) up.\n")
            targets = live

        show_progress = not args.quiet and sys.stderr.isatty()
        hosts = []
        for target in targets:
            target.reverse_dns = reverse_lookup(target.ip)
            results = scan_host(
                target,
                ports,
                timeout=args.timeout,
                threads=threads,
                grab=not args.no_banner,
                banner_wait=args.banner_wait,
                progress=_progress_printer(target.ip, show_progress),
            )
            hosts.append(host_entry(target, results, include_closed=args.include_closed))
            print(render_table(target, results, include_closed=args.include_closed))
            print()
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130

    finished = utc_now()
    if args.output:
        options = {
            "ports": "common" if args.top else args.ports,
            "timeout": args.timeout,
            "threads": threads,
            "banner_grabbing": not args.no_banner,
        }
        write_json(build_report(hosts, started, finished, options), args.output)
        info(f"JSON report written to {args.output}")
    info(f"Done: {len(hosts)} host(s) scanned in {(finished - started).total_seconds():.2f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
