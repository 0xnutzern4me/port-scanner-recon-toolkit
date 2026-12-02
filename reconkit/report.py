"""Console table and JSON report output."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from . import __version__
from .scanner import CLOSED, FILTERED, OPEN, PortResult
from .targets import Target


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def summarize(results: list[PortResult]) -> dict:
    return {
        OPEN: sum(r.state == OPEN for r in results),
        CLOSED: sum(r.state == CLOSED for r in results),
        FILTERED: sum(r.state == FILTERED for r in results),
    }


def host_entry(target: Target, results: list[PortResult], include_closed: bool = False) -> dict:
    shown = results if include_closed else [r for r in results if r.state == OPEN]
    return {
        "target": target.host,
        "ip": target.ip,
        "reverse_dns": target.reverse_dns,
        "ports_scanned": len(results),
        "counts": summarize(results),
        "results": [r.to_dict() for r in shown],
    }


def build_report(hosts: list[dict], started: datetime, finished: datetime, options: Optional[dict] = None) -> dict:
    return {
        "tool": "reconkit",
        "version": __version__,
        "started_at": started.isoformat(timespec="seconds"),
        "finished_at": finished.isoformat(timespec="seconds"),
        "duration_seconds": round((finished - started).total_seconds(), 2),
        "options": options or {},
        "hosts": hosts,
    }


def write_json(report: dict, path: str) -> None:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def _version_text(r: PortResult) -> str:
    parts = [p for p in (r.product, r.version) if p]
    text = " ".join(parts)
    if r.tls:
        text = f"{text} ({r.tls})".strip()
    return text or "-"


def render_table(target: Target, results: list[PortResult], include_closed: bool = False) -> str:
    """Nmap-style table for one host."""
    label = target.ip if target.host == target.ip else f"{target.host} ({target.ip})"
    counts = summarize(results)
    lines = [f"Scan report for {label}"]
    if target.reverse_dns and target.reverse_dns != target.host:
        lines.append(f"rDNS: {target.reverse_dns}")
    rows = [r for r in results if include_closed or r.state == OPEN]
    if not rows:
        lines.append(f"No open ports found ({counts[CLOSED]} closed, {counts[FILTERED]} filtered).")
        return "\n".join(lines)

    header = ("PORT", "STATE", "SERVICE", "VERSION", "BANNER")
    table = [header]
    for r in rows:
        banner = r.banner or "-"
        banner = banner if len(banner) <= 60 else banner[:57] + "..."
        table.append((f"{r.port}/tcp", r.state, r.service or "-", _version_text(r), banner))
    widths = [max(len(row[i]) for row in table) for i in range(4)]
    for row in table:
        lines.append("  ".join(row[i].ljust(widths[i]) for i in range(4)) + "  " + row[4])
    lines.append(f"{counts[OPEN]} open, {counts[CLOSED]} closed, {counts[FILTERED]} filtered")
    return "\n".join(lines)
