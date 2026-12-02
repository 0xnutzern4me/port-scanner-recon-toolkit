"""Multithreaded TCP connect scanner with banner grabbing and service detection."""

from __future__ import annotations

import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from typing import Callable, Iterable, Optional

from .banner import clean_banner, grab_banner
from .services import identify
from .targets import Target

OPEN, CLOSED, FILTERED = "open", "closed", "filtered"

# Ports probed during host discovery ("TCP ping"). A refused connection also proves the host is up.
DISCOVERY_PORTS = (80, 443, 22, 445, 3389, 8080, 139, 21)


@dataclass
class PortResult:
    port: int
    state: str
    service: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    banner: Optional[str] = None
    tls: Optional[str] = None
    detection: Optional[str] = None
    latency_ms: Optional[float] = None

    def to_dict(self) -> dict:
        return asdict(self)


def classify_connect_error(exc: BaseException) -> str:
    """
    Map a failed ``connect()`` to a port state.

    * RST / connection refused  -> ``closed``  (host answered: nothing is listening)
    * timeout / unreachable ... -> ``filtered`` (no answer, probably a firewall)
    """
    if isinstance(exc, (ConnectionRefusedError, ConnectionResetError)):
        return CLOSED
    return FILTERED


def probe_port(
    target: Target,
    port: int,
    timeout: float = 1.0,
    grab: bool = True,
    banner_wait: float = 1.0,
) -> PortResult:
    """Probe a single TCP port and (optionally) fingerprint whatever is listening."""
    sock = socket.socket(target.family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    started = time.perf_counter()
    try:
        sock.connect((target.ip, port))
    except OSError as exc:
        sock.close()
        return PortResult(port=port, state=classify_connect_error(exc))
    latency = round((time.perf_counter() - started) * 1000, 2)

    raw, tls_version = b"", None
    try:
        if grab:
            raw, tls_version = grab_banner(sock, target.host, port, wait=banner_wait)
    finally:
        sock.close()

    banner = clean_banner(raw) if raw else ""
    info = identify(port, banner, raw)
    return PortResult(
        port=port,
        state=OPEN,
        service=info.name,
        product=info.product,
        version=info.version,
        banner=banner or None,
        tls=tls_version,
        detection=info.method,
        latency_ms=latency,
    )


def scan_host(
    target: Target,
    ports: Iterable[int],
    *,
    timeout: float = 1.0,
    threads: int = 100,
    grab: bool = True,
    banner_wait: float = 1.0,
    progress: Optional[Callable[[int, int], None]] = None,
) -> list[PortResult]:
    """Scan ``ports`` on one host using a pool of worker threads. Results are sorted by port."""
    port_list = list(ports)
    total = len(port_list)
    if total == 0:
        return []
    pool = ThreadPoolExecutor(max_workers=max(1, min(threads, total)), thread_name_prefix="scan")
    results: list[PortResult] = []
    try:
        futures = [pool.submit(probe_port, target, p, timeout, grab, banner_wait) for p in port_list]
        for done, future in enumerate(as_completed(futures), start=1):
            results.append(future.result())
            if progress:
                progress(done, total)
    except BaseException:
        pool.shutdown(wait=False, cancel_futures=True)  # Ctrl-C: stop queued work immediately
        raise
    pool.shutdown(wait=True)
    results.sort(key=lambda r: r.port)
    return results


def is_alive(target: Target, timeout: float = 0.8, ports: Iterable[int] = DISCOVERY_PORTS) -> bool:
    """TCP 'ping': a successful *or refused* connection on any probe port means the host is up."""
    for port in ports:
        sock = socket.socket(target.family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect((target.ip, port))
            return True
        except (ConnectionRefusedError, ConnectionResetError):
            return True
        except OSError:
            continue
        finally:
            sock.close()
    return False


def discover_hosts(targets: list[Target], timeout: float = 0.8, threads: int = 100) -> list[Target]:
    """Return only the targets that respond to a TCP probe, preserving input order."""
    if not targets:
        return []
    with ThreadPoolExecutor(max_workers=max(1, min(threads, len(targets)))) as pool:
        alive = list(pool.map(lambda t: is_alive(t, timeout), targets))
    return [t for t, up in zip(targets, alive, strict=True) if up]
