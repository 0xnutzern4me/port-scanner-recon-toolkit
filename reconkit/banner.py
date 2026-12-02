"""Banner grabbing: read what a service volunteers, or poke it with a harmless probe."""

from __future__ import annotations

import socket
import ssl
from typing import Optional

from .ports import HTTP_PORTS, TLS_PORTS

MAX_BANNER_BYTES = 1024
MAX_BANNER_CHARS = 300


def _http_probe(host: str) -> bytes:
    return f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: reconkit/1.0\r\nConnection: close\r\n\r\n".encode()


def _recv(sock: socket.socket, wait: float) -> bytes:
    """Read whatever arrives within `wait` seconds (empty bytes if nothing does)."""
    sock.settimeout(wait)
    try:
        return sock.recv(MAX_BANNER_BYTES)
    except (socket.timeout, TimeoutError, ConnectionError, ssl.SSLError, OSError):
        return b""


def clean_banner(raw: bytes) -> str:
    """Decode to printable text, collapse whitespace and truncate."""
    text = raw.decode("utf-8", errors="replace")
    text = "".join(ch if (ch.isprintable() or ch in "\r\n\t") else "." for ch in text)
    text = text.replace("\r", "").strip()
    lines = [line.strip() for line in text.split("\n") if line.strip()]
    return " | ".join(lines)[:MAX_BANNER_CHARS]


def grab_banner(sock: socket.socket, host: str, port: int, wait: float = 1.0) -> tuple[bytes, Optional[str]]:
    """
    Grab a banner from an already-connected socket.

    Returns ``(raw_bytes, tls_version)``. ``tls_version`` is set when the port was upgraded to TLS.
    Order of attempts:
      1. TLS ports: complete a handshake (certificate NOT verified: this is recon, not trust).
      2. Wait briefly for a server-first greeting (SSH, FTP, SMTP, MySQL, ...).
      3. If silent, send a single HTTP HEAD request on HTTP-like ports.
    """
    tls_version: Optional[str] = None
    active: socket.socket = sock
    try:
        if port in TLS_PORTS:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock.settimeout(max(wait, 2.0))
            active = context.wrap_socket(sock, server_hostname=host if not _is_ip(host) else None)
            tls_version = active.version()

        data = _recv(active, wait)
        if not data and port in HTTP_PORTS:
            try:
                active.settimeout(wait)
                active.sendall(_http_probe(host))
            except (OSError, ssl.SSLError):
                return b"", tls_version
            data = _recv(active, wait)
        return data, tls_version
    except (ssl.SSLError, OSError):
        return b"", tls_version
    finally:
        if active is not sock:
            try:
                active.close()
            except OSError:
                pass


def _is_ip(value: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in value else socket.AF_INET, value)
        return True
    except OSError:
        return False
