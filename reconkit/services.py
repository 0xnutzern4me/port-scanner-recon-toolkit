"""Service identification from banners, with a port-number fallback."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

from .ports import WELL_KNOWN


@dataclass
class ServiceInfo:
    name: str
    product: Optional[str] = None
    version: Optional[str] = None
    method: str = "port"  # "banner" (matched a signature) | "port" (guess by number) | "unknown"


# (regex applied to the decoded banner, service name). Order matters: first match wins.
_TEXT_SIGNATURES = [
    (re.compile(r"^SSH-(?P<proto>\d\.\d+)-(?P<product>[^\s\r\n]+)"), "ssh"),
    (re.compile(r"^HTTP/\d(?:\.\d)? \d{3}"), "http"),
    (re.compile(r"^220[ -].*\b(?:FTP|vsFTPd|ProFTPD|Pure-FTPd|FileZilla)", re.I), "ftp"),
    (re.compile(r"^220[ -].*\b(?:SMTP|ESMTP|Postfix|Exim|Sendmail)", re.I), "smtp"),
    (re.compile(r"^\+OK\b"), "pop3"),
    (re.compile(r"^\* OK\b.*IMAP", re.I), "imap"),
    (re.compile(r"^RFB (?P<ver>\d{3}\.\d{3})"), "vnc"),
    (re.compile(r"^-(?:ERR|NOAUTH|DENIED)\b"), "redis"),
    (re.compile(r"^\$\d+\r?\n.*redis_version", re.I | re.S), "redis"),
    (re.compile(r"^(?:RTSP)/\d\.\d"), "rtsp"),
]

_PRODUCT_HINTS = [
    (re.compile(r"vsFTPd\s*(?P<v>[\d.]+)?", re.I), "vsftpd"),
    (re.compile(r"ProFTPD\s*(?P<v>[\d.]+[a-z]?)?", re.I), "ProFTPD"),
    (re.compile(r"Pure-FTPd", re.I), "Pure-FTPd"),
    (re.compile(r"Postfix", re.I), "Postfix"),
    (re.compile(r"Exim\s*(?P<v>[\d.]+)?", re.I), "Exim"),
    (re.compile(r"Dovecot", re.I), "Dovecot"),
]

# Banners are stored with lines joined by " | ", so the header may follow a pipe or start the text.
_SERVER_HEADER = re.compile(r"(?:^|\|)\s*Server:\s*(?P<server>[^|\r\n]+)", re.I)
_VERSION_SPLIT = re.compile(r"^(?P<product>[A-Za-z][A-Za-z0-9._-]*?)[/_ -](?P<version>\d[\w.+-]*)")


def _split_product(token: str) -> tuple[str, Optional[str]]:
    """'OpenSSH_8.9p1' -> ('OpenSSH', '8.9p1'); 'nginx/1.24.0' -> ('nginx', '1.24.0')."""
    match = _VERSION_SPLIT.match(token)
    if match:
        return match.group("product"), match.group("version")
    return token, None


def _identify_binary(raw: bytes) -> Optional[ServiceInfo]:
    """Recognise protocols whose greeting isn't plain text."""
    # MySQL / MariaDB: 3-byte length, 1-byte seq, protocol 0x0a, NUL-terminated version string
    if len(raw) > 6 and raw[4] == 0x0A:
        end = raw.find(b"\x00", 5)
        version = raw[5:end].decode("latin-1", "replace") if end > 5 else ""
        if re.fullmatch(r"[\w.+~:-]{3,40}", version) and re.match(r"\d", version):
            product = "MariaDB" if "mariadb" in version.lower() else "MySQL"
            return ServiceInfo("mysql", product, version.split("-")[0], "banner")
    # Telnet: server opens with IAC (0xFF) negotiation bytes
    if len(raw) >= 3 and raw[0] == 0xFF and raw[1] in (0xFB, 0xFC, 0xFD, 0xFE):
        return ServiceInfo("telnet", method="banner")
    return None


def identify(port: int, banner_text: str = "", raw: bytes = b"") -> ServiceInfo:
    """Work out what service is running, from the banner first and the port number second."""
    if banner_text:
        for pattern, name in _TEXT_SIGNATURES:
            match = pattern.search(banner_text)
            if not match:
                continue
            info = ServiceInfo(name, method="banner")
            if name == "ssh":
                info.product, info.version = _split_product(match.group("product"))
            elif name == "http":
                server = _SERVER_HEADER.search(banner_text)
                if server:
                    info.product, info.version = _split_product(server.group("server").split()[0])
            elif name == "vnc":
                info.version = match.group("ver")
            else:
                for hint, product in _PRODUCT_HINTS:
                    hint_match = hint.search(banner_text)
                    if hint_match:
                        info.product = product
                        info.version = hint_match.groupdict().get("v")
                        break
            return info
    if raw:
        binary = _identify_binary(raw)
        if binary:
            return binary
    if port in WELL_KNOWN:
        return ServiceInfo(WELL_KNOWN[port], method="port")
    return ServiceInfo("unknown", method="unknown")
