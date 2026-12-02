"""Port-spec parsing and a table of well-known services."""

from __future__ import annotations

# port -> service name (used as a fallback when the banner doesn't identify the service)
WELL_KNOWN = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcp",
    69: "tftp",
    80: "http",
    88: "kerberos",
    110: "pop3",
    111: "rpcbind",
    119: "nntp",
    123: "ntp",
    135: "msrpc",
    137: "netbios-ns",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    179: "bgp",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    514: "syslog",
    515: "printer",
    587: "submission",
    636: "ldaps",
    873: "rsync",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1433: "mssql",
    1521: "oracle",
    1723: "pptp",
    2049: "nfs",
    2375: "docker",
    3000: "http-alt",
    3306: "mysql",
    3389: "rdp",
    5000: "http-alt",
    5432: "postgresql",
    5672: "amqp",
    5900: "vnc",
    5985: "winrm",
    6379: "redis",
    8000: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
    8888: "http-alt",
    9000: "http-alt",
    9090: "http-alt",
    9200: "elasticsearch",
    11211: "memcached",
    27017: "mongodb",
}

# Ports where the TLS handshake is expected immediately after connect.
TLS_PORTS = {443, 465, 636, 993, 995, 8443}

# Ports that normally speak HTTP (plain or inside TLS).
HTTP_PORTS = {80, 443, 3000, 5000, 8000, 8080, 8443, 8888, 9000, 9090}

COMMON_PORTS = sorted(WELL_KNOWN)


def parse_ports(spec: str) -> list[int]:
    """
    Parse a port spec such as ``"22,80,443"``, ``"1-1024"`` or ``"22,8000-8100"``.

    Returns a sorted list without duplicates. Raises ``ValueError`` on invalid input.
    """
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                start_s, end_s = part.split("-", 1)
                start, end = int(start_s), int(end_s)
                if start > end:
                    raise ValueError(f"invalid range '{part}' (start is greater than end)")
                candidates = range(start, end + 1)
            else:
                candidates = [int(part)]
        except ValueError as exc:
            if "invalid range" in str(exc):
                raise
            raise ValueError(f"invalid port spec '{part}'") from None
        for port in candidates:
            if not 1 <= port <= 65535:
                raise ValueError(f"port {port} is out of range (1-65535)")
            ports.add(port)
    if not ports:
        raise ValueError("no ports specified")
    return sorted(ports)
