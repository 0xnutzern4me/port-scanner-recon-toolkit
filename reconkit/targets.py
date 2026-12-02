"""Target parsing: hostnames, IP addresses and (small) CIDR ranges."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from typing import Optional

MAX_HOSTS = 1024


class TargetError(ValueError):
    """Raised when a target can't be parsed or resolved."""


@dataclass
class Target:
    host: str  # what the user typed (hostname or IP)
    ip: str  # resolved address actually scanned
    reverse_dns: Optional[str] = None

    @property
    def family(self) -> int:
        return socket.AF_INET6 if ":" in self.ip else socket.AF_INET


def is_safe_by_default(ip: str) -> bool:
    """True for loopback / private / link-local addresses (lab networks)."""
    addr = ipaddress.ip_address(ip)
    return addr.is_loopback or addr.is_private or addr.is_link_local


def resolve_targets(specs: list[str], max_hosts: int = MAX_HOSTS) -> list[Target]:
    """Expand hostnames, IPs and CIDR blocks into a de-duplicated list of Targets."""
    targets: list[Target] = []
    seen: set[str] = set()

    def add(host: str, ip: str) -> None:
        if ip not in seen:
            seen.add(ip)
            targets.append(Target(host=host, ip=ip))

    for spec in specs:
        spec = spec.strip()
        if not spec:
            continue
        if "/" in spec:
            try:
                network = ipaddress.ip_network(spec, strict=False)
            except ValueError as exc:
                raise TargetError(f"invalid CIDR '{spec}': {exc}") from None
            # Check the size BEFORE expanding so a /8 can't exhaust memory.
            usable = network.num_addresses - 2 if network.num_addresses > 2 else network.num_addresses
            if usable > max_hosts:
                raise TargetError(f"{spec} expands to {usable} hosts (limit is {max_hosts})")
            hosts = network.hosts() if network.num_addresses > 2 else iter(network)
            for addr in hosts:
                add(str(addr), str(addr))
            continue
        try:
            addr = ipaddress.ip_address(spec)
            add(spec, str(addr))
            continue
        except ValueError:
            pass
        try:
            info = socket.getaddrinfo(spec, None, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise TargetError(f"cannot resolve '{spec}': {exc.strerror or exc}") from None
        add(spec, info[0][4][0])

    if not targets:
        raise TargetError("no valid targets given")
    return targets


def reverse_lookup(ip: str) -> Optional[str]:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return None
