import pytest

from reconkit.targets import TargetError, is_safe_by_default, resolve_targets


def test_ip_and_duplicates():
    targets = resolve_targets(["127.0.0.1", "127.0.0.1"])
    assert [t.ip for t in targets] == ["127.0.0.1"]


def test_cidr_expands_to_usable_hosts():
    assert [t.ip for t in resolve_targets(["192.168.1.0/30"])] == ["192.168.1.1", "192.168.1.2"]


def test_single_host_cidr():
    assert [t.ip for t in resolve_targets(["10.0.0.5/32"])] == ["10.0.0.5"]


def test_cidr_size_limit():
    with pytest.raises(TargetError, match="limit"):
        resolve_targets(["10.0.0.0/8"])


@pytest.mark.parametrize("bad", ["10.0.0.0/99", "300.1.1.1/24"])
def test_invalid_cidr(bad):
    with pytest.raises(TargetError):
        resolve_targets([bad])


def test_localhost_resolves():
    assert resolve_targets(["localhost"])[0].ip in {"127.0.0.1", "::1"}


def test_unresolvable_host():
    with pytest.raises(TargetError, match="cannot resolve"):
        resolve_targets(["this-host-does-not-exist.invalid"])


@pytest.mark.parametrize(
    "ip,safe",
    [
        ("127.0.0.1", True),
        ("10.1.2.3", True),
        ("192.168.56.101", True),
        ("172.16.0.9", True),
        ("169.254.1.1", True),
        ("::1", True),
        ("8.8.8.8", False),
        ("1.1.1.1", False),
    ],
)
def test_private_vs_public(ip, safe):
    assert is_safe_by_default(ip) is safe
