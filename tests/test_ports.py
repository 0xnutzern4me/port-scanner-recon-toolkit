import pytest

from reconkit.ports import COMMON_PORTS, parse_ports


def test_single_ports_and_ranges_are_merged_sorted_and_deduplicated():
    assert parse_ports("80,22,20-23,22") == [20, 21, 22, 23, 80]


def test_whitespace_and_empty_parts_are_ignored():
    assert parse_ports(" 80 , ,443 ") == [80, 443]


@pytest.mark.parametrize("spec", ["", " , ", "abc", "80-", "-80", "0", "65536", "100-50", "1-70000", "22;80"])
def test_invalid_specs_raise(spec):
    with pytest.raises(ValueError):
        parse_ports(spec)


def test_full_range():
    assert len(parse_ports("1-65535")) == 65535


def test_common_ports_are_valid_and_sorted():
    assert COMMON_PORTS == sorted(COMMON_PORTS)
    assert all(1 <= p <= 65535 for p in COMMON_PORTS)
