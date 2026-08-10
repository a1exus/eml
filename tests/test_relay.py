from pathlib import Path

from eml.parser import parse_eml
from eml.relay import find_origin_ip

FIXTURES = Path(__file__).parent / "fixtures"


def test_finds_public_ip_at_origin_hop():
    parsed = parse_eml((FIXTURES / "normal.eml").read_bytes())
    assert find_origin_ip(parsed.received) == "8.8.8.8"


def test_skips_private_ip_and_finds_next_public_hop():
    parsed = parse_eml((FIXTURES / "private_first_hop.eml").read_bytes())
    assert find_origin_ip(parsed.received) == "8.8.4.4"


def test_returns_none_when_all_hops_private():
    parsed = parse_eml((FIXTURES / "all_private_relay.eml").read_bytes())
    assert find_origin_ip(parsed.received) is None


def test_returns_none_with_no_received_headers():
    parsed = parse_eml((FIXTURES / "no_received.eml").read_bytes())
    assert find_origin_ip(parsed.received) is None
