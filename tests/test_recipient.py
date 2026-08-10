from pathlib import Path

from eml.parser import parse_eml
from eml.recipient import resolve_auto_recipient

FIXTURES = Path(__file__).parent / "fixtures"


def test_prefers_x_original_to():
    parsed = parse_eml((FIXTURES / "normal.eml").read_bytes())
    assert resolve_auto_recipient(parsed) == "alexus+spamtest@gmail.com"


def test_falls_back_to_delivered_to():
    parsed = parse_eml((FIXTURES / "no_x_original_to.eml").read_bytes())
    assert resolve_auto_recipient(parsed) == "alexus@gmail.com"


def test_falls_back_to_to_header():
    parsed = parse_eml((FIXTURES / "to_only.eml").read_bytes())
    assert resolve_auto_recipient(parsed) == "alexus@gmail.com"


def test_returns_none_without_any_recipient_header():
    parsed = parse_eml((FIXTURES / "no_recipient_headers.eml").read_bytes())
    assert resolve_auto_recipient(parsed) is None


def test_extracts_first_address_from_multi_address_to_header():
    parsed = parse_eml((FIXTURES / "multi_address_to.eml").read_bytes())
    assert resolve_auto_recipient(parsed) == "victim1@other.example"
