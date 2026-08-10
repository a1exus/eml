from pathlib import Path
from unittest import mock

import pytest

from eml.parser import ParseError, parse_eml

FIXTURES = Path(__file__).parent / "fixtures"


def test_parses_headers_and_body():
    raw = (FIXTURES / "normal.eml").read_bytes()
    parsed = parse_eml(raw)
    assert parsed.subject == "You won a prize!!! Click now"
    assert parsed.from_address == "spammer@shady-domain.example"
    assert parsed.raw == raw
    assert len(parsed.body_parts) == 1
    assert parsed.body_parts[0].content_type == "text/plain"
    assert "Congratulations" in parsed.body_parts[0].content


def test_extracts_received_chain_with_ips():
    parsed = parse_eml((FIXTURES / "normal.eml").read_bytes())
    assert len(parsed.received) == 3
    assert "8.8.8.8" in parsed.received[-1].from_values


def test_handles_missing_received_headers():
    parsed = parse_eml((FIXTURES / "no_received.eml").read_bytes())
    assert parsed.received == []


def test_handles_html_only_body():
    parsed = parse_eml((FIXTURES / "html_only.eml").read_bytes())
    assert parsed.body_parts[0].content_type == "text/html"
    assert "<html>" in parsed.body_parts[0].content


def test_exposes_raw_headers_for_recipient_detection():
    parsed = parse_eml((FIXTURES / "normal.eml").read_bytes())
    assert parsed.raw_headers["x-original-to"] == ["alexus+spamtest@gmail.com"]


def test_raises_parse_error_on_eml_parser_failure():
    garbage_input = b"\x00\x01\x02\x03\x04\x05"
    with mock.patch("eml_parser.EmlParser.decode_email_bytes", side_effect=ValueError("mock parse failure")):
        with pytest.raises(ParseError) as exc_info:
            parse_eml(garbage_input)
        assert "could not parse .eml content" in str(exc_info.value)
        assert isinstance(exc_info.value.__cause__, ValueError)
