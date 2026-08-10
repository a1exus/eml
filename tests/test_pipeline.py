from pathlib import Path

import pytest

from eml.abuse_lookup import AbuseContact
from eml.cache import LookupCache
from eml.config import Config
from eml.pipeline import ReporterAddressError, process_email

FIXTURES = Path(__file__).parent / "fixtures"


def test_process_email_builds_report_using_auto_detected_reporter(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "eml.pipeline.find_abuse_contact",
        lambda ip, domain, cache: AbuseContact(email="abuse@network.example", source="rdap"),
    )
    raw = (FIXTURES / "normal.eml").read_bytes()
    cache = LookupCache(tmp_path / "lookups.json")
    report = process_email(
        raw, cli_from_email=None, cli_from_name=None, config=Config(), cache=cache
    )
    assert report["To"] == "abuse@network.example"
    assert report["From"] == "alexus+spamtest@gmail.com"


def test_process_email_prefers_cli_from_email_over_config_and_auto_detect(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "eml.pipeline.find_abuse_contact",
        lambda ip, domain, cache: AbuseContact(email="abuse@network.example", source="rdap"),
    )
    raw = (FIXTURES / "normal.eml").read_bytes()
    cache = LookupCache(tmp_path / "lookups.json")
    report = process_email(
        raw,
        cli_from_email="override@example.com",
        cli_from_name=None,
        config=Config(from_email="config@example.com"),
        cache=cache,
    )
    assert report["From"] == "override@example.com"


def test_process_email_raises_when_no_reporter_address_available(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "eml.pipeline.find_abuse_contact",
        lambda ip, domain, cache: AbuseContact(email="abuse@network.example", source="rdap"),
    )
    raw = (FIXTURES / "no_recipient_headers.eml").read_bytes()
    cache = LookupCache(tmp_path / "lookups.json")
    with pytest.raises(ReporterAddressError):
        process_email(raw, cli_from_email=None, cli_from_name=None, config=Config(), cache=cache)
