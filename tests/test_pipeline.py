from pathlib import Path

import pytest

from eml.abuse_lookup import AbuseContact
from eml.cache import LookupCache
from eml.config import Config
from eml.pipeline import OriginNotVerifiedError, ReporterAddressError, process_email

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


def test_process_email_raises_origin_not_verified_when_no_relay_evidence_and_no_verified_contact(
    tmp_path, monkeypatch
):
    # all_private_relay.eml has no public IP in its Received chain (origin_ip is
    # None), and the stubbed abuse contact below is a whois convention fallback
    # (verified=False) rather than a real WHOIS-provided email -- the fully
    # unverified case that must not silently produce a report.
    monkeypatch.setattr(
        "eml.pipeline.find_abuse_contact",
        lambda ip, domain, cache: AbuseContact(
            email=f"abuse@{domain}", source="whois", verified=False
        ),
    )
    raw = (FIXTURES / "all_private_relay.eml").read_bytes()
    cache = LookupCache(tmp_path / "lookups.json")
    with pytest.raises(OriginNotVerifiedError):
        process_email(raw, cli_from_email=None, cli_from_name=None, config=Config(), cache=cache)


def test_process_email_does_not_raise_origin_not_verified_when_whois_contact_is_real(
    tmp_path, monkeypatch
):
    # Same missing-relay-evidence fixture, but this time the WHOIS lookup found a
    # real abuse-role email (verified=True) rather than falling back to
    # convention -- this should still produce a report, not raise.
    monkeypatch.setattr(
        "eml.pipeline.find_abuse_contact",
        lambda ip, domain, cache: AbuseContact(
            email="real-abuse-desk@registrar.example", source="whois", verified=True
        ),
    )
    raw = (FIXTURES / "all_private_relay.eml").read_bytes()
    cache = LookupCache(tmp_path / "lookups.json")
    report = process_email(
        raw, cli_from_email=None, cli_from_name=None, config=Config(), cache=cache
    )
    assert report["To"] == "real-abuse-desk@registrar.example"
