import pytest

from eml.abuse_lookup import (
    AbuseContact,
    AbuseLookupError,
    _rdap_abuse_email,
    _whois_abuse_email,
    _with_retries,
    find_abuse_contact,
)
from eml.cache import LookupCache


def test_rdap_abuse_email_extracts_abuse_role(monkeypatch):
    fake_result = {
        "objects": {
            "IRT-EXAMPLE": {
                "roles": ["abuse"],
                "contact": {"email": [{"value": "abuse@example-isp.net"}]},
            },
            "ORG-EXAMPLE": {
                "roles": ["registrant"],
                "contact": {"email": [{"value": "registrant@example-isp.net"}]},
            },
        }
    }

    class FakeIPWhois:
        def __init__(self, ip):
            self.ip = ip

        def lookup_rdap(self, depth=1):
            return fake_result

    monkeypatch.setattr("eml.abuse_lookup.IPWhois", FakeIPWhois)
    assert _rdap_abuse_email("8.8.8.8") == "abuse@example-isp.net"


def test_rdap_abuse_email_returns_none_without_abuse_role(monkeypatch):
    fake_result = {
        "objects": {
            "ORG-EXAMPLE": {
                "roles": ["registrant"],
                "contact": {"email": [{"value": "x@example.com"}]},
            }
        }
    }

    class FakeIPWhois:
        def __init__(self, ip):
            pass

        def lookup_rdap(self, depth=1):
            return fake_result

    monkeypatch.setattr("eml.abuse_lookup.IPWhois", FakeIPWhois)
    assert _rdap_abuse_email("8.8.8.8") is None


def test_whois_abuse_email_uses_emails_field(monkeypatch):
    fake_result = {"emails": ["abuse@shady-domain.example"]}
    monkeypatch.setattr("eml.abuse_lookup.whois_lib.whois", lambda domain: fake_result)
    assert _whois_abuse_email("shady-domain.example") == "abuse@shady-domain.example"


def test_whois_abuse_email_none_when_no_emails(monkeypatch):
    fake_result = {"emails": None}
    monkeypatch.setattr("eml.abuse_lookup.whois_lib.whois", lambda domain: fake_result)
    assert _whois_abuse_email("shady-domain.example") is None


def test_with_retries_retries_then_succeeds(monkeypatch):
    sleeps = []
    monkeypatch.setattr("eml.abuse_lookup.time.sleep", lambda s: sleeps.append(s))
    calls = {"count": 0}

    def flaky():
        calls["count"] += 1
        if calls["count"] < 3:
            raise RuntimeError("rate limited")
        return "ok"

    assert _with_retries(flaky) == "ok"
    assert calls["count"] == 3
    assert sleeps == [2.0, 4.0]


def test_with_retries_raises_after_exhausting_attempts(monkeypatch):
    monkeypatch.setattr("eml.abuse_lookup.time.sleep", lambda s: None)

    def always_fails():
        raise RuntimeError("still rate limited")

    with pytest.raises(RuntimeError, match="still rate limited"):
        _with_retries(always_fails)


def test_returns_rdap_contact_and_skips_whois(tmp_path, monkeypatch):
    monkeypatch.setattr("eml.abuse_lookup.time.sleep", lambda s: None)
    monkeypatch.setattr("eml.abuse_lookup._rdap_abuse_email", lambda ip: "abuse@network.example")

    def fail_whois(domain):
        raise AssertionError("WHOIS should not be called when RDAP succeeds")

    monkeypatch.setattr("eml.abuse_lookup._whois_abuse_email", fail_whois)

    cache = LookupCache(tmp_path / "lookups.json")
    contact = find_abuse_contact("8.8.8.8", "shady-domain.example", cache)
    assert contact == AbuseContact(email="abuse@network.example", source="rdap")


def test_falls_back_to_whois_convention_when_rdap_empty(tmp_path, monkeypatch):
    monkeypatch.setattr("eml.abuse_lookup.time.sleep", lambda s: None)
    monkeypatch.setattr("eml.abuse_lookup._rdap_abuse_email", lambda ip: None)
    monkeypatch.setattr("eml.abuse_lookup._whois_abuse_email", lambda domain: None)

    cache = LookupCache(tmp_path / "lookups.json")
    contact = find_abuse_contact("8.8.8.8", "shady-domain.example", cache)
    assert contact == AbuseContact(email="abuse@shady-domain.example", source="whois")


def test_uses_cached_rdap_result_without_calling_lookup_again(tmp_path, monkeypatch):
    monkeypatch.setattr("eml.abuse_lookup.time.sleep", lambda s: None)
    cache = LookupCache(tmp_path / "lookups.json")
    cache.set("8.8.8.8", "abuse@cached.example", "rdap")

    def fail_rdap(ip):
        raise AssertionError("RDAP should not be called for a cached IP")

    monkeypatch.setattr("eml.abuse_lookup._rdap_abuse_email", fail_rdap)

    contact = find_abuse_contact("8.8.8.8", None, cache)
    assert contact == AbuseContact(email="abuse@cached.example", source="rdap")


def test_raises_when_no_ip_or_domain_available(tmp_path, monkeypatch):
    monkeypatch.setattr("eml.abuse_lookup.time.sleep", lambda s: None)
    cache = LookupCache(tmp_path / "lookups.json")
    with pytest.raises(AbuseLookupError):
        find_abuse_contact(None, None, cache)
