import json
import time

from eml.cache import CACHE_TTL_SECONDS, LookupCache


def test_set_then_get_returns_entry(tmp_path):
    cache = LookupCache(tmp_path / "lookups.json")
    cache.set("8.8.8.8", "abuse@example.com", "rdap")
    entry = cache.get("8.8.8.8")
    assert entry is not None
    assert entry.contact == "abuse@example.com"
    assert entry.source == "rdap"


def test_get_missing_key_returns_none(tmp_path):
    cache = LookupCache(tmp_path / "lookups.json")
    assert cache.get("nope") is None


def test_expired_entry_is_treated_as_miss(tmp_path):
    path = tmp_path / "lookups.json"
    cache = LookupCache(path)
    cache.set("8.8.8.8", "abuse@example.com", "rdap")

    data = json.loads(path.read_text())
    data["8.8.8.8"]["looked_up_at"] = time.time() - CACHE_TTL_SECONDS - 1
    path.write_text(json.dumps(data))

    fresh_cache = LookupCache(path)
    assert fresh_cache.get("8.8.8.8") is None


def test_corrupt_cache_file_is_treated_as_empty(tmp_path):
    path = tmp_path / "lookups.json"
    path.write_text("{not valid json")
    cache = LookupCache(path)
    assert cache.get("anything") is None


def test_set_persists_across_instances(tmp_path):
    path = tmp_path / "lookups.json"
    LookupCache(path).set("shady-domain.example", "abuse@shady-domain.example", "whois")
    reopened = LookupCache(path)
    entry = reopened.get("shady-domain.example")
    assert entry.contact == "abuse@shady-domain.example"


def test_negative_result_round_trips_through_cache(tmp_path):
    path = tmp_path / "lookups.json"
    cache = LookupCache(path)
    cache.set("no-contact.example", None, "whois")

    entry = LookupCache(path).get("no-contact.example")

    assert entry is not None
    assert entry.contact is None
    assert entry.source == "whois"
