from __future__ import annotations

import time
from dataclasses import dataclass

import whois as whois_lib
from ipwhois import IPWhois

from eml.cache import LookupCache

DELAY_SECONDS = 1.0
MAX_RETRIES = 3
BACKOFF_BASE_SECONDS = 2.0


@dataclass
class AbuseContact:
    email: str
    source: str  # "rdap" | "whois"
    verified: bool = True  # False when email is a fabricated abuse@<domain> convention fallback


class AbuseLookupError(Exception):
    """Raised when no abuse contact could be found for either an IP or a domain."""


def _rdap_abuse_email(ip: str) -> str | None:
    result = IPWhois(ip).lookup_rdap(depth=1)
    for entity in result.get("objects", {}).values():
        if "abuse" in (entity.get("roles") or []):
            emails = (entity.get("contact") or {}).get("email") or []
            if emails:
                return emails[0]["value"]
    return None


def _whois_abuse_email(domain: str) -> str | None:
    result = whois_lib.whois(domain)
    emails = result.get("emails")
    if not emails:
        return None
    return emails[0] if isinstance(emails, list) else emails


def _with_retries(fn, *args):
    last_error: Exception | None = None
    for attempt in range(MAX_RETRIES):
        try:
            return fn(*args)
        except Exception as exc:  # noqa: BLE001 - intentionally broad: any ipwhois/whois failure triggers retry
            last_error = exc
            if attempt < MAX_RETRIES - 1:
                time.sleep(BACKOFF_BASE_SECONDS * (2**attempt))
    raise last_error


def find_abuse_contact(ip: str | None, domain: str | None, cache: LookupCache) -> AbuseContact:
    if ip is not None:
        cached = cache.get(ip)
        if cached is not None:
            if cached.contact:
                return AbuseContact(
                    email=cached.contact, source=cached.source, verified=cached.verified
                )
        else:
            # Only a clean "RDAP was queried and has no abuse-role entity" is a real
            # negative result worth caching for the full TTL. A retries-exhausted
            # failure (rate limit/transient error) must NOT be cached as a negative,
            # or a throttled batch run poisons every IP's contact for a week.
            exhausted = False
            try:
                email = _with_retries(_rdap_abuse_email, ip)
            except Exception:  # noqa: BLE001 - intentionally broad: fallback for any unexpected RDAP failure
                email = None
                exhausted = True
            if not exhausted:
                cache.set(ip, email, "rdap")
            time.sleep(DELAY_SECONDS)
            if email:
                return AbuseContact(email=email, source="rdap", verified=True)

    if domain is not None:
        cached = cache.get(domain)
        if cached is not None:
            if cached.contact:
                return AbuseContact(
                    email=cached.contact, source=cached.source, verified=cached.verified
                )
        else:
            try:
                email = _with_retries(_whois_abuse_email, domain)
            except Exception:  # noqa: BLE001 - intentionally broad: fallback for any unexpected WHOIS failure
                email = None
            # abuse@<domain> convention makes this branch succeed even when WHOIS has
            # nothing (or was exhausted) — always caching this is fine, since it's a
            # deliberate documented fallback, not a false negative.
            verified = bool(email)
            if not email:
                email = f"abuse@{domain}"
            cache.set(domain, email, "whois", verified=verified)
            time.sleep(DELAY_SECONDS)
            return AbuseContact(email=email, source="whois", verified=verified)

    raise AbuseLookupError(
        f"no abuse contact found: RDAP for ip={ip!r} and WHOIS for domain={domain!r} both unavailable"
    )
