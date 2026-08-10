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
            time.sleep(BACKOFF_BASE_SECONDS * (2**attempt))
    raise last_error


def find_abuse_contact(ip: str | None, domain: str | None, cache: LookupCache) -> AbuseContact:
    if ip is not None:
        cached = cache.get(ip)
        if cached is not None:
            if cached.contact:
                return AbuseContact(email=cached.contact, source=cached.source)
        else:
            try:
                email = _with_retries(_rdap_abuse_email, ip)
            except Exception:  # noqa: BLE001 - intentionally broad: fallback for any unexpected RDAP failure
                email = None
            cache.set(ip, email, "rdap")
            time.sleep(DELAY_SECONDS)
            if email:
                return AbuseContact(email=email, source="rdap")

    if domain is not None:
        cached = cache.get(domain)
        if cached is not None:
            if cached.contact:
                return AbuseContact(email=cached.contact, source=cached.source)
        else:
            try:
                email = _with_retries(_whois_abuse_email, domain)
            except Exception:  # noqa: BLE001 - intentionally broad: fallback for any unexpected WHOIS failure
                email = None
            # abuse@<domain> convention makes this branch succeed even when WHOIS has nothing
            if not email:
                email = f"abuse@{domain}"
            cache.set(domain, email, "whois")
            time.sleep(DELAY_SECONDS)
            return AbuseContact(email=email, source="whois")

    raise AbuseLookupError(
        f"no abuse contact found: RDAP for ip={ip!r} and WHOIS for domain={domain!r} both unavailable"
    )
