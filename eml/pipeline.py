from __future__ import annotations

from email.message import EmailMessage

from eml.abuse_lookup import find_abuse_contact
from eml.cache import LookupCache
from eml.config import Config
from eml.parser import ParsedEmail, parse_eml
from eml.recipient import resolve_auto_recipient
from eml.relay import find_origin_hop, find_origin_ip
from eml.report import build_report


class ReporterAddressError(Exception):
    """Raised when no usable From:/Cc: address can be resolved for the report."""


class OriginNotVerifiedError(Exception):
    """Raised when there is neither Received-chain evidence nor a verified abuse contact.

    This is the fully-unverified case: no relay hop gave us an origin IP, AND the
    abuse contact is only a fabricated abuse@<domain> convention address derived
    from the (cheaply spoofed) From: domain rather than a real WHOIS/RDAP-provided
    contact. Sending a legal-threat report in that state would target a made-up
    recipient with no supporting evidence, so it's raised as a named failure
    instead of silently producing a low-confidence report.
    """


def resolve_reporter_email(
    cli_from_email: str | None, config: Config, parsed: ParsedEmail
) -> str:
    if cli_from_email:
        return cli_from_email
    if config.from_email:
        return config.from_email
    auto = resolve_auto_recipient(parsed)
    if auto:
        return auto
    raise ReporterAddressError(
        "no reporter email available: pass --from-email, set from_email in "
        "~/.config/eml/config.toml, or ensure the input has an "
        "X-Original-To/Delivered-To/To header"
    )


def process_email(
    raw: bytes,
    *,
    cli_from_email: str | None,
    cli_from_name: str | None,
    config: Config,
    cache: LookupCache,
) -> EmailMessage:
    parsed = parse_eml(raw)
    reporter_email = resolve_reporter_email(cli_from_email, config, parsed)
    reporter_name = cli_from_name or config.from_name

    origin_ip = find_origin_ip(parsed.received)
    origin_hop = find_origin_hop(parsed.received) if origin_ip else None
    domain = None
    if parsed.from_address and "@" in parsed.from_address:
        domain = parsed.from_address.split("@", 1)[1]

    abuse_contact = find_abuse_contact(origin_ip, domain, cache)

    if origin_ip is None and abuse_contact.source == "whois" and not abuse_contact.verified:
        raise OriginNotVerifiedError(
            "no usable Received: header evidence to identify a spam origin IP, and no "
            "verified abuse contact (only a convention-derived abuse@ address for "
            f"domain {domain!r}, not a real WHOIS/RDAP-provided contact); refusing to "
            "generate an unverified report"
        )

    return build_report(
        parsed, origin_ip, abuse_contact, reporter_email, reporter_name, raw, origin_hop
    )
