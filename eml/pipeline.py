from __future__ import annotations

from email.message import EmailMessage

from eml.abuse_lookup import find_abuse_contact
from eml.cache import LookupCache
from eml.config import Config
from eml.parser import ParsedEmail, parse_eml
from eml.recipient import resolve_auto_recipient
from eml.relay import find_origin_ip
from eml.report import build_report


class ReporterAddressError(Exception):
    """Raised when no usable From:/Cc: address can be resolved for the report."""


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
    domain = None
    if parsed.from_address and "@" in parsed.from_address:
        domain = parsed.from_address.split("@", 1)[1]

    abuse_contact = find_abuse_contact(origin_ip, domain, cache)

    return build_report(parsed, origin_ip, abuse_contact, reporter_email, reporter_name, raw)
