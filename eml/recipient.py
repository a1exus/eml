from __future__ import annotations

from email.utils import parseaddr

from eml.parser import ParsedEmail

_HEADER_PRIORITY = ("x-original-to", "delivered-to", "to")


def resolve_auto_recipient(parsed: ParsedEmail) -> str | None:
    for header_name in _HEADER_PRIORITY:
        for value in parsed.raw_headers.get(header_name) or []:
            address = parseaddr(value)[1]
            if address:
                return address
    return None
