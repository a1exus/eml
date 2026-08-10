from __future__ import annotations

from email.utils import getaddresses

from eml.parser import ParsedEmail

_HEADER_PRIORITY = ("x-original-to", "delivered-to", "to")


def resolve_auto_recipient(parsed: ParsedEmail) -> str | None:
    for header_name in _HEADER_PRIORITY:
        for value in parsed.raw_headers.get(header_name) or []:
            # getaddresses (unlike parseaddr) correctly parses comma-separated
            # multi-address header values, common in real spam (e.g. a To: with
            # both the victim and other recipients); take the first address.
            addresses = getaddresses([value])
            if addresses and addresses[0][1]:
                return addresses[0][1]
    return None
