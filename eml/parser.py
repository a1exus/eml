from __future__ import annotations

from dataclasses import dataclass

import eml_parser


class ParseError(Exception):
	"""Raised when eml_parser cannot parse the given bytes as an email."""


@dataclass
class ReceivedHop:
    from_values: list[str]
    by_values: list[str]


@dataclass
class BodyPart:
    content_type: str
    content: str


@dataclass
class ParsedEmail:
    subject: str | None
    from_address: str | None
    received: list[ReceivedHop]
    body_parts: list[BodyPart]
    raw_headers: dict[str, list[str]]
    raw: bytes


def parse_eml(raw: bytes) -> ParsedEmail:
    parser = eml_parser.EmlParser(include_raw_body=True)
    try:
        parsed = parser.decode_email_bytes(raw)
    except Exception as exc:
        raise ParseError(f"could not parse .eml content: {exc}") from exc
    header = parsed["header"]

    received = [
        ReceivedHop(from_values=hop.get("from", []), by_values=hop.get("by", []))
        for hop in header.get("received", [])
    ]
    body_parts = [
        BodyPart(content_type=part.get("content_type", ""), content=part.get("content", ""))
        for part in parsed.get("body", [])
    ]

    return ParsedEmail(
        subject=header.get("subject"),
        from_address=header.get("from"),
        received=received,
        body_parts=body_parts,
        raw_headers=header.get("header", {}),
        raw=raw,
    )
