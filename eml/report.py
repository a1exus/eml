from __future__ import annotations

import re
from email import message_from_bytes, policy
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from eml.abuse_lookup import AbuseContact
from eml.parser import ParsedEmail, ReceivedHop

_HEADER_NEWLINE_RE = re.compile(r"[\r\n]+")


def _sanitize_header_value(value: str) -> str:
    """Strip embedded CR/LF so untrusted strings can't smuggle extra headers.

    RFC2047-decoded Subject: text (or WHOIS/RDAP-sourced contact emails) may
    contain a spammer-controlled newline; EmailMessage.__setitem__ raises
    ValueError on that, and worse, unsanitized values are a header-injection
    vector. Replace embedded newlines with a space before they ever reach a
    header — never touch the report body.
    """
    return _HEADER_NEWLINE_RE.sub(" ", value)


CAN_SPAM_NOTICE = (
    "Under the U.S. CAN-SPAM Act (15 U.S.C. § 7701 et seq.), enforced by the "
    "Federal Trade Commission, commercial email sent to U.S. recipients must: "
    "(1) use accurate, non-deceptive header and routing information; "
    "(2) use a subject line that is not deceptive; "
    "(3) be clearly identified as an advertisement; "
    "(4) include the sender's valid physical postal address; "
    "(5) provide a clear and conspicuous opt-out mechanism; and "
    "(6) honor opt-out requests within 10 business days. "
    "The email described below appears to violate one or more of these requirements."
)

LEGAL_WARNING = (
    "If unsolicited email from this sender or network continues, I intend to file "
    "formal complaints with the FTC (reportfraud.ftc.gov) and my email provider, "
    "and to pursue any legal remedies available to me under applicable law."
)


def build_report(
    parsed: ParsedEmail,
    origin_ip: str | None,
    abuse_contact: AbuseContact,
    reporter_email: str,
    reporter_name: str | None,
    original_raw: bytes,
    origin_hop: ReceivedHop | None = None,
) -> EmailMessage:
    from_header = f"{reporter_name} <{reporter_email}>" if reporter_name else reporter_email
    to_header = _sanitize_header_value(abuse_contact.email)

    report = EmailMessage()
    report["From"] = from_header
    report["To"] = to_header
    report["Cc"] = from_header
    report["Date"] = formatdate(localtime=True)
    msgid_domain = reporter_email.split("@", 1)[1] if "@" in reporter_email else None
    report["Message-ID"] = make_msgid(domain=msgid_domain)
    origin_label = origin_ip or "(unknown origin IP)"
    subject_snippet = _sanitize_header_value((parsed.subject or "(no subject)")[:60])
    report["Subject"] = (
        f"Spam Report: Unsolicited Email from {origin_label} — {subject_snippet}"
    )

    body_lines = [
        (
            "I am reporting an unsolicited commercial email (spam) that appears to have "
            "originated from your network or a domain you administer."
        ),
        "",
        "Technical details:",
        f"- Originating IP: {origin_label}",
    ]
    if origin_hop is not None and origin_hop.by_values:
        hop_label = ", ".join(origin_hop.by_values)
        body_lines.append(f"- Received via hop (by): {hop_label}")
    body_lines.extend(
        [
            f"- Abuse contact identified via: {abuse_contact.source.upper()}",
            f"- Original sender address: {parsed.from_address or '(unknown)'}",
            f"- Original subject: {parsed.subject or '(no subject)'}",
            "",
            CAN_SPAM_NOTICE,
            "",
            LEGAL_WARNING,
            "",
            "The original message is attached in full as evidence (message/rfc822).",
        ]
    )
    report.set_content("\n".join(body_lines))

    original_message = message_from_bytes(original_raw, policy=policy.default)
    report.add_attachment(original_message, subtype="rfc822", filename="original_message.eml")

    return report
