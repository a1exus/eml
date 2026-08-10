from email import message_from_bytes, policy
from pathlib import Path

from eml.abuse_lookup import AbuseContact
from eml.parser import ReceivedHop, parse_eml
from eml.report import build_report

FIXTURES = Path(__file__).parent / "fixtures"


def test_report_headers_and_subject():
    raw = (FIXTURES / "normal.eml").read_bytes()
    parsed = parse_eml(raw)
    contact = AbuseContact(email="abuse@network.example", source="rdap")
    report = build_report(parsed, "8.8.8.8", contact, "alexus@gmail.com", "Alexus", raw)

    assert report["To"] == "abuse@network.example"
    assert report["From"] == "Alexus <alexus@gmail.com>"
    assert report["Cc"] == "Alexus <alexus@gmail.com>"
    assert "8.8.8.8" in report["Subject"]
    assert "You won a prize" in report["Subject"]


def test_report_body_includes_can_spam_and_legal_notice():
    raw = (FIXTURES / "normal.eml").read_bytes()
    parsed = parse_eml(raw)
    contact = AbuseContact(email="abuse@network.example", source="rdap")
    report = build_report(parsed, "8.8.8.8", contact, "alexus@gmail.com", None, raw)

    body = report.get_body(preferencelist=("plain",)).get_content()
    assert "CAN-SPAM" in body
    assert "legal remedies" in body
    assert "RDAP" in body


def test_report_attaches_original_as_rfc822_without_base64_encoding():
    raw = (FIXTURES / "normal.eml").read_bytes()
    parsed = parse_eml(raw)
    contact = AbuseContact(email="abuse@network.example", source="rdap")
    report = build_report(parsed, "8.8.8.8", contact, "alexus@gmail.com", None, raw)

    reparsed = message_from_bytes(report.as_bytes(), policy=policy.default)
    attachments = list(reparsed.iter_attachments())
    assert len(attachments) == 1
    attachment = attachments[0]
    assert attachment.get_content_type() == "message/rfc822"
    assert attachment.get("Content-Transfer-Encoding", "").lower() != "base64"


def test_report_has_date_and_message_id_headers():
    raw = (FIXTURES / "normal.eml").read_bytes()
    parsed = parse_eml(raw)
    contact = AbuseContact(email="abuse@network.example", source="rdap")
    report = build_report(parsed, "8.8.8.8", contact, "alexus@gmail.com", None, raw)

    assert report["Date"]
    assert report["Message-ID"]
    assert report["Message-ID"].startswith("<") and report["Message-ID"].endswith(">")
    assert report["Message-ID"].endswith("@gmail.com>")


def test_report_body_names_the_matching_received_hop():
    raw = (FIXTURES / "normal.eml").read_bytes()
    parsed = parse_eml(raw)
    contact = AbuseContact(email="abuse@network.example", source="rdap")
    hop = ReceivedHop(from_values=["8.8.8.8"], by_values=["mail-relay.trusted-isp.example"])
    report = build_report(parsed, "8.8.8.8", contact, "alexus@gmail.com", None, raw, hop)

    body = report.get_body(preferencelist=("plain",)).get_content()
    assert "mail-relay.trusted-isp.example" in body


def test_crlf_in_decoded_subject_does_not_crash_and_is_sanitized():
    # A spammer's RFC2047-encoded Subject: can decode to a string containing an
    # embedded newline (header-injection/smuggling technique). build_report must
    # not raise, and the resulting Subject: header must be a single line.
    raw = (FIXTURES / "crlf_subject_injection.eml").read_bytes()
    parsed = parse_eml(raw)
    assert "\n" in parsed.subject  # sanity: eml_parser really did decode an embedded newline

    contact = AbuseContact(email="abuse@network.example", source="rdap")
    report = build_report(parsed, "8.8.8.8", contact, "alexus@gmail.com", None, raw)

    subject = report["Subject"]
    assert "\r" not in str(subject)
    assert "\n" not in str(subject)
    assert "Bcc:" in str(subject)  # sanitized in place, not silently dropped

    # The header must actually be retrievable/serializable without raising.
    assert report.as_bytes()


def test_crlf_in_abuse_contact_email_is_sanitized_in_to_header():
    raw = (FIXTURES / "normal.eml").read_bytes()
    parsed = parse_eml(raw)
    contact = AbuseContact(email="abuse@network.example\r\nBcc: victim@example.com", source="rdap")
    report = build_report(parsed, "8.8.8.8", contact, "alexus@gmail.com", None, raw)

    assert "\r" not in str(report["To"])
    assert "\n" not in str(report["To"])
    assert report.as_bytes()
