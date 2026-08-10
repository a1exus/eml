from email import message_from_bytes, policy
from pathlib import Path

from eml.abuse_lookup import AbuseContact
from eml.parser import parse_eml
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
