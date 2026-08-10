import subprocess

import pytest

from eml.mail_source import MailSourceError, fetch_message_source, list_message_ids


def test_list_message_ids_parses_comma_separated_output(monkeypatch):
    def fake_run(cmd, capture_output, text, check):
        assert cmd[0] == "osascript"
        assert cmd[2:] == ["BIZ", "Junk"]
        return subprocess.CompletedProcess(cmd, 0, stdout="683588,683589,683590\n", stderr="")

    monkeypatch.setattr("eml.mail_source.subprocess.run", fake_run)
    assert list_message_ids("BIZ", "Junk") == ["683588", "683589", "683590"]


def test_list_message_ids_empty_mailbox_returns_empty_list(monkeypatch):
    def fake_run(cmd, capture_output, text, check):
        return subprocess.CompletedProcess(cmd, 0, stdout="\n", stderr="")

    monkeypatch.setattr("eml.mail_source.subprocess.run", fake_run)
    assert list_message_ids("BIZ", "Junk") == []


def test_fetch_message_source_strips_exactly_one_trailing_newline(monkeypatch):
    def fake_run(cmd, capture_output, text, check):
        assert cmd[2:] == ["BIZ", "Junk", "683588"]
        return subprocess.CompletedProcess(
            cmd, 0, stdout="Subject: test\n\nBody line\n\n", stderr=""
        )

    monkeypatch.setattr("eml.mail_source.subprocess.run", fake_run)
    result = fetch_message_source("BIZ", "Junk", "683588")
    assert result == b"Subject: test\n\nBody line\n"


def test_fetch_message_source_returns_bytes_for_no_trailing_newline_content(monkeypatch):
    def fake_run(cmd, capture_output, text, check):
        return subprocess.CompletedProcess(cmd, 0, stdout="no-trailing-newline\n", stderr="")

    monkeypatch.setattr("eml.mail_source.subprocess.run", fake_run)
    assert fetch_message_source("BIZ", "Junk", "1") == b"no-trailing-newline"


def test_raises_mail_source_error_on_nonzero_exit(monkeypatch):
    def fake_run(cmd, capture_output, text, check):
        raise subprocess.CalledProcessError(
            1, cmd, output="", stderr="Mail got an error: Can't get account \"NoSuchAccount\"."
        )

    monkeypatch.setattr("eml.mail_source.subprocess.run", fake_run)
    with pytest.raises(MailSourceError, match="NoSuchAccount"):
        list_message_ids("NoSuchAccount", "Junk")
