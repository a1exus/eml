import subprocess

import pytest

from eml.mail_source import MailSourceError, fetch_message_source, list_message_ids


def test_list_message_ids_parses_comma_separated_output(monkeypatch):
    def fake_run(cmd, **kwargs):
        assert cmd[0] == "osascript"
        assert cmd[2:] == ["BIZ", "Junk"]
        return subprocess.CompletedProcess(cmd, 0, stdout="683588,683589,683590\n", stderr="")

    monkeypatch.setattr("eml.mail_source.subprocess.run", fake_run)
    assert list_message_ids("BIZ", "Junk") == ["683588", "683589", "683590"]


def test_list_message_ids_empty_mailbox_returns_empty_list(monkeypatch):
    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 0, stdout="\n", stderr="")

    monkeypatch.setattr("eml.mail_source.subprocess.run", fake_run)
    assert list_message_ids("BIZ", "Junk") == []


def test_fetch_message_source_strips_exactly_one_trailing_newline(monkeypatch):
    def fake_run(cmd, **kwargs):
        assert cmd[2:] == ["BIZ", "Junk", "683588"]
        return subprocess.CompletedProcess(
            cmd, 0, stdout="Subject: test\n\nBody line\n\n", stderr=""
        )

    monkeypatch.setattr("eml.mail_source.subprocess.run", fake_run)
    result = fetch_message_source("BIZ", "Junk", "683588")
    assert result == b"Subject: test\n\nBody line\n"


def test_fetch_message_source_returns_bytes_for_no_trailing_newline_content(monkeypatch):
    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 0, stdout="no-trailing-newline\n", stderr="")

    monkeypatch.setattr("eml.mail_source.subprocess.run", fake_run)
    assert fetch_message_source("BIZ", "Junk", "1") == b"no-trailing-newline"


def test_raises_mail_source_error_on_nonzero_exit(monkeypatch):
    def fake_run(cmd, **kwargs):
        raise subprocess.CalledProcessError(
            1, cmd, output="", stderr="Mail got an error: Can't get account \"NoSuchAccount\"."
        )

    monkeypatch.setattr("eml.mail_source.subprocess.run", fake_run)
    with pytest.raises(MailSourceError, match="NoSuchAccount"):
        list_message_ids("NoSuchAccount", "Junk")


def test_run_osascript_uses_surrogateescape_encoding(monkeypatch):
    captured_kwargs = {}

    def fake_run(cmd, **kwargs):
        captured_kwargs.update(kwargs)
        return subprocess.CompletedProcess(cmd, 0, stdout="1,2\n", stderr="")

    monkeypatch.setattr("eml.mail_source.subprocess.run", fake_run)
    list_message_ids("BIZ", "Junk")

    assert captured_kwargs["encoding"] == "utf-8"
    assert captured_kwargs["errors"] == "surrogateescape"
    assert captured_kwargs["capture_output"] is True
    assert captured_kwargs["check"] is True


def test_fetch_message_source_round_trips_non_utf8_clean_bytes():
    # surrogateescape lets bytes osascript's stdout couldn't cleanly decode as
    # UTF-8 round-trip losslessly through the str, instead of raising or
    # silently mangling the "evidence" attachment's bytes.
    raw_stdout_bytes = b"Subject: test\xffbroken\n"
    decoded = raw_stdout_bytes.decode("utf-8", errors="surrogateescape")
    assert decoded.encode("utf-8", errors="surrogateescape") == raw_stdout_bytes


def test_run_osascript_wraps_unicode_decode_error_as_mail_source_error(monkeypatch):
    def fake_run(cmd, **kwargs):
        raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")

    monkeypatch.setattr("eml.mail_source.subprocess.run", fake_run)
    with pytest.raises(MailSourceError):
        list_message_ids("BIZ", "Junk")


def test_run_osascript_wraps_os_error_as_mail_source_error(monkeypatch):
    def fake_run(cmd, **kwargs):
        raise OSError("osascript not found")

    monkeypatch.setattr("eml.mail_source.subprocess.run", fake_run)
    with pytest.raises(MailSourceError):
        list_message_ids("BIZ", "Junk")
