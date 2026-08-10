import io
import sys
from pathlib import Path

import pytest

from eml import cli
from eml.abuse_lookup import AbuseContact
from eml.cache import LookupCache
from eml.config import Config

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def _stub_abuse_lookup(monkeypatch):
    monkeypatch.setattr(
        "eml.pipeline.find_abuse_contact",
        lambda ip, domain, cache: AbuseContact(email="abuse@network.example", source="rdap"),
    )


@pytest.fixture(autouse=True)
def _isolated_config_and_cache(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "load_config", lambda: Config())
    monkeypatch.setattr(cli, "LookupCache", lambda: LookupCache(tmp_path / "lookups.json"))


def test_single_file_mode_prints_report(capsys):
    exit_code = cli.main([str(FIXTURES / "normal.eml")])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "To: abuse@network.example" in captured.out
    assert "Spam Report" in captured.out


def test_stdin_mode_reads_piped_input(monkeypatch, capsys):
    raw = (FIXTURES / "normal.eml").read_bytes()

    class FakeStdin:
        def isatty(self):
            return False

        buffer = io.BytesIO(raw)

    monkeypatch.setattr(sys, "stdin", FakeStdin())
    exit_code = cli.main([])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "Spam Report" in captured.out


def test_no_input_and_tty_stdin_errors(monkeypatch):
    class FakeTty:
        def isatty(self):
            return True

    monkeypatch.setattr(sys, "stdin", FakeTty())
    with pytest.raises(SystemExit) as exc_info:
        cli.main([])
    assert exc_info.value.code == 2


def test_reporter_address_error_exits_nonzero_with_message(capsys):
    exit_code = cli.main([str(FIXTURES / "no_recipient_headers.eml")])
    captured = capsys.readouterr()
    assert exit_code == 1
    assert "error" in captured.err.lower()


def test_batch_mode_writes_reports_next_to_inputs_by_default(tmp_path, capsys):
    input_dir = tmp_path / "spam"
    input_dir.mkdir()
    (input_dir / "spam1.eml").write_bytes((FIXTURES / "normal.eml").read_bytes())
    (input_dir / "spam2.eml").write_bytes((FIXTURES / "no_x_original_to.eml").read_bytes())

    exit_code = cli.main([str(input_dir)])

    assert exit_code == 0
    assert (input_dir / "spam1.report.eml").exists()
    assert (input_dir / "spam2.report.eml").exists()
    captured = capsys.readouterr()
    assert "processed 2/2" in captured.out


def test_batch_mode_output_dir_override(tmp_path, capsys):
    input_dir = tmp_path / "spam"
    input_dir.mkdir()
    (input_dir / "spam1.eml").write_bytes((FIXTURES / "normal.eml").read_bytes())
    output_dir = tmp_path / "out"

    exit_code = cli.main([str(input_dir), "--output-dir", str(output_dir)])

    assert exit_code == 0
    assert (output_dir / "spam1.report.eml").exists()
    assert not (input_dir / "spam1.report.eml").exists()


def test_batch_mode_isolates_per_file_failures(tmp_path, capsys):
    input_dir = tmp_path / "spam"
    input_dir.mkdir()
    (input_dir / "good.eml").write_bytes((FIXTURES / "normal.eml").read_bytes())
    (input_dir / "bad.eml").write_bytes((FIXTURES / "no_recipient_headers.eml").read_bytes())

    exit_code = cli.main([str(input_dir)])

    assert exit_code == 1
    assert (input_dir / "good.report.eml").exists()
    assert not (input_dir / "bad.report.eml").exists()
    captured = capsys.readouterr()
    assert "FAILED bad.eml" in captured.err
    assert "processed 1/2" in captured.out


def test_batch_mode_empty_directory_errors(tmp_path):
    input_dir = tmp_path / "empty"
    input_dir.mkdir()
    exit_code = cli.main([str(input_dir)])
    assert exit_code == 1


from eml.mail_state import MailState


@pytest.fixture(autouse=True)
def _isolated_mail_state(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "MailState", lambda: MailState(tmp_path / "mail_state.json"))


def test_mail_mode_processes_new_messages(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "list_message_ids", lambda account, mbox: ["1", "2"])
    monkeypatch.setattr(
        cli,
        "fetch_message_source",
        lambda account, mbox, message_id: (FIXTURES / "normal.eml").read_bytes(),
    )

    exit_code = cli.main(["--mail", "--account", "BIZ", "--mbox", "Junk"])

    assert exit_code == 0
    assert (tmp_path / "1.report.eml").exists()
    assert (tmp_path / "2.report.eml").exists()
    captured = capsys.readouterr()
    assert "processed 2/2" in captured.out


def test_mail_mode_skips_already_processed_ids(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "MailState", lambda: MailState(tmp_path / "mail_state.json"))
    MailState(tmp_path / "mail_state.json").mark_processed("BIZ", "Junk", "1")
    monkeypatch.setattr(cli, "list_message_ids", lambda account, mbox: ["1", "2"])
    monkeypatch.setattr(
        cli,
        "fetch_message_source",
        lambda account, mbox, message_id: (FIXTURES / "normal.eml").read_bytes(),
    )

    exit_code = cli.main(["--mail", "--account", "BIZ", "--mbox", "Junk"])

    assert exit_code == 0
    assert not (tmp_path / "1.report.eml").exists()
    assert (tmp_path / "2.report.eml").exists()


def test_mail_mode_failed_message_is_not_marked_processed(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "list_message_ids", lambda account, mbox: ["1"])
    monkeypatch.setattr(
        cli,
        "fetch_message_source",
        lambda account, mbox, message_id: (FIXTURES / "no_recipient_headers.eml").read_bytes(),
    )

    exit_code = cli.main(["--mail", "--account", "BIZ", "--mbox", "Junk"])

    assert exit_code == 1
    state = MailState(tmp_path / "mail_state.json")
    assert state.processed_ids("BIZ", "Junk") == set()


def test_mail_mode_requires_account_via_flag_or_env(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "read_env_value", lambda key: None)

    exit_code = cli.main(["--mail"])

    assert exit_code == 1
    captured = capsys.readouterr()
    assert "--account" in captured.err


def test_mail_mode_falls_back_to_env_account(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        cli, "read_env_value", lambda key: "BIZ" if key == "EML_MAIL_ACCOUNT" else None
    )
    monkeypatch.setattr(cli, "list_message_ids", lambda account, mbox: [])

    exit_code = cli.main(["--mail"])

    assert exit_code == 0
    captured = capsys.readouterr()
    assert "no new messages" in captured.out


def test_path_and_mail_together_is_usage_error():
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["--mail", str(FIXTURES / "normal.eml")])
    assert exc_info.value.code == 2
