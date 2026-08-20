import io
import sys
from datetime import date, timedelta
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


def test_warns_on_stderr_when_reporter_address_auto_detected(capsys):
    exit_code = cli.main([str(FIXTURES / "normal.eml")])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "auto-detected" in captured.err
    assert "alexus+spamtest@gmail.com" in captured.err


def test_no_auto_detect_warning_when_from_email_flag_given(capsys):
    exit_code = cli.main([str(FIXTURES / "normal.eml"), "--from-email", "reporter@example.com"])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "auto-detected" not in captured.err


def test_no_auto_detect_warning_when_config_from_email_set(monkeypatch, capsys):
    monkeypatch.setattr(cli, "load_config", lambda: Config(from_email="reporter@example.com"))
    exit_code = cli.main([str(FIXTURES / "normal.eml")])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "auto-detected" not in captured.err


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
    assert "spam1.eml: reporter address auto-detected" in captured.err
    assert "spam2.eml: reporter address auto-detected" in captured.err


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


def test_batch_mode_does_not_reprocess_its_own_report_output(tmp_path, capsys):
    # spam1.eml -> spam1.report.eml; running batch mode again over the same
    # directory (the default same-dir output location) must not pick up its own
    # .report.eml output as new "spam" (which would cascade into
    # spam1.report.report.eml, etc. forever).
    input_dir = tmp_path / "spam"
    input_dir.mkdir()
    (input_dir / "spam1.eml").write_bytes((FIXTURES / "normal.eml").read_bytes())

    first_exit_code = cli.main([str(input_dir)])
    assert first_exit_code == 0
    capsys.readouterr()

    report_path = input_dir / "spam1.report.eml"
    assert report_path.exists()

    second_exit_code = cli.main([str(input_dir)])
    captured = capsys.readouterr()

    assert second_exit_code == 0
    # Still only 1 *.eml input (spam1.eml) processed, not 2 (spam1.eml +
    # spam1.report.eml treated as new "spam") -- the glob must exclude the
    # first run's own report output.
    assert "processed 1/1" in captured.out
    assert not (input_dir / "spam1.report.report.eml").exists()


def test_single_file_mode_nonexistent_path_is_clean_error(capsys):
    missing = str(FIXTURES / "does-not-exist.eml")
    with pytest.raises(SystemExit) as exc_info:
        cli.main([missing])
    assert exc_info.value.code == 2
    captured = capsys.readouterr()
    assert "error" in captured.err.lower()


def test_batch_mode_output_dir_pointing_at_a_file_is_clean_error(tmp_path, capsys):
    input_dir = tmp_path / "spam"
    input_dir.mkdir()
    (input_dir / "spam1.eml").write_bytes((FIXTURES / "normal.eml").read_bytes())
    output_dir_as_file = tmp_path / "not_a_dir"
    output_dir_as_file.write_text("i am a file, not a directory")

    exit_code = cli.main([str(input_dir), "--output-dir", str(output_dir_as_file)])

    assert exit_code == 1
    captured = capsys.readouterr()
    assert "not a directory" in captured.err.lower()


def test_batch_mode_write_failure_is_isolated_per_file(tmp_path, monkeypatch, capsys):
    input_dir = tmp_path / "spam"
    input_dir.mkdir()
    (input_dir / "good.eml").write_bytes((FIXTURES / "normal.eml").read_bytes())
    (input_dir / "bad.eml").write_bytes((FIXTURES / "no_x_original_to.eml").read_bytes())

    original_write_text = Path.write_text
    call_count = {"n": 0}

    def flaky_write_text(self, *args, **kwargs):
        call_count["n"] += 1
        if self.name == "bad.report.eml":
            raise OSError("disk full")
        return original_write_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", flaky_write_text)

    exit_code = cli.main([str(input_dir)])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert (input_dir / "good.report.eml").exists()
    assert not (input_dir / "bad.report.eml").exists()
    assert "FAILED bad.eml" in captured.err
    assert "processed 1/2" in captured.out


from eml.mail_state import MailState


@pytest.fixture(autouse=True)
def _isolated_mail_state(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "MailState", lambda: MailState(tmp_path / "mail_state.json"))


def test_mail_mode_processes_new_messages(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "list_message_ids", lambda account, mbox, **kwargs: ["1", "2"])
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
    assert "1: reporter address auto-detected" in captured.err
    assert "2: reporter address auto-detected" in captured.err


def test_mail_mode_skips_already_processed_ids(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "MailState", lambda: MailState(tmp_path / "mail_state.json"))
    MailState(tmp_path / "mail_state.json").mark_processed("BIZ", "Junk", "1")
    monkeypatch.setattr(cli, "list_message_ids", lambda account, mbox, **kwargs: ["1", "2"])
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
    monkeypatch.setattr(cli, "list_message_ids", lambda account, mbox, **kwargs: ["1"])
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
    monkeypatch.setattr(cli, "list_message_ids", lambda account, mbox, **kwargs: [])

    exit_code = cli.main(["--mail"])

    assert exit_code == 0
    captured = capsys.readouterr()
    assert "no new messages" in captured.out


def test_path_and_mail_together_is_usage_error():
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["--mail", str(FIXTURES / "normal.eml")])
    assert exc_info.value.code == 2


def test_mail_mode_passes_iso_dates_through_to_list_message_ids(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    captured = {}

    def fake_list_message_ids(account, mbox, **kwargs):
        captured.update(kwargs)
        return []

    monkeypatch.setattr(cli, "list_message_ids", fake_list_message_ids)

    exit_code = cli.main(
        [
            "--mail",
            "--account",
            "BIZ",
            "--from-date",
            "2026-08-01",
            "--to-date",
            "2026-08-09",
        ]
    )

    assert exit_code == 0
    assert captured["from_date"] == date(2026, 8, 1)
    assert captured["to_date"] == date(2026, 8, 9)


def test_mail_mode_accepts_relative_date_keywords(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    captured = {}

    def fake_list_message_ids(account, mbox, **kwargs):
        captured.update(kwargs)
        return []

    monkeypatch.setattr(cli, "list_message_ids", fake_list_message_ids)

    exit_code = cli.main(["--mail", "--account", "BIZ", "--from-date", "yesterday", "--to-date", "now"])

    assert exit_code == 0
    assert captured["from_date"] == date.today() - timedelta(days=1)  # noqa: DTZ011
    assert captured["to_date"] == date.today()  # noqa: DTZ011


def test_invalid_date_format_is_a_usage_error():
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["--mail", "--account", "BIZ", "--from-date", "not-a-date"])
    assert exc_info.value.code == 2


def test_from_date_after_to_date_is_a_usage_error():
    with pytest.raises(SystemExit) as exc_info:
        cli.main(
            ["--mail", "--account", "BIZ", "--from-date", "2026-08-09", "--to-date", "2026-08-01"]
        )
    assert exc_info.value.code == 2


def test_date_flags_without_mail_is_a_usage_error():
    with pytest.raises(SystemExit) as exc_info:
        cli.main([str(FIXTURES / "normal.eml"), "--from-date", "today"])
    assert exc_info.value.code == 2
