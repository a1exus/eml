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
