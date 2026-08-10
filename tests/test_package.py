import subprocess
import sys
from pathlib import Path


def test_import():
    import eml

    assert eml.__version__ == "0.1.0"


def test_module_invocation_reaches_cli_main():
    # Fixture has no X-Original-To/Delivered-To/To and no --from-email is passed, so
    # this fails fast on ReporterAddressError before any network lookup is attempted
    # -- a real subprocess run of `python -m eml`, deterministic and network-free.
    fixture = Path(__file__).parent / "fixtures" / "no_recipient_headers.eml"
    result = subprocess.run(
        [sys.executable, "-m", "eml"],
        input=fixture.read_bytes(),
        capture_output=True,
        check=False,
    )
    assert result.returncode == 1
    assert b"No module named eml.__main__" not in result.stderr
    assert b"eml: error: no reporter email available" in result.stderr
