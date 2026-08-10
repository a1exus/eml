from __future__ import annotations

import subprocess
from pathlib import Path

SCRIPTS_DIR = Path(__file__).parent / "applescript"


class MailSourceError(Exception):
    """Raised when Mail.app can't be reached or the account/mailbox is invalid."""


def _run_osascript(script_name: str, *args: str) -> str:
    script_path = SCRIPTS_DIR / script_name
    try:
        result = subprocess.run(
            ["osascript", str(script_path), *args],
            capture_output=True,
            encoding="utf-8",
            errors="surrogateescape",
            check=True,
        )
    except subprocess.CalledProcessError as exc:
        raise MailSourceError(exc.stderr.strip() or str(exc)) from exc
    except (UnicodeDecodeError, OSError) as exc:
        raise MailSourceError(f"could not run osascript {script_name}: {exc}") from exc
    return result.stdout.removesuffix("\n")


def list_message_ids(account: str, mbox: str) -> list[str]:
    output = _run_osascript("list_ids.applescript", account, mbox)
    if not output:
        return []
    return output.split(",")


def fetch_message_source(account: str, mbox: str, message_id: str) -> bytes:
    output = _run_osascript("get_source.applescript", account, mbox, message_id)
    # surrogateescape on the way out mirrors the surrogateescape decode in
    # _run_osascript, so arbitrary (non-UTF-8-clean) bytes Mail.app returns
    # round-trip losslessly instead of raising or silently mangling data.
    return output.encode("utf-8", errors="surrogateescape")
