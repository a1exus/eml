from __future__ import annotations

import subprocess
from datetime import date, datetime, time
from pathlib import Path

SCRIPTS_DIR = Path(__file__).parent / "applescript"

# "From" bound's seconds-ago when --from-date isn't given -- large enough to
# include any real mailbox (100 years), so list_ids.applescript never needs a
# separate "unbounded" code path; it always takes two concrete cutoffs.
UNBOUNDED_SECONDS_AGO = 100 * 365 * 24 * 60 * 60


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


def _seconds_ago(moment: datetime) -> int:
    # AppleScript's date parsing is locale-dependent and fragile, so cutoffs
    # cross the subprocess boundary as a plain "seconds ago" integer instead
    # of a formatted date string -- the script just does (current date) - N.
    # datetime.now() is deliberately naive local time here, matching
    # AppleScript's `current date`, which has no timezone concept at all.
    return int((datetime.now() - moment).total_seconds())  # noqa: DTZ005


def list_message_ids(
    account: str,
    mbox: str,
    *,
    from_date: date | None = None,
    to_date: date | None = None,
) -> list[str]:
    from_seconds_ago = (
        _seconds_ago(datetime.combine(from_date, time.min))
        if from_date is not None
        else UNBOUNDED_SECONDS_AGO
    )
    # A to_date of today (or later) yields a negative "seconds ago", which
    # pushes the AppleScript cutoff into the future -- i.e. no upper-bound
    # trimming in practice, correctly, with no special-casing needed here.
    to_seconds_ago = (
        _seconds_ago(datetime.combine(to_date, time.max)) if to_date is not None else 0
    )
    output = _run_osascript(
        "list_ids.applescript", account, mbox, str(from_seconds_ago), str(to_seconds_ago)
    )
    if not output:
        return []
    return output.split(",")


def fetch_message_source(account: str, mbox: str, message_id: str) -> bytes:
    output = _run_osascript("get_source.applescript", account, mbox, message_id)
    # surrogateescape on the way out mirrors the surrogateescape decode in
    # _run_osascript, so arbitrary (non-UTF-8-clean) bytes Mail.app returns
    # round-trip losslessly instead of raising or silently mangling data.
    return output.encode("utf-8", errors="surrogateescape")
