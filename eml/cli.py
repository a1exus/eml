from __future__ import annotations

import argparse
import sys
from datetime import date, timedelta
from pathlib import Path

from eml.abuse_lookup import AbuseLookupError
from eml.cache import LookupCache
from eml.config import Config, load_config
from eml.env import read_env_value
from eml.mail_source import MailSourceError, fetch_message_source, list_message_ids
from eml.mail_state import MailState
from eml.parser import ParseError
from eml.pipeline import OriginNotVerifiedError, ReporterAddressError, process_email

# Per-message failure isolation: any of these raised while processing one message
# (parsing, header construction, lookup, or a write of that message's report) is
# logged as a single failed message rather than aborting the whole batch/mail run.
# ValueError is a backstop for unexpected header-construction failures (see
# eml/report.py's header sanitization); OSError covers read/write I/O failures.
_PER_MESSAGE_ERRORS = (
    ParseError,
    MailSourceError,
    ReporterAddressError,
    AbuseLookupError,
    OriginNotVerifiedError,
    ValueError,
    OSError,
)


def _parse_date_arg(value: str) -> date:
    # Deliberately the naive local date, not an aware one: this feeds
    # mail_source.list_message_ids' "seconds ago" cutoffs, which must match
    # AppleScript's `current date` -- itself naive local time with no
    # timezone concept at all.
    keyword = value.strip().lower()
    if keyword in ("today", "now"):
        return date.today()  # noqa: DTZ011
    if keyword == "yesterday":
        return date.today() - timedelta(days=1)  # noqa: DTZ011
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"invalid date {value!r}: use YYYY-MM-DD, or 'today'/'yesterday'/'now'"
        ) from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="eml", description="Generate CAN-SPAM abuse reports from .eml files."
    )
    parser.add_argument(
        "path",
        nargs="?",
        metavar="PATH",
        help="A .eml file (single mode) or a directory of .eml files (batch mode). "
        "Omit to read a single message from stdin, or use --mail instead.",
    )
    parser.add_argument(
        "--output-dir",
        help="Batch mode output directory (default: next to each input).",
    )
    parser.add_argument(
        "--mail", action="store_true", help="Pull new messages from a Mail.app mailbox."
    )
    parser.add_argument(
        "--account", help="Mail.app account for --mail (overrides EML_MAIL_ACCOUNT in .env)."
    )
    parser.add_argument("--mbox", default="Junk", help="Mail.app mailbox for --mail (default: Junk).")
    parser.add_argument(
        "--from-date",
        type=_parse_date_arg,
        help="--mail only: only consider messages received on/after this date "
        "(YYYY-MM-DD, or 'today'/'yesterday'/'now'). Default: no lower bound.",
    )
    parser.add_argument(
        "--to-date",
        type=_parse_date_arg,
        help="--mail only: only consider messages received on/before this date "
        "(YYYY-MM-DD, or 'today'/'yesterday'/'now'). Default: no upper bound.",
    )
    parser.add_argument("--from-email", help="Override the reporter From:/Cc: address.")
    parser.add_argument("--from-name", help="Override the reporter display name.")
    return parser


def _warn_if_auto_detected(label: str, args: argparse.Namespace, config: Config, report) -> None:
    # resolve_reporter_email's precedence is CLI flag -> config file -> auto-detected
    # from the message's own headers. If neither of the first two was set, and
    # process_email() still returned successfully, the address it used could only
    # have come from auto-detection -- surfacing that here doesn't require pipeline.py
    # (deliberately I/O-free) to report back which branch it took.
    if args.from_email or config.from_email:
        return
    print(
        f"eml: warning: {label}: reporter address auto-detected ({report['From']}) "
        "-- pass --from-email or set from_email in ~/.config/eml/config.toml to pin it",
        file=sys.stderr,
    )


def _read_input(args: argparse.Namespace, parser: argparse.ArgumentParser) -> bytes:
    if args.path:
        try:
            return Path(args.path).read_bytes()
        except (FileNotFoundError, OSError) as exc:
            parser.error(f"could not read PATH {args.path!r}: {exc}")
            raise AssertionError("unreachable")  # parser.error() always exits
    if not sys.stdin.isatty():
        return sys.stdin.buffer.read()
    parser.error("no input: provide a PATH, use --mail, or pipe .eml content via stdin")
    raise AssertionError("unreachable")  # parser.error() always exits


def _run_batch(
    input_dir: Path,
    output_dir: Path,
    args: argparse.Namespace,
    config: Config,
    cache: LookupCache,
) -> int:
    # Exclude our own prior output: report files are named <stem>.report.eml, which
    # itself matches *.eml, so without this a second run over the same directory
    # (the default output location) would reprocess its own reports as new "spam"
    # forever (spam1.eml -> spam1.report.eml -> spam1.report.report.eml -> ...).
    eml_files = sorted(
        p for p in input_dir.glob("*.eml") if not p.name.endswith(".report.eml")
    )
    if not eml_files:
        print(f"eml: error: no *.eml files found in {input_dir}", file=sys.stderr)
        return 1

    try:
        output_dir.mkdir(parents=True, exist_ok=True)
    except (FileExistsError, NotADirectoryError):
        print(
            f"eml: error: --output-dir '{output_dir}' exists and is not a directory",
            file=sys.stderr,
        )
        return 1

    failures = 0
    for eml_file in eml_files:
        try:
            raw = eml_file.read_bytes()
            report = process_email(
                raw,
                cli_from_email=args.from_email,
                cli_from_name=args.from_name,
                config=config,
                cache=cache,
            )
            out_path = output_dir / f"{eml_file.stem}.report.eml"
            out_path.write_text(report.as_string())
        except _PER_MESSAGE_ERRORS as exc:
            print(f"eml: FAILED {eml_file.name}: {exc}", file=sys.stderr)
            failures += 1
            continue

        _warn_if_auto_detected(eml_file.name, args, config, report)
        print(f"eml: OK {eml_file.name} -> {out_path}")

    total = len(eml_files)
    print(f"eml: processed {total - failures}/{total} files ({failures} failed)")
    return 1 if failures else 0


def _run_mail(
    account: str, mbox: str, args: argparse.Namespace, config: Config, cache: LookupCache
) -> int:
    try:
        all_ids = list_message_ids(
            account, mbox, from_date=args.from_date, to_date=args.to_date
        )
    except MailSourceError as exc:
        print(f"eml: error: could not list messages for {account}/{mbox}: {exc}", file=sys.stderr)
        return 1

    state = MailState()
    processed = state.processed_ids(account, mbox)
    new_ids = [message_id for message_id in all_ids if message_id not in processed]

    if not new_ids:
        print(f"eml: no new messages in {account}/{mbox}")
        return 0

    failures = 0
    for message_id in new_ids:
        try:
            raw = fetch_message_source(account, mbox, message_id)
            report = process_email(
                raw,
                cli_from_email=args.from_email,
                cli_from_name=args.from_name,
                config=config,
                cache=cache,
            )
            out_path = Path.cwd() / f"{message_id}.report.eml"
            out_path.write_text(report.as_string())
            state.mark_processed(account, mbox, message_id)
        except _PER_MESSAGE_ERRORS as exc:
            print(f"eml: FAILED {message_id}: {exc}", file=sys.stderr)
            failures += 1
            continue

        _warn_if_auto_detected(message_id, args, config, report)
        print(f"eml: OK {message_id} -> {out_path}")

    total = len(new_ids)
    print(f"eml: processed {total - failures}/{total} new messages ({failures} failed)")
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.path and args.mail:
        parser.error("PATH and --mail cannot be used together")
    if (args.from_date or args.to_date) and not args.mail:
        parser.error("--from-date/--to-date only apply to --mail")
    if args.from_date and args.to_date and args.from_date > args.to_date:
        parser.error(f"--from-date {args.from_date} is after --to-date {args.to_date}")

    config = load_config()
    cache = LookupCache()

    if args.mail:
        account = args.account or read_env_value("EML_MAIL_ACCOUNT")
        if not account:
            print(
                "eml: error: --mail requires --account or EML_MAIL_ACCOUNT in .env",
                file=sys.stderr,
            )
            return 1
        return _run_mail(account, args.mbox, args, config, cache)

    if args.path and Path(args.path).is_dir():
        input_dir = Path(args.path)
        output_dir = Path(args.output_dir) if args.output_dir else input_dir
        return _run_batch(input_dir, output_dir, args, config, cache)

    raw = _read_input(args, parser)
    try:
        report = process_email(
            raw,
            cli_from_email=args.from_email,
            cli_from_name=args.from_name,
            config=config,
            cache=cache,
        )
    except _PER_MESSAGE_ERRORS as exc:
        print(f"eml: error: {exc}", file=sys.stderr)
        return 1

    _warn_if_auto_detected(args.path or "stdin", args, config, report)
    print(report.as_string())
    return 0


if __name__ == "__main__":
    sys.exit(main())
