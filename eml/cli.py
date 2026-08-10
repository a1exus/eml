from __future__ import annotations

import argparse
import sys
from pathlib import Path

from eml.abuse_lookup import AbuseLookupError
from eml.cache import LookupCache
from eml.config import load_config
from eml.parser import ParseError
from eml.pipeline import ReporterAddressError, process_email


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="eml", description="Generate CAN-SPAM abuse reports from .eml files."
    )
    parser.add_argument(
        "path",
        nargs="?",
        metavar="PATH",
        help="A .eml file (single mode) or a directory of .eml files (batch mode). "
        "Omit to read a single message from stdin.",
    )
    parser.add_argument("--from-email", help="Override the reporter From:/Cc: address.")
    parser.add_argument("--from-name", help="Override the reporter display name.")
    return parser


def _read_input(args: argparse.Namespace, parser: argparse.ArgumentParser) -> bytes:
    if args.path:
        return Path(args.path).read_bytes()
    if not sys.stdin.isatty():
        return sys.stdin.buffer.read()
    parser.error("no input: provide a PATH or pipe .eml content via stdin")
    raise AssertionError("unreachable")  # parser.error() always exits


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    config = load_config()
    cache = LookupCache()

    raw = _read_input(args, parser)
    try:
        report = process_email(
            raw,
            cli_from_email=args.from_email,
            cli_from_name=args.from_name,
            config=config,
            cache=cache,
        )
    except (ParseError, ReporterAddressError, AbuseLookupError) as exc:
        print(f"eml: error: {exc}", file=sys.stderr)
        return 1

    print(report.as_string())
    return 0


if __name__ == "__main__":
    sys.exit(main())
