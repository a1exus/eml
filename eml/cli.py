from __future__ import annotations

import argparse
import sys
from pathlib import Path

from eml.abuse_lookup import AbuseLookupError
from eml.cache import LookupCache
from eml.config import Config, load_config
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
    parser.add_argument(
        "--output-dir",
        help="Batch mode output directory (default: next to each input).",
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


def _run_batch(
    input_dir: Path,
    output_dir: Path,
    args: argparse.Namespace,
    config: Config,
    cache: LookupCache,
) -> int:
    eml_files = sorted(input_dir.glob("*.eml"))
    if not eml_files:
        print(f"eml: error: no *.eml files found in {input_dir}", file=sys.stderr)
        return 1

    output_dir.mkdir(parents=True, exist_ok=True)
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
        except (ParseError, ReporterAddressError, AbuseLookupError, OSError) as exc:
            print(f"eml: FAILED {eml_file.name}: {exc}", file=sys.stderr)
            failures += 1
            continue

        out_path = output_dir / f"{eml_file.stem}.report.eml"
        out_path.write_text(report.as_string())
        print(f"eml: OK {eml_file.name} -> {out_path}")

    total = len(eml_files)
    print(f"eml: processed {total - failures}/{total} files ({failures} failed)")
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    config = load_config()
    cache = LookupCache()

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
    except (ParseError, ReporterAddressError, AbuseLookupError) as exc:
        print(f"eml: error: {exc}", file=sys.stderr)
        return 1

    print(report.as_string())
    return 0


if __name__ == "__main__":
    sys.exit(main())
