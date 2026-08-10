# AGENTS.md

Guidance for AI coding agents working in this repository.

## What this is

`eml` is a Python CLI that parses spam `.eml` files, identifies the spam's true origin and an abuse-report contact, and drafts (never sends) a CAN-SPAM Act abuse report. Full design spec: [`eml.md`](eml.md). Original implementation plan (task-by-task, with rationale for non-obvious decisions): `docs/superpowers/plans/2026-08-09-eml-can-spam-report-tool.md`.

**Read `eml.md` before making a design-level change.** It is the source of truth for behavior (input modes, reporter-address precedence, rate limiting, error handling, CAN-SPAM report content). Code should match it; if you find a mismatch, that's a bug in one or the other — figure out which before "fixing" anything.

## Setup and commands

```bash
make install   # creates .venv/, installs eml editable + pytest/ruff
make test       # .venv/bin/python -m pytest
make lint        # .venv/bin/python -m ruff check eml tests
make clean        # removes .venv/, build artifacts
```

Always run `make test` and `make lint` before considering a change done. Both must be clean — this project has a documented history (see git log around the initial implementation) of a lint claim being fabricated in a report instead of actually run; don't repeat that. Paste real command output, don't summarize it as "passed."

## Module map

Each module has one job:

| Module | Responsibility |
|---|---|
| `eml/parser.py` | Wraps the third-party `eml_parser` library → `ParsedEmail`/`ReceivedHop`/`BodyPart`. Raises `ParseError` on malformed input. |
| `eml/relay.py` | Walks `ParsedEmail.received` to find the spam's public origin IP (and which hop matched), skipping private/reserved addresses. |
| `eml/recipient.py` | Auto-detects the reporter's own address from `X-Original-To`/`Delivered-To`/`To`. |
| `eml/config.py` | Loads `~/.config/eml/config.toml` (default reporter name/email). |
| `eml/env.py` | Minimal hand-rolled `.env` reader (no third-party dependency) for `EML_MAIL_ACCOUNT`. |
| `eml/cache.py` | Persistent TTL-cached RDAP/WHOIS lookup results, `~/.cache/eml/lookups.json`. |
| `eml/abuse_lookup.py` | RDAP (`ipwhois`) → WHOIS (`python-whois`) fallback abuse-contact lookup, with the cache above plus fixed-delay/backoff rate limiting. |
| `eml/report.py` | Composes the final report as a stdlib `EmailMessage`, original attached as `message/rfc822` evidence. |
| `eml/pipeline.py` | `process_email()` — the pure function wiring all of the above together. No I/O of its own. |
| `eml/mail_state.py` | Persistent per-account/mailbox record of already-processed Mail.app message ids, `~/.cache/eml/mail_state.json`. |
| `eml/mail_source.py` + `eml/applescript/*.applescript` | Talks to macOS Mail.app via `osascript` to list/fetch messages. |
| `eml/cli.py` | argparse entry point; the only module that touches stdin/stdout/argv and dispatches single-file/stdin/batch/`--mail` modes. |

Dependency direction is strictly downward: `cli.py` → `pipeline.py` → everything else. `pipeline.py` has no I/O of its own so it's testable without touching a filesystem or network. Third-party dependencies are deliberately limited to `eml_parser`, `ipwhois`, `python-whois` — don't add a new one without a good reason (e.g. `.env` reading was hand-rolled specifically to avoid adding `python-dotenv` for one env var).

## Conventions actually used in this codebase

- Dataclasses for plain data (`ParsedEmail`, `ReceivedHop`, `AbuseContact`, `Config`, `CacheEntry`), custom `Exception` subclasses for named failure modes (`ParseError`, `ReporterAddressError`, `AbuseLookupError`, `MailSourceError`, `OriginNotVerifiedError`).
- Per-message failure isolation: `eml/cli.py`'s `_PER_MESSAGE_ERRORS` tuple is the single place all of a message's possible failure types are caught, so one bad message in a batch/mail run never aborts the rest. If you add a new exception type that can be raised while processing a single message, add it there.
- No SMTP client code, anywhere, ever — this is a hard constraint from the spec, not an oversight. Reports are meant to be piped into `sendmail -t`/`msmtp -t` by the user.
- Tests are real wherever practical: fixture `.eml` files in `tests/fixtures/` and real parsing/lookups against them. Mocking is scoped to the actual network/subprocess boundary (`ipwhois.IPWhois`, `whois.whois`, `subprocess.run` for `osascript`) — not the function under test.
- No comments explaining *what* code does; comments exist only for non-obvious *why* (e.g. the `osascript` trailing-newline quirk in `mail_source.py`, or the CR/LF header-injection sanitization in `report.py`).

## Before committing

1. `make test` — must be 100% green.
2. `make lint` — must be clean.
3. If you touched `eml.md`'s described behavior, update `eml.md` to match, or explain in the commit why the spec is now wrong.
4. Update [`CHANGELOG.md`](CHANGELOG.md) under `[Unreleased]` for any user-visible change.
