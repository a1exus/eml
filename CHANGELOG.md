# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `eml/__main__.py` so `python -m eml` works directly, not just `python -m eml.cli`.
- README: documented `sendmail -t`/`msmtp -t` usage for all three input modes (single-file/stdin, batch, `--mail`), not just batch.
- `assets/logo.svg`: a "CAN-SPAM" wordmark logo, embedded at the top of the README.
- README: a "Reporting spam properly (FTC guidance)" section — reportfraud.ftc.gov, the FTC's phone hotline, the legacy spam@uce.gov forwarding address, and a link to the FTC's CAN-SPAM Act compliance guide. `eml` drafts the abuse-desk report; filing with the FTC is a separate step this section points you to.
- CLI: warns on stderr whenever a report's reporter address (`From:`/`Cc:`) came from auto-detection rather than `--from-email`/config, naming the address that was used — across single-file, batch, and `--mail` modes.
- README: a "Requirements (macOS)" section (`brew install python@3.13`, `brew install msmtp`) and an expanded "Sending the reports" section covering `~/.msmtprc` setup and a rate-limited (`sleep`-spaced) send loop, so bulk-sending doesn't get your own account flagged as abusive by your provider.
- `--mail`: `--from-date`/`--to-date` (each `YYYY-MM-DD`, via stdlib `date.fromisoformat` — no relative keywords, deliberately, to avoid a dependency like `dateparser` for what stdlib already covers) restrict which messages get considered by "date received", filtered at the AppleScript level (before any source is fetched) — layered on top of, not instead of, the existing id-based delta tracking. Only valid with `--mail`; a `--from-date` after `--to-date`, either flag without `--mail`, or an unparseable date value are all clean usage errors.

### Fixed

- Report `Message-ID` now uses the reporter's own email domain instead of `socket.getfqdn()`, which could resolve to a nonsense reverse-DNS string (e.g. an `.ip6.arpa` address) on machines without a real FQDN configured.
- `make run` now accepts arbitrary CLI flags via `ARGS="..."` (e.g. `make run ARGS="--mail --account BIZ"`) instead of only a single `FILE=` path — `make run --mail ...` never worked, since `make` parses `--mail` as an option to `make` itself, not to the target.

## [0.1.0] - 2026-08-09

### Added

- `eml` CLI: generates (never sends) a CAN-SPAM Act abuse report from a spam `.eml` file.
- Relay-origin detection: walks `Received:` headers, skipping private/reserved IPs, to find the spam's true source instead of trusting the `From:` address.
- Abuse-contact lookup via RDAP (IP), falling back to WHOIS on the sender's domain (`abuse@<domain>` convention if WHOIS has nothing), with a persistent 7-day TTL cache and rate limiting (fixed delay + exponential backoff) to stay within public RDAP/WHOIS limits.
- Report content: static CAN-SPAM Act / FTC-requirements notice, a legal-action warning, and the original spam attached as `message/rfc822` evidence.
- Three input modes: a single file or stdin, a batch directory (`PATH` auto-detected as file vs. directory — one report written next to each input by default, `--output-dir` to override), and `--mail` to pull new messages directly from a macOS Mail.app mailbox via AppleScript, with persistent per-account/mailbox delta tracking so already-reported messages are never reprocessed and failed messages are automatically retried on the next run.
- Reporter address resolution: `--from-email`/`--from-name` flags, then `~/.config/eml/config.toml`, then auto-detected from the spam's own `X-Original-To`/`Delivered-To`/`To` headers.
- Per-message failure isolation across batch and mail modes, so one malformed or problematic message never aborts the rest of a run.
- `AGENTS.md` and this changelog.

[Unreleased]: https://github.com/a1exus/eml/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/a1exus/eml/releases/tag/v0.1.0
