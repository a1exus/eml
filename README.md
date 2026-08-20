<img src="assets/logo.svg" alt="CAN-SPAM — eml abuse report generator" width="480">

A command-line tool that turns spam into a formal CAN-SPAM Act abuse report — without ever sending mail itself.

Given a `.eml` file (or a directory of them, or spam pulled straight from a macOS Mail.app mailbox), `eml`:

1. Identifies the spam's true relay origin by walking its `Received:` header chain, skipping private/internal IPs — not just trusting the (easily spoofed) `From:` address.
2. Identifies an abuse-report contact for that origin: an RDAP lookup on the IP first, falling back to a WHOIS lookup on the sender's domain.
3. Drafts a report — citing the FTC's CAN-SPAM Act requirements and a legal-action warning, with the original spam attached as evidence — addressed to that abuse contact, with you Cc'd.

`eml` never sends anything. Every report is a complete, standalone RFC822 `.eml` file, meant to be handed to a standard mail-sending tool (`sendmail -t`, `msmtp -t`, ...) once you've reviewed it.

## Requirements (macOS)

```bash
brew install python@3.13   # only if you don't already have Python >=3.11
brew install msmtp         # only if you plan to actually send reports (see below)
```

`--mail` mode needs nothing extra — it drives Mail.app via `osascript`, which ships with macOS. `sendmail` also ships with macOS (Postfix), but is disabled/unconfigured out of the box; `msmtp` is the easier path to something that actually delivers mail.

## Install

```bash
make install
```

This creates a `.venv/` and installs the package editable, along with `pytest`/`ruff` for development. Requires Python ≥3.11.

`eml` is now available as `.venv/bin/eml`, or `eml` directly if you activate the venv (`source .venv/bin/activate`). Without activating, run it as a module instead: `.venv/bin/python -m eml` (or the equivalent `-m eml.cli` — both work).

## Usage

```bash
# A single spam file — report printed to stdout
eml spam.eml

# From a clipboard/pipe (e.g. paste a spam email out of Mail.app first)
pbpaste | eml
# ...or without activating the venv:
pbpaste | .venv/bin/python -m eml

# A whole directory — one <stem>.report.eml written next to each input
eml ./junk-mail/

# ...or into a different directory
eml ./junk-mail/ --output-dir ./reports/

# Straight from a Mail.app mailbox (macOS only) — reports written to the
# current directory, one per new message since the last run
eml --mail --account "Work" --mbox Junk

# ...restricted to a date range (YYYY-MM-DD, or today/yesterday/now)
eml --mail --account "Work" --from-date 2026-08-01 --to-date 2026-08-09
eml --mail --account "Work" --from-date yesterday --to-date today
```

`--from-date`/`--to-date` only apply to `--mail` — they filter which messages Mail.app even returns (by "date received"), on top of the delta tracking below, not instead of it.

Reporter identity (the report's `From:`/`Cc:`) is resolved in this order: `--from-email`/`--from-name` flags, then `~/.config/eml/config.toml`, then auto-detected from the spam's own `X-Original-To`/`Delivered-To`/`To` headers. For the `--mail` workflow, it's worth setting `from_email` in the config file up front rather than relying on auto-detection from spam headers. Whenever auto-detection is what actually resolved it, `eml` prints a `reporter address auto-detected (...)` warning to stderr for that message — trusting a header from the spam itself is a reasonable fallback, but worth knowing about.

```toml
# ~/.config/eml/config.toml
from_name = "Your Name"
from_email = "you@example.com"
```

`--account` can also come from `EML_MAIL_ACCOUNT` in a `.env` file in the current directory, so you don't have to pass it every time. `--mbox` defaults to `"Junk"`.

## Sending the reports

`eml` never sends mail — every report is a complete, standalone RFC822 message with real `To:`/`Cc:`/`From:` headers already set, so any standard MTA-facing tool can send it as-is. `-t` (supported by both `sendmail` and `msmtp`) reads the recipient list straight out of those headers. **Review a report before sending it** — it contains a real legal-action warning.

### One-time setup: msmtp

`brew install msmtp` (see [Requirements](#requirements-macos)), then create `~/.msmtprc` with your real outbound account — a Gmail address with an [app password](https://myaccount.google.com/apppasswords) is the easiest option:

```
# ~/.msmtprc — chmod 600 this file, it holds a credential
defaults
auth           on
tls            on
tls_trust_file /etc/ssl/cert.pem

account        default
host           smtp.gmail.com
port           587
from           you@gmail.com
user           you@gmail.com
password       your-app-password
```

```bash
chmod 600 ~/.msmtprc
echo "Test" | msmtp -t <<< $'To: you@gmail.com\nSubject: msmtp test\n\nIt works.'
```

Send a report for real once this test lands in your inbox — not before.

### Sending, rate-limited

Sending dozens (or hundreds) of reports back-to-back from one account is exactly the pattern that gets *your* account flagged as abusive by your own provider. Space them out:

```bash
# Single file / stdin mode
eml spam.eml > report.eml && less report.eml && msmtp -t < report.eml

# Batch mode (one .report.eml per input, written next to it or into --output-dir)
for f in ./junk-mail/*.report.eml; do msmtp -t < "$f"; sleep 5; done

# --mail mode (reports land in the current directory, named <mail-id>.report.eml)
for f in ./*.report.eml; do msmtp -t < "$f"; sleep 5; done
```

`sendmail -t` is a drop-in replacement for `msmtp -t` above if you've configured Postfix yourself instead.

## Reporting spam properly (FTC guidance)

`eml` drafts a report to the abuse desk closest to the spam's actual source — that's a separate, complementary step from filing with the U.S. government, which `eml` does not do for you:

- **[reportfraud.ftc.gov](https://reportfraud.ftc.gov)** — the FTC's current official complaint portal. Filing here feeds the FTC's law-enforcement database against repeat offenders; you get a report number back.
- **FTC Consumer Response Center: 877-382-4357** — phone alternative if you can't use the web form.
- **`spam@uce.gov`** — a long-standing forwarding address for unsolicited commercial email that's still commonly cited; treat it as a secondary channel and check [ftc.gov](https://www.ftc.gov) for current guidance, since addresses like this can change.
- Your provider's own "Report spam"/"Report phishing" button (Gmail, Outlook, Yahoo, ...) — also worth using; it trains that provider's filters independently of anything above.

Background: the CAN-SPAM Act (15 U.S.C. § 7701 et seq.) is enforced by the FTC and sets requirements for commercial email — accurate header/routing info, a non-deceptive subject, clear ad disclosure, a valid physical postal address, a working opt-out mechanism, and honoring opt-outs within 10 business days. Violations carry real per-email civil penalties, periodically adjusted for inflation — see the FTC's [CAN-SPAM Act compliance guide](https://www.ftc.gov/business-guidance/resources/can-spam-act-compliance-guide-business) for the current figure.

## Development

```bash
make install                       # venv + editable install
make test                          # pytest
make lint                          # ruff
make run ARGS="spam.eml"           # run the CLI through the venv
make run ARGS="--mail --account BIZ --mbox Junk"
make clean                         # remove venv/build artifacts
```

`make run` passes `ARGS` through as-is — flags starting with `-` only work via `ARGS="..."`; `make run --mail` fails because `make` itself parses `--mail` as an option to `make`, not to the target.

See [`eml.md`](eml.md) for the full design spec and [`AGENTS.md`](AGENTS.md) for codebase conventions.

## License

MIT — see [`LICENSE`](LICENSE).
