# eml — CAN-SPAM Abuse Report Generator

**Status:** Draft design — approved for planning
**Date:** 2026-08-09

## 1. Overview

`eml` is a Python CLI tool. Given spam email — as a `.eml` file, piped raw
bytes, a directory of `.eml` files, or pulled directly from a Mail.app
mailbox — it:

1. Identifies the spam's true relay origin (not just the possibly-spoofed
   `From:` address).
2. Identifies the abuse-report contact for that origin.
3. Generates (does **not** send) a formal spam report — citing FTC CAN-SPAM
   Act requirements and a legal-action warning — addressed to that abuse
   contact, with you Cc'd, and the original email attached as evidence.

The tool never sends mail itself. It prints (or writes) fully composed,
standalone RFC822 MIME messages; you review and send them yourself — batch
and Mail.app mode write real `.eml` files specifically so they can be piped
into any standard Unix mail-sending tool (see §8).

## 2. Goals / Non-goals

**Goals**
- Parse arbitrary `.eml` input (single file, stdin, a batch of files, or a
  Mail.app mailbox) into structured headers/body/relay data using a
  well-known third-party library.
- Reliably find the actual spam-sending IP by walking the `Received:` chain,
  since sender domains in spam are routinely spoofed.
- Look up an abuse contact for that IP (RDAP), falling back to the sender
  domain's WHOIS abuse contact if the IP lookup fails.
- Auto-detect the user's own address from the eml itself, so the tool works
  with zero required flags in the common case.
- Stay within public RDAP/WHOIS rate limits when processing many files.
- Produce a report a human still reviews before sending — this tool drafts,
  it does not act autonomously on your behalf.
- Every generated report is a complete, standalone `.eml` file so it can be
  sent with existing Unix tools (`sendmail -t`, `msmtp -t`, ...) — no SMTP
  code in this tool.
- When pulling from Mail.app, never reprocess a message already successfully
  reported in a previous run.

**Non-goals (out of scope for this design)**
- Sending email (SMTP integration) — deliberately out of scope; see §8 for
  the standard-tools sending pattern this design enables instead.
- Detecting *which specific* CAN-SPAM clauses a given email violates — the
  report cites the requirements generically (see §7).
- ARF (Abuse Reporting Format) structured reports — plain MIME with an
  attached original for now.

## 3. Input modes

| Invocation | Mode |
|---|---|
| `eml file.eml` | Single file — `PATH` is a file |
| `pbpaste \| eml` | Single file from stdin (no `PATH`; stdin is piped/non-tty) |
| `eml folder/` | Batch — `PATH` is a directory; every `*.eml` in it |
| `eml --mail [--account ACCOUNT] [--mbox Junk]` | Pull new messages from a Mail.app mailbox (see §10) |
| `eml` (no `PATH`, no `--mail`, stdin is a tty) | Usage error |

There's a single optional positional `PATH` argument, not a `-d`/`--dir`
flag — `cli.py` checks `Path(PATH).is_dir()` vs `.is_file()` and dispatches
accordingly, so `eml file.eml` and `eml folder/` just work without the
caller having to say which kind of path it is. `PATH` and `--mail` are
mutually exclusive (argparse errors if both are given).

Single-file and stdin modes are equivalent once the raw bytes are in hand —
both feed the same one-message pipeline. Batch and Mail.app mode run that
same pipeline over each message in turn, isolating failures per-message (one
bad message doesn't abort the run).

## 4. Architecture

```
eml/                            (project root)
├── pyproject.toml
├── Makefile
├── eml/                        # package
│   ├── __init__.py
│   ├── cli.py                  # argparse; dispatches single/stdin/batch/mail
│   ├── config.py                # loads ~/.config/eml/config.toml
│   ├── env.py                   # tiny .env reader (EML_MAIL_ACCOUNT)
│   ├── parser.py                # wraps eml_parser -> headers/body/relay chain
│   ├── relay.py                 # walks Received chain -> originating (spam-source) IP
│   ├── abuse_lookup.py          # RDAP (ipwhois) -> abuse contact; WHOIS domain fallback; cache+throttle
│   ├── recipient.py             # auto-detect "your" email: X-Original-To → Delivered-To → To
│   ├── report.py                # composes the MIME report (EmailMessage)
│   ├── mail_source.py           # talks to Mail.app via osascript
│   ├── mail_state.py            # ~/.cache/eml/mail_state.json processed-id tracking
│   └── applescript/
│       ├── list_ids.applescript # -> comma-separated message ids in a mailbox
│       └── get_source.applescript # id -> raw RFC822 source of one message
└── tests/
    ├── fixtures/*.eml
    └── test_*.py
```

**Third-party dependencies:**
- `eml_parser` — parses `.eml` into structured headers/body/relay chain.
  Purpose-built for this: extracts `Received:` hops with IPs already pulled
  out, rather than requiring manual regex over raw header text.
- `ipwhois` — RDAP lookups for IP abuse contacts.
- `python-whois` — domain WHOIS fallback lookups.
- Stdlib `email.message.EmailMessage` — builds the outgoing report so MIME
  structure (including the `message/rfc822` attachment) is correct by
  construction.
- macOS `osascript` (system binary, not a Python dependency) — drives
  Mail.app for the `--mail` input source. No `EML_MAIL_ACCOUNT`/Mail.app
  dependency exists on the file/stdin/batch paths.

## 5. Pipeline (per message)

1. **Read** — raw bytes, regardless of source (file path, stdin, a batch
   directory entry, or Mail.app via `mail_source.py`).
2. **Parse** — structured dict: headers, body, `Received:` chain with hop
   IPs.
3. **Identify relay/origin** (`relay.py`) — walk the `Received:` chain from
   the bottom (origin) up, skip private/internal IPs and known trusted
   relays (e.g. your own provider's infra, which appears as the final
   hops), and return the first public IP as the spam source.
4. **Identify abuse contact** (`abuse_lookup.py`):
   - RDAP lookup on the source IP → `abuse` role email from the network
     object.
   - If empty/unavailable → WHOIS lookup on the sender's domain (from
     `From:`/`Return-Path:`) → abuse contact if present, else
     `abuse@<domain>` by convention.
   - If both fail → this message fails with a specific error naming what
     was tried; in batch/Mail.app mode, processing continues with the rest.
5. **Resolve reporter address** (`recipient.py`) — see §6.
6. **Compose report** (`report.py`) — see §7.
7. **Output** — see §8.

## 6. Reporter address (From:/Cc:) resolution

Precedence, highest wins:

1. `--from-email` / `--from-name` CLI flags.
2. `~/.config/eml/config.toml` (`from_email`, `from_name`).
3. Auto-detected from the parsed eml's headers, in order:
   `X-Original-To` → `Delivered-To` → `To` (first one present). Parsed via
   `email.utils.getaddresses` (not `parseaddr`), taking the first address —
   `parseaddr` returns nothing on a comma-separated multi-address header
   value, which real spam commonly has.

If all three yield nothing, that message fails with a clear error (a report
needs a `From:`/`Cc:` address) — isolated per-message in batch/Mail.app mode.

**Auto-detect warning** — whenever tier 3 is what actually supplied the
address (i.e. neither `--from-email` nor config's `from_email` was set),
`cli.py` prints `eml: warning: <label>: reporter address auto-detected
(<address>) -- pass --from-email or set from_email in
~/.config/eml/config.toml to pin it` to stderr, once per message, across all
three input modes. This exists because auto-detection trusts a header
inside the spam message itself — worth flagging per-message rather than
silently trusting it, especially in batch/Mail.app runs processing many
messages unattended.

## 7. Report content

- **From:** / **Cc:** — resolved reporter address (§6).
- **To:** — discovered abuse contact (§5, step 4).
- **Date:** / **Message-ID:** — real RFC 5322 values (`email.utils.formatdate`/
  `make_msgid`), the latter scoped to the reporter's own email domain rather
  than the local machine's (possibly nonsensical) FQDN.
- **Subject:** `Spam Report: Unsolicited Email from <source-IP/domain> — <original Subject, truncated>`
- Header values interpolated from parsed content (the subject snippet, the
  discovered abuse contact address) are sanitized to strip embedded CR/LF
  before being placed in a header — `eml_parser` can decode an RFC2047
  encoded-word into a string containing a newline, which is a known
  header-injection technique; unsanitized, it would raise deep inside
  `EmailMessage` and abort the run instead of failing that one message.
- **Body** (plain text), in order:
  1. Summary — why this is being reported (unsolicited commercial email).
  2. Technical findings — originating IP, which `Received:` hop it came
     from, and whether the abuse contact came from RDAP or WHOIS fallback.
  3. Static CAN-SPAM Act paragraph, citing the FTC's requirements: accurate
     header/routing information, non-deceptive subject line, clear
     identification as an advertisement, a valid physical postal address,
     a working opt-out mechanism, and honoring opt-outs within 10 business
     days.
  4. Legal-action warning if the spam continues.
- **Attachment** — the original `.eml`, embedded as a `message/rfc822` MIME
  part (the standard convention abuse desks expect as evidence).

The CAN-SPAM paragraph is static boilerplate — the tool does not attempt to
detect which specific clause was violated by a given email (see §2
Non-goals).

## 8. Output

- **Single file / stdin mode** — composed report printed to stdout
  (`msg.as_string()`); redirect with `> report.eml` or pipe into a mail
  client.
- **Batch mode** — one report file per input, written **next to its input**
  in the same directory (default), named `<input-stem>.report.eml`.
  `--output-dir DIR` overrides the destination if you want them elsewhere.
  The `*.eml` glob excludes files already ending `.report.eml`, since that
  suffix itself matches `*.eml` — without this, a second batch run over the
  same directory (the default output location) would reprocess its own
  prior reports as new "spam" forever.
- **Mail.app mode** — one report file per new message, named
  `<mail-id>.report.eml`, written to the current working directory.

**Sending the reports.** Every report is a complete, standalone RFC822
message (valid `From:`/`To:`/`Cc:`/`Subject:` headers, MIME body +
attachment) — deliberately so it can be handed straight to any standard
Unix mail-sending tool instead of this tool needing its own SMTP client:

```bash
# Single-file/stdin mode: pipe or redirect the report directly
eml spam.eml | sendmail -t
eml spam.eml > report.eml && sendmail -t < report.eml

# Batch / Mail.app mode: one report per file in the output location
for f in folder/*.report.eml; do sendmail -t < "$f"; done
# or: msmtp -t < report.eml
```

Review a report before sending it — it contains a real legal-action warning (see §15).

## 9. Rate limiting & caching (RDAP/WHOIS)

Spam campaigns often share infrastructure, so across many messages the same
source IP or domain recurs. Querying public RDAP/WHOIS endpoints too fast
risks our own IP getting rate-limited or blocked.

- **Persistent cache** — `~/.cache/eml/lookups.json`, keyed by IP or domain
  → `{contact, source: "rdap"|"whois", looked_up_at}`. Applies to every
  run (not just batch), so repeated one-off invocations benefit too.
  - **TTL:** 7 days (hardcoded default). Entries older than that are
    treated as a miss and re-queried.
  - A corrupt/unreadable cache file is treated as empty (not fatal) and
    gets rewritten on the next successful lookup.
  - Only a lookup that genuinely completed (RDAP queried and found no
    `abuse` role) is cached as a negative result. A lookup that merely
    failed or exhausted its retries is **not** cached — caching that as a
    negative would otherwise silently redirect a throttled IP's messages to
    the WHOIS convention fallback for a full week, even though a plain
    retry later would have succeeded.
- **Fixed delay** — 1s between distinct outbound RDAP/WHOIS calls. Cache
  hits skip the delay entirely.
- **Backoff on failure** — on a 429/rate-limit/transient error: exponential
  backoff (2s → 4s → 8s), up to 3 retries, with no sleep after the final
  attempt (there's no subsequent attempt left to wait for). If still
  failing: IP lookup exhausted → fall back to domain WHOIS; if domain WHOIS
  also exhausted → that message fails with a clear per-message error (§5
  step 4).
- Delay/retry parameters are hardcoded, not exposed as CLI flags — keeps
  the CLI surface small (§2 Goals).

## 10. Mail.app input source

`eml --mail [--account ACCOUNT] [--mbox Junk] [--from-date DATE] [--to-date DATE]`
pulls new spam directly out of a local Mail.app mailbox — no manual export
step.

**Date-range filter** — `--from-date`/`--to-date` (each `YYYY-MM-DD`,
parsed via stdlib `date.fromisoformat` — no relative keywords, deliberately:
see §15) restrict which messages `list_ids.applescript` even returns,
filtered by "date received"
via an AppleScript `whose` clause — cheaper than fetching every message's
source just to discard most of it. Only valid with `--mail`; giving one
without `--mail`, or a `--from-date` after `--to-date`, is a usage error
(exit 2). This is a filter layered *on top of* delta tracking below, not a
replacement for it — both apply together. Like the trailing-newline fix
above, the cutoffs cross the `osascript` boundary as plain "seconds ago"
integers rather than formatted date strings, for the same locale-parsing
reason; verified live against BIZ/Junk (a 4-day window correctly returned a
subset of the mailbox's total message count).

**How it talks to Mail.app** — two small AppleScript files, driven via
`osascript`, verified against a real account/mailbox during design (macOS
26, Mail 16, account "BIZ", folder "Junk", 570 messages):
- `list_ids.applescript ACCOUNT MBOX FROM_SECONDS_AGO TO_SECONDS_AGO` → the
  comma-separated Mail-internal `id` of every message in that mailbox with
  "date received" between the two cutoffs. This `id` was confirmed
  unique across mailboxes *and* accounts (checked BIZ/Junk vs BIZ/INBOX vs
  iCloud/INBOX — disjoint ranges, consistent with one global auto-increment
  counter for the whole local Mail database) — safe to use as a filename
  with no collision risk. Not documented by Apple, so this holds under
  normal use but not across a full local-database rebuild.
- `get_source.applescript ACCOUNT MBOX ID` → the full raw RFC822 source of
  one message — exactly what `parser.py` expects, with no `.emlx` unwrapping
  needed (this goes through Mail's own scripting interface, not the raw
  on-disk store, which also avoids needing Full Disk Access).
- **Gotcha caught during verification:** `osascript` always appends exactly
  one trailing newline to whatever a script returns on stdout, regardless of
  the content. Naively stripping trailing newlines would corrupt any message
  whose real content already ends in one; the fix is removing exactly one
  trailing `\n` (Python's `str.removesuffix("\n")`), not `.rstrip("\n")`.
- The `subprocess.run` call reading `osascript`'s output decodes with
  `encoding="utf-8", errors="surrogateescape"` rather than plain `text=True`
  (which uses the ambient locale codec and can raise `UnicodeDecodeError`
  uncaught on bytes it can't handle). `surrogateescape` makes the round trip
  back to bytes lossless, so the attached evidence stays byte-faithful to
  what Mail.app actually returned.

**Delta tracking** — `~/.cache/eml/mail_state.json`, keyed by
`"<account>/<mbox>"` → list of message ids already successfully reported.
Each run: list all current ids, diff against the processed set, process only
the new ones. State is written incrementally, after each message succeeds —
so a message that fails is simply never marked processed and is retried
automatically on the next run (no separate export/retry bookkeeping needed).
First run for an account/mailbox has no state yet, so it processes
everything currently there.

**`--account` resolution** — CLI `--account` flag, else `EML_MAIL_ACCOUNT`
read from a project-local `.env` file (a small hand-rolled reader in
`env.py` — not a new dependency, keeping the third-party library list in §4
unchanged). Errors clearly if neither is set. `--mbox` defaults to `"Junk"`.

**Operational expectation** — fetching source for ~570 messages takes
roughly 0.2s each via AppleScript (~2 minutes total); combined with the §9
rate limiting, a full first-run sweep of a backlog that size can take 10+
minutes. Expected, not a bug.

## 11. Config & CLI reference

**Config file** — `~/.config/eml/config.toml` (optional):
```toml
from_name = "Your Name"
from_email = "you@example.com"
```

**`.env`** (optional, git-ignored, read from `.env` in the current working
directory where `eml` is invoked — not a fixed project path):
```
EML_MAIL_ACCOUNT=BIZ
```

**CLI:**
```
eml [PATH]                  A file (single mode) or a directory (batch mode);
                             stdin is used if PATH is omitted and piped
eml --output-dir DIR        Batch mode output location (default: next to each input)
eml --mail                  Pull new messages from a Mail.app mailbox
eml --account ACCOUNT       Mail.app account (overrides EML_MAIL_ACCOUNT in .env)
eml --mbox MBOX             Mail.app mailbox (default: Junk)
eml --from-date DATE        --mail only: only messages received on/after DATE
                             (YYYY-MM-DD)
eml --to-date DATE          --mail only: only messages received on/before DATE
                             (YYYY-MM-DD)
eml --from-email ADDR       Override reporter From:/Cc: address
eml --from-name NAME        Override reporter display name
```

## 12. Error handling

Every failure mode names what was attempted and what's missing:

- Malformed / unparseable `.eml` input.
- No usable `Received:` headers (can't identify relay origin) **and** the
  abuse contact came from the WHOIS `abuse@<domain>` convention fallback
  rather than a real registry-provided contact — i.e. no relay evidence and
  no verified contact, only a fabricated address derived from the easily-
  spoofed `From:` domain. This fully-unverified combination raises a named
  error rather than silently drafting a report anyway; either signal alone
  (no relay IP, or a convention-fallback contact) is not enough to fail on
  its own.
- No abuse contact found (both RDAP and WHOIS fallback exhausted, after
  retries).
- No reporter address available (CLI, config, and auto-detect all empty).
- No `stdin` and no `PATH`/`--mail` argument (usage error, non-zero exit).
- `PATH` given that is neither a file nor a directory (e.g. a broken
  symlink, device file), or that doesn't exist.
- `PATH` and `--mail` given together (usage error, non-zero exit).
- `--mail` used with no `--account` and no `EML_MAIL_ACCOUNT` in `.env`.
- `--mail` given an account or mailbox Mail.app doesn't recognize (the
  underlying `osascript` error is surfaced, wrapped with context).
- `--from-date`/`--to-date` given without `--mail` (usage error, non-zero
  exit).
- `--from-date` given a value after `--to-date`'s value (usage error,
  non-zero exit).
- `--from-date`/`--to-date` given a value that isn't `YYYY-MM-DD` (usage
  error, non-zero exit).

In batch/Mail.app mode, per-message failures are logged and do not abort the
run; the tool exits non-zero overall if any message failed, and prints a
summary (processed / failed counts) at the end.

## 13. Testing

`pytest`, table-driven (`@pytest.mark.parametrize`), fixture `.eml` files
covering:
- Normal relay chain → successful RDAP lookup.
- Spoofed-domain spam → RDAP fails, WHOIS domain fallback succeeds.
- Missing `Received:` headers.
- RDAP/WHOIS lookup total failure (both exhausted).
- Reporter-address resolution at each precedence level (flag / config /
  each auto-detect header in order / total failure).
- Batch mode: mixed success/failure across multiple files, reports land next
  to inputs (and via `--output-dir` override), exit code.
- Cache: hit avoids network call; expired (>7d) entry is treated as a miss;
  corrupt cache file doesn't crash the run.
- Mail.app mode (`subprocess.run` to `osascript` mocked, no real Mail.app
  needed in tests): new-id diffing against stored state, incremental state
  writes, a failed message staying eligible for retry on the next run, the
  single-trailing-newline stripping behavior, and `.env`/`--account`
  precedence.

## 14. Makefile targets

- `make install` — venv + editable install.
- `make test` — pytest.
- `make lint` — ruff.
- `make run ARGS="..."` — run the CLI through the venv, e.g.
  `make run ARGS="spam.eml"` or `make run ARGS="--mail --account BIZ"`.
  Flags must go through `ARGS="..."` — `make run --mail` fails, since `make`
  itself parses a leading `-` as an option to `make`, never reaching the
  target.
- `make clean` — remove venv/build artifacts.

Without `make`, the tool runs directly as `.venv/bin/eml`, or as a module
via `.venv/bin/python -m eml` (an `eml/__main__.py` delegates to
`eml.cli.main()`, so both `-m eml` and `-m eml.cli` work identically).

## 15. Open considerations for a future iteration

Not required for the initial version, flagged here so they're not lost:

- **SMTP sending** (§2 Non-goals) — deliberately not planned; §8's
  standard-tool pattern (`sendmail -t` / `msmtp -t`) is the intended
  long-term answer, not a stopgap.
- **Legal wording review** — the "legal action" warning paragraph is
  boilerplate; since it makes a real threat, it's worth a one-time careful
  read (not necessarily a lawyer) before the first report actually goes
  out, rather than treating it as fire-and-forget.
- **CAN-SPAM applies by recipient, not by sender location** — the Act
  covers commercial email sent to U.S. recipients regardless of where the
  spam actually originated (offshore relays are common). The report
  wording should not imply U.S. jurisdiction depends on the sender's
  location.
- **HTML-only bodies** — some spam has no plain-text part at all;
  `eml_parser`'s body extraction should be checked against an HTML-only
  fixture so the report's "technical findings" section doesn't end up
  empty.
- **IDN / punycode domains** — sender domains using internationalized
  characters (`xn--...`) should resolve sensibly in the WHOIS fallback
  path rather than erroring.
- **Reserved/bogon IPs as the "origin"** — if every hop in the `Received:`
  chain is private/reserved (possible with malformed or locally-generated
  test emails), `relay.py` has no public IP to return; this should be a
  named error, not a silent wrong answer.
- **Mail.app database rebuild** — the message-id uniqueness §10 relies on
  is empirically verified, not Apple-documented; a full local Mail database
  rebuild is the one scenario that could violate it.
- **`--from-date`/`--to-date` relative keywords** — an earlier iteration
  accepted `today`/`yesterday`/`now` alongside `YYYY-MM-DD`. Deliberately
  removed: a real natural-language date parser (`dateparser`) would pull in
  a dependency tree just for three keywords, which is the same tradeoff
  already decided against for `.env` reading (§4/§11) — stdlib
  `date.fromisoformat` alone covers it. Revisit only if a real need for more
  than plain ISO dates shows up.
