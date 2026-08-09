# eml — CAN-SPAM Abuse Report Generator Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the `eml` Python CLI that parses `.eml` files, identifies the spam's true relay origin and abuse contact, and prints/writes (never sends) a CAN-SPAM abuse report.

**Architecture:** A small package of single-responsibility modules (`parser` → `relay`/`recipient` → `abuse_lookup` → `report`) wired together by a pure `pipeline.process_email()` function, which `cli.py` calls for single-file, stdin, and batch-directory invocations. Every module that touches the outside world (RDAP/WHOIS, filesystem cache) is isolated so the rest can be tested without network access.

**Tech Stack:** Python ≥3.11, `eml_parser` (parsing), `ipwhois` (RDAP), `python-whois` (WHOIS fallback), stdlib `email.message.EmailMessage` (report MIME composition), `tomllib` (stdlib, config), pytest, ruff.

## Global Constraints

- Spec: `/Users/alexus/opt/eml/eml.md`. Every value below is copied verbatim from it.
- Tool/package name is `eml` (not `eml_parser`, not `eml_report`).
- Dry-run only — the tool never sends mail via SMTP.
- Third-party parse/lookup libraries: `eml_parser`, `ipwhois`, `python-whois` — no others.
- Reporter address precedence: `--from-email`/`--from-name` CLI flags → `~/.config/eml/config.toml` → auto-detected from parsed eml headers in order `X-Original-To` → `Delivered-To` → `To`.
- Abuse contact lookup: RDAP (IP) first, WHOIS domain fallback (`abuse@<domain>` convention if WHOIS has nothing) second.
- Lookup cache: `~/.cache/eml/lookups.json`, TTL 7 days (hardcoded), keyed by IP/domain.
- Rate limiting: 1s fixed delay between distinct outbound RDAP/WHOIS calls (cache hits skip it); exponential backoff (2s → 4s → 8s) up to 3 retries on failure. Hardcoded, no CLI flags.
- Batch mode output: one file per input in `--output-dir` (default `./reports/`), named `<input-stem>.report.eml`. Per-file failures are isolated (batch continues; tool exits non-zero if any file failed).
- Single-file/stdin mode: report printed to stdout via `EmailMessage.as_string()`.
- Original `.eml` is attached to the report as a `message/rfc822` MIME part (must use a parsed `Message` object, not raw bytes — see Task 8 note).
- CAN-SPAM paragraph and legal-warning paragraph are static boilerplate (see Task 8 for exact text) — no per-email violation detection.

---

## File Structure

```
eml/                        (project root — already exists, contains eml.md + .claude/)
├── pyproject.toml
├── Makefile
├── .gitignore
├── eml/
│   ├── __init__.py
│   ├── parser.py           # wraps eml_parser -> ParsedEmail/ReceivedHop/BodyPart
│   ├── relay.py             # ParsedEmail.received -> originating public IP
│   ├── recipient.py         # ParsedEmail -> auto-detected reporter address
│   ├── config.py            # ~/.config/eml/config.toml -> Config
│   ├── cache.py              # ~/.cache/eml/lookups.json persistent TTL cache
│   ├── abuse_lookup.py       # RDAP + WHOIS + cache + throttle/backoff -> AbuseContact
│   ├── report.py             # ParsedEmail + AbuseContact -> EmailMessage
│   ├── pipeline.py           # process_email(): wires everything together
│   └── cli.py                # argparse; single/stdin/batch dispatch
└── tests/
    ├── fixtures/*.eml
    ├── test_parser.py
    ├── test_relay.py
    ├── test_recipient.py
    ├── test_config.py
    ├── test_cache.py
    ├── test_abuse_lookup.py
    ├── test_report.py
    ├── test_pipeline.py
    └── test_cli.py
```

`pipeline.py` is not named in the spec's file list but is a pure-function split out of `cli.py` for testability — it has the same single responsibility the spec assigns to `cli.py`'s "dispatch" logic, just without any I/O, so tests can call it directly instead of going through argparse/stdin/subprocess.

---

## Task 1: Project scaffolding

**Files:**
- Create: `pyproject.toml`
- Create: `Makefile`
- Create: `.gitignore`
- Create: `eml/__init__.py`
- Test: `tests/test_package.py`

**Interfaces:**
- Produces: installable package `eml`, console script `eml` → `eml.cli:main` (implemented in Task 10).

- [ ] **Step 1: Create `pyproject.toml`**

```toml
[project]
name = "eml"
version = "0.1.0"
description = "Generate CAN-SPAM abuse reports from .eml files"
requires-python = ">=3.11"
dependencies = [
    "eml_parser",
    "ipwhois",
    "python-whois",
]

[project.optional-dependencies]
dev = ["pytest", "ruff"]

[project.scripts]
eml = "eml.cli:main"

[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"

[tool.setuptools.packages.find]
include = ["eml*"]

[tool.pytest.ini_options]
testpaths = ["tests"]

[tool.ruff]
line-length = 100
```

- [ ] **Step 2: Create `Makefile`**

```makefile
.PHONY: install test lint run clean

VENV := .venv
PYTHON := $(VENV)/bin/python
PIP := $(VENV)/bin/pip

install:
	python3 -m venv $(VENV)
	$(PIP) install -e ".[dev]"

test:
	$(PYTHON) -m pytest

lint:
	$(PYTHON) -m ruff check eml tests

run:
	$(PYTHON) -m eml.cli $(FILE)

clean:
	rm -rf $(VENV) .pytest_cache reports
	find . -name '__pycache__' -type d -exec rm -rf {} +
```

- [ ] **Step 3: Create `.gitignore`**

```
.venv/
__pycache__/
*.pyc
.pytest_cache/
reports/
*.egg-info/
```

- [ ] **Step 4: Create `eml/__init__.py`**

```python
__version__ = "0.1.0"
```

- [ ] **Step 5: Write the smoke test**

```python
def test_import():
    import eml

    assert eml.__version__ == "0.1.0"
```

- [ ] **Step 6: Install and run**

Run: `make install && make test`
Expected: venv created, package installed editable, 1 test passes.

- [ ] **Step 7: Commit**

```bash
git add pyproject.toml Makefile .gitignore eml/__init__.py tests/test_package.py
git commit -m "Scaffold eml Python package"
```

---

## Task 2: Email parsing (`parser.py`)

**Files:**
- Create: `eml/parser.py`
- Create: `tests/fixtures/normal.eml`
- Create: `tests/fixtures/no_received.eml`
- Create: `tests/fixtures/html_only.eml`
- Test: `tests/test_parser.py`

**Interfaces:**
- Produces:
  - `ReceivedHop(from_values: list[str], by_values: list[str])`
  - `BodyPart(content_type: str, content: str)`
  - `ParsedEmail(subject: str | None, from_address: str | None, received: list[ReceivedHop], body_parts: list[BodyPart], raw_headers: dict[str, list[str]], raw: bytes)`
  - `parse_eml(raw: bytes) -> ParsedEmail`

- [ ] **Step 1: Create fixture `tests/fixtures/normal.eml`**

This is the primary fixture reused by every later task. `8.8.8.8` (Google's public DNS — a stable, well-known IP, never actually queried since all network calls are mocked in tests) is deliberately used as the origin IP: Python's `ipaddress.is_private` classifies the RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) as private, so those ranges can't stand in for a "public" IP in tests.

```
Delivered-To: alexus@gmail.com
Received: by 2002:a05:6402:1a8b:0:0:0:0 with SMTP id ba11csp1234567edb;
        Mon, 9 Aug 2026 08:00:00 -0700 (PDT)
Return-Path: <spammer@shady-domain.example>
Received: from mail-relay.trusted-isp.example (mail-relay.trusted-isp.example. [198.51.100.10])
        by mx.google.com with ESMTPS id abc123
        for <alexus@gmail.com>
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Mon, 09 Aug 2026 08:00:00 -0700 (PDT)
Received: from spam-source.example (spam-source.example. [8.8.8.8])
        by mail-relay.trusted-isp.example with SMTP id def456
        for <alexus@gmail.com>;
        Mon, 09 Aug 2026 07:59:50 -0700 (PDT)
X-Original-To: alexus+spamtest@gmail.com
From: "Totally Legit Deals" <spammer@shady-domain.example>
To: alexus@gmail.com
Subject: You won a prize!!! Click now
Date: Mon, 09 Aug 2026 07:59:00 -0700
Message-ID: <abc123@shady-domain.example>
Content-Type: text/plain; charset="utf-8"

Congratulations! You have been selected. Click here to claim your prize.
```

- [ ] **Step 2: Create fixture `tests/fixtures/no_received.eml`**

```
From: "Totally Legit Deals" <spammer@shady-domain.example>
To: alexus@gmail.com
Subject: You won a prize!!! Click now
Date: Mon, 09 Aug 2026 07:59:00 -0700
Message-ID: <abc123@shady-domain.example>
Content-Type: text/plain; charset="utf-8"

Congratulations! You have been selected. Click here to claim your prize.
```

- [ ] **Step 3: Create fixture `tests/fixtures/html_only.eml`**

```
Delivered-To: alexus@gmail.com
Received: from spam-source.example (spam-source.example. [8.8.8.8])
        by mail-relay.trusted-isp.example with SMTP id def456
        for <alexus@gmail.com>;
        Mon, 09 Aug 2026 07:59:50 -0700 (PDT)
From: "Totally Legit Deals" <spammer@shady-domain.example>
To: alexus@gmail.com
Subject: You won a prize!!! Click now
Date: Mon, 09 Aug 2026 07:59:00 -0700
Message-ID: <htmlonly@shady-domain.example>
Content-Type: text/html; charset="utf-8"

<html><body><p>Congratulations! Click <a href="http://shady-domain.example/claim">here</a>.</p></body></html>
```

- [ ] **Step 4: Write the failing tests**

```python
from pathlib import Path

from eml.parser import parse_eml

FIXTURES = Path(__file__).parent / "fixtures"


def test_parses_headers_and_body():
    raw = (FIXTURES / "normal.eml").read_bytes()
    parsed = parse_eml(raw)
    assert parsed.subject == "You won a prize!!! Click now"
    assert parsed.from_address == "spammer@shady-domain.example"
    assert parsed.raw == raw
    assert len(parsed.body_parts) == 1
    assert parsed.body_parts[0].content_type == "text/plain"
    assert "Congratulations" in parsed.body_parts[0].content


def test_extracts_received_chain_with_ips():
    parsed = parse_eml((FIXTURES / "normal.eml").read_bytes())
    assert len(parsed.received) == 3
    assert "8.8.8.8" in parsed.received[-1].from_values


def test_handles_missing_received_headers():
    parsed = parse_eml((FIXTURES / "no_received.eml").read_bytes())
    assert parsed.received == []


def test_handles_html_only_body():
    parsed = parse_eml((FIXTURES / "html_only.eml").read_bytes())
    assert parsed.body_parts[0].content_type == "text/html"
    assert "<html>" in parsed.body_parts[0].content


def test_exposes_raw_headers_for_recipient_detection():
    parsed = parse_eml((FIXTURES / "normal.eml").read_bytes())
    assert parsed.raw_headers["x-original-to"] == ["alexus+spamtest@gmail.com"]
```

- [ ] **Step 5: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest tests/test_parser.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'eml.parser'`

- [ ] **Step 6: Implement `eml/parser.py`**

```python
from __future__ import annotations

from dataclasses import dataclass

import eml_parser


@dataclass
class ReceivedHop:
    from_values: list[str]
    by_values: list[str]


@dataclass
class BodyPart:
    content_type: str
    content: str


@dataclass
class ParsedEmail:
    subject: str | None
    from_address: str | None
    received: list[ReceivedHop]
    body_parts: list[BodyPart]
    raw_headers: dict[str, list[str]]
    raw: bytes


def parse_eml(raw: bytes) -> ParsedEmail:
    parser = eml_parser.EmlParser(include_raw_body=True)
    parsed = parser.decode_email_bytes(raw)
    header = parsed["header"]

    received = [
        ReceivedHop(from_values=hop.get("from", []), by_values=hop.get("by", []))
        for hop in header.get("received", [])
    ]
    body_parts = [
        BodyPart(content_type=part.get("content_type", ""), content=part.get("content", ""))
        for part in parsed.get("body", [])
    ]

    return ParsedEmail(
        subject=header.get("subject"),
        from_address=header.get("from"),
        received=received,
        body_parts=body_parts,
        raw_headers=header.get("header", {}),
        raw=raw,
    )
```

- [ ] **Step 7: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest tests/test_parser.py -v`
Expected: PASS (5 tests)

- [ ] **Step 8: Commit**

```bash
git add eml/parser.py tests/fixtures/normal.eml tests/fixtures/no_received.eml tests/fixtures/html_only.eml tests/test_parser.py
git commit -m "Add eml parsing wrapper around eml_parser"
```

---

## Task 3: Relay origin detection (`relay.py`)

**Files:**
- Create: `eml/relay.py`
- Create: `tests/fixtures/private_first_hop.eml`
- Create: `tests/fixtures/all_private_relay.eml`
- Test: `tests/test_relay.py`

**Interfaces:**
- Consumes: `ReceivedHop` from `eml/parser.py` (Task 2)
- Produces: `find_origin_ip(received: list[ReceivedHop]) -> str | None`

- [ ] **Step 1: Create fixture `tests/fixtures/private_first_hop.eml`**

The hop closest to the spam's origin (last `Received:` in the file) has a private IP; the next hop out has a public one. `find_origin_ip` must skip the private hop and keep going.

```
Delivered-To: alexus@gmail.com
Received: from mx.google.com (mx.google.com. [8.8.4.4])
        by mx-relay.google.com with ESMTPS id xyz789
        for <alexus@gmail.com>;
        Mon, 09 Aug 2026 08:00:05 -0700 (PDT)
Received: from internal-nat-gateway.spammer-net.example (internal-nat-gateway.spammer-net.example. [10.0.0.99])
        by mx.google.com with SMTP id def456
        for <alexus@gmail.com>;
        Mon, 09 Aug 2026 07:59:50 -0700 (PDT)
X-Original-To: alexus@gmail.com
From: "Cheap Meds Now" <spammer2@another-shady-domain.example>
To: alexus@gmail.com
Subject: Buy now save big
Date: Mon, 09 Aug 2026 07:59:00 -0700
Message-ID: <def456@another-shady-domain.example>
Content-Type: text/plain; charset="utf-8"

Buy now and save!
```

- [ ] **Step 2: Create fixture `tests/fixtures/all_private_relay.eml`**

```
Delivered-To: alexus@gmail.com
Received: from internal-relay-2.example (internal-relay-2.example. [172.16.0.5])
        by internal-relay-3.example with SMTP id aaa111
        for <alexus@gmail.com>;
        Mon, 09 Aug 2026 08:00:05 -0700 (PDT)
Received: from internal-relay-1.example (internal-relay-1.example. [192.168.1.50])
        by internal-relay-2.example with SMTP id bbb222
        for <alexus@gmail.com>;
        Mon, 09 Aug 2026 07:59:50 -0700 (PDT)
From: "Test Sender" <spammer3@shady-domain.example>
To: alexus@gmail.com
Subject: Testing all-private relay chain
Date: Mon, 09 Aug 2026 07:59:00 -0700
Message-ID: <ghi789@shady-domain.example>
Content-Type: text/plain; charset="utf-8"

Body text.
```

- [ ] **Step 3: Write the failing tests**

```python
from pathlib import Path

from eml.parser import parse_eml
from eml.relay import find_origin_ip

FIXTURES = Path(__file__).parent / "fixtures"


def test_finds_public_ip_at_origin_hop():
    parsed = parse_eml((FIXTURES / "normal.eml").read_bytes())
    assert find_origin_ip(parsed.received) == "8.8.8.8"


def test_skips_private_ip_and_finds_next_public_hop():
    parsed = parse_eml((FIXTURES / "private_first_hop.eml").read_bytes())
    assert find_origin_ip(parsed.received) == "8.8.4.4"


def test_returns_none_when_all_hops_private():
    parsed = parse_eml((FIXTURES / "all_private_relay.eml").read_bytes())
    assert find_origin_ip(parsed.received) is None


def test_returns_none_with_no_received_headers():
    parsed = parse_eml((FIXTURES / "no_received.eml").read_bytes())
    assert find_origin_ip(parsed.received) is None
```

- [ ] **Step 4: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest tests/test_relay.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'eml.relay'`

- [ ] **Step 5: Implement `eml/relay.py`**

```python
from __future__ import annotations

import ipaddress

from eml.parser import ReceivedHop


def find_origin_ip(received: list[ReceivedHop]) -> str | None:
    for hop in reversed(received):
        for candidate in hop.from_values:
            try:
                address = ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if not address.is_private:
                return str(address)
    return None
```

- [ ] **Step 6: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest tests/test_relay.py -v`
Expected: PASS (4 tests)

- [ ] **Step 7: Commit**

```bash
git add eml/relay.py tests/fixtures/private_first_hop.eml tests/fixtures/all_private_relay.eml tests/test_relay.py
git commit -m "Add relay chain walk to find spam origin IP"
```

---

## Task 4: Reporter address auto-detection (`recipient.py`)

**Files:**
- Create: `eml/recipient.py`
- Create: `tests/fixtures/no_x_original_to.eml`
- Create: `tests/fixtures/to_only.eml`
- Create: `tests/fixtures/no_recipient_headers.eml`
- Test: `tests/test_recipient.py`

**Interfaces:**
- Consumes: `ParsedEmail.raw_headers` from `eml/parser.py` (Task 2)
- Produces: `resolve_auto_recipient(parsed: ParsedEmail) -> str | None`

- [ ] **Step 1: Create fixture `tests/fixtures/no_x_original_to.eml`**

```
Delivered-To: alexus@gmail.com
Received: from spam-source.example (spam-source.example. [8.8.8.8])
        by mail-relay.trusted-isp.example with SMTP id def456
        for <alexus@gmail.com>;
        Mon, 09 Aug 2026 07:59:50 -0700 (PDT)
From: "Totally Legit Deals" <spammer@shady-domain.example>
To: alexus@gmail.com
Subject: Test recipient fallback
Date: Mon, 09 Aug 2026 07:59:00 -0700
Message-ID: <fallback1@shady-domain.example>
Content-Type: text/plain; charset="utf-8"

Body text.
```

- [ ] **Step 2: Create fixture `tests/fixtures/to_only.eml`**

```
To: alexus@gmail.com
From: "Totally Legit Deals" <spammer@shady-domain.example>
Subject: To header only
Date: Mon, 09 Aug 2026 07:59:00 -0700
Message-ID: <toonly@shady-domain.example>
Content-Type: text/plain; charset="utf-8"

Body text.
```

- [ ] **Step 3: Create fixture `tests/fixtures/no_recipient_headers.eml`**

```
From: "Totally Legit Deals" <spammer@shady-domain.example>
Subject: No recipient headers here
Date: Mon, 09 Aug 2026 07:59:00 -0700
Message-ID: <norecip@shady-domain.example>
Content-Type: text/plain; charset="utf-8"

Body text.
```

- [ ] **Step 4: Write the failing tests**

```python
from pathlib import Path

from eml.parser import parse_eml
from eml.recipient import resolve_auto_recipient

FIXTURES = Path(__file__).parent / "fixtures"


def test_prefers_x_original_to():
    parsed = parse_eml((FIXTURES / "normal.eml").read_bytes())
    assert resolve_auto_recipient(parsed) == "alexus+spamtest@gmail.com"


def test_falls_back_to_delivered_to():
    parsed = parse_eml((FIXTURES / "no_x_original_to.eml").read_bytes())
    assert resolve_auto_recipient(parsed) == "alexus@gmail.com"


def test_falls_back_to_to_header():
    parsed = parse_eml((FIXTURES / "to_only.eml").read_bytes())
    assert resolve_auto_recipient(parsed) == "alexus@gmail.com"


def test_returns_none_without_any_recipient_header():
    parsed = parse_eml((FIXTURES / "no_recipient_headers.eml").read_bytes())
    assert resolve_auto_recipient(parsed) is None
```

- [ ] **Step 5: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest tests/test_recipient.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'eml.recipient'`

- [ ] **Step 6: Implement `eml/recipient.py`**

```python
from __future__ import annotations

from email.utils import parseaddr

from eml.parser import ParsedEmail

_HEADER_PRIORITY = ("x-original-to", "delivered-to", "to")


def resolve_auto_recipient(parsed: ParsedEmail) -> str | None:
    for header_name in _HEADER_PRIORITY:
        for value in parsed.raw_headers.get(header_name) or []:
            address = parseaddr(value)[1]
            if address:
                return address
    return None
```

- [ ] **Step 7: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest tests/test_recipient.py -v`
Expected: PASS (4 tests)

- [ ] **Step 8: Commit**

```bash
git add eml/recipient.py tests/fixtures/no_x_original_to.eml tests/fixtures/to_only.eml tests/fixtures/no_recipient_headers.eml tests/test_recipient.py
git commit -m "Add auto-detection of reporter address from eml headers"
```

---

## Task 5: Config loading (`config.py`)

**Files:**
- Create: `eml/config.py`
- Test: `tests/test_config.py`

**Interfaces:**
- Produces:
  - `Config(from_name: str | None = None, from_email: str | None = None)` (dataclass)
  - `DEFAULT_CONFIG_PATH: Path`
  - `load_config(path: Path = DEFAULT_CONFIG_PATH) -> Config`

- [ ] **Step 1: Write the failing tests**

```python
from eml.config import Config, load_config


def test_load_config_reads_values(tmp_path):
    config_path = tmp_path / "config.toml"
    config_path.write_text('from_name = "Alexus"\nfrom_email = "alexus@gmail.com"\n')
    config = load_config(config_path)
    assert config == Config(from_name="Alexus", from_email="alexus@gmail.com")


def test_load_config_missing_file_returns_defaults(tmp_path):
    config = load_config(tmp_path / "does-not-exist.toml")
    assert config == Config(from_name=None, from_email=None)


def test_load_config_partial_file(tmp_path):
    config_path = tmp_path / "config.toml"
    config_path.write_text('from_email = "alexus@gmail.com"\n')
    config = load_config(config_path)
    assert config == Config(from_name=None, from_email="alexus@gmail.com")
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest tests/test_config.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'eml.config'`

- [ ] **Step 3: Implement `eml/config.py`**

```python
from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "eml" / "config.toml"


@dataclass
class Config:
    from_name: str | None = None
    from_email: str | None = None


def load_config(path: Path = DEFAULT_CONFIG_PATH) -> Config:
    try:
        data = tomllib.loads(path.read_text())
    except (FileNotFoundError, OSError):
        return Config()
    return Config(from_name=data.get("from_name"), from_email=data.get("from_email"))
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest tests/test_config.py -v`
Expected: PASS (3 tests)

- [ ] **Step 5: Commit**

```bash
git add eml/config.py tests/test_config.py
git commit -m "Add TOML config loading for default reporter address"
```

---

## Task 6: Persistent lookup cache (`cache.py`)

**Files:**
- Create: `eml/cache.py`
- Test: `tests/test_cache.py`

**Interfaces:**
- Produces:
  - `CACHE_TTL_SECONDS: int` (= 7 * 24 * 60 * 60)
  - `DEFAULT_CACHE_PATH: Path`
  - `CacheEntry(contact: str | None, source: str, looked_up_at: float)`
  - `LookupCache(path: Path = DEFAULT_CACHE_PATH)` with `.get(key: str) -> CacheEntry | None` and `.set(key: str, contact: str | None, source: str) -> None`

- [ ] **Step 1: Write the failing tests**

```python
import json
import time

from eml.cache import CACHE_TTL_SECONDS, LookupCache


def test_set_then_get_returns_entry(tmp_path):
    cache = LookupCache(tmp_path / "lookups.json")
    cache.set("8.8.8.8", "abuse@example.com", "rdap")
    entry = cache.get("8.8.8.8")
    assert entry is not None
    assert entry.contact == "abuse@example.com"
    assert entry.source == "rdap"


def test_get_missing_key_returns_none(tmp_path):
    cache = LookupCache(tmp_path / "lookups.json")
    assert cache.get("nope") is None


def test_expired_entry_is_treated_as_miss(tmp_path):
    path = tmp_path / "lookups.json"
    cache = LookupCache(path)
    cache.set("8.8.8.8", "abuse@example.com", "rdap")

    data = json.loads(path.read_text())
    data["8.8.8.8"]["looked_up_at"] = time.time() - CACHE_TTL_SECONDS - 1
    path.write_text(json.dumps(data))

    fresh_cache = LookupCache(path)
    assert fresh_cache.get("8.8.8.8") is None


def test_corrupt_cache_file_is_treated_as_empty(tmp_path):
    path = tmp_path / "lookups.json"
    path.write_text("{not valid json")
    cache = LookupCache(path)
    assert cache.get("anything") is None


def test_set_persists_across_instances(tmp_path):
    path = tmp_path / "lookups.json"
    LookupCache(path).set("shady-domain.example", "abuse@shady-domain.example", "whois")
    reopened = LookupCache(path)
    entry = reopened.get("shady-domain.example")
    assert entry.contact == "abuse@shady-domain.example"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest tests/test_cache.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'eml.cache'`

- [ ] **Step 3: Implement `eml/cache.py`**

```python
from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path

CACHE_TTL_SECONDS = 7 * 24 * 60 * 60
DEFAULT_CACHE_PATH = Path.home() / ".cache" / "eml" / "lookups.json"


@dataclass
class CacheEntry:
    contact: str | None
    source: str
    looked_up_at: float


class LookupCache:
    def __init__(self, path: Path = DEFAULT_CACHE_PATH) -> None:
        self._path = path
        self._data: dict[str, dict] = self._load()

    def _load(self) -> dict[str, dict]:
        try:
            return json.loads(self._path.read_text())
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            return {}

    def get(self, key: str) -> CacheEntry | None:
        raw = self._data.get(key)
        if raw is None:
            return None
        entry = CacheEntry(**raw)
        if time.time() - entry.looked_up_at > CACHE_TTL_SECONDS:
            return None
        return entry

    def set(self, key: str, contact: str | None, source: str) -> None:
        entry = CacheEntry(contact=contact, source=source, looked_up_at=time.time())
        self._data[key] = asdict(entry)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.write_text(json.dumps(self._data))
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest tests/test_cache.py -v`
Expected: PASS (5 tests)

- [ ] **Step 5: Commit**

```bash
git add eml/cache.py tests/test_cache.py
git commit -m "Add persistent TTL cache for abuse contact lookups"
```

---

## Task 7: Abuse contact lookup (`abuse_lookup.py`)

**Files:**
- Create: `eml/abuse_lookup.py`
- Test: `tests/test_abuse_lookup.py`

**Interfaces:**
- Consumes: `LookupCache` from `eml/cache.py` (Task 6)
- Produces:
  - `AbuseContact(email: str, source: str)` (dataclass; `source` is `"rdap"` or `"whois"`)
  - `AbuseLookupError(Exception)`
  - `find_abuse_contact(ip: str | None, domain: str | None, cache: LookupCache) -> AbuseContact`
  - (internal, used directly by tests) `_rdap_abuse_email(ip: str) -> str | None`, `_whois_abuse_email(domain: str) -> str | None`, `_with_retries(fn, *args)`

**Verified library behavior this task relies on** (checked against live calls, not assumed):
- `ipwhois.IPWhois(ip).lookup_rdap(depth=1)` returns a dict with `result["objects"]` mapping entity handle → `{"roles": [...], "contact": {"email": [{"value": "..."}]}}`. The abuse contact is the entity whose `"roles"` list contains `"abuse"`.
- `whois.whois(domain)` returns a dict-like `WhoisEntry` with an `"emails"` key (`None`, a string, or a list of strings — many modern registrars redact it entirely, hence the `abuse@<domain>` convention fallback).

- [ ] **Step 1: Write the failing tests**

```python
import pytest

from eml.abuse_lookup import (
    AbuseContact,
    AbuseLookupError,
    _rdap_abuse_email,
    _whois_abuse_email,
    _with_retries,
    find_abuse_contact,
)
from eml.cache import LookupCache


def test_rdap_abuse_email_extracts_abuse_role(monkeypatch):
    fake_result = {
        "objects": {
            "IRT-EXAMPLE": {
                "roles": ["abuse"],
                "contact": {"email": [{"value": "abuse@example-isp.net"}]},
            },
            "ORG-EXAMPLE": {
                "roles": ["registrant"],
                "contact": {"email": [{"value": "registrant@example-isp.net"}]},
            },
        }
    }

    class FakeIPWhois:
        def __init__(self, ip):
            self.ip = ip

        def lookup_rdap(self, depth=1):
            return fake_result

    monkeypatch.setattr("eml.abuse_lookup.IPWhois", FakeIPWhois)
    assert _rdap_abuse_email("8.8.8.8") == "abuse@example-isp.net"


def test_rdap_abuse_email_returns_none_without_abuse_role(monkeypatch):
    fake_result = {
        "objects": {
            "ORG-EXAMPLE": {
                "roles": ["registrant"],
                "contact": {"email": [{"value": "x@example.com"}]},
            }
        }
    }

    class FakeIPWhois:
        def __init__(self, ip):
            pass

        def lookup_rdap(self, depth=1):
            return fake_result

    monkeypatch.setattr("eml.abuse_lookup.IPWhois", FakeIPWhois)
    assert _rdap_abuse_email("8.8.8.8") is None


def test_whois_abuse_email_uses_emails_field(monkeypatch):
    fake_result = {"emails": ["abuse@shady-domain.example"]}
    monkeypatch.setattr("eml.abuse_lookup.whois_lib.whois", lambda domain: fake_result)
    assert _whois_abuse_email("shady-domain.example") == "abuse@shady-domain.example"


def test_whois_abuse_email_none_when_no_emails(monkeypatch):
    fake_result = {"emails": None}
    monkeypatch.setattr("eml.abuse_lookup.whois_lib.whois", lambda domain: fake_result)
    assert _whois_abuse_email("shady-domain.example") is None


def test_with_retries_retries_then_succeeds(monkeypatch):
    sleeps = []
    monkeypatch.setattr("eml.abuse_lookup.time.sleep", lambda s: sleeps.append(s))
    calls = {"count": 0}

    def flaky():
        calls["count"] += 1
        if calls["count"] < 3:
            raise RuntimeError("rate limited")
        return "ok"

    assert _with_retries(flaky) == "ok"
    assert calls["count"] == 3
    assert sleeps == [2.0, 4.0]


def test_with_retries_raises_after_exhausting_attempts(monkeypatch):
    monkeypatch.setattr("eml.abuse_lookup.time.sleep", lambda s: None)

    def always_fails():
        raise RuntimeError("still rate limited")

    with pytest.raises(RuntimeError, match="still rate limited"):
        _with_retries(always_fails)


def test_returns_rdap_contact_and_skips_whois(tmp_path, monkeypatch):
    monkeypatch.setattr("eml.abuse_lookup.time.sleep", lambda s: None)
    monkeypatch.setattr("eml.abuse_lookup._rdap_abuse_email", lambda ip: "abuse@network.example")

    def fail_whois(domain):
        raise AssertionError("WHOIS should not be called when RDAP succeeds")

    monkeypatch.setattr("eml.abuse_lookup._whois_abuse_email", fail_whois)

    cache = LookupCache(tmp_path / "lookups.json")
    contact = find_abuse_contact("8.8.8.8", "shady-domain.example", cache)
    assert contact == AbuseContact(email="abuse@network.example", source="rdap")


def test_falls_back_to_whois_convention_when_rdap_empty(tmp_path, monkeypatch):
    monkeypatch.setattr("eml.abuse_lookup.time.sleep", lambda s: None)
    monkeypatch.setattr("eml.abuse_lookup._rdap_abuse_email", lambda ip: None)
    monkeypatch.setattr("eml.abuse_lookup._whois_abuse_email", lambda domain: None)

    cache = LookupCache(tmp_path / "lookups.json")
    contact = find_abuse_contact("8.8.8.8", "shady-domain.example", cache)
    assert contact == AbuseContact(email="abuse@shady-domain.example", source="whois")


def test_uses_cached_rdap_result_without_calling_lookup_again(tmp_path, monkeypatch):
    monkeypatch.setattr("eml.abuse_lookup.time.sleep", lambda s: None)
    cache = LookupCache(tmp_path / "lookups.json")
    cache.set("8.8.8.8", "abuse@cached.example", "rdap")

    def fail_rdap(ip):
        raise AssertionError("RDAP should not be called for a cached IP")

    monkeypatch.setattr("eml.abuse_lookup._rdap_abuse_email", fail_rdap)

    contact = find_abuse_contact("8.8.8.8", None, cache)
    assert contact == AbuseContact(email="abuse@cached.example", source="rdap")


def test_raises_when_no_ip_or_domain_available(tmp_path, monkeypatch):
    monkeypatch.setattr("eml.abuse_lookup.time.sleep", lambda s: None)
    cache = LookupCache(tmp_path / "lookups.json")
    with pytest.raises(AbuseLookupError):
        find_abuse_contact(None, None, cache)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest tests/test_abuse_lookup.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'eml.abuse_lookup'`

- [ ] **Step 3: Implement `eml/abuse_lookup.py`**

```python
from __future__ import annotations

import time
from dataclasses import dataclass

import whois as whois_lib
from ipwhois import IPWhois

from eml.cache import LookupCache

DELAY_SECONDS = 1.0
MAX_RETRIES = 3
BACKOFF_BASE_SECONDS = 2.0


@dataclass
class AbuseContact:
    email: str
    source: str  # "rdap" | "whois"


class AbuseLookupError(Exception):
    """Raised when no abuse contact could be found for either an IP or a domain."""


def _rdap_abuse_email(ip: str) -> str | None:
    result = IPWhois(ip).lookup_rdap(depth=1)
    for entity in result.get("objects", {}).values():
        if "abuse" in (entity.get("roles") or []):
            emails = (entity.get("contact") or {}).get("email") or []
            if emails:
                return emails[0]["value"]
    return None


def _whois_abuse_email(domain: str) -> str | None:
    result = whois_lib.whois(domain)
    emails = result.get("emails")
    if not emails:
        return None
    return emails[0] if isinstance(emails, list) else emails


def _with_retries(fn, *args):
    last_error: Exception | None = None
    for attempt in range(MAX_RETRIES):
        try:
            return fn(*args)
        except Exception as exc:  # network/rate-limit errors from ipwhois/whois
            last_error = exc
            time.sleep(BACKOFF_BASE_SECONDS * (2**attempt))
    raise last_error


def find_abuse_contact(ip: str | None, domain: str | None, cache: LookupCache) -> AbuseContact:
    if ip is not None:
        cached = cache.get(ip)
        if cached is not None:
            if cached.contact:
                return AbuseContact(email=cached.contact, source=cached.source)
        else:
            try:
                email = _with_retries(_rdap_abuse_email, ip)
            except Exception:
                email = None
            cache.set(ip, email, "rdap")
            time.sleep(DELAY_SECONDS)
            if email:
                return AbuseContact(email=email, source="rdap")

    if domain is not None:
        cached = cache.get(domain)
        if cached is not None:
            if cached.contact:
                return AbuseContact(email=cached.contact, source=cached.source)
        else:
            try:
                email = _with_retries(_whois_abuse_email, domain)
            except Exception:
                email = None
            # abuse@<domain> convention makes this branch succeed even when WHOIS has nothing
            if not email:
                email = f"abuse@{domain}"
            cache.set(domain, email, "whois")
            time.sleep(DELAY_SECONDS)
            return AbuseContact(email=email, source="whois")

    raise AbuseLookupError(
        f"no abuse contact found: RDAP for ip={ip!r} and WHOIS for domain={domain!r} both unavailable"
    )
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest tests/test_abuse_lookup.py -v`
Expected: PASS (10 tests)

- [ ] **Step 5: Commit**

```bash
git add eml/abuse_lookup.py tests/test_abuse_lookup.py
git commit -m "Add RDAP/WHOIS abuse contact lookup with cache and backoff"
```

---

## Task 8: Report composition (`report.py`)

**Files:**
- Create: `eml/report.py`
- Test: `tests/test_report.py`

**Interfaces:**
- Consumes: `ParsedEmail` (Task 2), `AbuseContact` (Task 7)
- Produces: `build_report(parsed: ParsedEmail, origin_ip: str | None, abuse_contact: AbuseContact, reporter_email: str, reporter_name: str | None, original_raw: bytes) -> EmailMessage`

**Verified library behavior this task relies on:** `EmailMessage.add_attachment(raw_bytes, maintype="message", subtype="rfc822", ...)` silently produces an **invalid** attachment — it base64-encodes the bytes, but RFC 2046 §5.2.1 forbids any `Content-Transfer-Encoding` other than `7bit`/`8bit`/`binary` for `message/rfc822` bodies. The correct call is `add_attachment(parsed_message_object, subtype="rfc822", ...)`, passing an `email.message.Message` obtained via `email.message_from_bytes(raw, policy=email.policy.default)` — this produces a correctly `8bit`-encoded sub-message. Step 4's test below guards against regressing to the bytes form.

- [ ] **Step 1: Write the failing tests**

```python
from email import message_from_bytes, policy
from pathlib import Path

from eml.abuse_lookup import AbuseContact
from eml.parser import parse_eml
from eml.report import build_report

FIXTURES = Path(__file__).parent / "fixtures"


def test_report_headers_and_subject():
    raw = (FIXTURES / "normal.eml").read_bytes()
    parsed = parse_eml(raw)
    contact = AbuseContact(email="abuse@network.example", source="rdap")
    report = build_report(parsed, "8.8.8.8", contact, "alexus@gmail.com", "Alexus", raw)

    assert report["To"] == "abuse@network.example"
    assert report["From"] == "Alexus <alexus@gmail.com>"
    assert report["Cc"] == "Alexus <alexus@gmail.com>"
    assert "8.8.8.8" in report["Subject"]
    assert "You won a prize" in report["Subject"]


def test_report_body_includes_can_spam_and_legal_notice():
    raw = (FIXTURES / "normal.eml").read_bytes()
    parsed = parse_eml(raw)
    contact = AbuseContact(email="abuse@network.example", source="rdap")
    report = build_report(parsed, "8.8.8.8", contact, "alexus@gmail.com", None, raw)

    body = report.get_body(preferencelist=("plain",)).get_content()
    assert "CAN-SPAM" in body
    assert "legal remedies" in body
    assert "RDAP" in body


def test_report_attaches_original_as_rfc822_without_base64_encoding():
    raw = (FIXTURES / "normal.eml").read_bytes()
    parsed = parse_eml(raw)
    contact = AbuseContact(email="abuse@network.example", source="rdap")
    report = build_report(parsed, "8.8.8.8", contact, "alexus@gmail.com", None, raw)

    reparsed = message_from_bytes(report.as_bytes(), policy=policy.default)
    attachments = list(reparsed.iter_attachments())
    assert len(attachments) == 1
    attachment = attachments[0]
    assert attachment.get_content_type() == "message/rfc822"
    assert attachment.get("Content-Transfer-Encoding", "").lower() != "base64"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest tests/test_report.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'eml.report'`

- [ ] **Step 3: Implement `eml/report.py`**

```python
from __future__ import annotations

from email import message_from_bytes, policy
from email.message import EmailMessage

from eml.abuse_lookup import AbuseContact
from eml.parser import ParsedEmail

CAN_SPAM_NOTICE = (
    "Under the U.S. CAN-SPAM Act (15 U.S.C. § 7701 et seq.), enforced by the "
    "Federal Trade Commission, commercial email sent to U.S. recipients must: "
    "(1) use accurate, non-deceptive header and routing information; "
    "(2) use a subject line that is not deceptive; "
    "(3) be clearly identified as an advertisement; "
    "(4) include the sender's valid physical postal address; "
    "(5) provide a clear and conspicuous opt-out mechanism; and "
    "(6) honor opt-out requests within 10 business days. "
    "The email described below appears to violate one or more of these requirements."
)

LEGAL_WARNING = (
    "If unsolicited email from this sender or network continues, I intend to file "
    "formal complaints with the FTC (reportfraud.ftc.gov) and my email provider, "
    "and to pursue any legal remedies available to me under applicable law."
)


def build_report(
    parsed: ParsedEmail,
    origin_ip: str | None,
    abuse_contact: AbuseContact,
    reporter_email: str,
    reporter_name: str | None,
    original_raw: bytes,
) -> EmailMessage:
    from_header = f"{reporter_name} <{reporter_email}>" if reporter_name else reporter_email

    report = EmailMessage()
    report["From"] = from_header
    report["To"] = abuse_contact.email
    report["Cc"] = from_header
    origin_label = origin_ip or "(unknown origin IP)"
    subject_snippet = (parsed.subject or "(no subject)")[:60]
    report["Subject"] = (
        f"Spam Report: Unsolicited Email from {origin_label} — {subject_snippet}"
    )

    body_lines = [
        "I am reporting an unsolicited commercial email (spam) that appears to have "
        "originated from your network or a domain you administer.",
        "",
        "Technical details:",
        f"- Originating IP: {origin_label}",
        f"- Abuse contact identified via: {abuse_contact.source.upper()}",
        f"- Original sender address: {parsed.from_address or '(unknown)'}",
        f"- Original subject: {parsed.subject or '(no subject)'}",
        "",
        CAN_SPAM_NOTICE,
        "",
        LEGAL_WARNING,
        "",
        "The original message is attached in full as evidence (message/rfc822).",
    ]
    report.set_content("\n".join(body_lines))

    original_message = message_from_bytes(original_raw, policy=policy.default)
    report.add_attachment(original_message, subtype="rfc822", filename="original_message.eml")

    return report
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest tests/test_report.py -v`
Expected: PASS (3 tests)

- [ ] **Step 5: Commit**

```bash
git add eml/report.py tests/test_report.py
git commit -m "Compose CAN-SPAM report with original email attached as evidence"
```

---

## Task 9: Pipeline wiring (`pipeline.py`)

**Files:**
- Create: `eml/pipeline.py`
- Test: `tests/test_pipeline.py`

**Interfaces:**
- Consumes: `parse_eml` (Task 2), `find_origin_ip` (Task 3), `resolve_auto_recipient` (Task 4), `Config` (Task 5), `LookupCache`/`find_abuse_contact`/`AbuseLookupError` (Tasks 6–7), `build_report` (Task 8)
- Produces:
  - `ReporterAddressError(Exception)`
  - `resolve_reporter_email(cli_from_email: str | None, config: Config, parsed: ParsedEmail) -> str`
  - `process_email(raw: bytes, *, cli_from_email: str | None, cli_from_name: str | None, config: Config, cache: LookupCache) -> EmailMessage`

- [ ] **Step 1: Write the failing tests**

```python
from pathlib import Path

import pytest

from eml.abuse_lookup import AbuseContact
from eml.cache import LookupCache
from eml.config import Config
from eml.pipeline import ReporterAddressError, process_email

FIXTURES = Path(__file__).parent / "fixtures"


def test_process_email_builds_report_using_auto_detected_reporter(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "eml.pipeline.find_abuse_contact",
        lambda ip, domain, cache: AbuseContact(email="abuse@network.example", source="rdap"),
    )
    raw = (FIXTURES / "normal.eml").read_bytes()
    cache = LookupCache(tmp_path / "lookups.json")
    report = process_email(
        raw, cli_from_email=None, cli_from_name=None, config=Config(), cache=cache
    )
    assert report["To"] == "abuse@network.example"
    assert report["From"] == "alexus+spamtest@gmail.com"


def test_process_email_prefers_cli_from_email_over_config_and_auto_detect(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "eml.pipeline.find_abuse_contact",
        lambda ip, domain, cache: AbuseContact(email="abuse@network.example", source="rdap"),
    )
    raw = (FIXTURES / "normal.eml").read_bytes()
    cache = LookupCache(tmp_path / "lookups.json")
    report = process_email(
        raw,
        cli_from_email="override@example.com",
        cli_from_name=None,
        config=Config(from_email="config@example.com"),
        cache=cache,
    )
    assert report["From"] == "override@example.com"


def test_process_email_raises_when_no_reporter_address_available(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "eml.pipeline.find_abuse_contact",
        lambda ip, domain, cache: AbuseContact(email="abuse@network.example", source="rdap"),
    )
    raw = (FIXTURES / "no_recipient_headers.eml").read_bytes()
    cache = LookupCache(tmp_path / "lookups.json")
    with pytest.raises(ReporterAddressError):
        process_email(raw, cli_from_email=None, cli_from_name=None, config=Config(), cache=cache)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest tests/test_pipeline.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'eml.pipeline'`

- [ ] **Step 3: Implement `eml/pipeline.py`**

```python
from __future__ import annotations

from email.message import EmailMessage

from eml.abuse_lookup import find_abuse_contact
from eml.cache import LookupCache
from eml.config import Config
from eml.parser import ParsedEmail, parse_eml
from eml.recipient import resolve_auto_recipient
from eml.relay import find_origin_ip
from eml.report import build_report


class ReporterAddressError(Exception):
    """Raised when no usable From:/Cc: address can be resolved for the report."""


def resolve_reporter_email(
    cli_from_email: str | None, config: Config, parsed: ParsedEmail
) -> str:
    if cli_from_email:
        return cli_from_email
    if config.from_email:
        return config.from_email
    auto = resolve_auto_recipient(parsed)
    if auto:
        return auto
    raise ReporterAddressError(
        "no reporter email available: pass --from-email, set from_email in "
        "~/.config/eml/config.toml, or ensure the input has an "
        "X-Original-To/Delivered-To/To header"
    )


def process_email(
    raw: bytes,
    *,
    cli_from_email: str | None,
    cli_from_name: str | None,
    config: Config,
    cache: LookupCache,
) -> EmailMessage:
    parsed = parse_eml(raw)
    reporter_email = resolve_reporter_email(cli_from_email, config, parsed)
    reporter_name = cli_from_name or config.from_name

    origin_ip = find_origin_ip(parsed.received)
    domain = None
    if parsed.from_address and "@" in parsed.from_address:
        domain = parsed.from_address.split("@", 1)[1]

    abuse_contact = find_abuse_contact(origin_ip, domain, cache)

    return build_report(parsed, origin_ip, abuse_contact, reporter_email, reporter_name, raw)
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest tests/test_pipeline.py -v`
Expected: PASS (3 tests)

- [ ] **Step 5: Commit**

```bash
git add eml/pipeline.py tests/test_pipeline.py
git commit -m "Wire parsing, lookup, and report composition into one pipeline"
```

---

## Task 10: CLI — single file and stdin mode

**Files:**
- Create: `eml/cli.py`
- Test: `tests/test_cli.py`

**Interfaces:**
- Consumes: `load_config` (Task 5), `LookupCache` (Task 6), `AbuseLookupError` (Task 7), `process_email`/`ReporterAddressError` (Task 9)
- Produces: `build_parser() -> argparse.ArgumentParser`, `main(argv: list[str] | None = None) -> int`

- [ ] **Step 1: Write the failing tests**

```python
import io
import sys
from pathlib import Path

import pytest

from eml import cli
from eml.abuse_lookup import AbuseContact
from eml.cache import LookupCache
from eml.config import Config

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def _stub_abuse_lookup(monkeypatch):
    monkeypatch.setattr(
        "eml.pipeline.find_abuse_contact",
        lambda ip, domain, cache: AbuseContact(email="abuse@network.example", source="rdap"),
    )


@pytest.fixture(autouse=True)
def _isolated_config_and_cache(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "load_config", lambda: Config())
    monkeypatch.setattr(cli, "LookupCache", lambda: LookupCache(tmp_path / "lookups.json"))


def test_single_file_mode_prints_report(capsys):
    exit_code = cli.main([str(FIXTURES / "normal.eml")])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "To: abuse@network.example" in captured.out
    assert "Spam Report" in captured.out


def test_stdin_mode_reads_piped_input(monkeypatch, capsys):
    raw = (FIXTURES / "normal.eml").read_bytes()

    class FakeStdin:
        def isatty(self):
            return False

        buffer = io.BytesIO(raw)

    monkeypatch.setattr(sys, "stdin", FakeStdin())
    exit_code = cli.main([])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "Spam Report" in captured.out


def test_no_input_and_tty_stdin_errors(monkeypatch):
    class FakeTty:
        def isatty(self):
            return True

    monkeypatch.setattr(sys, "stdin", FakeTty())
    with pytest.raises(SystemExit) as exc_info:
        cli.main([])
    assert exc_info.value.code == 2


def test_reporter_address_error_exits_nonzero_with_message(capsys):
    exit_code = cli.main([str(FIXTURES / "no_recipient_headers.eml")])
    captured = capsys.readouterr()
    assert exit_code == 1
    assert "error" in captured.err.lower()
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest tests/test_cli.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'eml.cli'`

- [ ] **Step 3: Implement `eml/cli.py`**

```python
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from eml.abuse_lookup import AbuseLookupError
from eml.cache import LookupCache
from eml.config import load_config
from eml.pipeline import ReporterAddressError, process_email


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="eml", description="Generate CAN-SPAM abuse reports from .eml files."
    )
    parser.add_argument("file", nargs="?", help="Path to a .eml file. Omit to read from stdin.")
    parser.add_argument("--from-email", help="Override the reporter From:/Cc: address.")
    parser.add_argument("--from-name", help="Override the reporter display name.")
    return parser


def _read_input(args: argparse.Namespace, parser: argparse.ArgumentParser) -> bytes:
    if args.file:
        return Path(args.file).read_bytes()
    if not sys.stdin.isatty():
        return sys.stdin.buffer.read()
    parser.error("no input: provide a FILE or pipe .eml content via stdin")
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
    except (ReporterAddressError, AbuseLookupError) as exc:
        print(f"eml: error: {exc}", file=sys.stderr)
        return 1

    print(report.as_string())
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest tests/test_cli.py -v`
Expected: PASS (4 tests)

- [ ] **Step 5: Commit**

```bash
git add eml/cli.py tests/test_cli.py
git commit -m "Add CLI single-file and stdin modes"
```

---

## Task 11: CLI — batch directory mode

**Files:**
- Modify: `eml/cli.py` (add `-d/--dir`, `--output-dir` flags; add `_run_batch`; branch in `main()`)
- Modify: `tests/test_cli.py` (append batch-mode tests)

**Interfaces:**
- Consumes: everything from Task 10, plus writes report files to disk instead of stdout in batch mode.
- Produces: `_run_batch(input_dir: Path, output_dir: Path, args: argparse.Namespace, config: Config, cache: LookupCache) -> int`

- [ ] **Step 1: Append the failing tests to `tests/test_cli.py`**

```python
def test_batch_mode_writes_one_report_per_input(tmp_path, capsys):
    input_dir = tmp_path / "spam"
    input_dir.mkdir()
    (input_dir / "spam1.eml").write_bytes((FIXTURES / "normal.eml").read_bytes())
    (input_dir / "spam2.eml").write_bytes((FIXTURES / "no_x_original_to.eml").read_bytes())
    output_dir = tmp_path / "out"

    exit_code = cli.main(["-d", str(input_dir), "--output-dir", str(output_dir)])

    assert exit_code == 0
    assert (output_dir / "spam1.report.eml").exists()
    assert (output_dir / "spam2.report.eml").exists()
    captured = capsys.readouterr()
    assert "processed 2/2" in captured.out


def test_batch_mode_isolates_per_file_failures(tmp_path, capsys):
    input_dir = tmp_path / "spam"
    input_dir.mkdir()
    (input_dir / "good.eml").write_bytes((FIXTURES / "normal.eml").read_bytes())
    (input_dir / "bad.eml").write_bytes((FIXTURES / "no_recipient_headers.eml").read_bytes())
    output_dir = tmp_path / "out"

    exit_code = cli.main(["-d", str(input_dir), "--output-dir", str(output_dir)])

    assert exit_code == 1
    assert (output_dir / "good.report.eml").exists()
    assert not (output_dir / "bad.report.eml").exists()
    captured = capsys.readouterr()
    assert "FAILED bad.eml" in captured.err
    assert "processed 1/2" in captured.out


def test_batch_mode_empty_directory_errors(tmp_path):
    input_dir = tmp_path / "empty"
    input_dir.mkdir()
    exit_code = cli.main(["-d", str(input_dir)])
    assert exit_code == 1
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest tests/test_cli.py -v`
Expected: FAIL — `error: unrecognized arguments: -d ...` (3 new tests fail)

- [ ] **Step 3: Replace `eml/cli.py` with the batch-mode-aware version**

```python
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from eml.abuse_lookup import AbuseLookupError
from eml.cache import LookupCache
from eml.config import Config, load_config
from eml.pipeline import ReporterAddressError, process_email


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="eml", description="Generate CAN-SPAM abuse reports from .eml files."
    )
    parser.add_argument("file", nargs="?", help="Path to a .eml file. Omit to read from stdin.")
    parser.add_argument(
        "-d", "--dir", help="Process every *.eml file in this directory (batch mode)."
    )
    parser.add_argument(
        "--output-dir",
        default="reports",
        help="Batch mode output directory (default: ./reports).",
    )
    parser.add_argument("--from-email", help="Override the reporter From:/Cc: address.")
    parser.add_argument("--from-name", help="Override the reporter display name.")
    return parser


def _read_input(args: argparse.Namespace, parser: argparse.ArgumentParser) -> bytes:
    if args.file:
        return Path(args.file).read_bytes()
    if not sys.stdin.isatty():
        return sys.stdin.buffer.read()
    parser.error("no input: provide a FILE, a directory (-d/--dir), or pipe .eml content via stdin")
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
        except (ReporterAddressError, AbuseLookupError, OSError) as exc:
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

    if args.dir:
        return _run_batch(Path(args.dir), Path(args.output_dir), args, config, cache)

    raw = _read_input(args, parser)
    try:
        report = process_email(
            raw,
            cli_from_email=args.from_email,
            cli_from_name=args.from_name,
            config=config,
            cache=cache,
        )
    except (ReporterAddressError, AbuseLookupError) as exc:
        print(f"eml: error: {exc}", file=sys.stderr)
        return 1

    print(report.as_string())
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 4: Run the full test suite**

Run: `.venv/bin/python -m pytest -v`
Expected: PASS (all tests across every module, including the 3 new batch-mode tests)

- [ ] **Step 5: Run lint**

Run: `make lint`
Expected: no errors (fix any reported issues before continuing)

- [ ] **Step 6: Commit**

```bash
git add eml/cli.py tests/test_cli.py
git commit -m "Add CLI batch directory mode with per-file failure isolation"
```

---

## Self-Review

**1. Spec coverage** — every spec section (`eml.md`) maps to a task:
- §3 Input modes → Tasks 10–11
- §4 Architecture / §5 Pipeline → Tasks 2–3, 4, 7, 9 (`pipeline.py` documented as an intentional split from the spec's file list)
- §6 Reporter resolution → Task 4, Task 9 (`resolve_reporter_email`)
- §7 Report content → Task 8
- §8 Output → Tasks 10 (stdout), 11 (batch files)
- §9 Rate limiting & caching → Tasks 6–7
- §10 Config & CLI reference → Task 5, Tasks 10–11
- §11 Error handling → `ReporterAddressError`/`AbuseLookupError` handling in Tasks 9–11, per-file isolation in Task 11
- §12 Testing → fixture/test coverage across every task
- §13 Makefile → Task 1
- §14 Open considerations → explicitly deferred (not part of this plan); flagged again below

**2. Placeholder scan** — no TBD/TODO markers; every step has runnable code and concrete assertions.

**3. Type consistency** — verified across tasks: `ParsedEmail`/`ReceivedHop`/`BodyPart` (Task 2) used identically in Tasks 3, 4, 8, 9; `AbuseContact`/`AbuseLookupError` (Task 7) used identically in Tasks 8, 9, 10; `Config` (Task 5) used identically in Tasks 9–11; `LookupCache` (Task 6) used identically in Tasks 7, 9–11; `process_email`'s keyword-only signature (`cli_from_email`, `cli_from_name`, `config`, `cache`) matches every call site in Tasks 10–11.

**Not in this plan (per spec §2/§14, and confirmed with the user during brainstorming):** SMTP sending, per-email CAN-SPAM violation detection, ARF structured reports, IDN/punycode-specific handling, and a one-time human legal-wording review of `LEGAL_WARNING` before the first real report is sent. These remain explicit follow-ups, not gaps in this plan.
