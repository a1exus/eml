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
    verified: bool = True  # False when contact is a fabricated abuse@<domain> convention fallback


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

    def set(self, key: str, contact: str | None, source: str, verified: bool = True) -> None:
        entry = CacheEntry(
            contact=contact, source=source, looked_up_at=time.time(), verified=verified
        )
        self._data[key] = asdict(entry)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.write_text(json.dumps(self._data))
