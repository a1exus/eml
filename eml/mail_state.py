from __future__ import annotations

import json
from pathlib import Path

DEFAULT_STATE_PATH = Path.home() / ".cache" / "eml" / "mail_state.json"


class MailState:
    def __init__(self, path: Path = DEFAULT_STATE_PATH) -> None:
        self._path = path
        self._data: dict[str, list[str]] = self._load()

    def _load(self) -> dict[str, list[str]]:
        try:
            return json.loads(self._path.read_text())
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            return {}

    def processed_ids(self, account: str, mbox: str) -> set[str]:
        return set(self._data.get(f"{account}/{mbox}", []))

    def mark_processed(self, account: str, mbox: str, message_id: str) -> None:
        key = f"{account}/{mbox}"
        ids = self._data.setdefault(key, [])
        if message_id not in ids:
            ids.append(message_id)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.write_text(json.dumps(self._data))
