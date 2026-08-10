from __future__ import annotations

from pathlib import Path

DEFAULT_ENV_PATH = Path(".env")


def read_env_value(key: str, path: Path = DEFAULT_ENV_PATH) -> str | None:
    try:
        lines = path.read_text().splitlines()
    except (FileNotFoundError, OSError):
        return None
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        found_key, _, value = stripped.partition("=")
        if found_key.strip() == key:
            return value.strip().strip('"').strip("'")
    return None
