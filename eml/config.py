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
