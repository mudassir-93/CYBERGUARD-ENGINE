"""SQLite-backed runtime configuration for the local CyberGuard application."""
from __future__ import annotations

import os
import sqlite3
import threading
from contextlib import closing
from pathlib import Path
from typing import Mapping


SETTING_KEYS = (
    "CYBERGUARD_PORT",
    "CYBERGUARD_HOST",
    "CYBERGUARD_EXECUTABLE",
    "CYBERGUARD_DATA_DIR",
    "CYBERGUARD_OLLAMA_URL",
    "CYBERGUARD_OLLAMA_MODEL",
    "CYBERGUARD_ANOMALY_MODEL",
    "CYBERGUARD_THREATFOX_API_KEY",
)
SECRET_KEYS = frozenset({"CYBERGUARD_THREATFOX_API_KEY"})
RESTART_REQUIRED_KEYS = frozenset({
    "CYBERGUARD_PORT", "CYBERGUARD_HOST", "CYBERGUARD_DATA_DIR",
})


class RuntimeSettingsStore:
    """Owns persisted setting values and secret-safe settings projections."""

    def __init__(self, database_path: str | Path):
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        with closing(self._connect()) as db, db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS runtime_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )"""
            )

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.database_path, timeout=10)
        db.execute("PRAGMA journal_mode = WAL")
        return db

    def get(self, defaults: Mapping[str, str]) -> dict[str, str]:
        with self._lock, closing(self._connect()) as db, db:
            saved = dict(db.execute("SELECT key, value FROM runtime_settings"))
        values = {key: str(defaults.get(key, "")) for key in SETTING_KEYS}
        values.update({key: value for key, value in saved.items() if key in SETTING_KEYS})
        return values

    def save(self, values: Mapping[str, str], clear_keys: tuple[str, ...] = ()) -> None:
        if any(key not in SECRET_KEYS for key in clear_keys):
            raise ValueError("Only secret settings can be cleared through this operation")
        rows = [(key, value) for key, value in values.items() if key in SETTING_KEYS]
        with self._lock, closing(self._connect()) as db, db:
            db.executemany(
                """INSERT INTO runtime_settings (key, value, updated_at)
                   VALUES (?, ?, CURRENT_TIMESTAMP)
                   ON CONFLICT(key) DO UPDATE SET
                       value = excluded.value,
                       updated_at = CURRENT_TIMESTAMP""",
                rows,
            )
            db.executemany(
                """INSERT INTO runtime_settings (key, value, updated_at)
                   VALUES (?, '', CURRENT_TIMESTAMP)
                   ON CONFLICT(key) DO UPDATE SET
                       value = '',
                       updated_at = CURRENT_TIMESTAMP""",
                [(key,) for key in clear_keys],
            )


def environment_defaults(data_directory: str | Path | None = None) -> dict[str, str]:
    """Return local defaults without exposing or mutating process environment state."""
    root = Path(__file__).resolve().parents[1]
    return {
        "CYBERGUARD_PORT": os.environ.get(
            "CYBERGUARD_PORT", os.environ.get("PORT", "8000")
        ),
        "CYBERGUARD_HOST": os.environ.get("CYBERGUARD_HOST", "127.0.0.1"),
        "CYBERGUARD_EXECUTABLE": os.environ.get("CYBERGUARD_EXECUTABLE", ""),
        "CYBERGUARD_DATA_DIR": str(
            data_directory
            or os.environ.get("CYBERGUARD_DATA_DIR", root / "data")
        ),
        "CYBERGUARD_OLLAMA_URL": os.environ.get(
            "CYBERGUARD_OLLAMA_URL", "http://127.0.0.1:11434"
        ),
        "CYBERGUARD_OLLAMA_MODEL": os.environ.get(
            "CYBERGUARD_OLLAMA_MODEL", "llama3.2:3b"
        ),
        "CYBERGUARD_ANOMALY_MODEL": os.environ.get("CYBERGUARD_ANOMALY_MODEL", ""),
        "CYBERGUARD_THREATFOX_API_KEY": os.environ.get(
            "CYBERGUARD_THREATFOX_API_KEY", ""
        ),
    }


def public_settings(values: Mapping[str, str]) -> dict:
    """Return settings suitable for an API response without secret values."""
    visible = {
        key: value for key, value in values.items()
        if key not in SECRET_KEYS
    }
    return {
        "settings": visible,
        "secrets": {
            key: {"configured": bool(values.get(key, ""))}
            for key in SECRET_KEYS
        },
        "restart_required": sorted(RESTART_REQUIRED_KEYS),
    }
