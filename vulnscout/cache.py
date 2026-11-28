"""Tiny SQLite cache so repeated scans do not hammer the public APIs."""

from __future__ import annotations

import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Any

DAY = 24 * 60 * 60


def default_cache_path() -> Path:
    override = os.environ.get("VULNSCOUT_CACHE_DIR")
    if override:
        return Path(override).expanduser() / "cache.db"
    if os.name == "nt":
        root = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(root) / "vulnscout" / "cache.db"
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg).expanduser() if xdg else Path.home() / ".cache"
    return base / "vulnscout" / "cache.db"


class Cache:
    """Namespace/key JSON cache with per-namespace TTLs."""

    def __init__(self, path: str | Path | None = None, enabled: bool = True) -> None:
        self.path = Path(path).expanduser() if path else default_cache_path()
        self.enabled = enabled
        self._conn: sqlite3.Connection | None = None

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(self.path)
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS entries (
                    ns TEXT NOT NULL,
                    key TEXT NOT NULL,
                    fetched_at REAL NOT NULL,
                    payload TEXT NOT NULL,
                    PRIMARY KEY (ns, key)
                )
                """
            )
            self._conn.commit()
        return self._conn

    def get(self, ns: str, key: str, ttl: float = DAY) -> Any | None:
        if not self.enabled:
            return None
        row = self.conn.execute(
            "SELECT fetched_at, payload FROM entries WHERE ns = ? AND key = ?", (ns, key)
        ).fetchone()
        if row is None:
            return None
        fetched_at, payload = row
        if time.time() - fetched_at > ttl:
            return None
        try:
            return json.loads(payload)
        except json.JSONDecodeError:
            return None

    def put(self, ns: str, key: str, value: Any) -> None:
        if not self.enabled:
            return
        self.conn.execute(
            "INSERT OR REPLACE INTO entries (ns, key, fetched_at, payload) VALUES (?, ?, ?, ?)",
            (ns, key, time.time(), json.dumps(value)),
        )
        self.conn.commit()

    def clear(self) -> None:
        self.conn.execute("DELETE FROM entries")
        self.conn.commit()

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None
