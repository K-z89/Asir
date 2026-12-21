"""Tiny SQLite storage so bans and daily usage survive restarts."""
from __future__ import annotations

import sqlite3
import threading
from typing import Dict, List, Optional, Tuple


class Storage:
    def __init__(self, path: Optional[str] = None):
        self.path = path or ":memory:"
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        with self._lock:
            if self.persistent:
                self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS bans ("
                "key TEXT PRIMARY KEY, until REAL NOT NULL, level INTEGER NOT NULL, reason TEXT)"
            )
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS usage ("
                "key TEXT NOT NULL, day TEXT NOT NULL, used INTEGER NOT NULL, "
                "PRIMARY KEY (key, day))"
            )

    @property
    def persistent(self) -> bool:
        return self.path != ":memory:"

    # ---- bans ----
    def get_ban(self, key: str) -> Optional[Tuple[float, int]]:
        with self._lock:
            row = self._db.execute("SELECT until, level FROM bans WHERE key=?", (key,)).fetchone()
        return (row[0], row[1]) if row else None

    def set_ban(self, key: str, until: float, level: int, reason: str) -> None:
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO bans (key, until, level, reason) VALUES (?,?,?,?)",
                (key, until, level, reason),
            )

    def clear_ban(self, key: str) -> None:
        """Lift a ban but keep the escalation level."""
        with self._lock:
            self._db.execute("UPDATE bans SET until=0 WHERE key=?", (key,))

    def active_bans(self, now: float) -> Dict[str, float]:
        with self._lock:
            rows = self._db.execute("SELECT key, until FROM bans WHERE until > ?", (now,)).fetchall()
        return {k: u for k, u in rows}

    def list_bans(self, now: float) -> List[Tuple[str, float, int, str]]:
        with self._lock:
            return self._db.execute(
                "SELECT key, until, level, COALESCE(reason,'') FROM bans WHERE until > ? ORDER BY until DESC",
                (now,),
            ).fetchall()

    # ---- usage ----
    def get_usage(self, key: str, day: str) -> int:
        with self._lock:
            row = self._db.execute("SELECT used FROM usage WHERE key=? AND day=?", (key, day)).fetchone()
        return int(row[0]) if row else 0

    def add_usage(self, key: str, day: str, amount: int) -> int:
        with self._lock:
            self._db.execute(
                "INSERT INTO usage (key, day, used) VALUES (?,?,?) "
                "ON CONFLICT(key, day) DO UPDATE SET used = used + excluded.used",
                (key, day, int(amount)),
            )
            return self.get_usage(key, day)

    def prune_usage(self, before_day: str) -> None:
        with self._lock:
            self._db.execute("DELETE FROM usage WHERE day < ?", (before_day,))

    def top_usage(self, day: str, limit: int = 10) -> List[Tuple[str, int]]:
        with self._lock:
            return self._db.execute(
                "SELECT key, used FROM usage WHERE day=? AND key != '__global__' "
                "ORDER BY used DESC LIMIT ?", (day, limit),
            ).fetchall()

    def close(self) -> None:
        with self._lock:
            self._db.close()
