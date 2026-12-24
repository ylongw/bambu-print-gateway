# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unified SQLite connection lifecycle & WAL management for gateway state stores."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

_WAL_LOCK = threading.Lock()
_WAL_INITIALIZED: set[str] = set()


def _ensure_wal_once(conn: sqlite3.Connection, db_key: str) -> None:
    if db_key in _WAL_INITIALIZED:
        return
    with _WAL_LOCK:
        if db_key in _WAL_INITIALIZED:
            return
        conn.execute("PRAGMA journal_mode=WAL")
        _WAL_INITIALIZED.add(db_key)


@contextmanager
def open_sqlite(db_path: Path, *, timeout: float = 15.0) -> Iterator[sqlite3.Connection]:
    """Open a SQLite connection with WAL + busy_timeout, commit/rollback transaction, and ALWAYS close."""
    resolved = str(Path(db_path).resolve())
    conn = sqlite3.connect(db_path, timeout=timeout)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute(f"PRAGMA busy_timeout={int(timeout * 1000)}")
        _ensure_wal_once(conn, resolved)
        conn.execute("PRAGMA synchronous=NORMAL")
        with conn:
            yield conn
    finally:
        conn.close()


def checkpoint_wal(db_path: Path, *, mode: str = "PASSIVE") -> tuple[int, int, int] | None:
    """Run a best-effort SQLite WAL checkpoint (`PASSIVE`, `FULL`, `RESTART`, or `TRUNCATE`)."""
    valid_modes = {"PASSIVE", "FULL", "RESTART", "TRUNCATE"}
    norm_mode = mode.upper()
    if norm_mode not in valid_modes:
        raise ValueError(f"Unsupported WAL checkpoint mode: {mode!r}")
    if not Path(db_path).exists():
        return None
    with open_sqlite(db_path) as conn:
        row = conn.execute(f"PRAGMA wal_checkpoint({norm_mode})").fetchone()
        if row is None:
            return None
        return (int(row[0]), int(row[1]), int(row[2]))
