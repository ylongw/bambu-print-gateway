# SPDX-License-Identifier: AGPL-3.0-or-later
"""Per-printer concurrency locking, SQLite job/upload ledger, and redacted JSONL audit log."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import threading
import time
import uuid
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from bambu_lan_cli.safety import private_fields

from .database import open_sqlite

CST = timezone(timedelta(hours=8))


def now_cst_iso() -> str:
    return datetime.now(CST).isoformat(timespec="seconds")


class PrinterBusyError(RuntimeError):
    """Raised when another request currently holds the exclusive write lock."""

    def __init__(self, printer: str, holder_user: str, holder_action: str, acquired_at: str):
        self.printer = printer
        self.holder_user = holder_user
        self.holder_action = holder_action
        self.acquired_at = acquired_at
        super().__init__(
            f"打印机 {printer} 正被 {holder_user} 执行 {holder_action}（开始于 {acquired_at}），请稍后重试"
        )


@dataclass
class _LockSlot:
    lock: threading.Lock
    holder_user: str = ""
    holder_action: str = ""
    acquired_at: str = ""


class PrinterLockManager:
    """Non-blocking per-printer mutex that reports who currently holds the lock."""

    def __init__(self) -> None:
        self._guard = threading.Lock()
        self._slots: dict[str, _LockSlot] = {}

    def _slot(self, printer: str) -> _LockSlot:
        with self._guard:
            slot = self._slots.get(printer)
            if slot is None:
                slot = _LockSlot(lock=threading.Lock())
                self._slots[printer] = slot
            return slot

    def current_holder(self, printer: str) -> dict[str, str] | None:
        slot = self._slot(printer)
        if not slot.lock.locked():
            return None
        return {
            "user": slot.holder_user,
            "action": slot.holder_action,
            "acquired_at": slot.acquired_at,
        }

    @contextmanager
    def acquire(self, printer: str, user: str, action: str):
        slot = self._slot(printer)
        if not slot.lock.acquire(blocking=False):
            raise PrinterBusyError(
                printer=printer,
                holder_user=slot.holder_user or "unknown",
                holder_action=slot.holder_action or "write",
                acquired_at=slot.acquired_at or now_cst_iso(),
            )
        slot.holder_user = user
        slot.holder_action = action
        slot.acquired_at = now_cst_iso()
        try:
            yield
        finally:
            slot.holder_user = ""
            slot.holder_action = ""
            slot.acquired_at = ""
            slot.lock.release()


@dataclass(frozen=True)
class UploadSession:
    upload_id: str
    owner: str
    printer: str
    remote_name: str
    total_bytes: int
    chunk_size: int
    expected_sha256: str
    plate: int
    allow_brim: bool
    created_at: str
    expires_at: float
    session_dir: Path
    storage: str | None = None
    status: str = "open"
    allow_plate_mismatch: bool = False
    allow_quality_warnings: bool = False


class GatewayStateStore:
    """Lightweight SQLite state store + append-only redacted JSONL audit log."""

    def __init__(
        self,
        state_dir: Path,
        *,
        audit_max_bytes: int = 10 * 1024 * 1024,
        audit_max_backups: int = 5,
    ):
        self.state_dir = state_dir
        self.uploads_root = state_dir / "uploads"
        self.tmp_root = self.uploads_root / ".tmp"
        self.db_path = state_dir / "gateway.sqlite3"
        self.audit_path = state_dir / "audit.jsonl"
        self.audit_max_bytes = max(0, int(audit_max_bytes))
        self.audit_max_backups = max(1, int(audit_max_backups))
        self._db_lock = threading.Lock()
        self._audit_lock = threading.Lock()

        self.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.uploads_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.tmp_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._init_db()
        self.cleanup_expired_sessions()

    def _connect(self) -> AbstractContextManager[sqlite3.Connection]:
        return open_sqlite(self.db_path)

    def _init_db(self) -> None:
        with self._db_lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS printer_plates (
                    printer TEXT PRIMARY KEY,
                    plate_id TEXT NOT NULL,
                    updated_by TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    note TEXT
                );

                CREATE TABLE IF NOT EXISTS active_jobs (
                    printer TEXT PRIMARY KEY,
                    owner TEXT NOT NULL,
                    remote_file TEXT NOT NULL,
                    plate INTEGER NOT NULL,
                    ams_mapping TEXT,
                    started_at TEXT NOT NULL,
                    last_action TEXT NOT NULL,
                    last_action_by TEXT NOT NULL,
                    last_action_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS uploaded_files (
                    printer TEXT NOT NULL,
                    remote_name TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    file_bytes INTEGER NOT NULL,
                    audit_json TEXT NOT NULL,
                    uploaded_at TEXT NOT NULL,
                    storage TEXT NOT NULL DEFAULT 'internal',
                    PRIMARY KEY (printer, storage, remote_name)
                );

                CREATE TABLE IF NOT EXISTS upload_sessions (
                    upload_id TEXT PRIMARY KEY,
                    owner TEXT NOT NULL,
                    printer TEXT NOT NULL,
                    remote_name TEXT NOT NULL,
                    total_bytes INTEGER NOT NULL,
                    chunk_size INTEGER NOT NULL,
                    expected_sha256 TEXT NOT NULL,
                    plate INTEGER NOT NULL,
                    allow_brim INTEGER NOT NULL,
                    allow_plate_mismatch INTEGER NOT NULL DEFAULT 0,
                    allow_quality_warnings INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    storage TEXT,
                    status TEXT NOT NULL DEFAULT 'open'
                );
                """
            )
            # Backward-compatible schema migration for existing SQLite databases.
            for table, col_name, col_def in (
                ("uploaded_files", "storage", "storage TEXT NOT NULL DEFAULT 'internal'"),
                ("upload_sessions", "storage", "storage TEXT"),
                ("upload_sessions", "status", "status TEXT NOT NULL DEFAULT 'open'"),
                ("upload_sessions", "allow_plate_mismatch", "allow_plate_mismatch INTEGER NOT NULL DEFAULT 0"),
                ("upload_sessions", "allow_quality_warnings", "allow_quality_warnings INTEGER NOT NULL DEFAULT 0"),
            ):
                cols = {
                    str(r["name"])
                    for r in conn.execute(f"PRAGMA table_info({table})").fetchall()
                }
                if col_name not in cols:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {col_def}")
            # Recover any stale 'assembling' upload sessions left behind by a prior crash/restart.
            conn.execute("UPDATE upload_sessions SET status='open' WHERE status='assembling'")
            # Migrate legacy uploaded_files PK (printer, remote_name) -> (printer, storage, remote_name)
            uf_info = conn.execute("PRAGMA table_info(uploaded_files)").fetchall()
            pk_cols = {str(r["name"]) for r in uf_info if int(r["pk"] or 0) > 0}
            if pk_cols and "storage" not in pk_cols:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS uploaded_files_v2 (
                        printer TEXT NOT NULL,
                        remote_name TEXT NOT NULL,
                        owner TEXT NOT NULL,
                        sha256 TEXT NOT NULL,
                        file_bytes INTEGER NOT NULL,
                        audit_json TEXT NOT NULL,
                        uploaded_at TEXT NOT NULL,
                        storage TEXT NOT NULL DEFAULT 'internal',
                        PRIMARY KEY (printer, storage, remote_name)
                    );
                    INSERT OR REPLACE INTO uploaded_files_v2
                        (printer, remote_name, owner, sha256, file_bytes, audit_json, uploaded_at, storage)
                    SELECT printer, remote_name, owner, sha256, file_bytes, audit_json, uploaded_at,
                           COALESCE(NULLIF(storage, ''), 'internal')
                    FROM uploaded_files;
                    DROP TABLE uploaded_files;
                    ALTER TABLE uploaded_files_v2 RENAME TO uploaded_files;
                    """
                )

    def get_active_plate(self, printer: str) -> dict[str, Any] | None:
        with self._db_lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM printer_plates WHERE printer=?", (printer,)).fetchone()
            return dict(row) if row else None

    def set_active_plate(
        self, *, printer: str, plate_id: str, updated_by: str, note: str | None = None
    ) -> None:
        with self._db_lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO printer_plates (printer, plate_id, updated_by, updated_at, note)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(printer) DO UPDATE SET
                    plate_id=excluded.plate_id, updated_by=excluded.updated_by,
                    updated_at=excluded.updated_at, note=excluded.note
                """,
                (printer, plate_id, updated_by, now_cst_iso(), note),
            )

    def record_job_start(
        self,
        *,
        printer: str,
        owner: str,
        remote_file: str,
        plate: int,
        ams_mapping: str | None,
    ) -> dict[str, Any]:
        ts = now_cst_iso()
        with self._db_lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO active_jobs (
                    printer, owner, remote_file, plate, ams_mapping,
                    started_at, last_action, last_action_by, last_action_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'start', ?, ?)
                ON CONFLICT(printer) DO UPDATE SET
                    owner=excluded.owner,
                    remote_file=excluded.remote_file,
                    plate=excluded.plate,
                    ams_mapping=excluded.ams_mapping,
                    started_at=excluded.started_at,
                    last_action='start',
                    last_action_by=excluded.last_action_by,
                    last_action_at=excluded.last_action_at
                """,
                (printer, owner, remote_file, plate, ams_mapping, ts, owner, ts),
            )
        return self.get_active_job(printer) or {}

    def record_job_action(self, *, printer: str, actor: str, action: str) -> None:
        ts = now_cst_iso()
        with self._db_lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE active_jobs
                SET last_action=?, last_action_by=?, last_action_at=?
                WHERE printer=?
                """,
                (action, actor, ts, printer),
            )

    def get_active_job(self, printer: str) -> dict[str, Any] | None:
        with self._db_lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM active_jobs WHERE printer=?", (printer,)
            ).fetchone()
            return dict(row) if row else None

    def clear_active_job(self, printer: str, *, expected_remote_file: str | None = None) -> None:
        """Clear active_jobs once a print reaches a terminal state to avoid stale stop/owner flags."""
        with self._db_lock, self._connect() as conn:
            if expected_remote_file:
                conn.execute(
                    "DELETE FROM active_jobs WHERE printer=? AND remote_file=?",
                    (printer, expected_remote_file),
                )
            else:
                conn.execute("DELETE FROM active_jobs WHERE printer=?", (printer,))

    def record_upload(
        self,
        *,
        printer: str,
        remote_name: str,
        owner: str,
        sha256: str,
        file_bytes: int,
        audit: dict[str, Any],
        storage: str = "internal",
    ) -> None:
        ts = now_cst_iso()
        with self._db_lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO uploaded_files (
                    printer, remote_name, owner, sha256, file_bytes, audit_json, uploaded_at, storage
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(printer, storage, remote_name) DO UPDATE SET
                    owner=excluded.owner,
                    sha256=excluded.sha256,
                    file_bytes=excluded.file_bytes,
                    audit_json=excluded.audit_json,
                    uploaded_at=excluded.uploaded_at
                """,
                (
                    printer,
                    remote_name,
                    owner,
                    sha256,
                    file_bytes,
                    json.dumps(private_fields(audit), ensure_ascii=False),
                    ts,
                    storage,
                ),
            )

    def get_upload(
        self, printer: str, remote_name: str, *, storage: str | None = None
    ) -> dict[str, Any] | None:
        with self._db_lock, self._connect() as conn:
            if storage:
                row = conn.execute(
                    "SELECT * FROM uploaded_files WHERE printer=? AND storage=? AND remote_name=?",
                    (printer, storage, remote_name),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    SELECT * FROM uploaded_files
                    WHERE printer=? AND remote_name=?
                    ORDER BY uploaded_at DESC LIMIT 1
                    """,
                    (printer, remote_name),
                ).fetchone()
            if row is None:
                return None
            item = dict(row)
            item["audit"] = json.loads(item.pop("audit_json"))
            return item

    def delete_upload(
        self, printer: str, remote_name: str, *, storage: str | None = None
    ) -> None:
        with self._db_lock, self._connect() as conn:
            if storage:
                conn.execute(
                    "DELETE FROM uploaded_files WHERE printer=? AND storage=? AND remote_name=?",
                    (printer, storage, remote_name),
                )
            else:
                conn.execute(
                    "DELETE FROM uploaded_files WHERE printer=? AND remote_name=?",
                    (printer, remote_name),
                )

    def create_upload_session(
        self,
        *,
        owner: str,
        printer: str,
        remote_name: str,
        total_bytes: int,
        chunk_size: int,
        expected_sha256: str,
        plate: int,
        allow_brim: bool,
        ttl_seconds: int,
        storage: str | None = None,
        allow_plate_mismatch: bool = False,
        allow_quality_warnings: bool = False,
    ) -> UploadSession:
        self.cleanup_expired_sessions()
        upload_id = uuid.uuid4().hex
        created_at = now_cst_iso()
        expires_at = time.time() + ttl_seconds
        session_dir = self.uploads_root / upload_id
        session_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self._db_lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO upload_sessions (
                    upload_id, owner, printer, remote_name, total_bytes, chunk_size,
                    expected_sha256, plate, allow_brim, created_at, expires_at, storage,
                    allow_plate_mismatch, allow_quality_warnings
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    upload_id,
                    owner,
                    printer,
                    remote_name,
                    total_bytes,
                    chunk_size,
                    expected_sha256,
                    plate,
                    int(allow_brim),
                    created_at,
                    expires_at,
                    storage,
                    int(allow_plate_mismatch),
                    int(allow_quality_warnings),
                ),
            )
        return UploadSession(
            upload_id=upload_id,
            owner=owner,
            printer=printer,
            remote_name=remote_name,
            total_bytes=total_bytes,
            chunk_size=chunk_size,
            expected_sha256=expected_sha256,
            plate=plate,
            allow_brim=allow_brim,
            allow_plate_mismatch=allow_plate_mismatch,
            allow_quality_warnings=allow_quality_warnings,
            created_at=created_at,
            expires_at=expires_at,
            session_dir=session_dir,
            storage=storage,
        )

    def _row_to_upload_session(self, row: sqlite3.Row) -> UploadSession:
        return UploadSession(
            upload_id=row["upload_id"],
            owner=row["owner"],
            printer=row["printer"],
            remote_name=row["remote_name"],
            total_bytes=int(row["total_bytes"]),
            chunk_size=int(row["chunk_size"]),
            expected_sha256=row["expected_sha256"],
            plate=int(row["plate"]),
            allow_brim=bool(row["allow_brim"]),
            allow_plate_mismatch=bool(row["allow_plate_mismatch"]),
            allow_quality_warnings=bool(row["allow_quality_warnings"]),
            created_at=row["created_at"],
            expires_at=float(row["expires_at"]),
            session_dir=self.uploads_root / row["upload_id"],
            storage=row["storage"],
            status=str(row["status"] or "open"),
        )

    def get_upload_session(self, upload_id: str) -> UploadSession | None:
        if not upload_id or len(upload_id) != 32 or not all(c in "0123456789abcdef" for c in upload_id):
            return None
        expired_dir: Path | None = None
        with self._db_lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM upload_sessions WHERE upload_id=?", (upload_id,)
            ).fetchone()
            if row is None:
                return None
            status = str(row["status"] or "open")
            if status != "assembling" and float(row["expires_at"]) < time.time():
                # Delete expired row inside the existing lock/transaction (no nested lock acquisition!).
                conn.execute("DELETE FROM upload_sessions WHERE upload_id=?", (upload_id,))
                expired_dir = self.uploads_root / upload_id
            else:
                return self._row_to_upload_session(row)
        if expired_dir is not None:
            shutil.rmtree(expired_dir, ignore_errors=True)
        return None

    def claim_upload_session_for_assembly(
        self, upload_id: str, owner: str
    ) -> tuple[UploadSession | None, str]:
        """Atomically transition an upload session from open -> assembling."""
        if not upload_id or len(upload_id) != 32 or not all(c in "0123456789abcdef" for c in upload_id):
            return None, "NOT_FOUND"
        expired_dir: Path | None = None
        result: tuple[UploadSession | None, str] = (None, "NOT_FOUND")
        with self._db_lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM upload_sessions WHERE upload_id=?", (upload_id,)
            ).fetchone()
            if row is None:
                return None, "NOT_FOUND"
            status = str(row["status"] or "open")
            if status != "assembling" and float(row["expires_at"]) < time.time():
                conn.execute("DELETE FROM upload_sessions WHERE upload_id=?", (upload_id,))
                expired_dir = self.uploads_root / upload_id
            elif str(row["owner"]) != owner:
                result = (None, "FORBIDDEN")
            elif status == "assembling":
                result = (None, "ALREADY_ASSEMBLING")
            else:
                cur = conn.execute(
                    "UPDATE upload_sessions SET status='assembling' WHERE upload_id=? AND status='open'",
                    (upload_id,),
                )
                if cur.rowcount != 1:
                    result = (None, "ALREADY_ASSEMBLING")
                else:
                    row2 = conn.execute(
                        "SELECT * FROM upload_sessions WHERE upload_id=?", (upload_id,)
                    ).fetchone()
                    result = (self._row_to_upload_session(row2), "OK") if row2 else (None, "NOT_FOUND")
        if expired_dir is not None:
            shutil.rmtree(expired_dir, ignore_errors=True)
        return result

    def release_upload_session_from_assembly(self, upload_id: str) -> None:
        """Return an assembling session to open on recoverable errors (e.g. printer lock busy)."""
        with self._db_lock, self._connect() as conn:
            conn.execute(
                "UPDATE upload_sessions SET status='open' WHERE upload_id=? AND status='assembling'",
                (upload_id,),
            )

    def delete_upload_session(self, upload_id: str) -> None:
        with self._db_lock, self._connect() as conn:
            conn.execute("DELETE FROM upload_sessions WHERE upload_id=?", (upload_id,))
        shutil.rmtree(self.uploads_root / upload_id, ignore_errors=True)

    def cleanup_expired_sessions(self, *, orphan_grace_seconds: float = 300.0) -> int:
        now = time.time()
        with self._db_lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT upload_id FROM upload_sessions WHERE status != 'assembling' AND expires_at < ?",
                (now,),
            ).fetchall()
            expired_ids = [str(r["upload_id"]) for r in rows]
            if expired_ids:
                conn.executemany(
                    "DELETE FROM upload_sessions WHERE upload_id=?",
                    [(uid,) for uid in expired_ids],
                )
            active_rows = conn.execute("SELECT upload_id FROM upload_sessions").fetchall()
            active_ids = {str(r["upload_id"]) for r in active_rows}
        for uid in expired_ids:
            shutil.rmtree(self.uploads_root / uid, ignore_errors=True)

        # Also purge orphaned temp files/directories left behind after crashes (respect grace window).
        orphan_removed = 0
        if self.uploads_root.is_dir():
            for child in self.uploads_root.iterdir():
                if child.name == ".tmp" or child.name in active_ids:
                    continue
                try:
                    age = now - child.stat().st_mtime
                except OSError:
                    continue
                if age < orphan_grace_seconds:
                    continue
                try:
                    if child.is_dir():
                        shutil.rmtree(child, ignore_errors=True)
                    else:
                        child.unlink(missing_ok=True)
                    orphan_removed += 1
                except OSError:
                    pass
        if self.tmp_root.is_dir():
            for child in self.tmp_root.iterdir():
                try:
                    age = now - child.stat().st_mtime
                except OSError:
                    continue
                if age < orphan_grace_seconds:
                    continue
                try:
                    if child.is_dir():
                        shutil.rmtree(child, ignore_errors=True)
                    else:
                        child.unlink(missing_ok=True)
                    orphan_removed += 1
                except OSError:
                    pass
        return len(expired_ids) + orphan_removed

    def _rotate_audit_locked(self) -> None:
        if self.audit_max_bytes <= 0 or not self.audit_path.is_file():
            return
        try:
            size = self.audit_path.stat().st_size
        except OSError:
            return
        if size < self.audit_max_bytes:
            return
        for idx in range(self.audit_max_backups, 0, -1):
            src = self.audit_path if idx == 1 else self.audit_path.with_name(f"{self.audit_path.name}.{idx - 1}")
            dst = self.audit_path.with_name(f"{self.audit_path.name}.{idx}")
            if idx == self.audit_max_backups and dst.exists():
                dst.unlink(missing_ok=True)
            if src.exists():
                try:
                    os.replace(src, dst)
                except OSError:
                    pass

    def append_audit(
        self,
        *,
        ingress: str,
        user: str,
        printer: str | None,
        action: str,
        ok: bool,
        detail: dict[str, Any] | None = None,
    ) -> None:
        entry = {
            "ts": now_cst_iso(),
            "ingress": ingress,
            "user": user,
            "printer": printer,
            "action": action,
            "ok": ok,
            "detail": private_fields(detail or {}),
        }
        line = json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n"
        with self._audit_lock:
            self._rotate_audit_locked()
            with self.audit_path.open("a", encoding="utf-8") as stream:
                stream.write(line)
