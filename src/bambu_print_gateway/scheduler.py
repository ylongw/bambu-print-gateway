# SPDX-License-Identifier: AGPL-3.0-or-later
"""SQLite-persisted scheduled print queue with crash-safe single-fire dispatch.

Safety invariants:
- Persisted in gateway.sqlite3 (`scheduled_jobs`) so pending schedules survive restarts.
- Atomic SQLite claim (`pending` -> `running`) ensures a job fires at most once.
- Never bypasses GatewayEngine.start_job() (mutex, FINISH bed-clear guard, nozzle/AMS
  material check, TCP 6000 file verification, filament tracking, audit log).
- Never auto-retries PRINT_ACK_TIMEOUT or container restarts mid-dispatch (`uncertain` state).
- Zero MQTT traffic while idle; only checks the printer once a job reaches `run_at`.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import threading
import time
import uuid
from collections.abc import Callable
from contextlib import AbstractContextManager
from datetime import datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .database import open_sqlite
from .state import CST, now_cst_iso

if TYPE_CHECKING:
    from .engine import GatewayEngine

_LOG = logging.getLogger("bambu_print_gateway")

VALID_SCHEDULE_STATUSES = (
    "pending",
    "running",
    "succeeded",
    "failed",
    "cancelled",
    "expired",
    "uncertain",
)
TERMINAL_SCHEDULE_STATUSES = frozenset(
    {"succeeded", "failed", "cancelled", "expired", "uncertain"}
)
VALID_ON_BUSY = ("fail", "wait")

MIN_SCHEDULE_LEAD_SECONDS = 5
MAX_SCHEDULE_HORIZON_SECONDS = 30 * 86400
MIN_GRACE_SECONDS = 60
MAX_GRACE_SECONDS = 86400
DEFAULT_GRACE_SECONDS = 1800
MAX_PENDING_PER_PRINTER = 20

_RETRY_INTERVAL_BUSY_WAIT_SEC = 30.0
_RETRY_INTERVAL_LOCKED_SEC = 15.0
_MAX_LOCKED_RETRIES = 4
_SCHEDULE_ID_RE = re.compile(r"^sch_[0-9a-f]{12}$")


def parse_schedule_time(
    *,
    run_at: str | None = None,
    delay_minutes: float | None = None,
    now_epoch: float | None = None,
) -> tuple[str, float]:
    """Parse `run_at` (ISO-8601 or CST YYYY-MM-DD HH:MM[:SS]) or `delay_minutes` into (cst_iso, epoch)."""
    now_ts = time.time() if now_epoch is None else float(now_epoch)
    now_dt = datetime.fromtimestamp(now_ts, tz=CST)

    has_run_at = bool(run_at and str(run_at).strip())
    has_delay = delay_minutes is not None
    if has_run_at and has_delay:
        raise ValueError("run_at 与 delay_minutes 只能二选一，请勿同时传入")
    if not has_run_at and not has_delay:
        raise ValueError("必须指定预约时间 run_at 或相对延迟 delay_minutes")

    if has_delay:
        try:
            mins = float(delay_minutes)  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise ValueError("delay_minutes 必须为有效数字") from exc
        if mins <= 0:
            raise ValueError("delay_minutes 必须大于 0")
        target_dt = now_dt + timedelta(minutes=mins)
    else:
        raw = str(run_at).strip()
        # Allow trailing 'Z' for UTC ISO-8601
        norm = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
        dt: datetime | None = None
        try:
            dt = datetime.fromisoformat(norm)
        except ValueError:
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y/%m/%d %H:%M:%S", "%Y/%m/%d %H:%M"):
                try:
                    dt = datetime.strptime(raw, fmt)
                    break
                except ValueError:
                    continue
        if dt is None:
            raise ValueError(
                "run_at 时间格式无效，请使用 ISO-8601（如 2026-12-22T09:00:00+08:00）或北京时间 YYYY-MM-DD HH:MM"
            )
        if dt.tzinfo is None:
            target_dt = dt.replace(tzinfo=CST)
        else:
            target_dt = dt.astimezone(CST)

    target_epoch = target_dt.timestamp()
    delta = target_epoch - now_ts
    if delta < MIN_SCHEDULE_LEAD_SECONDS:
        raise ValueError(f"预约时间至少需晚于当前时间 {MIN_SCHEDULE_LEAD_SECONDS} 秒")
    if delta > MAX_SCHEDULE_HORIZON_SECONDS:
        raise ValueError("预约时间不能超过未来 30 天")

    return target_dt.isoformat(timespec="seconds"), round(target_epoch, 3)


def _format_epoch_cst(epoch: float | None) -> str | None:
    if epoch is None:
        return None
    return datetime.fromtimestamp(float(epoch), tz=CST).isoformat(timespec="seconds")


class ScheduleStore:
    """Thread-safe SQLite repository for `scheduled_jobs` inside gateway.sqlite3."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> AbstractContextManager[sqlite3.Connection]:
        return open_sqlite(self.db_path)

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scheduled_jobs (
                    schedule_id TEXT PRIMARY KEY,
                    printer TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    ingress TEXT NOT NULL,
                    remote_file TEXT NOT NULL,
                    storage TEXT,
                    plate INTEGER NOT NULL DEFAULT 1,
                    ams_mapping TEXT,
                    flow_cali INTEGER NOT NULL DEFAULT 1,
                    bed_leveling INTEGER NOT NULL DEFAULT 1,
                    vibration_cali INTEGER NOT NULL DEFAULT 1,
                    timelapse INTEGER NOT NULL DEFAULT 0,
                    bed_cleared_confirmed INTEGER NOT NULL DEFAULT 0,
                    skip_material_check INTEGER NOT NULL DEFAULT 0,
                    run_at TEXT NOT NULL,
                    run_at_epoch REAL NOT NULL,
                    next_attempt_epoch REAL NOT NULL,
                    grace_seconds INTEGER NOT NULL DEFAULT 1800,
                    on_busy TEXT NOT NULL DEFAULT 'fail',
                    note TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'pending',
                    attempt_count INTEGER NOT NULL DEFAULT 0,
                    last_attempt_at TEXT,
                    last_error TEXT,
                    last_error_code TEXT,
                    last_error_hint TEXT,
                    started_job_json TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    completed_at TEXT,
                    cancelled_by TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_scheduled_jobs_status_due
                    ON scheduled_jobs(status, next_attempt_epoch);
                CREATE INDEX IF NOT EXISTS idx_scheduled_jobs_printer_status
                    ON scheduled_jobs(printer, status, run_at_epoch);
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        started_job = None
        if row["started_job_json"]:
            try:
                started_job = json.loads(row["started_job_json"])
            except ValueError:
                started_job = None
        return {
            "schedule_id": str(row["schedule_id"]),
            "printer": str(row["printer"]),
            "owner": str(row["owner"]),
            "ingress": str(row["ingress"]),
            "status": str(row["status"]),
            "run_at": str(row["run_at"]),
            "run_at_epoch": float(row["run_at_epoch"]),
            "next_attempt_at": _format_epoch_cst(float(row["next_attempt_epoch"]))
            if row["status"] == "pending"
            else None,
            "grace_seconds": int(row["grace_seconds"]),
            "on_busy": str(row["on_busy"]),
            "note": str(row["note"] or ""),
            "job_params": {
                "remote_file": str(row["remote_file"]),
                "storage": row["storage"],
                "plate": int(row["plate"]),
                "ams_mapping": row["ams_mapping"],
                "flow_cali": bool(row["flow_cali"]),
                "bed_leveling": bool(row["bed_leveling"]),
                "vibration_cali": bool(row["vibration_cali"]),
                "timelapse": bool(row["timelapse"]),
                "bed_cleared_confirmed": bool(row["bed_cleared_confirmed"]),
                "skip_material_check": bool(row["skip_material_check"]),
            },
            "attempt_count": int(row["attempt_count"]),
            "last_attempt_at": row["last_attempt_at"],
            "last_error": row["last_error"],
            "last_error_code": row["last_error_code"],
            "last_error_hint": row["last_error_hint"],
            "started_job": started_job,
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
            "completed_at": row["completed_at"],
            "cancelled_by": row["cancelled_by"],
        }

    def recover_interrupted_running(self) -> list[str]:
        """Mark any leftover `running` schedules from an abrupt crash as `uncertain` (never auto-retry)."""
        ts = now_cst_iso()
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT schedule_id FROM scheduled_jobs WHERE status='running'"
            ).fetchall()
            ids = [str(r["schedule_id"]) for r in rows]
            if ids:
                conn.executemany(
                    """
                    UPDATE scheduled_jobs
                    SET status='uncertain',
                        last_error='网关在发起定时打印期间重启，结果未知，未自动重试',
                        last_error_code='GATEWAY_RESTARTED_DURING_START',
                        last_error_hint='请先调用 status 确认打印机是否已起印，切勿盲目重发',
                        updated_at=?,
                        completed_at=?
                    WHERE schedule_id=? AND status='running'
                    """,
                    [(ts, ts, sid) for sid in ids],
                )
        return ids

    def count_pending(self, printer: str) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM scheduled_jobs WHERE printer=? AND status='pending'",
                (printer,),
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def has_conflicting_slot(
        self,
        printer: str,
        run_at_epoch: float,
        *,
        exclude_schedule_id: str | None = None,
        min_gap_seconds: float = 60.0,
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            if exclude_schedule_id:
                row = conn.execute(
                    """
                    SELECT * FROM scheduled_jobs
                    WHERE printer=? AND status='pending' AND schedule_id != ?
                      AND ABS(run_at_epoch - ?) < ?
                    ORDER BY run_at_epoch ASC LIMIT 1
                    """,
                    (printer, exclude_schedule_id, run_at_epoch, min_gap_seconds),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    SELECT * FROM scheduled_jobs
                    WHERE printer=? AND status='pending'
                      AND ABS(run_at_epoch - ?) < ?
                    ORDER BY run_at_epoch ASC LIMIT 1
                    """,
                    (printer, run_at_epoch, min_gap_seconds),
                ).fetchone()
            return self._row_to_dict(row)

    def create_checked(
        self,
        *,
        printer: str,
        owner: str,
        ingress: str,
        remote_file: str,
        storage: str | None,
        plate: int,
        ams_mapping: str | None,
        flow_cali: bool,
        bed_leveling: bool,
        vibration_cali: bool,
        timelapse: bool,
        bed_cleared_confirmed: bool,
        skip_material_check: bool,
        run_at: str,
        run_at_epoch: float,
        grace_seconds: int,
        on_busy: str,
        note: str,
        max_pending: int = MAX_PENDING_PER_PRINTER,
        min_gap_seconds: float = 60.0,
    ) -> tuple[dict[str, Any] | None, str, dict[str, Any] | None]:
        """Atomically validate pending queue cap + 60s slot conflict and INSERT inside one transaction."""
        sid = f"sch_{uuid.uuid4().hex[:12]}"
        ts = now_cst_iso()
        with self._lock, self._connect() as conn:
            cnt_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM scheduled_jobs WHERE printer=? AND status='pending'",
                (printer,),
            ).fetchone()
            if cnt_row and int(cnt_row["cnt"]) >= max_pending:
                return None, "QUEUE_FULL", None
            conflict_row = conn.execute(
                """
                SELECT * FROM scheduled_jobs
                WHERE printer=? AND status='pending' AND ABS(run_at_epoch - ?) < ?
                ORDER BY run_at_epoch ASC LIMIT 1
                """,
                (printer, run_at_epoch, min_gap_seconds),
            ).fetchone()
            if conflict_row is not None:
                return None, "TIME_CONFLICT", self._row_to_dict(conflict_row)
            conn.execute(
                """
                INSERT INTO scheduled_jobs (
                    schedule_id, printer, owner, ingress, remote_file, storage, plate,
                    ams_mapping, flow_cali, bed_leveling, vibration_cali, timelapse,
                    bed_cleared_confirmed, skip_material_check,
                    run_at, run_at_epoch, next_attempt_epoch, grace_seconds, on_busy, note,
                    status, attempt_count, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?)
                """,
                (
                    sid,
                    printer,
                    owner,
                    ingress,
                    remote_file,
                    storage,
                    plate,
                    ams_mapping,
                    int(flow_cali),
                    int(bed_leveling),
                    int(vibration_cali),
                    int(timelapse),
                    int(bed_cleared_confirmed),
                    int(skip_material_check),
                    run_at,
                    run_at_epoch,
                    run_at_epoch,
                    grace_seconds,
                    on_busy,
                    note,
                    ts,
                    ts,
                ),
            )
            created = conn.execute(
                "SELECT * FROM scheduled_jobs WHERE schedule_id=?", (sid,)
            ).fetchone()
            return self._row_to_dict(created), "OK", None

    def create(
        self,
        *,
        printer: str,
        owner: str,
        ingress: str,
        remote_file: str,
        storage: str | None,
        plate: int,
        ams_mapping: str | None,
        flow_cali: bool,
        bed_leveling: bool,
        vibration_cali: bool,
        timelapse: bool,
        bed_cleared_confirmed: bool,
        skip_material_check: bool,
        run_at: str,
        run_at_epoch: float,
        grace_seconds: int,
        on_busy: str,
        note: str,
    ) -> dict[str, Any]:
        sid = f"sch_{uuid.uuid4().hex[:12]}"
        ts = now_cst_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scheduled_jobs (
                    schedule_id, printer, owner, ingress, remote_file, storage, plate,
                    ams_mapping, flow_cali, bed_leveling, vibration_cali, timelapse,
                    bed_cleared_confirmed, skip_material_check,
                    run_at, run_at_epoch, next_attempt_epoch, grace_seconds, on_busy, note,
                    status, attempt_count, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?)
                """,
                (
                    sid,
                    printer,
                    owner,
                    ingress,
                    remote_file,
                    storage,
                    plate,
                    ams_mapping,
                    int(flow_cali),
                    int(bed_leveling),
                    int(vibration_cali),
                    int(timelapse),
                    int(bed_cleared_confirmed),
                    int(skip_material_check),
                    run_at,
                    run_at_epoch,
                    run_at_epoch,
                    grace_seconds,
                    on_busy,
                    note,
                    ts,
                    ts,
                ),
            )
            row = conn.execute(
                "SELECT * FROM scheduled_jobs WHERE schedule_id=?", (sid,)
            ).fetchone()
            out = self._row_to_dict(row)
            assert out is not None
            return out

    def get(self, schedule_id: str) -> dict[str, Any] | None:
        if not _SCHEDULE_ID_RE.fullmatch(str(schedule_id or "")):
            return None
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM scheduled_jobs WHERE schedule_id=?", (schedule_id,)
            ).fetchone()
            return self._row_to_dict(row)

    def list_jobs(
        self,
        *,
        printer: str | None = None,
        status: str = "all",
        limit: int = 50,
    ) -> tuple[list[dict[str, Any]], dict[str, int]]:
        where: list[str] = []
        params: list[Any] = []
        if printer:
            where.append("printer=?")
            params.append(printer)
        if status and status != "all":
            where.append("status=?")
            params.append(status)

        where_sql = f"WHERE {' AND '.join(where)}" if where else ""
        count_where = "WHERE printer=?" if printer else ""
        count_params = [printer] if printer else []

        with self._lock, self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM scheduled_jobs
                {where_sql}
                ORDER BY
                    CASE WHEN status IN ('pending', 'running') THEN 0 ELSE 1 END ASC,
                    CASE WHEN status IN ('pending', 'running') THEN run_at_epoch ELSE -run_at_epoch END ASC
                LIMIT ?
                """,
                [*params, limit],
            ).fetchall()
            cnt_rows = conn.execute(
                f"SELECT status, COUNT(*) AS cnt FROM scheduled_jobs {count_where} GROUP BY status",
                count_params,
            ).fetchall()

        counts = {s: 0 for s in VALID_SCHEDULE_STATUSES}
        for cr in cnt_rows:
            s = str(cr["status"])
            if s in counts:
                counts[s] = int(cr["cnt"])
        items = [self._row_to_dict(r) for r in rows]
        return [i for i in items if i is not None], counts

    def update_pending(self, schedule_id: str, updates: dict[str, Any]) -> dict[str, Any] | None:
        if not _SCHEDULE_ID_RE.fullmatch(str(schedule_id or "")):
            return None
        allowed = {
            "remote_file",
            "storage",
            "plate",
            "ams_mapping",
            "flow_cali",
            "bed_leveling",
            "vibration_cali",
            "timelapse",
            "bed_cleared_confirmed",
            "skip_material_check",
            "run_at",
            "run_at_epoch",
            "next_attempt_epoch",
            "grace_seconds",
            "on_busy",
            "note",
        }
        clean = {k: v for k, v in updates.items() if k in allowed}
        if not clean:
            return self.get(schedule_id)
        ts = now_cst_iso()
        clean["updated_at"] = ts
        set_clause = ", ".join(f"{k}=?" for k in clean)
        vals = list(clean.values())
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                f"UPDATE scheduled_jobs SET {set_clause} WHERE schedule_id=? AND status='pending'",
                [*vals, schedule_id],
            )
            if cur.rowcount != 1:
                return None
            row = conn.execute(
                "SELECT * FROM scheduled_jobs WHERE schedule_id=?", (schedule_id,)
            ).fetchone()
            return self._row_to_dict(row)

    def cancel_pending(self, schedule_id: str, *, actor: str) -> dict[str, Any] | None:
        if not _SCHEDULE_ID_RE.fullmatch(str(schedule_id or "")):
            return None
        ts = now_cst_iso()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE scheduled_jobs
                SET status='cancelled', cancelled_by=?, updated_at=?, completed_at=?
                WHERE schedule_id=? AND status='pending'
                """,
                (actor, ts, ts, schedule_id),
            )
            if cur.rowcount != 1:
                return None
            row = conn.execute(
                "SELECT * FROM scheduled_jobs WHERE schedule_id=?", (schedule_id,)
            ).fetchone()
            return self._row_to_dict(row)

    def purge_terminal(self, schedule_id: str) -> bool:
        if not _SCHEDULE_ID_RE.fullmatch(str(schedule_id or "")):
            return False
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM scheduled_jobs
                WHERE schedule_id=? AND status NOT IN ('pending', 'running')
                """,
                (schedule_id,),
            )
            return cur.rowcount == 1

    def claim_due_job(self, now_epoch: float) -> dict[str, Any] | None:
        """Atomically claim the earliest due `pending` job (one per tick) for execution."""
        ts = now_cst_iso()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM scheduled_jobs
                WHERE status='pending' AND next_attempt_epoch <= ?
                ORDER BY run_at_epoch ASC, created_at ASC
                LIMIT 1
                """,
                (now_epoch,),
            ).fetchone()
            if row is None:
                return None
            sid = str(row["schedule_id"])
            run_at_epoch = float(row["run_at_epoch"])
            grace = int(row["grace_seconds"])
            if now_epoch > run_at_epoch + grace:
                conn.execute(
                    """
                    UPDATE scheduled_jobs
                    SET status='expired',
                        last_error=?,
                        last_error_code='SCHEDULE_EXPIRED',
                        last_error_hint='已超过预约宽限期，未自动起印；如需打印请重新预约或手动起印',
                        updated_at=?,
                        completed_at=?
                    WHERE schedule_id=? AND status='pending'
                    """,
                    (
                        f"已超过预约执行窗口（宽限 {grace} 秒），跳过执行",
                        ts,
                        ts,
                        sid,
                    ),
                )
                exp_row = conn.execute(
                    "SELECT * FROM scheduled_jobs WHERE schedule_id=?", (sid,)
                ).fetchone()
                return self._row_to_dict(exp_row)

            cur = conn.execute(
                """
                UPDATE scheduled_jobs
                SET status='running',
                    attempt_count=attempt_count + 1,
                    last_attempt_at=?,
                    updated_at=?
                WHERE schedule_id=? AND status='pending'
                """,
                (ts, ts, sid),
            )
            if cur.rowcount != 1:
                return None
            claimed = conn.execute(
                "SELECT * FROM scheduled_jobs WHERE schedule_id=?", (sid,)
            ).fetchone()
            return self._row_to_dict(claimed)

    def claim_specific_pending(self, schedule_id: str) -> dict[str, Any] | None:
        """Atomically claim a specific `pending` job for immediate `run-now` execution."""
        if not _SCHEDULE_ID_RE.fullmatch(str(schedule_id or "")):
            return None
        ts = now_cst_iso()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE scheduled_jobs
                SET status='running',
                    attempt_count=attempt_count + 1,
                    last_attempt_at=?,
                    updated_at=?
                WHERE schedule_id=? AND status='pending'
                """,
                (ts, ts, schedule_id),
            )
            if cur.rowcount != 1:
                return None
            row = conn.execute(
                "SELECT * FROM scheduled_jobs WHERE schedule_id=?", (schedule_id,)
            ).fetchone()
            return self._row_to_dict(row)

    def mark_succeeded(self, schedule_id: str, started_result: dict[str, Any]) -> dict[str, Any]:
        ts = now_cst_iso()
        summary = {
            "printer": started_result.get("printer"),
            "storage": started_result.get("storage"),
            "remote_path": started_result.get("remote_path"),
            "job": started_result.get("job"),
        }
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE scheduled_jobs
                SET status='succeeded',
                    last_error=NULL,
                    last_error_code=NULL,
                    last_error_hint=NULL,
                    started_job_json=?,
                    updated_at=?,
                    completed_at=?
                WHERE schedule_id=?
                """,
                (json.dumps(summary, ensure_ascii=False), ts, ts, schedule_id),
            )
            row = conn.execute(
                "SELECT * FROM scheduled_jobs WHERE schedule_id=?", (schedule_id,)
            ).fetchone()
            out = self._row_to_dict(row)
            assert out is not None
            return out

    def mark_deferred(
        self,
        schedule_id: str,
        *,
        next_attempt_epoch: float,
        error: str,
        code: str,
        hint: str | None = None,
        invalidate_bed_cleared: bool = False,
    ) -> dict[str, Any]:
        ts = now_cst_iso()
        with self._lock, self._connect() as conn:
            if invalidate_bed_cleared:
                conn.execute(
                    """
                    UPDATE scheduled_jobs
                    SET status='pending',
                        next_attempt_epoch=?,
                        bed_cleared_confirmed=0,
                        last_error=?,
                        last_error_code=?,
                        last_error_hint=?,
                        updated_at=?
                    WHERE schedule_id=?
                    """,
                    (next_attempt_epoch, error, code, hint, ts, schedule_id),
                )
            else:
                conn.execute(
                    """
                    UPDATE scheduled_jobs
                    SET status='pending',
                        next_attempt_epoch=?,
                        last_error=?,
                        last_error_code=?,
                        last_error_hint=?,
                        updated_at=?
                    WHERE schedule_id=?
                    """,
                    (next_attempt_epoch, error, code, hint, ts, schedule_id),
                )
            row = conn.execute(
                "SELECT * FROM scheduled_jobs WHERE schedule_id=?", (schedule_id,)
            ).fetchone()
            out = self._row_to_dict(row)
            assert out is not None
            return out

    def restore_pending_after_rejection(
        self,
        schedule_id: str,
        *,
        error: str,
        code: str,
        hint: str | None = None,
    ) -> dict[str, Any] | None:
        """Keep a schedule `pending` when an explicit `run-now` was rejected before dispatch."""
        ts = now_cst_iso()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE scheduled_jobs
                SET status='pending',
                    last_error=?,
                    last_error_code=?,
                    last_error_hint=?,
                    updated_at=?
                WHERE schedule_id=? AND status='running'
                """,
                (error, code, hint, ts, schedule_id),
            )
            if cur.rowcount != 1:
                return None
            row = conn.execute(
                "SELECT * FROM scheduled_jobs WHERE schedule_id=?", (schedule_id,)
            ).fetchone()
            return self._row_to_dict(row)

    def mark_terminal_error(
        self,
        schedule_id: str,
        *,
        status: str,
        error: str,
        code: str,
        hint: str | None = None,
    ) -> dict[str, Any]:
        if status not in ("failed", "uncertain", "expired"):
            raise ValueError(f"Invalid terminal status: {status}")
        ts = now_cst_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE scheduled_jobs
                SET status=?,
                    last_error=?,
                    last_error_code=?,
                    last_error_hint=?,
                    updated_at=?,
                    completed_at=?
                WHERE schedule_id=?
                """,
                (status, error, code, hint, ts, ts, schedule_id),
            )
            row = conn.execute(
                "SELECT * FROM scheduled_jobs WHERE schedule_id=?", (schedule_id,)
            ).fetchone()
            out = self._row_to_dict(row)
            assert out is not None
            return out

    def prune_terminal_older_than(self, days: int = 90) -> int:
        """Delete terminal scheduled_jobs rows older than `days` to bound SQLite growth."""
        if days <= 0:
            return 0
        cutoff_iso = (datetime.now(CST) - timedelta(days=days)).isoformat(timespec="seconds")
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM scheduled_jobs
                WHERE status IN ('succeeded', 'failed', 'cancelled', 'expired', 'uncertain')
                  AND COALESCE(completed_at, updated_at) < ?
                """,
                (cutoff_iso,),
            )
            return int(cur.rowcount or 0)


class ScheduleDispatcher:
    """Executes due scheduled print jobs safely via GatewayEngine.start_job()."""

    def __init__(
        self,
        engine: GatewayEngine,
        store: ScheduleStore,
        *,
        clock: Callable[[], float] = time.time,
    ):
        self.engine = engine
        self.store = store
        self._clock = clock
        self._dispatch_lock = threading.Lock()
        recovered = self.store.recover_interrupted_running()
        for sid in recovered:
            _LOG.warning(
                "%s [WARN] [scheduler] schedule=%s -> uncertain (GATEWAY_RESTARTED_DURING_START)",
                now_cst_iso(),
                sid,
            )

    def execute_claimed(
        self,
        job: dict[str, Any],
        *,
        actor_override: str | None = None,
        ingress_override: str | None = None,
        allow_defer: bool = True,
        now_epoch: float | None = None,
    ) -> dict[str, Any]:
        """Run a previously claimed (`running`) schedule row through GatewayEngine.start_job()."""
        from .engine import GatewayError

        now_ts = self._clock() if now_epoch is None else float(now_epoch)
        sid = job["schedule_id"]
        params = job["job_params"]
        owner = str(job["owner"])
        actor = actor_override or f"schedule:{owner}"
        ingress = ingress_override or "scheduler"

        try:
            start_res = self.engine.start_job(
                printer_name=job["printer"],
                user=owner,
                audit_actor=actor,
                ingress=ingress,
                remote_file=params["remote_file"],
                plate=params["plate"],
                ams_mapping=params["ams_mapping"],
                flow_cali=params["flow_cali"],
                bed_leveling=params["bed_leveling"],
                vibration_cali=params["vibration_cali"],
                timelapse=params["timelapse"],
                bed_cleared_confirmed=params["bed_cleared_confirmed"],
                skip_material_check=params["skip_material_check"],
                storage=params["storage"],
            )
        except GatewayError as exc:
            deadline = float(job["run_at_epoch"]) + int(job["grace_seconds"])
            attempts = int(job["attempt_count"])

            # Never retry ambiguous ACK timeout or any post-dispatch transport error!
            if exc.command_dispatched or exc.code in ("PRINT_ACK_TIMEOUT", "PRINTER_ACK_TIMEOUT"):
                updated = self.store.mark_terminal_error(
                    sid,
                    status="uncertain",
                    error=exc.message,
                    code=exc.code,
                    hint=exc.hint or "起印命令可能已发出，请先查 status 确认打印机状态，切勿盲目重发",
                )
                self._audit_and_log(updated, ok=False)
                return updated

            # Brief retry on transient mutex lock
            if (
                allow_defer
                and exc.code == "PRINTER_LOCKED"
                and attempts < _MAX_LOCKED_RETRIES
                and now_ts + _RETRY_INTERVAL_LOCKED_SEC <= deadline
            ):
                updated = self.store.mark_deferred(
                    sid,
                    next_attempt_epoch=now_ts + _RETRY_INTERVAL_LOCKED_SEC,
                    error=exc.message,
                    code=exc.code,
                    hint="打印机锁被占用，将在 15 秒后重试",
                )
                _LOG.warning(
                    "%s [WARN] [scheduler] schedule=%s printer=%s deferred (%s, attempt=%d)",
                    now_cst_iso(),
                    sid,
                    job["printer"],
                    exc.code,
                    attempts,
                )
                return updated

            # Optional wait-until-idle mode when on_busy == 'wait'.
            # IMPORTANT (physical safety): because another print is currently on the bed,
            # invalidate any stale pre-booked bed_cleared_confirmed so the new finished part
            # cannot be crashed into when that earlier print transitions to FINISH.
            if (
                allow_defer
                and job["on_busy"] == "wait"
                and exc.code == "PRINTER_NOT_IDLE"
                and now_ts + _RETRY_INTERVAL_BUSY_WAIT_SEC <= deadline
            ):
                updated = self.store.mark_deferred(
                    sid,
                    next_attempt_epoch=now_ts + _RETRY_INTERVAL_BUSY_WAIT_SEC,
                    error=exc.message,
                    code=exc.code,
                    hint="等待当前打印结束（检测到热床有在打件，已自动撤销旧清床确认以防撞件）",
                    invalidate_bed_cleared=True,
                )
                return updated

            updated = self.store.mark_terminal_error(
                sid,
                status="failed",
                error=exc.message,
                code=exc.code,
                hint=exc.hint,
            )
            self._audit_and_log(updated, ok=False)
            return updated
        except Exception as exc:
            updated = self.store.mark_terminal_error(
                sid,
                status="failed",
                error=f"定时任务执行异常：{type(exc).__name__}",
                code="SCHEDULE_EXECUTION_ERROR",
                hint="请检查打印机状态与网关日志",
            )
            self._audit_and_log(updated, ok=False)
            return updated

        updated = self.store.mark_succeeded(sid, start_res)
        self._audit_and_log(updated, ok=True)
        return updated

    def _audit_and_log(self, job: dict[str, Any], *, ok: bool) -> None:
        self.engine.state.append_audit(
            ingress="scheduler",
            user=job["owner"],
            printer=job["printer"],
            action=f"schedule_{job['status']}",
            ok=ok,
            detail={
                "schedule_id": job["schedule_id"],
                "remote_file": job["job_params"]["remote_file"],
                "run_at": job["run_at"],
                "status": job["status"],
                "error_code": job.get("last_error_code"),
                "error": job.get("last_error"),
            },
        )
        if ok:
            _LOG.info(
                "%s [INFO] [scheduler] schedule=%s printer=%s -> succeeded (%s)",
                now_cst_iso(),
                job["schedule_id"],
                job["printer"],
                job["job_params"]["remote_file"],
            )
        else:
            _LOG.warning(
                "%s [WARN] [scheduler] schedule=%s printer=%s -> %s (%s: %s)",
                now_cst_iso(),
                job["schedule_id"],
                job["printer"],
                job["status"],
                job.get("last_error_code") or "ERROR",
                job.get("last_error") or "",
            )

    def tick_once(self, *, now_epoch: float | None = None, max_jobs: int = 5) -> list[dict[str, Any]]:
        """Process due scheduled jobs (non-reentrant). Safe to run periodically in background."""
        if not self._dispatch_lock.acquire(blocking=False):
            return []
        processed: list[dict[str, Any]] = []
        try:
            for _ in range(max_jobs):
                cur_ts = self._clock() if now_epoch is None else float(now_epoch)
                claimed = self.store.claim_due_job(cur_ts)
                if claimed is None:
                    break
                if claimed["status"] == "expired":
                    self._audit_and_log(claimed, ok=False)
                    processed.append(claimed)
                    continue
                result = self.execute_claimed(
                    claimed, now_epoch=None if now_epoch is None else float(now_epoch)
                )
                processed.append(result)
                # If a job was deferred back to pending with next_attempt_epoch > cur_ts, loop continues cleanly
        finally:
            self._dispatch_lock.release()
        return processed
