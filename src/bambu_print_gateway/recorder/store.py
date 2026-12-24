# SPDX-License-Identifier: AGPL-3.0-or-later
"""SQLite-indexed filesystem repository for print black-box recordings."""

from __future__ import annotations

import json
import shutil
import sqlite3
import threading
import time
from collections import deque
from contextlib import AbstractContextManager
from pathlib import Path
from typing import Any

from ..database import open_sqlite
from ..state import now_cst_iso
from .exporter import build_bundle_zip, build_bundle_zip_file, render_case_markdown
from .extractors import (
    _STATUS_ZH,
    _atomic_write_bytes,
    _atomic_write_json,
    is_safe_frame_name,
    is_valid_run_id,
)


class RecordingStore:
    """SQLite-indexed filesystem store for print black-box recordings."""

    def __init__(self, db_path: Path, recordings_root: Path):
        from ..feedback import FeedbackStore

        self.db_path = db_path
        self.recordings_root = recordings_root
        self._lock = threading.Lock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.recordings_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._init_db()
        self.feedback_store = FeedbackStore(db_path, recordings_root)

    def _connect(self) -> AbstractContextManager[sqlite3.Connection]:
        return open_sqlite(self.db_path)

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS print_recordings (
                    run_id TEXT PRIMARY KEY,
                    printer TEXT NOT NULL,
                    status TEXT NOT NULL,
                    abnormal INTEGER NOT NULL DEFAULT 0,
                    pinned INTEGER NOT NULL DEFAULT 0,
                    attached_mid_print INTEGER NOT NULL DEFAULT 0,
                    origin TEXT NOT NULL DEFAULT 'external',
                    owner TEXT NOT NULL DEFAULT 'external',
                    task_name_raw TEXT NOT NULL DEFAULT '',
                    task_name_clean TEXT NOT NULL DEFAULT '',
                    remote_file TEXT NOT NULL DEFAULT '',
                    plate INTEGER NOT NULL DEFAULT 1,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    duration_seconds INTEGER NOT NULL DEFAULT 0,
                    final_gcode_state TEXT NOT NULL DEFAULT '',
                    final_layer INTEGER NOT NULL DEFAULT 0,
                    total_layers INTEGER NOT NULL DEFAULT 0,
                    final_progress INTEGER NOT NULL DEFAULT 0,
                    error_count INTEGER NOT NULL DEFAULT 0,
                    pause_count INTEGER NOT NULL DEFAULT 0,
                    frame_count INTEGER NOT NULL DEFAULT 0,
                    telemetry_count INTEGER NOT NULL DEFAULT 0,
                    event_count INTEGER NOT NULL DEFAULT 0,
                    chamber_c_max REAL,
                    active_humidity_max REAL,
                    note TEXT NOT NULL DEFAULT '',
                    summary_json TEXT NOT NULL DEFAULT '{}',
                    created_epoch REAL NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_print_recordings_printer_created
                    ON print_recordings(printer, created_epoch DESC);
                CREATE INDEX IF NOT EXISTS idx_print_recordings_status
                    ON print_recordings(status, created_epoch DESC);
                """
            )

    def run_dir(self, run_id: str) -> Path:
        if not is_valid_run_id(run_id):
            raise ValueError(f"非法的 run_id：{run_id!r}")
        return self.recordings_root / run_id

    @staticmethod
    def _row_to_summary(row: sqlite3.Row) -> dict[str, Any]:
        extra = {}
        try:
            extra = json.loads(row["summary_json"] or "{}")
        except ValueError:
            extra = {}
        return {
            "run_id": row["run_id"],
            "printer": row["printer"],
            "status": row["status"],
            "status_zh": _STATUS_ZH.get(row["status"], row["status"]),
            "abnormal": bool(row["abnormal"]),
            "pinned": bool(row["pinned"]),
            "attached_mid_print": bool(row["attached_mid_print"]),
            "origin": row["origin"],
            "owner": row["owner"],
            "task_name_raw": row["task_name_raw"],
            "task_name_clean": row["task_name_clean"],
            "remote_file": row["remote_file"],
            "plate": int(row["plate"]),
            "started_at": row["started_at"],
            "finished_at": row["finished_at"],
            "duration_seconds": int(row["duration_seconds"]),
            "final_gcode_state": row["final_gcode_state"],
            "final_layer": int(row["final_layer"]),
            "total_layers": int(row["total_layers"]),
            "final_progress": int(row["final_progress"]),
            "error_count": int(row["error_count"]),
            "pause_count": int(row["pause_count"]),
            "frame_count": int(row["frame_count"]),
            "telemetry_count": int(row["telemetry_count"]),
            "event_count": int(row["event_count"]),
            "chamber_c_max": row["chamber_c_max"],
            "active_humidity_max": row["active_humidity_max"],
            "note": row["note"] or "",
            "summary": extra,
            "updated_at": row["updated_at"],
        }

    def create_run(self, manifest: dict[str, Any], *, created_epoch: float) -> dict[str, Any]:
        run_id = str(manifest["run_id"])
        rdir = self.run_dir(run_id)
        (rdir / "frames").mkdir(parents=True, exist_ok=True, mode=0o700)
        now = now_cst_iso()
        stats = manifest.get("stats") or {}
        summary = self._compact_summary(manifest)
        with self._lock:
            _atomic_write_json(rdir / "manifest.json", manifest)
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO print_recordings (
                        run_id, printer, status, abnormal, pinned, attached_mid_print,
                        origin, owner, task_name_raw, task_name_clean, remote_file, plate,
                        started_at, finished_at, duration_seconds, final_gcode_state,
                        final_layer, total_layers, final_progress,
                        error_count, pause_count, frame_count, telemetry_count, event_count,
                        chamber_c_max, active_humidity_max, note, summary_json,
                        created_epoch, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        manifest["printer"],
                        manifest["status"],
                        int(bool(manifest.get("abnormal"))),
                        int(bool(manifest.get("pinned"))),
                        int(bool(manifest.get("attached_mid_print"))),
                        manifest.get("origin", "external"),
                        manifest.get("owner", "external"),
                        manifest.get("task_name_raw", ""),
                        manifest.get("task_name_clean", ""),
                        manifest.get("remote_file", ""),
                        int(manifest.get("plate") or 1),
                        manifest["started_at"],
                        manifest.get("finished_at"),
                        int(manifest.get("duration_seconds") or 0),
                        manifest.get("final_gcode_state", ""),
                        int(manifest.get("final_layer") or 0),
                        int(manifest.get("total_layers") or 0),
                        int(manifest.get("final_progress_percent") or 0),
                        int(stats.get("error_count") or 0),
                        int(stats.get("pause_count") or 0),
                        int(stats.get("frame_count") or 0),
                        int(stats.get("telemetry_count") or 0),
                        int(stats.get("event_count") or 0),
                        stats.get("chamber_c_max"),
                        stats.get("active_ams_humidity_max"),
                        manifest.get("note", ""),
                        json.dumps(summary, ensure_ascii=False),
                        created_epoch,
                        now,
                    ),
                )
        return manifest

    @staticmethod
    def _compact_summary(manifest: dict[str, Any]) -> dict[str, Any]:
        stats = manifest.get("stats") or {}
        sa = manifest.get("slice_audit") or {}
        start_ams = manifest.get("start_ams") or {}
        return {
            "filament_types": sa.get("filament_types") or [],
            "used_g": sa.get("used_g"),
            "active_slot": start_ams.get("active_slot"),
            "active_tray": start_ams.get("active_tray"),
            "chamber_c_min": stats.get("chamber_c_min"),
            "chamber_c_max": stats.get("chamber_c_max"),
            "chamber_c_avg": stats.get("chamber_c_avg"),
            "airduct_modes_seen": stats.get("airduct_modes_seen") or [],
            "aux_fan_max_pct": stats.get("aux_fan_max_pct"),
            "error_headlines": (manifest.get("error_headlines") or [])[:5],
        }

    def update_manifest(self, run_id: str, manifest: dict[str, Any]) -> bool:
        """Persist recorder-owned telemetry/lifecycle fields without clobbering user pinned/note."""
        rdir = self.run_dir(run_id)
        now = now_cst_iso()
        stats = manifest.get("stats") or {}
        summary = self._compact_summary(manifest)
        with self._lock:
            with self._connect() as conn:
                # Authoritative user metadata (pinned/note) lives in SQLite; also guard against
                # late background frame updates arriving after a run was deleted.
                row = conn.execute(
                    "SELECT pinned, note FROM print_recordings WHERE run_id=?",
                    (run_id,),
                ).fetchone()
                if row is None:
                    return False
                auth_pinned = bool(row["pinned"])
                auth_note = str(row["note"] or "")
                manifest["pinned"] = auth_pinned
                manifest["note"] = auth_note
                conn.execute(
                    """
                    UPDATE print_recordings
                    SET status=?, abnormal=?, origin=?, owner=?,
                        task_name_raw=?, task_name_clean=?, remote_file=?, plate=?,
                        finished_at=?, duration_seconds=?, final_gcode_state=?,
                        final_layer=?, total_layers=?, final_progress=?,
                        error_count=?, pause_count=?, frame_count=?,
                        telemetry_count=?, event_count=?,
                        chamber_c_max=?, active_humidity_max=?,
                        summary_json=?, updated_at=?
                    WHERE run_id=?
                    """,
                    (
                        manifest["status"],
                        int(bool(manifest.get("abnormal"))),
                        manifest.get("origin", "external"),
                        manifest.get("owner", "external"),
                        manifest.get("task_name_raw", ""),
                        manifest.get("task_name_clean", ""),
                        manifest.get("remote_file", ""),
                        int(manifest.get("plate") or 1),
                        manifest.get("finished_at"),
                        int(manifest.get("duration_seconds") or 0),
                        manifest.get("final_gcode_state", ""),
                        int(manifest.get("final_layer") or 0),
                        int(manifest.get("total_layers") or 0),
                        int(manifest.get("final_progress_percent") or 0),
                        int(stats.get("error_count") or 0),
                        int(stats.get("pause_count") or 0),
                        int(stats.get("frame_count") or 0),
                        int(stats.get("telemetry_count") or 0),
                        int(stats.get("event_count") or 0),
                        stats.get("chamber_c_max"),
                        stats.get("active_ams_humidity_max"),
                        json.dumps(summary, ensure_ascii=False),
                        now,
                        run_id,
                    ),
                )
            rdir.mkdir(parents=True, exist_ok=True, mode=0o700)
            _atomic_write_json(rdir / "manifest.json", manifest)
        return True

    def append_telemetry(self, run_id: str, sample: dict[str, Any]) -> None:
        path = self.run_dir(run_id) / "telemetry.jsonl"
        line = json.dumps(sample, ensure_ascii=False, separators=(",", ":")) + "\n"
        with self._lock:
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with path.open("a", encoding="utf-8") as stream:
                stream.write(line)

    def append_event(self, run_id: str, event: dict[str, Any]) -> None:
        path = self.run_dir(run_id) / "events.jsonl"
        line = json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n"
        with self._lock:
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with path.open("a", encoding="utf-8") as stream:
                stream.write(line)

    def save_frame(self, run_id: str, filename: str, data: bytes) -> Path | None:
        if not is_safe_frame_name(filename):
            raise ValueError(f"非法帧文件名：{filename!r}")
        frames_dir = self.run_dir(run_id) / "frames"
        with self._lock:
            with self._connect() as conn:
                exists = conn.execute(
                    "SELECT 1 FROM print_recordings WHERE run_id=?", (run_id,)
                ).fetchone()
            if exists is None:
                return None
            frames_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            dest = frames_dir / filename
            _atomic_write_bytes(dest, data)
            return dest

    def get_open_run(self, printer: str) -> tuple[dict[str, Any], float] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT run_id, created_epoch FROM print_recordings
                WHERE printer=? AND status='recording'
                ORDER BY created_epoch DESC LIMIT 1
                """,
                (printer,),
            ).fetchone()
            if row is None:
                return None
            run_id = str(row["run_id"])
            created_epoch = float(row["created_epoch"])
        manifest_path = self.run_dir(run_id) / "manifest.json"
        if not manifest_path.is_file():
            return None
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return manifest, created_epoch

    def list_runs(
        self,
        *,
        printer: str | None = None,
        status: str = "all",
        abnormal_only: bool = False,
        pinned_only: bool = False,
        limit: int = 30,
    ) -> tuple[list[dict[str, Any]], dict[str, int]]:
        clauses: list[str] = []
        params: list[Any] = []
        if printer:
            clauses.append("printer=?")
            params.append(printer)
        if status and status != "all":
            clauses.append("status=?")
            params.append(status)
        if abnormal_only:
            clauses.append("abnormal=1")
        if pinned_only:
            clauses.append("pinned=1")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        lim = max(1, min(int(limit), 200))

        with self._lock, self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM print_recordings {where} ORDER BY created_epoch DESC LIMIT ?",
                (*params, lim),
            ).fetchall()
            c_where = "WHERE printer=?" if printer else ""
            c_params = (printer,) if printer else ()
            cnt_rows = conn.execute(
                f"SELECT status, abnormal, pinned, COUNT(*) AS cnt FROM print_recordings {c_where} GROUP BY status, abnormal, pinned",
                c_params,
            ).fetchall()

        counts: dict[str, int] = {
            "total": 0,
            "recording": 0,
            "finished": 0,
            "failed": 0,
            "cancelled": 0,
            "interrupted": 0,
            "abnormal": 0,
            "pinned": 0,
        }
        for r in cnt_rows:
            c = int(r["cnt"])
            counts["total"] += c
            st = str(r["status"])
            if st in counts:
                counts[st] += c
            if r["abnormal"]:
                counts["abnormal"] += c
            if r["pinned"]:
                counts["pinned"] += c

        return [self._row_to_summary(r) for r in rows], counts

    def get_run(
        self,
        run_id: str,
        *,
        include_telemetry: bool = False,
        include_events: bool = True,
        telemetry_limit: int = 500,
    ) -> dict[str, Any] | None:
        if not is_valid_run_id(run_id):
            return None
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM print_recordings WHERE run_id=?", (run_id,)
            ).fetchone()
            if row is None:
                return None
            summary_row = self._row_to_summary(row)

        rdir = self.run_dir(run_id)
        manifest_path = rdir / "manifest.json"
        if manifest_path.is_file():
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                manifest = dict(summary_row)
        else:
            manifest = dict(summary_row)

        # Ensure SQLite mutable flags stay authoritative
        manifest["pinned"] = summary_row["pinned"]
        manifest["note"] = summary_row["note"]
        manifest["status_zh"] = _STATUS_ZH.get(str(manifest.get("status") or ""), str(manifest.get("status") or ""))

        out: dict[str, Any] = {"recording": manifest}
        if include_events:
            out["events"] = self._read_jsonl(rdir / "events.jsonl", limit=1000)
        if include_telemetry:
            out["telemetry"] = self._read_jsonl(
                rdir / "telemetry.jsonl", limit=max(1, min(int(telemetry_limit), 5000))
            )
        return out

    @staticmethod
    def _read_jsonl(path: Path, *, limit: int) -> list[dict[str, Any]]:
        if not path.is_file():
            return []
        items: deque[dict[str, Any]] = deque(maxlen=max(1, int(limit)))
        try:
            with path.open("r", encoding="utf-8") as stream:
                for line in stream:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(obj, dict):
                        items.append(obj)
        except OSError:
            return []
        return list(items)

    def read_frame(self, run_id: str, filename: str) -> tuple[bytes, str] | None:
        if not is_valid_run_id(run_id) or not is_safe_frame_name(filename):
            return None
        path = self.run_dir(run_id) / "frames" / filename
        if not path.is_file():
            return None
        try:
            data = path.read_bytes()
        except OSError:
            return None
        media = "image/png" if filename.lower().endswith(".png") else "image/jpeg"
        return data, media

    def update_metadata(
        self, run_id: str, *, pinned: bool | None = None, note: str | None = None
    ) -> dict[str, Any] | None:
        if not is_valid_run_id(run_id):
            return None
        now = now_cst_iso()
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT * FROM print_recordings WHERE run_id=?", (run_id,)
                ).fetchone()
                if row is None:
                    return None
                new_pinned = int(pinned) if pinned is not None else int(row["pinned"])
                new_note = str(note).strip()[:500] if note is not None else (row["note"] or "")
                conn.execute(
                    "UPDATE print_recordings SET pinned=?, note=?, updated_at=? WHERE run_id=?",
                    (new_pinned, new_note, now, run_id),
                )
            manifest_path = self.run_dir(run_id) / "manifest.json"
            if manifest_path.is_file():
                try:
                    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                    manifest["pinned"] = bool(new_pinned)
                    manifest["note"] = new_note
                    _atomic_write_json(manifest_path, manifest)
                except (OSError, ValueError):
                    pass
        detail = self.get_run(run_id, include_events=False, include_telemetry=False)
        return detail["recording"] if detail else None

    def delete_run(self, run_id: str, *, force: bool = False) -> tuple[bool, str]:
        if not is_valid_run_id(run_id):
            return False, "NOT_FOUND"
        with self._lock:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT status, pinned FROM print_recordings WHERE run_id=?", (run_id,)
                ).fetchone()
                if row is None:
                    return False, "NOT_FOUND"
                if row["status"] == "recording":
                    return False, "RECORDING_ACTIVE"
                if not force and conn.execute(
                    "SELECT 1 FROM print_feedback WHERE run_id=? AND triage_status IN ('open','analyzed')",
                    (run_id,),
                ).fetchone():
                    return False, "RECORDING_HAS_OPEN_FEEDBACK"
                if row["pinned"] and not force:
                    return False, "RECORDING_PINNED"
                conn.execute("DELETE FROM print_recordings WHERE run_id=?", (run_id,))
            shutil.rmtree(self.recordings_root / run_id, ignore_errors=True)
        return True, "DELETED"

    @staticmethod
    def _dir_size_bytes(path: Path) -> int:
        if not path.is_dir():
            return 0
        total = 0
        for p in path.rglob("*"):
            if p.is_file():
                try:
                    total += p.stat().st_size
                except OSError:
                    pass
        return total

    def disk_usage_bytes(self) -> dict[str, int]:
        total = 0
        pinned_bytes = 0
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT run_id, pinned FROM print_recordings").fetchall()
        pinned_map = {str(r["run_id"]): bool(r["pinned"]) for r in rows}
        if self.recordings_root.is_dir():
            for child in self.recordings_root.iterdir():
                if child.name.startswith(".") or not child.is_dir():
                    continue
                sz = self._dir_size_bytes(child)
                total += sz
                if pinned_map.get(child.name, False):
                    pinned_bytes += sz
        return {
            "total_bytes": total,
            "pinned_bytes": pinned_bytes,
            "unpinned_bytes": max(0, total - pinned_bytes),
        }

    def cleanup_stale_exports(self, *, max_age_seconds: float = 3600.0) -> int:
        exports_dir = self.recordings_root / ".exports"
        if not exports_dir.is_dir():
            return 0
        now = time.time()
        removed = 0
        for child in exports_dir.iterdir():
            try:
                if now - child.stat().st_mtime >= max_age_seconds:
                    child.unlink(missing_ok=True)
                    removed += 1
            except OSError:
                pass
        return removed

    def prune_old_runs(
        self,
        printer: str,
        *,
        max_normal: int = 50,
        max_abnormal: int = 30,
        max_total_bytes: int | None = None,
    ) -> list[str]:
        """Evict oldest unpinned terminal recordings beyond count and optional byte budgets."""
        evict_ids: list[str] = []
        # Pending reports remain protected even if someone manually removes the star.
        eligible = """
            status != 'recording' AND pinned=0 AND NOT EXISTS (
                SELECT 1 FROM print_feedback f WHERE f.run_id=print_recordings.run_id
                AND f.triage_status IN ('open','analyzed')
            )
        """
        with self._lock:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                normal_rows = conn.execute(
                    f"""
                    SELECT run_id FROM print_recordings
                    WHERE printer=? AND {eligible} AND abnormal=0
                    ORDER BY created_epoch DESC
                    """,
                    (printer,),
                ).fetchall()
                if len(normal_rows) > max_normal:
                    evict_ids.extend(str(r["run_id"]) for r in normal_rows[max_normal:])

                abnormal_rows = conn.execute(
                    f"""
                    SELECT run_id FROM print_recordings
                    WHERE printer=? AND {eligible} AND abnormal=1
                    ORDER BY created_epoch DESC
                    """,
                    (printer,),
                ).fetchall()
                if len(abnormal_rows) > max_abnormal:
                    evict_ids.extend(str(r["run_id"]) for r in abnormal_rows[max_abnormal:])

                if evict_ids:
                    conn.executemany(
                        "DELETE FROM print_recordings WHERE run_id=?",
                        [(rid,) for rid in evict_ids],
                    )
            for rid in evict_ids:
                shutil.rmtree(self.recordings_root / rid, ignore_errors=True)

            if max_total_bytes is not None and max_total_bytes > 0:
                run_sizes: dict[str, int] = {}
                total_bytes = 0
                if self.recordings_root.is_dir():
                    for child in self.recordings_root.iterdir():
                        if child.name.startswith(".") or not child.is_dir():
                            continue
                        sz = self._dir_size_bytes(child)
                        run_sizes[child.name] = sz
                        total_bytes += sz
                if total_bytes > max_total_bytes:
                    with self._connect() as conn:
                        conn.execute("BEGIN IMMEDIATE")
                        candidates = conn.execute(
                            f"""
                            SELECT run_id FROM print_recordings
                            WHERE {eligible}
                            ORDER BY abnormal ASC, created_epoch ASC
                            """
                        ).fetchall()
                        extra_evict: list[str] = []
                        for row in candidates:
                            if total_bytes <= max_total_bytes:
                                break
                            rid = str(row["run_id"])
                            extra_evict.append(rid)
                            total_bytes -= run_sizes.get(rid, 0)
                        if extra_evict:
                            conn.executemany(
                                "DELETE FROM print_recordings WHERE run_id=?",
                                [(rid,) for rid in extra_evict],
                            )
                            evict_ids.extend(extra_evict)
                    for rid in extra_evict:
                        shutil.rmtree(self.recordings_root / rid, ignore_errors=True)
        self.cleanup_stale_exports()
        return evict_ids

    def render_case_markdown(self, run_id: str) -> str | None:
        return render_case_markdown(self, run_id)

    def build_bundle_zip_file(self, run_id: str) -> tuple[Path, str] | None:
        return build_bundle_zip_file(self, run_id)

    def build_bundle_zip(self, run_id: str) -> tuple[bytes, str] | None:
        return build_bundle_zip(self, run_id)
