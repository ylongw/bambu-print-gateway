# SPDX-License-Identifier: AGPL-3.0-or-later
"""Print quality reports, advisory diagnostics and recording-bound photo storage."""

from __future__ import annotations

import json
import re
import secrets
import shutil
import sqlite3
import tempfile
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Literal, get_args

from .database import open_sqlite
from .recorder.extractors import is_valid_run_id
from .slice_audit import max_profile_value, quality_risks
from .state import CST, now_cst_iso

Verdict = Literal["pass", "minor", "major", "fail"]
TriageStatus = Literal["open", "analyzed", "resolved", "dismissed"]
DEFECT_TAGS = (
    "overhang_curl",
    "hull_line",
    "infill_overlap_ridge",
    "top_pinhole",
    "bottom_gap",
    "warping",
    "stringing",
    "under_extrusion",
    "over_extrusion",
    "layer_shift",
    "adhesion",
    "dimensional",
    "seam",
    "support_scar",
    "clog",
    "other",
)
MAX_PHOTO_BYTES = 10 * 1024 * 1024
MAX_PHOTOS = 8
_FEEDBACK_ID = re.compile(r"fb_[0-9]{8}_[0-9]{6}_[0-9a-f]{6}")
_PHOTO_NAME = re.compile(r"0[1-8]_[A-Za-z0-9_-]{1,64}\.(?:jpg|png|webp)")
_TRIAGE_FIELDS = (
    "triage_status",
    "triage_note",
    "root_cause",
    "case_ref",
    "applied_profile_revision",
)


class FeedbackError(ValueError):
    def __init__(self, message: str, code: str, status_code: int = 422):
        super().__init__(message)
        self.code = code
        self.status_code = status_code


def normalize_defects(defects: list[str]) -> list[str]:
    if len(defects) > 16:
        raise FeedbackError("缺陷标签最多 16 个", "INVALID_DEFECTS")
    tags = [tag.strip().lower() for tag in defects]
    if any(not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,39}", tag) for tag in tags):
        raise FeedbackError("缺陷标签须为 1–40 位小写字母、数字、下划线或短横线", "INVALID_DEFECTS")
    return list(dict.fromkeys(tags))


def generate_diagnostic_hints(
    recording_manifest: dict[str, Any], verdict: Verdict, defects: list[str]
) -> list[str]:
    audit = recording_manifest.get("slice_audit") or {}
    profile = audit.get("process_profile") or {}
    stats = recording_manifest.get("stats") or {}
    hints = [w for w in audit.get("warnings") or [] if isinstance(w, str) and w.strip()]
    tags = set(defects)
    if verdict == "pass" and not tags:
        return list(dict.fromkeys(hints))

    ids = audit.get("filament_ids") or []
    if isinstance(ids, str):
        ids = re.split(r"[;,]", ids)
    tray = (recording_manifest.get("start_ams") or {}).get("active_tray") or {}
    matte = (
        any(str(fid).strip().upper() == "GFG03" for fid in ids)
        or tray.get("filament_id") == "GFG03"
    )
    risks = quality_risks(profile, petg_matte=matte)
    if "overlap" in risks and tags & {
        "hull_line",
        "over_extrusion",
        "infill_overlap_ridge",
        "overhang_curl",
    }:
        hints.append(risks["overlap"])
    if "bottom_overhang_elefant" in risks and tags & {"overhang_curl", "warping", "stringing"}:
        hints.append(risks["bottom_overhang_elefant"])
    elif "chamfer" in risks and tags & {"overhang_curl", "warping"}:
        hints.append(risks["chamfer"])
    if "curved_top_one_wall" in risks and tags & {
        "stringing",
        "overhang_curl",
        "top_pinhole",
        "adhesion",
        "seam",
    }:
        hints.append(risks["curved_top_one_wall"])
    elif "narrow_top_one_wall" in risks and tags & {"top_pinhole", "stringing", "infill_overlap_ridge"}:
        hints.append(risks["narrow_top_one_wall"])
    if "dome_floating_shell" in risks and tags & {"stringing", "overhang_curl", "under_extrusion"}:
        hints.append(risks["dome_floating_shell"])
    for key in ("overhang_corner_cooling", "overhang_fan_lag"):
        if key in risks and tags & {"overhang_curl", "stringing", "seam", "under_extrusion"}:
            hints.append(risks[key])
    if matte and tags & {"top_pinhole", "infill_overlap_ridge"}:
        if "top" in risks:
            hints.append(risks["top"])
        elif (
            max_profile_value(profile.get("only_one_wall_top")) == 1
            or str(profile.get("top_one_wall_type") or "").strip().lower() in ("all top", "topmost")
        ):
            hints.append("PETG Matte 窄筋顶面仅一圈墙，建议对比 only_one_wall_top=0 的封顶效果。")
    if (
        tags & {"stringing", "under_extrusion"}
        and max_profile_value(stats.get("active_ams_humidity_max")) >= 20
    ):
        hints.append("进料 AMS 湿度峰值 ≥20% RH，建议检查耗材受潮情况，干燥后复测拉丝和欠挤。")
    if (
        matte
        and profile.get("emitted_aux_fan") is True
        and tags & {"under_extrusion", "overhang_curl", "adhesion"}
    ):
        hints.append("PETG Matte 切片含侧吹辅助风指令，建议核对风道及局部冷却，关闭侧吹后对比。")
    return list(dict.fromkeys(hints))


def _photo_format(data: bytes) -> tuple[str, str]:
    if len(data) > MAX_PHOTO_BYTES:
        raise FeedbackError("单张照片上限 10 MiB", "FILE_TOO_LARGE", 413)
    if data.startswith(b"\xff\xd8\xff"):
        return "jpg", "image/jpeg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png", "image/png"
    if data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return "webp", "image/webp"
    raise FeedbackError("照片须为 JPEG、PNG 或 WebP", "INVALID_PHOTO")


def _decode(row: sqlite3.Row) -> dict[str, Any]:
    item = dict(row)
    for key in ("defects", "photos", "diagnostic_hints"):
        item[key] = json.loads(item.pop(f"{key}_json"))
    return item


class FeedbackStore:
    """Serialize photo numbering and writes, including across gateway listeners."""

    def __init__(self, db_path: Path, recordings_root: Path):
        self.db_path = db_path
        self.recordings_root = recordings_root
        self._lock = threading.Lock()
        with self._lock, open_sqlite(db_path) as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS print_feedback (
                    feedback_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL REFERENCES print_recordings(run_id) ON DELETE CASCADE,
                    printer TEXT NOT NULL,
                    task_name_clean TEXT NOT NULL DEFAULT '',
                    verdict TEXT NOT NULL CHECK(verdict IN ('pass','minor','major','fail')),
                    defects_json TEXT NOT NULL DEFAULT '[]',
                    region TEXT NOT NULL DEFAULT '',
                    z_mm TEXT NOT NULL DEFAULT '',
                    note TEXT NOT NULL DEFAULT '',
                    photos_json TEXT NOT NULL DEFAULT '[]',
                    diagnostic_hints_json TEXT NOT NULL DEFAULT '[]',
                    triage_status TEXT NOT NULL DEFAULT 'open'
                        CHECK(triage_status IN ('open','analyzed','resolved','dismissed')),
                    triage_note TEXT NOT NULL DEFAULT '',
                    root_cause TEXT NOT NULL DEFAULT '',
                    case_ref TEXT NOT NULL DEFAULT '',
                    applied_profile_revision TEXT NOT NULL DEFAULT '',
                    submitted_by TEXT NOT NULL DEFAULT '',
                    source_host TEXT NOT NULL DEFAULT '',
                    resolved_by TEXT,
                    created_epoch REAL NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    resolved_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_feedback_triage
                    ON print_feedback(triage_status, created_epoch DESC);
                CREATE INDEX IF NOT EXISTS idx_feedback_run
                    ON print_feedback(run_id, created_epoch DESC);
                CREATE INDEX IF NOT EXISTS idx_feedback_printer
                    ON print_feedback(printer, created_epoch DESC);
                """
            )

    @staticmethod
    def _get(conn: sqlite3.Connection, feedback_id: str) -> dict[str, Any]:
        row = conn.execute(
            "SELECT * FROM print_feedback WHERE feedback_id=?", (feedback_id,)
        ).fetchone()
        if row is None:
            raise FeedbackError("未找到质量反馈", "FEEDBACK_NOT_FOUND", 404)
        return _decode(row)

    def get(self, feedback_id: str) -> dict[str, Any]:
        with self._lock, open_sqlite(self.db_path) as conn:
            return self._get(conn, feedback_id)

    def create(
        self,
        recording: dict[str, Any],
        *,
        verdict: Verdict,
        defects: list[str],
        submitted_by: str,
        source_host: str = "",
        region: str = "",
        z_mm: str = "",
        note: str = "",
    ) -> dict[str, Any]:
        tags = normalize_defects(defects)
        hints = generate_diagnostic_hints(recording, verdict, tags)
        created = datetime.now(CST)
        now = created.isoformat(timespec="seconds")
        feedback_id = f"fb_{created:%Y%m%d_%H%M%S}_{secrets.token_hex(3)}"
        passed = verdict == "pass"
        with self._lock, open_sqlite(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            if not conn.execute(
                "SELECT 1 FROM print_recordings WHERE run_id=? AND printer=?",
                (recording["run_id"], recording["printer"]),
            ).fetchone():
                raise FeedbackError("未找到打印记录", "RECORDING_NOT_FOUND", 404)
            conn.execute(
                """
                INSERT INTO print_feedback (
                    feedback_id, run_id, printer, task_name_clean, verdict, defects_json,
                    region, z_mm, note, diagnostic_hints_json, triage_status, submitted_by,
                    source_host, created_epoch, created_at, updated_at, resolved_at, resolved_by
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    feedback_id,
                    recording["run_id"],
                    recording["printer"],
                    recording.get("task_name_clean") or "",
                    verdict,
                    json.dumps(tags),
                    region,
                    z_mm,
                    note,
                    json.dumps(hints, ensure_ascii=False),
                    "resolved" if passed else "open",
                    submitted_by,
                    source_host,
                    created.timestamp(),
                    now,
                    now,
                    now if passed else None,
                    submitted_by if passed else None,
                ),
            )
            return self._get(conn, feedback_id)

    def list_feedback(
        self,
        *,
        printer: str | None = None,
        run_id: str | None = None,
        triage_status: str = "all",
        verdict: str = "all",
        limit: int = 30,
    ) -> tuple[list[dict[str, Any]], dict[str, int]]:
        filters = {"printer": printer, "run_id": run_id}
        if verdict != "all":
            filters["verdict"] = verdict
        if triage_status != "all":
            filters["triage_status"] = triage_status
        filters = {key: value for key, value in filters.items() if value is not None}
        where = " AND ".join(f"{key}=?" for key in filters) or "1"
        params = tuple(filters.values())
        counts = dict.fromkeys(get_args(TriageStatus), 0)
        with self._lock, open_sqlite(self.db_path) as conn:
            conn.execute("BEGIN")
            for row in conn.execute(
                f"SELECT triage_status, count(*) FROM print_feedback WHERE {where} GROUP BY triage_status",
                params,
            ):
                counts[row[0]] = row[1]
            rows = conn.execute(
                f"SELECT * FROM print_feedback WHERE {where} ORDER BY created_epoch DESC LIMIT ?",
                (*params, limit),
            ).fetchall()
        counts["total"] = sum(counts.values())
        return [_decode(row) for row in rows], counts

    def for_run(self, run_id: str) -> list[dict[str, Any]]:
        with self._lock, open_sqlite(self.db_path) as conn:
            return [
                _decode(row)
                for row in conn.execute(
                    "SELECT * FROM print_feedback WHERE run_id=? ORDER BY created_epoch", (run_id,)
                )
            ]

    def update(self, feedback_id: str, *, user: str, changes: dict[str, str]) -> dict[str, Any]:
        if not changes or changes.keys() - set(_TRIAGE_FIELDS):
            raise FeedbackError("请提供有效的分析字段", "INVALID_FEEDBACK_UPDATE")
        with self._lock, open_sqlite(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            item = self._get(conn, feedback_id)
            previous = item["triage_status"]
            item.update(changes)
            item["updated_at"] = now_cst_iso()
            if item["triage_status"] != previous:
                closed = item["triage_status"] in ("resolved", "dismissed")
                item["resolved_at"] = item["updated_at"] if closed else None
                item["resolved_by"] = user if closed else None
            conn.execute(
                """
                UPDATE print_feedback SET triage_status=:triage_status, triage_note=:triage_note,
                    root_cause=:root_cause, case_ref=:case_ref,
                    applied_profile_revision=:applied_profile_revision, updated_at=:updated_at,
                    resolved_at=:resolved_at, resolved_by=:resolved_by WHERE feedback_id=:feedback_id
                """,
                item,
            )
            return item

    def _photo_dir(self, item: dict[str, Any]) -> Path:
        run_id, feedback_id = item["run_id"], item["feedback_id"]
        if not is_valid_run_id(run_id) or not _FEEDBACK_ID.fullmatch(feedback_id):
            raise FeedbackError("无效的照片目录", "INVALID_FILENAME", 400)
        directory = self.recordings_root.resolve() / run_id / "feedback" / feedback_id
        if directory.resolve() != directory:
            raise FeedbackError("无效的照片目录", "INVALID_FILENAME", 400)
        return directory

    def photo_path(self, item: dict[str, Any], filename: str) -> Path:
        if not _PHOTO_NAME.fullmatch(filename):
            raise FeedbackError("无效的照片文件名", "INVALID_FILENAME", 400)
        path = self._photo_dir(item) / filename
        if path.is_symlink() or not path.is_file():
            raise FeedbackError("未找到照片", "PHOTO_NOT_FOUND", 404)
        return path

    def add_photo(self, feedback_id: str, data: bytes, label: str) -> dict[str, Any]:
        ext, media = _photo_format(data)
        stem = Path(label.replace("\\", "/")).stem
        stem = re.sub(r"[^A-Za-z0-9_-]+", "_", stem).strip("_-")[:64] or "photo"
        saved = None
        with self._lock:
            try:
                with open_sqlite(self.db_path) as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    item = self._get(conn, feedback_id)
                    photos = item["photos"]
                    if len(photos) >= MAX_PHOTOS:
                        raise FeedbackError("每条反馈最多 8 张照片", "TOO_MANY_PHOTOS", 400)
                    directory = self._photo_dir(item)
                    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
                    filename = f"{len(photos) + 1:02d}_{stem}.{ext}"
                    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as stream:
                        saved = Path(stream.name)
                        stream.write(data)
                    saved = saved.replace(directory / filename)
                    now = now_cst_iso()
                    photos.append(
                        {
                            "filename": filename,
                            "bytes": len(data),
                            "media_type": media,
                            "uploaded_at": now,
                        }
                    )
                    conn.execute(
                        "UPDATE print_feedback SET photos_json=?, updated_at=? WHERE feedback_id=?",
                        (json.dumps(photos), now, feedback_id),
                    )
                    item["updated_at"] = now
                    return item
            except BaseException as exc:
                if saved is not None:
                    saved.unlink(missing_ok=True)
                if isinstance(exc, OSError):
                    raise FeedbackError("照片保存失败", "PHOTO_STORAGE_ERROR", 500) from None
                raise

    def read_photo(self, feedback_id: str, filename: str) -> tuple[bytes, str]:
        with self._lock, open_sqlite(self.db_path) as conn:
            item = self._get(conn, feedback_id)
            photo = next((p for p in item["photos"] if p["filename"] == filename), None)
            if photo is None:
                raise FeedbackError("未找到照片", "PHOTO_NOT_FOUND", 404)
            try:
                return self.photo_path(item, filename).read_bytes(), photo["media_type"]
            except FileNotFoundError:
                raise FeedbackError("未找到照片", "PHOTO_NOT_FOUND", 404) from None

    def delete(self, feedback_id: str) -> dict[str, Any]:
        with self._lock:
            with open_sqlite(self.db_path) as conn:
                conn.execute("BEGIN IMMEDIATE")
                item = self._get(conn, feedback_id)
                directory = self._photo_dir(item)
                conn.execute("DELETE FROM print_feedback WHERE feedback_id=?", (feedback_id,))
                if directory.exists():
                    try:
                        shutil.rmtree(directory)
                    except OSError:
                        raise FeedbackError("照片删除失败", "PHOTO_STORAGE_ERROR", 500) from None
            return item
