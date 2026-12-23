# SPDX-License-Identifier: AGPL-3.0-or-later
"""Filament SKU catalog, RFID spool lifecycle ledger, and print consumption tracker."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import uuid
from contextlib import AbstractContextManager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from .database import open_sqlite
from .state import CST, now_cst_iso

# Public Bambu Lab official catalog metadata (no user secrets).
# Keyed by (filament_id, hex6_upper) -> (color_name_zh, color_code, sort_order)
_OFFICIAL_GFG03_COLORS: dict[str, tuple[str, str, int]] = {
    "FFFFFF": ("哑光白", "G03-W00", 10),
    "A7A4E0": ("紫罗兰", "G03-P02", 15),
    "FABBCB": ("哑光粉", "G03-P00", 20),
    "B9D9EB": ("哑光蓝", "G03-B00", 30),
    "BCE194": ("牛油果绿", "G03-G01", 40),
    "7F7E83": ("哑光灰", "G03-D00", 50),
    "000000": ("哑光黑", "G03-K00", 60),
    "C0DF16": ("黄绿色", "G03-G00", 70),
}

_OFFICIAL_SERIES: dict[str, tuple[str, str]] = {
    "GFG03": ("PETG", "PETG Matte"),
    "GFG00": ("PETG", "PETG Basic"),
    "GFG02": ("PETG", "PETG HF"),
    "GFA00": ("PLA", "PLA Basic"),
    "GFA01": ("PLA", "PLA Matte"),
    "GFS04": ("PVA", "PVA"),
    "GFS01": ("PVA", "PVA"),
}

_COLOR_NAME_ALIASES: dict[str, str] = {
    "白": "哑光白",
    "白色": "哑光白",
    "哑光白色": "哑光白",
    "紫": "紫罗兰",
    "紫色": "紫罗兰",
    "哑光紫": "紫罗兰",
    "哑光紫色": "紫罗兰",
    "粉": "哑光粉",
    "粉色": "哑光粉",
    "哑光粉色": "哑光粉",
    "蓝": "哑光蓝",
    "浅蓝": "哑光蓝",
    "浅蓝色": "哑光蓝",
    "冰蓝": "哑光蓝",
    "哑光蓝色": "哑光蓝",
    "绿": "牛油果绿",
    "哑光绿": "牛油果绿",
    "薄荷绿": "牛油果绿",
    "灰": "哑光灰",
    "灰色": "哑光灰",
    "哑光灰色": "哑光灰",
    "黑": "哑光黑",
    "黑色": "哑光黑",
    "哑光黑色": "哑光黑",
}

_HEX6_RE = re.compile(r"^[0-9A-F]{6}$")
_HEX8_RE = re.compile(r"^[0-9A-F]{8}$")
_RFID_HEX_RE = re.compile(r"^[0-9A-F]{16,64}$")


def normalize_hex6(raw: str | None, *, fallback: str = "9AA2AC") -> str:
    """Normalize '#RRGGBB', '#RRGGBBAA', or 'RRGGBBAA' into uppercase 6-char hex."""
    text = (raw or "").strip().lstrip("#").upper()
    if _HEX6_RE.fullmatch(text):
        return text
    if _HEX8_RE.fullmatch(text):
        if text == "00000000" or text.endswith("00"):
            return fallback
        return text[:6]
    return fallback


def infer_zh_color_name(hex6: str, material_type: str = "") -> str:
    """Infer a readable Chinese color name from an RGB hex when catalog match is absent."""
    clean = normalize_hex6(hex6)
    r, g, b = int(clean[0:2], 16), int(clean[2:4], 16), int(clean[4:6], 16)
    max_c, min_c = max(r, g, b), min(r, g, b)
    if material_type.upper() == "PVA" and min_c >= 180:
        return "自然色"
    if max_c - min_c <= 22:
        if max_c >= 230:
            return "白色"
        if max_c <= 40:
            return "黑色"
        return "灰色"
    # Simple hue classification
    if r >= 200 and b >= 165 and g < r - 20:
        return "粉色" if r - b >= 20 else "紫色"
    if b >= r + 25 and b >= g:
        return "紫色" if r >= 135 else "蓝色"
    if g >= r + 15 and g >= b + 15:
        return "绿色"
    if r >= 200 and g >= 180 and b < 120:
        return "黄色"
    if r >= 200 and g >= 90 and b < 90:
        return "橙色"
    if r >= 180 and g < 100 and b < 100:
        return "红色"
    return f"#{clean}"


def is_valid_rfid_uuid(raw: str | None) -> bool:
    """Return True if raw looks like a genuine non-zero, unredacted Bambu RFID tray_uuid."""
    if not raw or not isinstance(raw, str):
        return False
    cleaned = raw.strip().upper()
    if "REDACTED" in cleaned or not _RFID_HEX_RE.fullmatch(cleaned):
        return False
    return set(cleaned) != {"0"}


def hash_tray_uuid(raw_uuid: str) -> tuple[str, str]:
    """Deterministically hash an RFID tray_uuid into (sha256_hex, public_spool_id)."""
    digest = hashlib.sha256(f"bambu-spool:{raw_uuid.strip().upper()}".encode()).hexdigest()
    return digest, f"sp_{digest[:12]}"


def normalize_task_stem(raw: str | None) -> str:
    """Normalize remote filename or MQTT subtask_name for session correlation."""
    text = (raw or "").strip()
    if not text:
        return ""
    name = text.rsplit("/", 1)[-1]
    for suffix in (".gcode.3mf", ".3mf", ".gcode"):
        if name.lower().endswith(suffix):
            name = name[: -len(suffix)]
            break
    return name


def make_sku_key(filament_id: str | None, material_type: str | None, hex6: str) -> str:
    """Build deterministic SKU key isolating series/material + color."""
    prefix = re.sub(r"[^A-Z0-9_]+", "", (filament_id or material_type or "CUSTOM").upper())
    if not prefix:
        prefix = "CUSTOM"
    clean_hex = normalize_hex6(hex6)
    return f"{prefix}-{clean_hex}"


def resolve_catalog_metadata(
    *,
    filament_id: str = "",
    material_type: str = "",
    series_name: str = "",
    color_name: str = "",
    color_code: str = "",
    color_hex: str = "",
) -> dict[str, Any]:
    """Resolve normalized SKU metadata from official catalog + caller hints."""
    fid = (filament_id or "").strip().upper()
    mat = (material_type or "").strip().upper()
    default_hex = "E8DEC8" if mat == "PVA" else "9AA2AC"
    hex6 = normalize_hex6(color_hex, fallback=default_hex)

    if fid in _OFFICIAL_SERIES:
        cat_mat, cat_series = _OFFICIAL_SERIES[fid]
        mat = mat or cat_mat
        series = (series_name or "").strip() or cat_series
    else:
        series = (series_name or "").strip() or (mat or "Custom")
        if not mat:
            mat = series.split()[0].upper() if series else "PETG"

    cname = (color_name or "").strip()
    ccode = (color_code or "").strip().upper()
    sort_order = 200

    if fid == "GFG03" and hex6 in _OFFICIAL_GFG03_COLORS:
        cat_cname, cat_ccode, cat_order = _OFFICIAL_GFG03_COLORS[hex6]
        cname = cname or cat_cname
        ccode = ccode or cat_ccode
        sort_order = cat_order
    else:
        if not cname:
            cname = infer_zh_color_name(hex6, mat)
        if fid == "GFG00":
            sort_order = 110
        elif mat == "PVA":
            sort_order = 150

    sku_key = make_sku_key(fid, mat, hex6)
    return {
        "sku_key": sku_key,
        "filament_id": fid,
        "material_type": mat,
        "series_name": series,
        "color_name": cname,
        "color_code": ccode,
        "color_hex": f"#{hex6}",
        "sort_order": sort_order,
    }


def format_ams_slot(slot: int | None) -> str:
    """Format a 1-based AMS slot (1..16 -> AMS A1槽..D4槽, 254 -> 外置料盘)."""
    if slot is None:
        return "箱内暂存"
    if slot == 254:
        return "外置料盘"
    if 1 <= slot <= 16:
        unit_letter = "ABCD"[(slot - 1) // 4]
        tray_num = ((slot - 1) % 4) + 1
        return f"AMS {unit_letter}{tray_num}槽"
    return f"AMS {slot}槽"


def _safe_float(val: Any, default: float = 0.0) -> float:
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def _safe_int(val: Any, default: int = 0) -> int:
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return default


class FilamentLedger:
    """Thread-safe SQLite ledger tracking filament SKU stock, spools, and consumption."""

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
                CREATE TABLE IF NOT EXISTS filament_skus (
                    sku_key TEXT PRIMARY KEY,
                    filament_id TEXT NOT NULL DEFAULT '',
                    material_type TEXT NOT NULL,
                    series_name TEXT NOT NULL,
                    color_name TEXT NOT NULL,
                    color_code TEXT NOT NULL DEFAULT '',
                    color_hex TEXT NOT NULL,
                    nominal_weight_g REAL NOT NULL DEFAULT 1000.0,
                    unopened_count INTEGER NOT NULL DEFAULT 0,
                    low_stock_threshold_g REAL NOT NULL DEFAULT 200.0,
                    sort_order INTEGER NOT NULL DEFAULT 200,
                    is_core INTEGER NOT NULL DEFAULT 0,
                    archived INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS filament_spools (
                    spool_id TEXT PRIMARY KEY,
                    sku_key TEXT NOT NULL,
                    is_rfid INTEGER NOT NULL DEFAULT 0,
                    tray_uuid_sha256 TEXT UNIQUE,
                    status TEXT NOT NULL,
                    printer TEXT,
                    ams_slot INTEGER,
                    initial_g REAL NOT NULL DEFAULT 1000.0,
                    est_remain_g REAL NOT NULL DEFAULT 1000.0,
                    consumed_g REAL NOT NULL DEFAULT 0.0,
                    ams_remain_pct INTEGER NOT NULL DEFAULT -1,
                    est_source TEXT NOT NULL DEFAULT 'full',
                    print_count INTEGER NOT NULL DEFAULT 0,
                    note TEXT NOT NULL DEFAULT '',
                    opened_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    exhausted_at TEXT
                );

                CREATE TABLE IF NOT EXISTS filament_job_sessions (
                    session_id TEXT PRIMARY KEY,
                    printer TEXT NOT NULL,
                    task_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    slot_weights_json TEXT NOT NULL DEFAULT '{}',
                    slot_spools_json TEXT NOT NULL DEFAULT '{}',
                    exhausted_slots_json TEXT NOT NULL DEFAULT '[]',
                    active_slot INTEGER,
                    settled_ratio REAL NOT NULL DEFAULT 0.0,
                    last_progress_pct REAL NOT NULL DEFAULT 0.0,
                    last_layer INTEGER NOT NULL DEFAULT 0,
                    total_layers INTEGER NOT NULL DEFAULT 0,
                    started_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS filament_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    sku_key TEXT,
                    spool_id TEXT,
                    delta_unopened INTEGER NOT NULL DEFAULT 0,
                    delta_g REAL NOT NULL DEFAULT 0.0,
                    actor TEXT NOT NULL,
                    summary TEXT NOT NULL
                );
                """
            )
            sess_cols = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(filament_job_sessions)").fetchall()
            }
            if "exhausted_slots_json" not in sess_cols:
                conn.execute(
                    "ALTER TABLE filament_job_sessions ADD COLUMN exhausted_slots_json TEXT NOT NULL DEFAULT '[]'"
                )

    def _log_event(
        self,
        conn: sqlite3.Connection,
        *,
        event_type: str,
        sku_key: str | None = None,
        spool_id: str | None = None,
        delta_unopened: int = 0,
        delta_g: float = 0.0,
        actor: str = "system",
        summary: str = "",
        ts: str | None = None,
    ) -> None:
        conn.execute(
            """
            INSERT INTO filament_events (
                ts, event_type, sku_key, spool_id, delta_unopened, delta_g, actor, summary
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ts or now_cst_iso(),
                event_type,
                sku_key,
                spool_id,
                int(delta_unopened),
                round(float(delta_g), 1),
                actor,
                summary[:240],
            ),
        )

    def _ensure_sku(
        self,
        conn: sqlite3.Connection,
        *,
        sku_key: str | None = None,
        filament_id: str = "",
        material_type: str = "",
        series_name: str = "",
        color_name: str = "",
        color_code: str = "",
        color_hex: str = "",
        nominal_weight_g: float = 1000.0,
        low_stock_threshold_g: float = 200.0,
        is_core: bool | None = None,
    ) -> sqlite3.Row:
        if sku_key:
            cleaned_key = re.sub(r"[^A-Z0-9_-]+", "", sku_key.strip().upper())
            existing = conn.execute(
                "SELECT * FROM filament_skus WHERE sku_key=?", (cleaned_key,)
            ).fetchone()
            if existing is not None:
                return existing
            if not filament_id and "-" in cleaned_key:
                head, tail = cleaned_key.split("-", 1)
                if head in _OFFICIAL_SERIES:
                    filament_id = head
                else:
                    material_type = material_type or head
                if _HEX6_RE.fullmatch(tail) and not color_hex:
                    color_hex = tail

        meta = resolve_catalog_metadata(
            filament_id=filament_id,
            material_type=material_type,
            series_name=series_name,
            color_name=color_name,
            color_code=color_code,
            color_hex=color_hex,
        )
        effective_key = (
            re.sub(r"[^A-Z0-9_-]+", "", sku_key.strip().upper())
            if sku_key and not (filament_id and color_hex)
            else meta["sku_key"]
        )
        if sku_key and meta["sku_key"] == effective_key:
            effective_key = meta["sku_key"]

        existing = conn.execute(
            "SELECT * FROM filament_skus WHERE sku_key=?", (effective_key,)
        ).fetchone()
        if existing is not None:
            return existing

        ts = now_cst_iso()
        nom = max(100.0, _safe_float(nominal_weight_g, 1000.0))
        thresh = max(0.0, _safe_float(low_stock_threshold_g, 200.0))
        core_flag = 1 if is_core else 0
        conn.execute(
            """
            INSERT INTO filament_skus (
                sku_key, filament_id, material_type, series_name, color_name, color_code,
                color_hex, nominal_weight_g, unopened_count, low_stock_threshold_g,
                sort_order, is_core, archived, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, 0, ?)
            """,
            (
                effective_key,
                meta["filament_id"],
                meta["material_type"],
                meta["series_name"],
                meta["color_name"],
                meta["color_code"],
                meta["color_hex"],
                nom,
                thresh,
                meta["sort_order"],
                core_flag,
                ts,
            ),
        )
        row = conn.execute(
            "SELECT * FROM filament_skus WHERE sku_key=?", (effective_key,)
        ).fetchone()
        assert row is not None
        return row

    def _resolve_sku_identifier(
        self, conn: sqlite3.Connection, identifier: str
    ) -> tuple[str | None, dict[str, str]]:
        """Resolve sku_key, color_code, or Chinese color/alias to a sku_key and catalog hints."""
        raw = (identifier or "").strip()
        if not raw:
            return None, {}
        upper = raw.upper()

        row = conn.execute(
            "SELECT sku_key FROM filament_skus WHERE UPPER(sku_key)=?", (upper,)
        ).fetchone()
        if row:
            return str(row["sku_key"]), {}

        row = conn.execute(
            "SELECT sku_key FROM filament_skus WHERE UPPER(color_code)=? AND archived=0", (upper,)
        ).fetchone()
        if row:
            return str(row["sku_key"]), {}

        canonical_color = _COLOR_NAME_ALIASES.get(raw, raw)
        rows = conn.execute(
            "SELECT sku_key FROM filament_skus WHERE color_name=? AND archived=0 ORDER BY is_core DESC, sort_order ASC",
            (canonical_color,),
        ).fetchall()
        if len(rows) == 1:
            return str(rows[0]["sku_key"]), {}

        for hex6, (cname, ccode, _) in _OFFICIAL_GFG03_COLORS.items():
            if upper == ccode or canonical_color == cname or upper == f"GFG03-{hex6}":
                return f"GFG03-{hex6}", {
                    "filament_id": "GFG03",
                    "material_type": "PETG",
                    "series_name": "PETG Matte",
                    "color_name": cname,
                    "color_code": ccode,
                    "color_hex": f"#{hex6}",
                }

        return None, {}

    def adjust_stock(
        self,
        *,
        sku_or_query: str = "",
        count: int,
        mode: str = "add",
        filament_id: str = "",
        material_type: str = "",
        series_name: str = "",
        color_name: str = "",
        color_code: str = "",
        color_hex: str = "",
        nominal_weight_g: float = 1000.0,
        is_core: bool | None = True,
        note: str = "",
        actor: str = "user",
    ) -> dict[str, Any]:
        if mode not in ("add", "set"):
            raise ValueError("mode 必须为 add 或 set")
        ts = now_cst_iso()
        with self._lock, self._connect() as conn:
            resolved_key: str | None = None
            hints: dict[str, str] = {}
            if sku_or_query:
                resolved_key, hints = self._resolve_sku_identifier(conn, sku_or_query)

            eff_fid = (filament_id or hints.get("filament_id") or "").strip().upper()
            eff_mat = (material_type or hints.get("material_type") or "").strip().upper()
            eff_series = (series_name or hints.get("series_name") or "").strip()
            eff_cname = (color_name or hints.get("color_name") or "").strip()
            eff_ccode = (color_code or hints.get("color_code") or "").strip().upper()
            eff_hex = (color_hex or hints.get("color_hex") or "").strip()

            if not resolved_key and not (eff_fid or eff_mat or eff_series):
                if sku_or_query and "-" not in sku_or_query:
                    # Treat bare name like "PVA" or "绿色" gracefully
                    if sku_or_query.upper() in ("PVA", "PETG", "PLA", "ABS", "ASA", "TPU"):
                        eff_mat = sku_or_query.upper()
                    else:
                        eff_cname = eff_cname or sku_or_query
                        eff_mat = eff_mat or "PETG"

            sku = self._ensure_sku(
                conn,
                sku_key=resolved_key or (sku_or_query if "-" in sku_or_query and not eff_fid else None),
                filament_id=eff_fid,
                material_type=eff_mat,
                series_name=eff_series,
                color_name=eff_cname,
                color_code=eff_ccode,
                color_hex=eff_hex,
                nominal_weight_g=nominal_weight_g,
                is_core=is_core,
            )
            old_count = int(sku["unopened_count"])
            new_count = max(0, old_count + int(count)) if mode == "add" else max(0, int(count))
            delta = new_count - old_count
            new_core = 1 if (is_core or int(sku["is_core"])) else 0
            conn.execute(
                """
                UPDATE filament_skus
                SET unopened_count=?, is_core=?, archived=0, updated_at=?
                WHERE sku_key=?
                """,
                (new_count, new_core, ts, sku["sku_key"]),
            )
            label = f"{sku['series_name']} {sku['color_name']}".strip()
            ev_type = "stock_in" if mode == "add" else "stock_set"
            verb = f"入库 {delta:+d} 卷" if mode == "add" else f"盘点未拆 {old_count}→{new_count} 卷"
            summary = f"{label} {verb}（当前未拆 {new_count} 卷）"
            if note:
                summary += f" · {note}"
            self._log_event(
                conn,
                event_type=ev_type,
                sku_key=str(sku["sku_key"]),
                delta_unopened=delta,
                actor=actor,
                summary=summary,
                ts=ts,
            )
            updated = conn.execute(
                "SELECT * FROM filament_skus WHERE sku_key=?", (sku["sku_key"],)
            ).fetchone()
            return dict(updated) if updated else {}

    def adjust_spool(
        self,
        *,
        action: str,
        spool_id: str | None = None,
        sku_or_query: str | None = None,
        remain_g: float | None = None,
        filament_id: str = "",
        material_type: str = "",
        series_name: str = "",
        color_name: str = "",
        color_hex: str = "",
        note: str = "",
        actor: str = "user",
    ) -> dict[str, Any]:
        if action not in ("set_remain", "mark_exhausted", "add_opened"):
            raise ValueError("action 必须为 set_remain / mark_exhausted / add_opened")
        ts = now_cst_iso()
        with self._lock, self._connect() as conn:
            if action == "add_opened":
                resolved_key, hints = (
                    self._resolve_sku_identifier(conn, sku_or_query or "")
                    if sku_or_query
                    else (None, {})
                )
                sku = self._ensure_sku(
                    conn,
                    sku_key=resolved_key or (sku_or_query if sku_or_query and "-" in sku_or_query else None),
                    filament_id=(filament_id or hints.get("filament_id") or "").strip().upper(),
                    material_type=(material_type or hints.get("material_type") or "PETG").strip().upper(),
                    series_name=(series_name or hints.get("series_name") or "").strip(),
                    color_name=(color_name or hints.get("color_name") or "").strip(),
                    color_code=hints.get("color_code", ""),
                    color_hex=(color_hex or hints.get("color_hex") or "").strip(),
                    is_core=True,
                )
                nom = float(sku["nominal_weight_g"] or 1000.0)
                rem = max(0.0, min(nom * 2.0, _safe_float(remain_g, nom * 0.5)))
                sid = f"manual_{uuid.uuid4().hex[:10]}"
                conn.execute(
                    """
                    INSERT INTO filament_spools (
                        spool_id, sku_key, is_rfid, tray_uuid_sha256, status,
                        printer, ams_slot, initial_g, est_remain_g, consumed_g,
                        ams_remain_pct, est_source, print_count, note, opened_at, last_seen_at
                    ) VALUES (?, ?, 0, NULL, 'active', NULL, NULL, ?, ?, ?, -1, 'manual', 0, ?, ?, ?)
                    """,
                    (sid, sku["sku_key"], nom, round(rem, 1), round(max(0.0, nom - rem), 1), note, ts, ts),
                )
                self._log_event(
                    conn,
                    event_type="spool_add_opened",
                    sku_key=str(sku["sku_key"]),
                    spool_id=sid,
                    delta_g=round(rem, 1),
                    actor=actor,
                    summary=f"登记机外半卷 {sku['series_name']} {sku['color_name']}（~{rem:.0f}g）",
                    ts=ts,
                )
                row = conn.execute(
                    "SELECT * FROM filament_spools WHERE spool_id=?", (sid,)
                ).fetchone()
                return self._public_spool_dict(row) if row else {}

            target_row: sqlite3.Row | None = None
            if spool_id:
                target_row = conn.execute(
                    "SELECT * FROM filament_spools WHERE spool_id=?", (spool_id.strip(),)
                ).fetchone()
            elif sku_or_query:
                resolved_key, _ = self._resolve_sku_identifier(conn, sku_or_query)
                if resolved_key:
                    target_row = conn.execute(
                        """
                        SELECT * FROM filament_spools
                        WHERE sku_key=? AND status='active'
                        ORDER BY CASE WHEN ams_slot IS NOT NULL THEN 0 ELSE 1 END, est_remain_g ASC
                        LIMIT 1
                        """,
                        (resolved_key,),
                    ).fetchone()
            if target_row is None:
                raise LookupError("未找到匹配的在用料盘")

            sid = str(target_row["spool_id"])
            skey = str(target_row["sku_key"])
            old_rem = float(target_row["est_remain_g"])
            sku_row = conn.execute("SELECT * FROM filament_skus WHERE sku_key=?", (skey,)).fetchone()
            label = (
                f"{sku_row['series_name']} {sku_row['color_name']}"
                if sku_row is not None
                else skey
            )

            if action == "mark_exhausted":
                new_consumed = float(target_row["consumed_g"]) + max(0.0, old_rem)
                conn.execute(
                    """
                    UPDATE filament_spools
                    SET status='exhausted', est_remain_g=0.0, consumed_g=?, ams_slot=NULL,
                        est_source='manual', exhausted_at=?, note=CASE WHEN ?!='' THEN ? ELSE note END
                    WHERE spool_id=?
                    """,
                    (round(new_consumed, 1), ts, note, note, sid),
                )
                self._log_event(
                    conn,
                    event_type="manual_exhausted",
                    sku_key=skey,
                    spool_id=sid,
                    delta_g=-round(old_rem, 1),
                    actor=actor,
                    summary=f"手动归档用完 {label}（原估算余量 {old_rem:.0f}g → 0g）",
                    ts=ts,
                )
            else:
                if remain_g is None:
                    raise ValueError("set_remain 需要提供 remain_g")
                new_rem = round(max(0.0, float(remain_g)), 1)
                new_consumed = round(max(0.0, float(target_row["initial_g"]) - new_rem), 1)
                conn.execute(
                    """
                    UPDATE filament_spools
                    SET est_remain_g=?, consumed_g=?, est_source='manual',
                        last_seen_at=?, note=CASE WHEN ?!='' THEN ? ELSE note END
                    WHERE spool_id=?
                    """,
                    (new_rem, new_consumed, ts, note, note, sid),
                )
                self._log_event(
                    conn,
                    event_type="manual_calibrate",
                    sku_key=skey,
                    spool_id=sid,
                    delta_g=round(new_rem - old_rem, 1),
                    actor=actor,
                    summary=f"校准余量 {label}：{old_rem:.0f}g → {new_rem:.0f}g",
                    ts=ts,
                )

            updated = conn.execute(
                "SELECT * FROM filament_spools WHERE spool_id=?", (sid,)
            ).fetchone()
            return self._public_spool_dict(updated) if updated else {}

    def _settle_active_session_locked(
        self,
        conn: sqlite3.Connection,
        session: sqlite3.Row,
        *,
        target_ratio: float,
        skip_slots: set[str] | None = None,
        close_status: str | None = None,
        actor: str = "ha",
        reason: str = "print",
        ts: str | None = None,
    ) -> list[dict[str, Any]]:
        now = ts or now_cst_iso()
        prev_ratio = float(session["settled_ratio"] or 0.0)
        clamped_target = max(prev_ratio, min(1.0, float(target_ratio)))
        delta_ratio = clamped_target - prev_ratio
        weights: dict[str, float] = json.loads(session["slot_weights_json"] or "{}")
        spools_map: dict[str, str] = json.loads(session["slot_spools_json"] or "{}")
        printer = str(session["printer"])
        task_name = str(session["task_name"])
        deductions: list[dict[str, Any]] = []

        if delta_ratio > 1e-6:
            for slot_str, raw_g in weights.items():
                if skip_slots and slot_str in skip_slots:
                    continue
                total_g = _safe_float(raw_g, 0.0)
                if total_g <= 0.0:
                    continue
                deduct_g = round(total_g * delta_ratio, 1)
                if deduct_g <= 0.0:
                    continue
                sid = spools_map.get(slot_str)
                if not sid and slot_str.isdigit():
                    row = conn.execute(
                        """
                        SELECT spool_id FROM filament_spools
                        WHERE printer=? AND ams_slot=? AND status='active'
                        LIMIT 1
                        """,
                        (printer, int(slot_str)),
                    ).fetchone()
                    if row:
                        sid = str(row["spool_id"])
                        spools_map[slot_str] = sid
                if not sid:
                    continue
                sp = conn.execute(
                    "SELECT * FROM filament_spools WHERE spool_id=?", (sid,)
                ).fetchone()
                if sp is None or str(sp["status"]) != "active":
                    continue
                old_rem = float(sp["est_remain_g"])
                new_rem = round(max(0.0, old_rem - deduct_g), 1)
                new_consumed = round(float(sp["consumed_g"]) + deduct_g, 1)
                new_count = int(sp["print_count"]) + (1 if close_status else 0)
                conn.execute(
                    """
                    UPDATE filament_spools
                    SET est_remain_g=?, consumed_g=?, print_count=?, last_seen_at=?
                    WHERE spool_id=?
                    """,
                    (new_rem, new_consumed, new_count, now, sid),
                )
                sku_row = conn.execute(
                    "SELECT series_name, color_name FROM filament_skus WHERE sku_key=?",
                    (sp["sku_key"],),
                ).fetchone()
                label = (
                    f"{sku_row['series_name']} {sku_row['color_name']}"
                    if sku_row
                    else str(sp["sku_key"])
                )
                self._log_event(
                    conn,
                    event_type="print_consume",
                    sku_key=str(sp["sku_key"]),
                    spool_id=sid,
                    delta_g=-deduct_g,
                    actor=actor,
                    summary=f"打印扣减 {label} -{deduct_g:.1f}g（{task_name[:36]} · {reason}）",
                    ts=now,
                )
                deductions.append(
                    {
                        "slot": slot_str,
                        "spool_id": sid,
                        "sku_key": str(sp["sku_key"]),
                        "deducted_g": deduct_g,
                        "est_remain_g": new_rem,
                    }
                )

        new_status = close_status or str(session["status"])
        conn.execute(
            """
            UPDATE filament_job_sessions
            SET settled_ratio=?, slot_spools_json=?, status=?, updated_at=?
            WHERE session_id=?
            """,
            (clamped_target, json.dumps(spools_map, ensure_ascii=False), new_status, now, session["session_id"]),
        )
        return deductions

    def _sync_ams_locked(
        self,
        conn: sqlite3.Connection,
        *,
        printer: str,
        trays: list[dict[str, Any]],
        print_status: str = "",
        current_stage: str = "",
        consume_unopened: bool = True,
        actor: str = "ha",
    ) -> dict[str, Any]:
        ts = now_cst_iso()
        p_lower = (print_status or "").strip().lower()
        stage_lower = (current_stage or "").strip().lower()

        normalized: list[dict[str, Any]] = []
        active_slots: list[int] = []
        for raw_t in trays:
            if not isinstance(raw_t, dict):
                continue
            slot = _safe_int(raw_t.get("slot"), -1)
            if not (1 <= slot <= 16 or slot == 254):
                continue
            empty = bool(raw_t.get("empty", False))
            ftype = str(raw_t.get("type") or raw_t.get("tray_type") or "").strip()
            if ftype.lower() in ("empty", "none", "?", "unknown", "unavailable"):
                empty = True
            is_active = bool(raw_t.get("active", False)) and not empty
            if is_active:
                active_slots.append(slot)
            normalized.append(
                {
                    "slot": slot,
                    "empty": empty,
                    "active": is_active,
                    "tray_uuid": str(raw_t.get("tray_uuid") or "").strip(),
                    "filament_id": str(raw_t.get("filament_id") or raw_t.get("tray_info_idx") or "").strip(),
                    "type": ftype,
                    "sub_brands": str(raw_t.get("tray_sub_brands") or raw_t.get("sub_brands") or "").strip(),
                    "name": str(raw_t.get("name") or "").strip(),
                    "color": str(raw_t.get("color") or raw_t.get("tray_color") or "").strip(),
                    "tray_weight": _safe_float(raw_t.get("tray_weight"), 1000.0) or 1000.0,
                    "remain": _safe_int(raw_t.get("remain"), -1),
                }
            )

        running_session = conn.execute(
            "SELECT * FROM filament_job_sessions WHERE printer=? AND status='running' ORDER BY updated_at DESC LIMIT 1",
            (printer,),
        ).fetchone()

        changes: list[dict[str, Any]] = []
        slot_to_spool: dict[int, str] = {}

        # First pass: handle non-empty slots so we know all current spools (and potential refill target).
        for item in normalized:
            if item["empty"]:
                continue
            slot = item["slot"]
            raw_uuid = item["tray_uuid"]
            if not is_valid_rfid_uuid(raw_uuid):
                # Non-RFID tray: retain manual spool already bound to this slot if any.
                existing_manual = conn.execute(
                    """
                    SELECT spool_id FROM filament_spools
                    WHERE printer=? AND ams_slot=? AND status='active' AND is_rfid=0
                    LIMIT 1
                    """,
                    (printer, slot),
                ).fetchone()
                if existing_manual:
                    slot_to_spool[slot] = str(existing_manual["spool_id"])
                    conn.execute(
                        "UPDATE filament_spools SET last_seen_at=? WHERE spool_id=?",
                        (ts, existing_manual["spool_id"]),
                    )
                continue

            sha, sid = hash_tray_uuid(raw_uuid)
            slot_to_spool[slot] = sid

            # Detach any OTHER spool currently claiming this physical slot.
            conn.execute(
                """
                UPDATE filament_spools
                SET ams_slot=NULL
                WHERE printer=? AND ams_slot=? AND spool_id!=? AND status='active'
                """,
                (printer, slot, sid),
            )

            existing = conn.execute(
                "SELECT * FROM filament_spools WHERE tray_uuid_sha256=? OR spool_id=?",
                (sha, sid),
            ).fetchone()

            if existing is not None:
                # Existing RFID spool (either first time seen in this run or moved back from storage/another slot)
                new_status = "active" if existing["status"] == "storage" else str(existing["status"])
                if new_status == "exhausted" and item["remain"] > 10:
                    # Only keep exhausted if truly empty; ignore stale chip unless recharged manually
                    new_status = "exhausted"
                conn.execute(
                    """
                    UPDATE filament_spools
                    SET status=?, printer=?, ams_slot=?,
                        ams_remain_pct=CASE WHEN ? >= 0 THEN ? ELSE ams_remain_pct END,
                        last_seen_at=?
                    WHERE spool_id=?
                    """,
                    (new_status, printer, slot, item["remain"], item["remain"], ts, existing["spool_id"]),
                )
                continue

            # Brand-new RFID spool seen for the first time
            sub_hint = item["sub_brands"] or (
                item["name"] if item["name"].upper() not in ("", "PETG", "PLA", "ABS", "ASA", "TPU", "PVA", "EMPTY") else ""
            )
            sku = self._ensure_sku(
                conn,
                filament_id=item["filament_id"],
                material_type=item["type"],
                series_name=sub_hint,
                color_hex=item["color"],
                nominal_weight_g=item["tray_weight"],
                is_core=None,
            )
            unopened_now = int(sku["unopened_count"])
            did_unbox = False
            if consume_unopened and unopened_now > 0:
                conn.execute(
                    "UPDATE filament_skus SET unopened_count=?, updated_at=? WHERE sku_key=?",
                    (unopened_now - 1, ts, sku["sku_key"]),
                )
                did_unbox = True

            nom = max(100.0, float(item["tray_weight"] or sku["nominal_weight_g"] or 1000.0))
            rem_pct = int(item["remain"])
            if did_unbox or rem_pct >= 95:
                est_g, est_src = nom, "full"
            elif 0 < rem_pct < 95:
                est_g, est_src = round(nom * rem_pct / 100.0, 1), "ams_pct"
            elif rem_pct == 0:
                est_g, est_src = 50.0, "uncalibrated"
            else:
                est_g, est_src = 500.0, "uncalibrated"

            conn.execute(
                """
                INSERT INTO filament_spools (
                    spool_id, sku_key, is_rfid, tray_uuid_sha256, status,
                    printer, ams_slot, initial_g, est_remain_g, consumed_g,
                    ams_remain_pct, est_source, print_count, note, opened_at, last_seen_at
                ) VALUES (?, ?, 1, ?, 'active', ?, ?, ?, ?, ?, ?, ?, 0, '', ?, ?)
                """,
                (
                    sid,
                    sku["sku_key"],
                    sha,
                    printer,
                    slot,
                    nom,
                    est_g,
                    round(max(0.0, nom - est_g), 1),
                    rem_pct,
                    est_src,
                    ts,
                    ts,
                ),
            )
            label = f"{sku['series_name']} {sku['color_name']}".strip()
            slot_label = format_ams_slot(slot)
            if did_unbox:
                self._log_event(
                    conn,
                    event_type="unbox",
                    sku_key=str(sku["sku_key"]),
                    spool_id=sid,
                    delta_unopened=-1,
                    delta_g=0.0,
                    actor=actor,
                    summary=f"{slot_label} 拆封上机 {label}（未拆 {unopened_now}→{unopened_now - 1} 卷）",
                    ts=ts,
                )
            else:
                self._log_event(
                    conn,
                    event_type="register_ams",
                    sku_key=str(sku["sku_key"]),
                    spool_id=sid,
                    delta_unopened=0,
                    delta_g=0.0,
                    actor=actor,
                    summary=f"{slot_label} 登记在机 {label}（~{est_g:.0f}g）",
                    ts=ts,
                )
            changes.append({"slot": slot, "action": "unbox" if did_unbox else "register", "spool_id": sid})

        # Second pass: handle empty slots (storage detach vs auto-refill/runout exhaust).
        new_active_slot = active_slots[0] if active_slots else None
        for item in normalized:
            if not item["empty"]:
                continue
            slot = item["slot"]
            prev_row = conn.execute(
                """
                SELECT * FROM filament_spools
                WHERE printer=? AND ams_slot=? AND status='active'
                LIMIT 1
                """,
                (printer, slot),
            ).fetchone()
            if prev_row is None:
                continue

            prev_sid = str(prev_row["spool_id"])
            prev_skey = str(prev_row["sku_key"])
            old_rem = float(prev_row["est_remain_g"])

            is_runout_stage = stage_lower == "paused_filament_runout"
            is_printing_refill = False
            if running_session is not None and p_lower in ("running", "pause"):
                sess_weights = json.loads(running_session["slot_weights_json"] or "{}")
                sess_active = running_session["active_slot"]
                if (
                    sess_active == slot
                    or is_runout_stage
                    or (new_active_slot is not None and new_active_slot != slot and str(slot) in sess_weights)
                ):
                    is_printing_refill = True

            if is_printing_refill or (is_runout_stage and running_session is not None):
                event_tag = "runout_exhausted" if is_runout_stage else "auto_refill_exhausted"
                if running_session is not None:
                    prog_pct = float(running_session["last_progress_pct"] or 0.0)
                    tot_l = int(running_session["total_layers"] or 0)
                    cur_l = int(running_session["last_layer"] or 0)
                    cur_ratio = (cur_l / tot_l) if (tot_l > 0 and cur_l > 0) else (prog_pct / 100.0)
                    # Settle other active slots up to current progress, skip the exhausted slot itself
                    self._settle_active_session_locked(
                        conn,
                        running_session,
                        target_ratio=cur_ratio,
                        skip_slots={str(slot)},
                        close_status=None,
                        actor=actor,
                        reason="续料/缺料结算",
                        ts=ts,
                    )
                    # Re-fetch updated session and transfer remaining weight from empty slot to new_active_slot
                    running_session = conn.execute(
                        "SELECT * FROM filament_job_sessions WHERE session_id=?",
                        (running_session["session_id"],),
                    ).fetchone()
                    if running_session is not None:
                        weights = json.loads(running_session["slot_weights_json"] or "{}")
                        spools_map = json.loads(running_session["slot_spools_json"] or "{}")
                        exhausted_slots = set(
                            json.loads(running_session["exhausted_slots_json"] or "[]")
                        )
                        exhausted_slots.add(str(slot))
                        spools_map.pop(str(slot), None)
                        if new_active_slot is not None and new_active_slot != slot:
                            if str(slot) in weights:
                                rem_weight = float(weights.pop(str(slot)))
                                weights[str(new_active_slot)] = round(
                                    float(weights.get(str(new_active_slot), 0.0)) + rem_weight, 1
                                )
                            if new_active_slot in slot_to_spool:
                                spools_map[str(new_active_slot)] = slot_to_spool[new_active_slot]
                        else:
                            weights.pop(str(slot), None)
                        conn.execute(
                            """
                            UPDATE filament_job_sessions
                            SET slot_weights_json=?, slot_spools_json=?, exhausted_slots_json=?,
                                active_slot=COALESCE(?, active_slot), updated_at=?
                            WHERE session_id=?
                            """,
                            (
                                json.dumps(weights, ensure_ascii=False),
                                json.dumps(spools_map, ensure_ascii=False),
                                json.dumps(sorted(exhausted_slots), ensure_ascii=False),
                                new_active_slot if (new_active_slot is not None and new_active_slot != slot) else None,
                                ts,
                                running_session["session_id"],
                            ),
                        )

                new_consumed = round(float(prev_row["consumed_g"]) + max(0.0, old_rem), 1)
                conn.execute(
                    """
                    UPDATE filament_spools
                    SET status='exhausted', est_remain_g=0.0, consumed_g=?, ams_slot=NULL,
                        exhausted_at=?, last_seen_at=?
                    WHERE spool_id=?
                    """,
                    (new_consumed, ts, ts, prev_sid),
                )
                sku_row = conn.execute(
                    "SELECT series_name, color_name FROM filament_skus WHERE sku_key=?", (prev_skey,)
                ).fetchone()
                label = f"{sku_row['series_name']} {sku_row['color_name']}" if sku_row else prev_skey
                kind_zh = "缺料暂停耗尽" if is_runout_stage else "AMS 自动续料耗尽"
                self._log_event(
                    conn,
                    event_type=event_tag,
                    sku_key=prev_skey,
                    spool_id=prev_sid,
                    delta_g=-round(old_rem, 1),
                    actor=actor,
                    summary=f"{format_ams_slot(slot)} {kind_zh}：{label} 清零归档（原余量 {old_rem:.0f}g → 0g）",
                    ts=ts,
                )
                changes.append({"slot": slot, "action": event_tag, "spool_id": prev_sid})
            else:
                conn.execute(
                    "UPDATE filament_spools SET ams_slot=NULL, last_seen_at=? WHERE spool_id=?",
                    (ts, prev_sid),
                )
                changes.append({"slot": slot, "action": "moved_to_storage", "spool_id": prev_sid})

        # Keep running session slot_spools up to date if a replacement spool was loaded mid-pause.
        if running_session is not None and slot_to_spool:
            spools_map = json.loads(running_session["slot_spools_json"] or "{}")
            changed_map = False
            for slot_idx, sid in slot_to_spool.items():
                if spools_map.get(str(slot_idx)) != sid:
                    spools_map[str(slot_idx)] = sid
                    changed_map = True
            upd_active = new_active_slot if new_active_slot is not None else running_session["active_slot"]
            if changed_map or upd_active != running_session["active_slot"]:
                conn.execute(
                    """
                    UPDATE filament_job_sessions
                    SET slot_spools_json=?, active_slot=?, updated_at=?
                    WHERE session_id=?
                    """,
                    (
                        json.dumps(spools_map, ensure_ascii=False),
                        upd_active,
                        ts,
                        running_session["session_id"],
                    ),
                )

        return {"slot_spools": {str(k): v for k, v in slot_to_spool.items()}, "changes": changes}

    def sync_ams(
        self,
        *,
        printer: str,
        trays: list[dict[str, Any]],
        print_status: str = "",
        current_stage: str = "",
        consume_unopened: bool = True,
        actor: str = "ha",
    ) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            res = self._sync_ams_locked(
                conn,
                printer=printer,
                trays=trays,
                print_status=print_status,
                current_stage=current_stage,
                consume_unopened=consume_unopened,
                actor=actor,
            )
        return {**res, **self.get_summary(printer=printer, include_events=False)}

    def handle_job_event(
        self,
        *,
        printer: str,
        event: str,
        task_name: str = "",
        result: str | None = None,
        active_slot: int | None = None,
        progress_pct: float = 0.0,
        current_layer: int = 0,
        total_layers: int = 0,
        slot_weights_g: dict[str, float] | None = None,
        trays: list[dict[str, Any]] | None = None,
        fallback_weights_resolver: Any = None,
        actor: str = "ha",
    ) -> dict[str, Any]:
        if event not in ("running", "runout", "ended"):
            raise ValueError("event 必须为 running / runout / ended")
        ts = now_cst_iso()
        has_explicit_task = bool((task_name or "").strip())
        norm_task = normalize_task_stem(task_name) or (task_name or "").strip() or "print-job"

        with self._lock, self._connect() as conn:
            pre_running_row = conn.execute(
                "SELECT * FROM filament_job_sessions WHERE printer=? AND status='running' ORDER BY updated_at DESC LIMIT 1",
                (printer,),
            ).fetchone()
            # Guard against a late ended/runout event from a previous superseded job clobbering a new running job.
            if (
                event in ("ended", "runout")
                and pre_running_row is not None
                and has_explicit_task
                and normalize_task_stem(pre_running_row["task_name"]) != normalize_task_stem(norm_task)
            ):
                return {
                    "event": event,
                    "printer": printer,
                    "task_name": norm_task,
                    "ignored_late_event": True,
                    "active_task": str(pre_running_row["task_name"]),
                    "deductions": [],
                    "ams_changes": [],
                }

            sync_res: dict[str, Any] = {"slot_spools": {}, "changes": []}
            if trays:
                sync_res = self._sync_ams_locked(
                    conn,
                    printer=printer,
                    trays=trays,
                    print_status="running" if event == "running" else ("pause" if event == "runout" else (result or "")),
                    current_stage="paused_filament_runout" if event == "runout" else "",
                    consume_unopened=True,
                    actor=actor,
                )

            slot_spools = dict(sync_res.get("slot_spools") or {})
            if not slot_spools:
                for row in conn.execute(
                    "SELECT ams_slot, spool_id FROM filament_spools WHERE printer=? AND status='active' AND ams_slot IS NOT NULL",
                    (printer,),
                ).fetchall():
                    slot_spools[str(row["ams_slot"])] = str(row["spool_id"])

            explicit_weights: dict[str, float] = {}
            if slot_weights_g:
                for k, v in slot_weights_g.items():
                    w = _safe_float(v, 0.0)
                    if w > 0:
                        explicit_weights[str(k)] = round(w, 2)

            fallback_weights: dict[str, float] = {}
            if not explicit_weights and fallback_weights_resolver is not None:
                try:
                    fb = fallback_weights_resolver(task_name or norm_task) or {}
                    for k, v in fb.items():
                        w = _safe_float(v, 0.0)
                        if w > 0:
                            fallback_weights[str(k)] = round(w, 2)
                except Exception:
                    pass
            clean_weights = explicit_weights or fallback_weights

            running_row = conn.execute(
                "SELECT * FROM filament_job_sessions WHERE printer=? AND status='running' ORDER BY updated_at DESC LIMIT 1",
                (printer,),
            ).fetchone()

            if event == "running":
                if running_row is not None and normalize_task_stem(running_row["task_name"]) != normalize_task_stem(norm_task):
                    # Supersede stale running session without fabricating 100% completion
                    old_prog = float(running_row["last_progress_pct"] or 0.0)
                    old_tot = int(running_row["total_layers"] or 0)
                    old_cur = int(running_row["last_layer"] or 0)
                    old_ratio = (old_cur / old_tot) if (old_tot > 0 and old_cur > 0) else (old_prog / 100.0)
                    self._settle_active_session_locked(
                        conn,
                        running_row,
                        target_ratio=old_ratio,
                        close_status="superseded",
                        actor=actor,
                        reason="新任务接管",
                        ts=ts,
                    )
                    running_row = None

                if running_row is None:
                    sid = uuid.uuid4().hex[:16]
                    conn.execute(
                        """
                        INSERT INTO filament_job_sessions (
                            session_id, printer, task_name, status, slot_weights_json,
                            slot_spools_json, active_slot, settled_ratio, last_progress_pct,
                            last_layer, total_layers, started_at, updated_at
                        ) VALUES (?, ?, ?, 'running', ?, ?, ?, 0.0, ?, ?, ?, ?, ?)
                        """,
                        (
                            sid,
                            printer,
                            norm_task,
                            json.dumps(clean_weights, ensure_ascii=False),
                            json.dumps(slot_spools, ensure_ascii=False),
                            active_slot,
                            max(0.0, min(100.0, float(progress_pct))),
                            max(0, int(current_layer)),
                            max(0, int(total_layers)),
                            ts,
                            ts,
                        ),
                    )
                else:
                    merged_weights = json.loads(running_row["slot_weights_json"] or "{}")
                    exhausted_slots = set(json.loads(running_row["exhausted_slots_json"] or "[]"))
                    source_weights = explicit_weights if explicit_weights else (
                        {} if merged_weights else fallback_weights
                    )
                    for k, v in source_weights.items():
                        if k not in exhausted_slots:
                            merged_weights[k] = v
                    merged_spools = json.loads(running_row["slot_spools_json"] or "{}")
                    for k, v in slot_spools.items():
                        if k not in exhausted_slots:
                            merged_spools[k] = v
                    conn.execute(
                        """
                        UPDATE filament_job_sessions
                        SET slot_weights_json=?, slot_spools_json=?,
                            active_slot=COALESCE(?, active_slot),
                            last_progress_pct=MAX(last_progress_pct, ?),
                            last_layer=MAX(last_layer, ?),
                            total_layers=CASE WHEN ? > 0 THEN ? ELSE total_layers END,
                            updated_at=?
                        WHERE session_id=?
                        """,
                        (
                            json.dumps(merged_weights, ensure_ascii=False),
                            json.dumps(merged_spools, ensure_ascii=False),
                            active_slot,
                            max(0.0, min(100.0, float(progress_pct))),
                            max(0, int(current_layer)),
                            max(0, int(total_layers)),
                            max(0, int(total_layers)),
                            ts,
                            running_row["session_id"],
                        ),
                    )
                deductions: list[dict[str, Any]] = []

            elif event == "runout":
                deductions = []
                eff_slot = active_slot
                if eff_slot is None and running_row is not None:
                    eff_slot = running_row["active_slot"]
                if eff_slot is None and running_row is not None:
                    wmap = json.loads(running_row["slot_weights_json"] or "{}")
                    if len(wmap) == 1:
                        only_k = next(iter(wmap))
                        if only_k.isdigit():
                            eff_slot = int(only_k)

                if running_row is not None:
                    cur_ratio = (
                        (current_layer / total_layers)
                        if (total_layers > 0 and current_layer > 0)
                        else (
                            (int(running_row["last_layer"]) / int(running_row["total_layers"]))
                            if (int(running_row["total_layers"] or 0) > 0 and int(running_row["last_layer"] or 0) > 0)
                            else max(float(progress_pct), float(running_row["last_progress_pct"] or 0.0)) / 100.0
                        )
                    )
                    skip = {str(eff_slot)} if eff_slot is not None else set()
                    deductions = self._settle_active_session_locked(
                        conn,
                        running_row,
                        target_ratio=cur_ratio,
                        skip_slots=skip,
                        close_status=None,
                        actor=actor,
                        reason="缺料中断结算",
                        ts=ts,
                    )

                if eff_slot is not None:
                    sp = conn.execute(
                        "SELECT * FROM filament_spools WHERE printer=? AND ams_slot=? AND status='active' LIMIT 1",
                        (printer, int(eff_slot)),
                    ).fetchone()
                    if sp is None and running_row is not None:
                        smap = json.loads(running_row["slot_spools_json"] or "{}")
                        sid_hint = smap.get(str(eff_slot))
                        if sid_hint:
                            sp = conn.execute(
                                "SELECT * FROM filament_spools WHERE spool_id=? AND status='active'",
                                (sid_hint,),
                            ).fetchone()
                    if sp is not None:
                        old_rem = float(sp["est_remain_g"])
                        new_consumed = round(float(sp["consumed_g"]) + max(0.0, old_rem), 1)
                        conn.execute(
                            """
                            UPDATE filament_spools
                            SET status='exhausted', est_remain_g=0.0, consumed_g=?, ams_slot=NULL,
                                exhausted_at=?, last_seen_at=?
                            WHERE spool_id=?
                            """,
                            (new_consumed, ts, ts, sp["spool_id"]),
                        )
                        if running_row is not None:
                            ex_slots = set(json.loads(running_row["exhausted_slots_json"] or "[]"))
                            ex_slots.add(str(int(eff_slot)))
                            smap_cur = json.loads(running_row["slot_spools_json"] or "{}")
                            smap_cur.pop(str(int(eff_slot)), None)
                            conn.execute(
                                "UPDATE filament_job_sessions SET exhausted_slots_json=?, slot_spools_json=?, updated_at=? WHERE session_id=?",
                                (
                                    json.dumps(sorted(ex_slots), ensure_ascii=False),
                                    json.dumps(smap_cur, ensure_ascii=False),
                                    ts,
                                    running_row["session_id"],
                                ),
                            )
                        sku_row = conn.execute(
                            "SELECT series_name, color_name FROM filament_skus WHERE sku_key=?",
                            (sp["sku_key"],),
                        ).fetchone()
                        label = f"{sku_row['series_name']} {sku_row['color_name']}" if sku_row else str(sp["sku_key"])
                        self._log_event(
                            conn,
                            event_type="runout_exhausted",
                            sku_key=str(sp["sku_key"]),
                            spool_id=str(sp["spool_id"]),
                            delta_g=-round(old_rem, 1),
                            actor=actor,
                            summary=f"{format_ams_slot(int(eff_slot))} 缺料暂停：{label} 清零归档（原余量 {old_rem:.0f}g → 0g）",
                            ts=ts,
                        )

            else:  # event == "ended"
                res_lower = (result or "finish").strip().lower()
                if running_row is not None:
                    if res_lower == "finish":
                        final_ratio = 1.0
                    elif total_layers > 0 and current_layer > 0:
                        final_ratio = min(1.0, max(0.0, current_layer / total_layers))
                    elif int(running_row["total_layers"] or 0) > 0 and int(running_row["last_layer"] or 0) > 0:
                        final_ratio = min(1.0, max(0.0, int(running_row["last_layer"]) / int(running_row["total_layers"])))
                    else:
                        final_ratio = min(1.0, max(0.0, max(float(progress_pct), float(running_row["last_progress_pct"] or 0.0)) / 100.0))
                    # Merge any late slot_weights_g without re-injecting exhausted/migrated slots.
                    cur_w = json.loads(running_row["slot_weights_json"] or "{}")
                    exhausted_slots = set(json.loads(running_row["exhausted_slots_json"] or "[]"))
                    late_weights = explicit_weights if explicit_weights else (
                        {} if cur_w else fallback_weights
                    )
                    if late_weights:
                        changed_w = False
                        for k, v in late_weights.items():
                            if k not in exhausted_slots and k not in cur_w:
                                cur_w[k] = v
                                changed_w = True
                        if changed_w:
                            conn.execute(
                                "UPDATE filament_job_sessions SET slot_weights_json=? WHERE session_id=?",
                                (json.dumps(cur_w, ensure_ascii=False), running_row["session_id"]),
                            )
                            running_row = conn.execute(
                                "SELECT * FROM filament_job_sessions WHERE session_id=?",
                                (running_row["session_id"],),
                            ).fetchone()
                    assert running_row is not None
                    reason_zh = "完工" if res_lower == "finish" else f"中止({res_lower})"
                    deductions = self._settle_active_session_locked(
                        conn,
                        running_row,
                        target_ratio=final_ratio,
                        close_status="settled",
                        actor=actor,
                        reason=reason_zh,
                        ts=ts,
                    )
                else:
                    # Fallback for missed running trigger (e.g. gateway restarted mid-print):
                    # deduplicate against recently settled session for same task.
                    recent = conn.execute(
                        """
                        SELECT session_id, task_name, updated_at FROM filament_job_sessions
                        WHERE printer=? AND status='settled'
                        ORDER BY updated_at DESC LIMIT 1
                        """,
                        (printer,),
                    ).fetchone()
                    is_dup = False
                    if recent is not None and normalize_task_stem(recent["task_name"]) == normalize_task_stem(norm_task):
                        # Compare ISO timestamps within 120s
                        try:
                            from datetime import datetime
                            t_prev = datetime.fromisoformat(str(recent["updated_at"]))
                            t_now = datetime.fromisoformat(ts)
                            if abs((t_now - t_prev).total_seconds()) <= 120.0:
                                is_dup = True
                        except ValueError:
                            pass
                    deductions = []
                    if not is_dup and clean_weights:
                        final_ratio = (
                            1.0
                            if res_lower == "finish"
                            else ((current_layer / total_layers) if (total_layers > 0 and current_layer > 0) else (float(progress_pct) / 100.0))
                        )
                        sid = uuid.uuid4().hex[:16]
                        conn.execute(
                            """
                            INSERT INTO filament_job_sessions (
                                session_id, printer, task_name, status, slot_weights_json,
                                slot_spools_json, active_slot, settled_ratio, last_progress_pct,
                                last_layer, total_layers, started_at, updated_at
                            ) VALUES (?, ?, ?, 'running', ?, ?, ?, 0.0, ?, ?, ?, ?, ?)
                            """,
                            (
                                sid,
                                printer,
                                norm_task,
                                json.dumps(clean_weights, ensure_ascii=False),
                                json.dumps(slot_spools, ensure_ascii=False),
                                active_slot,
                                float(progress_pct),
                                int(current_layer),
                                int(total_layers),
                                ts,
                                ts,
                            ),
                        )
                        fb_row = conn.execute(
                            "SELECT * FROM filament_job_sessions WHERE session_id=?", (sid,)
                        ).fetchone()
                        assert fb_row is not None
                        deductions = self._settle_active_session_locked(
                            conn,
                            fb_row,
                            target_ratio=final_ratio,
                            close_status="settled",
                            actor=actor,
                            reason="完工兜底" if res_lower == "finish" else f"中止({res_lower})",
                            ts=ts,
                        )

        summary = self.get_summary(printer=printer, include_events=False)
        return {"deductions": deductions, "sync": sync_res, **summary}

    @staticmethod
    def _public_spool_dict(row: sqlite3.Row | None) -> dict[str, Any]:
        if row is None:
            return {}
        return {
            "spool_id": str(row["spool_id"]),
            "sku_key": str(row["sku_key"]),
            "is_rfid": bool(row["is_rfid"]),
            "status": str(row["status"]),
            "printer": row["printer"],
            "ams_slot": row["ams_slot"],
            "initial_g": round(float(row["initial_g"]), 1),
            "est_remain_g": round(float(row["est_remain_g"]), 1),
            "consumed_g": round(float(row["consumed_g"]), 1),
            "ams_remain_pct": int(row["ams_remain_pct"]),
            "est_source": str(row["est_source"]),
            "print_count": int(row["print_count"]),
            "note": str(row["note"] or ""),
            "opened_at": str(row["opened_at"]),
            "last_seen_at": str(row["last_seen_at"]),
        }

    def get_summary(
        self, *, printer: str | None = None, include_events: bool = False
    ) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            sku_rows = conn.execute(
                "SELECT * FROM filament_skus WHERE archived=0 ORDER BY sort_order ASC, sku_key ASC"
            ).fetchall()
            active_spool_rows = conn.execute(
                """
                SELECT * FROM filament_spools
                WHERE status IN ('active', 'storage')
                ORDER BY CASE WHEN ams_slot IS NOT NULL THEN 0 ELSE 1 END, ams_slot ASC, opened_at ASC
                """
            ).fetchall()
            hist_sku_rows = conn.execute(
                "SELECT DISTINCT sku_key FROM filament_spools"
            ).fetchall()
            hist_skus = {str(r["sku_key"]) for r in hist_sku_rows}

            if printer:
                sess = conn.execute(
                    "SELECT * FROM filament_job_sessions WHERE printer=? AND status='running' ORDER BY updated_at DESC LIMIT 1",
                    (printer,),
                ).fetchone()
            else:
                sess = conn.execute(
                    "SELECT * FROM filament_job_sessions WHERE status='running' ORDER BY updated_at DESC LIMIT 1"
                ).fetchone()

            active_print: dict[str, Any] | None = None
            printing_spool_ids: set[str] = set()
            if sess is not None:
                s_spools = json.loads(sess["slot_spools_json"] or "{}")
                act_slot = sess["active_slot"]
                if act_slot is not None and str(act_slot) in s_spools:
                    printing_spool_ids.add(str(s_spools[str(act_slot)]))
                elif len(s_spools) == 1:
                    printing_spool_ids.update(str(v) for v in s_spools.values())
                active_print = {
                    "printer": str(sess["printer"]),
                    "task_name": str(sess["task_name"]),
                    "active_slot": act_slot,
                    "progress_pct": round(float(sess["last_progress_pct"] or 0.0), 1),
                    "slot_weights_g": json.loads(sess["slot_weights_json"] or "{}"),
                }

            spools_by_sku: dict[str, list[dict[str, Any]]] = {}
            for sp in active_spool_rows:
                item = self._public_spool_dict(sp)
                item["is_printing"] = item["spool_id"] in printing_spool_ids
                spools_by_sku.setdefault(item["sku_key"], []).append(item)

            skus_out: list[dict[str, Any]] = []
            total_unopened = 0
            total_active_spools = 0
            total_active_g = 0.0
            low_stock_skus = 0

            for row in sku_rows:
                skey = str(row["sku_key"])
                unopened = int(row["unopened_count"])
                sp_list = spools_by_sku.get(skey, [])
                is_core = bool(row["is_core"])
                if not is_core and unopened == 0 and not sp_list:
                    continue

                active_g = round(sum(s["est_remain_g"] for s in sp_list), 1)
                in_ams = sorted(int(s["ams_slot"]) for s in sp_list if s["ams_slot"] is not None)
                in_storage = sum(1 for s in sp_list if s["ams_slot"] is None)
                is_printing = any(s["is_printing"] for s in sp_list)
                thresh = float(row["low_stock_threshold_g"] or 200.0)
                had_hist = skey in hist_skus
                low_stock = bool((is_core or had_hist) and unopened == 0 and active_g < thresh)

                total_unopened += unopened
                total_active_spools += len(sp_list)
                total_active_g += active_g
                if low_stock:
                    low_stock_skus += 1

                skus_out.append(
                    {
                        "sku_key": skey,
                        "filament_id": str(row["filament_id"]),
                        "material_type": str(row["material_type"]),
                        "series_name": str(row["series_name"]),
                        "color_name": str(row["color_name"]),
                        "color_code": str(row["color_code"]),
                        "color_hex": str(row["color_hex"]),
                        "nominal_weight_g": round(float(row["nominal_weight_g"]), 1),
                        "unopened_count": unopened,
                        "active_spool_count": len(sp_list),
                        "active_remain_g": active_g,
                        "in_ams_slots": in_ams,
                        "in_storage_count": in_storage,
                        "is_printing": is_printing,
                        "low_stock": low_stock,
                        "is_core": is_core,
                        "spools": sp_list,
                    }
                )

            out: dict[str, Any] = {
                "totals": {
                    "sku_count": len(skus_out),
                    "unopened_rolls": total_unopened,
                    "active_spools": total_active_spools,
                    "active_remain_g": round(total_active_g, 1),
                    "low_stock_skus": low_stock_skus,
                },
                "active_print": active_print,
                "skus": skus_out,
            }
            if include_events:
                ev_rows = conn.execute(
                    "SELECT id, ts, event_type, sku_key, spool_id, delta_unopened, delta_g, actor, summary FROM filament_events ORDER BY id DESC LIMIT 15"
                ).fetchall()
                out["recent_events"] = [dict(r) for r in ev_rows]
            return out

    def prune_events_older_than(self, days: int = 365, *, keep_latest: int = 200) -> int:
        """Trim old filament_events beyond retention window while always preserving newest rows."""
        if days <= 0:
            return 0
        cutoff_iso = (datetime.now(CST) - timedelta(days=days)).isoformat(timespec="seconds")
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM filament_events
                WHERE ts < ?
                  AND id NOT IN (
                      SELECT id FROM filament_events ORDER BY id DESC LIMIT ?
                  )
                """,
                (cutoff_iso, max(0, int(keep_latest))),
            )
            return int(cur.rowcount or 0)
