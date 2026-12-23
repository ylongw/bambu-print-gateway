# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pure MQTT telemetry extractors, redaction helpers, and atomic disk writers for PrintRecorder."""

from __future__ import annotations

import json
import logging
import os
import re
import time
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from bambu_lan_cli.safety import private_fields, redact
from bambu_lan_cli.state import STAGES, chamber_temperature, summarize_ams

from ..config import PrinterEntry
from ..error_semantics import STAGE_ZH_MAP
from ..filaments import resolve_catalog_metadata

CST = timezone(timedelta(hours=8))

_LOG = logging.getLogger("bambu_print_gateway.recorder")

VALID_RECORDING_STATUSES: frozenset[str] = frozenset(
    {"recording", "finished", "failed", "cancelled", "interrupted"}
)
ACTIVE_GCODE_STATES: frozenset[str] = frozenset({"PREPARE", "RUNNING", "PAUSE"})
TERMINAL_GCODE_STATES: frozenset[str] = frozenset({"FINISH", "FAILED", "IDLE"})

_RUN_ID_RE = re.compile(r"^rec_[0-9]{8}_[0-9]{6}_[0-9a-f]{6}$")
_FRAME_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,120}\.(jpg|jpeg|png)$")
_MAX_SNAPSHOT_BYTES = 8 * 1024 * 1024

_SPEED_NAMES: dict[int, str] = {
    1: "silent",
    2: "standard",
    3: "sport",
    4: "ludicrous",
}
_AIRDUCT_MODE_ZH: dict[int, str] = {
    0: "外循环冷风(M145 P0)",
    1: "内循环保温(M145 P1)",
}
_STATUS_ZH: dict[str, str] = {
    "recording": "记录中",
    "finished": "正常完工",
    "failed": "失败中止",
    "cancelled": "已取消",
    "interrupted": "记录中断",
}
_USER_CANCEL_CODES: frozenset[str] = frozenset(
    {
        "0300_400C",
        "0300_400C_0001_0001",
        "0500_0500_0001_0007",
    }
)


def is_valid_run_id(run_id: str) -> bool:
    return bool(isinstance(run_id, str) and _RUN_ID_RE.fullmatch(run_id))


def is_safe_frame_name(filename: str) -> bool:
    return bool(
        isinstance(filename, str)
        and Path(filename).name == filename
        and ".." not in filename
        and _FRAME_NAME_RE.fullmatch(filename)
    )


def _make_run_id(ts_epoch: float | None = None) -> str:
    dt = datetime.fromtimestamp(ts_epoch if ts_epoch is not None else time.time(), CST)
    return f"rec_{dt.strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"


def _safe_int(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        return int(float(str(val).strip()))
    except (TypeError, ValueError):
        return None


def _safe_float(val: Any) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        return round(float(str(val).strip()), 2)
    except (TypeError, ValueError):
        return None


def _fan_raw_to_pct(val: Any) -> int | None:
    num = _safe_int(val)
    if num is None or num < 0:
        return None
    if num <= 15:
        return int(round(num * 100 / 15))
    return min(100, num)


def _slot_index_to_label(slot: int | None) -> str | None:
    if slot is None:
        return None
    if slot == 254:
        return "EXT"
    if 1 <= slot <= 16:
        unit = chr(ord("A") + (slot - 1) // 4)
        tray = (slot - 1) % 4 + 1
        return f"{unit}{tray}"
    return None


def _extract_active_slot(raw_print: dict[str, Any]) -> tuple[int | None, str | None, str | None]:
    ams = raw_print.get("ams")
    if not isinstance(ams, dict):
        return None, None, None
    tn = _safe_int(ams.get("tray_now"))
    if tn is None:
        return None, None, None
    if 0 <= tn <= 15:
        slot = tn + 1
        label = _slot_index_to_label(slot)
        unit_letter = chr(ord("A") + (tn // 4))
        return slot, label, unit_letter
    if tn == 254:
        return 254, "EXT", None
    return None, None, None


def _extract_chamber_light(raw_print: dict[str, Any]) -> str:
    lights = raw_print.get("lights_report")
    if isinstance(lights, list):
        for item in lights:
            if isinstance(item, dict) and str(item.get("node") or "") == "chamber_light":
                mode = str(item.get("mode") or "").strip().lower()
                if mode:
                    return mode
    return "unknown"


def _extract_airduct(raw_print: dict[str, Any]) -> tuple[int | None, dict[str, int]]:
    device = raw_print.get("device")
    if not isinstance(device, dict):
        return None, {}
    airduct = device.get("airduct")
    if not isinstance(airduct, dict):
        return None, {}
    mode_cur = _safe_int(airduct.get("modeCur"))
    parts: dict[str, int] = {}
    for part in airduct.get("parts") or []:
        if not isinstance(part, dict):
            continue
        pid = _safe_int(part.get("id"))
        state = _safe_int(part.get("state"))
        if pid is not None and state is not None:
            parts[str(pid)] = state
    return mode_cur, parts


def _extract_ams_env(
    raw_print: dict[str, Any],
) -> tuple[dict[str, float], dict[str, float], dict[str, Any]]:
    """Return (humidity_by_unit, temp_by_unit, redacted_start_ams_summary)."""
    ams_raw = raw_print.get("ams")
    summary = summarize_ams(ams_raw) if isinstance(ams_raw, dict) else None
    hum_map: dict[str, float] = {}
    temp_map: dict[str, float] = {}
    units_out: list[dict[str, Any]] = []

    if isinstance(summary, dict):
        for u in summary.get("units") or []:
            if not isinstance(u, dict):
                continue
            uid = _safe_int(u.get("id"))
            unit_letter = chr(ord("A") + uid) if uid is not None and 0 <= uid <= 3 else str(u.get("id") or "?")
            hum = _safe_float(u.get("humidity_percent"))
            temp = _safe_float(u.get("temperature_c"))
            if hum is not None:
                hum_map[unit_letter] = hum
            if temp is not None:
                temp_map[unit_letter] = temp
            trays_clean: list[dict[str, Any]] = []
            for t in u.get("trays") or []:
                if not isinstance(t, dict):
                    continue
                tid = _safe_int(t.get("id"))
                slot_label = f"{unit_letter}{tid + 1}" if tid is not None and 0 <= tid <= 3 else str(t.get("id") or "?")
                if t.get("empty"):
                    trays_clean.append({"slot": slot_label, "empty": True})
                    continue
                meta = resolve_catalog_metadata(
                    filament_id=str(t.get("filament_id") or ""),
                    material_type=str(t.get("type") or ""),
                    series_name=str(t.get("name") or ""),
                    color_hex=str(t.get("color") or ""),
                )
                trays_clean.append(
                    {
                        "slot": slot_label,
                        "empty": False,
                        "type": str(t.get("type") or ""),
                        "name": str(t.get("name") or meta.get("series_name") or ""),
                        "filament_id": str(t.get("filament_id") or ""),
                        "color_name": str(meta.get("color_name") or ""),
                        "color_hex": str(t.get("color") or ""),
                        "remain_percent": _safe_int(t.get("remain_percent")),
                    }
                )
            units_out.append(
                {
                    "unit": f"AMS {unit_letter}",
                    "model": str(u.get("model") or ""),
                    "humidity_percent": hum,
                    "temperature_c": temp,
                    "drying_state": str(u.get("drying_state") or ""),
                    "drying_remaining_minutes": _safe_int(u.get("drying_remaining_minutes")),
                    "trays": trays_clean,
                }
            )

    active_slot_num, active_slot_label, active_unit = _extract_active_slot(raw_print)
    active_tray: dict[str, Any] | None = None
    if active_slot_label:
        for u in units_out:
            for t in u.get("trays") or []:
                if t.get("slot") == active_slot_label:
                    active_tray = dict(t)
                    break

    ams_snapshot = {
        "units": units_out,
        "active_slot_num": active_slot_num,
        "active_slot": active_slot_label,
        "active_unit": active_unit,
        "active_tray": active_tray,
    }
    return hum_map, temp_map, ams_snapshot


def _stage_info(raw_print: dict[str, Any]) -> tuple[int | None, str, str]:
    stg = _safe_int(raw_print.get("stg_cur", raw_print.get("mc_print_stage")))
    stage_en = STAGES.get(str(stg), "unknown") if stg is not None else "unknown"
    stage_zh = STAGE_ZH_MAP.get(stage_en, stage_en)
    return stg, stage_en, stage_zh


def _redact_safe(obj: Any, printer: PrinterEntry | None) -> Any:
    if printer is None:
        return private_fields(obj)
    text = redact(obj, printer.lan)
    try:
        return json.loads(text)
    except ValueError:
        return private_fields(obj)


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    raw = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    tmp.write_text(raw, encoding="utf-8")
    os.replace(tmp, path)


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def default_fetch_jpeg(url: str, timeout: float = 8.0) -> bytes:
    """Fetch a single JPEG frame over HTTP (e.g. co-located go2rtc) with strict size & magic checks."""
    req = urllib.request.Request(
        url,
        headers={"Accept": "image/jpeg", "User-Agent": "bambu-print-gateway-recorder/0.1"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(_MAX_SNAPSHOT_BYTES + 1)
    if len(data) > _MAX_SNAPSHOT_BYTES:
        raise ValueError("快照图像体积超出 8 MiB 上限")
    if len(data) < 4 or data[:2] != b"\xff\xd8":
        raise ValueError("快照响应不是有效的 JPEG 图像")
    return data


def _extract_telemetry_sample(
    raw_print: dict[str, Any], *, reason: str, ts_iso: str
) -> dict[str, Any]:
    stage_id, stage_en, stage_zh = _stage_info(raw_print)
    mode_cur, airduct_parts = _extract_airduct(raw_print)
    hum_map, temp_map, _ = _extract_ams_env(raw_print)
    _, active_slot_label, _ = _extract_active_slot(raw_print)

    spd_lvl = _safe_int(raw_print.get("spd_lvl"))
    speed_name = _SPEED_NAMES.get(spd_lvl) if spd_lvl is not None else None

    part_pct = _fan_raw_to_pct(raw_print.get("cooling_fan_speed"))
    aux_pct = _fan_raw_to_pct(raw_print.get("big_fan1_speed"))
    exhaust_pct = _fan_raw_to_pct(raw_print.get("big_fan2_speed"))
    heatbreak_pct = _fan_raw_to_pct(raw_print.get("heatbreak_fan_speed"))

    # Prefer precise percentage from P2S airduct.parts when available (id=16 part, id=32 aux/internal)
    if "16" in airduct_parts:
        part_pct = airduct_parts["16"]
    if "32" in airduct_parts:
        aux_pct = airduct_parts["32"]

    return {
        "ts": ts_iso,
        "reason": reason,
        "gcode_state": str(raw_print.get("gcode_state") or "").upper(),
        "stage": stage_id,
        "stage_en": stage_en,
        "stage_zh": stage_zh,
        "layer": _safe_int(raw_print.get("layer_num")) or 0,
        "total_layers": _safe_int(raw_print.get("total_layer_num")) or 0,
        "progress": _safe_int(raw_print.get("mc_percent", raw_print.get("percent"))) or 0,
        "remaining_min": _safe_int(raw_print.get("mc_remaining_time", raw_print.get("remain_time"))),
        "nozzle_c": _safe_float(raw_print.get("nozzle_temper")),
        "nozzle_target_c": _safe_float(raw_print.get("nozzle_target_temper")),
        "bed_c": _safe_float(raw_print.get("bed_temper")),
        "bed_target_c": _safe_float(raw_print.get("bed_target_temper")),
        "chamber_c": _safe_float(chamber_temperature(raw_print)),
        "airduct_mode": mode_cur,
        "airduct_parts": airduct_parts,
        "fans_pct": {
            "part": part_pct,
            "aux": aux_pct,
            "exhaust": exhaust_pct,
            "heatbreak": heatbreak_pct,
        },
        "speed": speed_name,
        "speed_pct": _safe_int(raw_print.get("spd_mag")),
        "active_slot": active_slot_label,
        "ams_humidity": hum_map,
        "ams_temp_c": temp_map,
        "chamber_light": _extract_chamber_light(raw_print),
    }


def _slugify_case_part(text: str, max_len: int = 40) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", text.strip()).strip("_-").lower()
    return (cleaned or "print")[:max_len]


