# SPDX-License-Identifier: AGPL-3.0-or-later
"""Semantic printer error & gateway exception interpreter.

Turns raw Bambu Lab decimal print_error integers, 16-hex HMS alarm codes, and
low-level MQTT/TCP 6000 protocol exceptions into concise, actionable Chinese
summaries enriched with live or ledger AMS slot/material/color context.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from importlib.resources import files
from typing import Any

from bambu_lan_cli.errors import AckTimeout, CliError
from bambu_lan_cli.safety import redact
from bambu_lan_cli.tunnel import TunnelError

from .filaments import resolve_catalog_metadata

CST = timezone(timedelta(hours=8))

# Default non-critical HMS noise codes (e.g. missing MicroSD card for timelapse).
DEFAULT_IGNORED_ERROR_CODES: frozenset[str] = frozenset({"0500_0100_0003_0007"})

_HMS_TABLE: dict[str, dict[str, dict[str, str]]] = json.loads(
    files("bambu_lan_cli").joinpath("hms_errors.json").read_text(encoding="utf-8")
)

_GATEWAY_PREFIX_RE = re.compile(r"^gw-[A-Za-z0-9_-]{1,20}-[0-9a-fA-F]{10}-")
_HEX_RE = re.compile(r"^[0-9A-F]+$")
_AMS_TEXT_SLOT_RE = re.compile(r"AMS\s*([A-D])\s*槽?\s*([1-4])", re.I)
_AMS_TEXT_UNIT_RE = re.compile(r"AMS\s*([A-D])\b", re.I)

STAGE_ZH_MAP: dict[str, str] = {
    "idle": "待机空闲",
    "printing": "正在打印",
    "auto_bed_leveling": "自动调平",
    "heatbed_preheating": "热床预热",
    "heating_hotend": "喷嘴升温",
    "changing_filament": "更换耗材",
    "cleaning_nozzle_tip": "清理喷嘴",
    "sweeping_xy_mech_mode": "归零校准",
    "homing_toolhead": "喷头归零",
    "calibrating_extrusion": "挤出校准",
    "calibrating_extrusion_flow": "流量校准",
    "calibrating_micro_lidar": "激光校准",
    "identifying_build_plate_type": "识别打印板",
    "cooling_chamber": "腔体降温",
    "heating_chamber": "腔体升温",
    "filament_loading": "进料中",
    "filament_unloading": "退料中",
    "preparing_hotend": "热端准备",
    "scanning_network": "扫描中",
    "m400_pause": "等待指令",
    "paused_user": "人工暂停",
    "paused_user_gcode": "G-code 暂停",
    "paused_filament_runout": "耗材用尽/断料",
    "paused_nozzle_clog": "喷嘴堵塞",
    "paused_nozzle_filament_covered_detected": "喷嘴裹料检测",
    "paused_first_layer_error": "首层检测异常",
    "paused_front_cover_falling": "工具头前盖脱落",
    "paused_ams_lost": "AMS 连接丢失",
    "paused_cutter_error": "切刀异常",
    "paused_skipped_step": "电机丢步",
    "paused_low_fan_speed_heat_break": "喉管风扇转速过低",
    "paused_nozzle_temperature_malfunction": "喷嘴温控异常",
    "paused_heat_bed_temperature_malfunction": "热床温控异常",
    "paused_chamber_temperature_control_error": "腔体温控异常",
    "paused_spaghetti_detected": "炒面检测暂停",
}

_STAGE_PAUSED_SEMANTICS: dict[str, tuple[str, str, str, str]] = {
    # stage -> (category, title, cause, suggestion)
    "paused_filament_runout": (
        "filament_runout",
        "耗材用尽/断料",
        "打印机检测到当前槽位耗材已用尽或中途断料，任务已自动暂停。",
        "在对应 AMS 槽位装入同材质新料后点击「继续打印」。",
    ),
    "paused_nozzle_clog": (
        "extruder_clog",
        "喷嘴堵塞",
        "挤出机检测到出料受阻，可能发生喷嘴堵头或断料卡滞。",
        "清理喷嘴或检查挤出机内是否卡料，通畅后点击「继续打印」。",
    ),
    "paused_nozzle_filament_covered_detected": (
        "vision_ai",
        "喷嘴裹料暂停",
        "AI 检测到喷嘴附近可能裹料，任务已保护性暂停。",
        "通过舱内监控检查喷嘴及模型表面，清理后再点击「继续打印」。",
    ),
    "paused_first_layer_error": (
        "vision_ai",
        "首层异常暂停",
        "首层检测发现粘附或挤出缺陷，任务已暂停。",
        "通过舱内监控确认首层是否翘边或起皮，无问题再点「继续打印」，否则建议终止重打。",
    ),
    "paused_spaghetti_detected": (
        "vision_ai",
        "炒面检测暂停",
        "AI 检测到模型可能炒面或脱模，任务已自动暂停。",
        "立即查看舱内画面，确认是否已脱模；若已炒面请停止任务并清理热床。",
    ),
    "paused_front_cover_falling": (
        "front_cover",
        "工具头前盖脱落",
        "检测到工具头磁吸前盖脱落，打印已暂停。",
        "检查是否撞件导致脱落，装回前盖并确认打印件未移位后再点「继续打印」。",
    ),
    "paused_ams_lost": (
        "ams_comm",
        "AMS 通信断开",
        "打印机与 AMS 通信中断，任务已暂停。",
        "检查 AMS 6-pin 总线插头与电源连接是否松动。",
    ),
    "paused_cutter_error": (
        "cutter",
        "切刀异常",
        "工具头切刀未能正常回位或切料失败。",
        "拨出并复位工具头左侧切刀柄，检查料道后点「继续打印」。",
    ),
    "paused_skipped_step": (
        "motion",
        "电机丢步暂停",
        "运动轴检测到明显阻力或撞击导致丢步。",
        "检查打印件是否翘边撞头、导轨与热床有无异物，确认无碍后再继续。",
    ),
    "paused_low_fan_speed_heat_break": (
        "fan",
        "热端散热风扇异常",
        "喉管散热风扇转速过低，继续打印容易引发热爬堵头。",
        "检查工具头散热风扇是否被细丝缠绕或接口松动。",
    ),
    "paused_nozzle_temperature_malfunction": (
        "thermal",
        "喷嘴温控异常",
        "喷嘴加热或测温异常，任务已保护性暂停。",
        "观察喷嘴温度读数，必要时停止任务并检查热端加热棒与热敏电阻接线。",
    ),
    "paused_heat_bed_temperature_malfunction": (
        "thermal",
        "热床温控异常",
        "热床加热或测温异常，任务已保护性暂停。",
        "观察热床温度读数，必要时停止任务并检查热床供电与传感线。",
    ),
    "paused_chamber_temperature_control_error": (
        "thermal",
        "腔体温控异常",
        "腔体温度超出预期范围，任务已暂停。",
        "检查机门/顶盖散热与腔体风扇状态，待温度恢复后继续。",
    ),
}

_MODULE_HINTS: dict[str, tuple[str, str]] = {
    "03": ("运动/温控", "检查喷嘴/热床温度、风扇或热床异物后重试"),
    "05": ("系统/存储", "检查打印机网络连接、U 盘状态或切片文件完整性"),
    "07": ("AMS 供料", "检查对应 AMS 槽位料盘、料头及特氟龙料管连接"),
    "0C": ("视觉/AI 检测", "查看舱内实时画面确认喷嘴与首层状态，无异常再继续"),
    "12": ("挤出/料道", "检查切刀柄、挤出机与喷嘴是否存在卡料或堵头"),
    "18": ("外部供料", "检查外部料盘与料管进料是否顺畅"),
}


def clean_task_name(raw: str | None) -> str:
    """Strip gateway upload prefix and .gcode.3mf suffix for readable display."""
    text = str(raw or "").strip()
    if not text:
        return ""
    name = text.rsplit("/", 1)[-1]
    name = _GATEWAY_PREFIX_RE.sub("", name)
    for suffix in (".gcode.3mf", ".3mf", ".gcode"):
        if name.lower().endswith(suffix):
            name = name[: -len(suffix)]
            break
    return name.strip() or text


def translate_stage(stage: str | None) -> str:
    """Translate Bambu current_stage slug to concise Chinese."""
    raw = str(stage or "").strip()
    if not raw or raw.lower() in ("unknown", "unavailable", "none"):
        return ""
    return STAGE_ZH_MAP.get(raw.lower(), raw)


def normalize_error_code(raw: Any) -> dict[str, str] | None:
    """Normalize decimal/hex/underscored Bambu error/HMS codes into canonical fields.

    Returns dict with keys:
      - compact: 8-char or 16-char uppercase hex (lookup key for hms_errors.json)
      - norm_key: 4-char underscore-separated hex (e.g. '0701_8004' or '0701_2100_0002_0024')
      - display: '0701_8004' or 'HMS_0701_2100_0002_0024'
      - source: 'print_error' | 'hms'
    """
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        if raw <= 0:
            return None
        compact = f"{raw:08X}" if raw <= 0xFFFFFFFF else f"{raw:016X}"
    else:
        text = str(raw).strip()
        if not text or text.lower() in ("0", "none", "unknown", "unavailable", "null"):
            return None
        upper = text.upper()
        if upper.startswith("HMS_"):
            upper = upper[4:]
        elif upper.startswith("HMS-"):
            upper = upper[4:]
        elif upper.startswith("0X"):
            upper = upper[2:]
        # Handle pure decimal integer strings for print_error (e.g. "117538820")
        if text.isdigit() and len(text) not in (8, 16):
            num = int(text)
            if num <= 0:
                return None
            compact = f"{num:08X}" if num <= 0xFFFFFFFF else f"{num:016X}"
        else:
            compact = re.sub(r"[^0-9A-F]", "", upper)
            if not compact or not _HEX_RE.fullmatch(compact):
                return None
            if len(compact) <= 8:
                compact = compact.zfill(8)
            elif len(compact) <= 16:
                compact = compact.zfill(16)
            else:
                return None
            if set(compact) == {"0"}:
                return None

    if len(compact) == 16:
        groups = [compact[i : i + 4] for i in range(0, 16, 4)]
        norm_key = "_".join(groups)
        return {
            "compact": compact,
            "norm_key": norm_key,
            "display": f"HMS_{norm_key}",
            "source": "hms",
        }

    norm_key = f"{compact[:4]}_{compact[4:]}"
    return {
        "compact": compact,
        "norm_key": norm_key,
        "display": norm_key,
        "source": "print_error",
    }


def normalize_ignored_codes(codes: Any) -> frozenset[str]:
    """Normalize a list/set of ignored error codes into canonical norm_key strings."""
    if codes is None:
        return DEFAULT_IGNORED_ERROR_CODES
    out: set[str] = set()
    for item in codes:
        parsed = normalize_error_code(item)
        if parsed:
            out.add(parsed["norm_key"])
    return frozenset(out)


def _parse_ts_unix(raw: Any) -> tuple[str | None, str | None]:
    """Parse Bambu HMS ts_unix (e.g. '20250101123456' or unix epoch) to CST ISO + HH:MM:SS."""
    if raw is None:
        return None, None
    text = str(raw).strip()
    if not text:
        return None, None
    if len(text) == 14 and text.isdigit():
        try:
            dt = datetime.strptime(text, "%Y%m%d%H%M%S").replace(tzinfo=CST)
            return dt.isoformat(timespec="seconds"), dt.strftime("%H:%M:%S")
        except ValueError:
            pass
    if text.isdigit():
        try:
            epoch = int(text)
            if 1_600_000_000 <= epoch <= 2_500_000_000:
                dt = datetime.fromtimestamp(epoch, tz=CST)
                return dt.isoformat(timespec="seconds"), dt.strftime("%H:%M:%S")
        except (ValueError, OSError):
            pass
    return None, None


def _clean_official_zh(raw_zh: str) -> str:
    """Simplify Bambu's raw Chinese error strings (remove duplicate '/' variants & boilerplate)."""
    text = (raw_zh or "").strip()
    if not text:
        return ""
    if " / " in text:
        parts = [p.strip() for p in text.split(" / ") if p.strip()]
        if parts:
            text = parts[0]
    for noise in (
        "可查看助手了解具体原因和解决方法。",
        "请查看助手了解详情。",
        "请前往助手查看详情。",
        "请查看助手信息。",
        "请查看助手排除故障。",
    ):
        text = text.replace(noise, "")
    text = re.sub(r"\s+", " ", text).strip()
    return text


def _lookup_official(compact: str, source: str) -> tuple[str, str]:
    """Look up official (zh, en) text from bambu-lan-cli hms_errors.json with AMS fallback."""
    section = "device_hms" if source == "hms" else "device_error"
    table = _HMS_TABLE.get(section, {})
    entry = table.get(compact)
    if entry:
        return entry.get("zh", ""), entry.get("en", "")
    # Fallback for AMS B/C/D (0701..0707) -> generic AMS A (0700) template
    if compact.startswith(("0701", "0702", "0703", "0704", "0705", "0706", "0707")):
        generic = "0700" + compact[4:]
        entry = table.get(generic)
        if entry:
            unit_idx = int(compact[2:4], 16)
            unit_letter = "ABCDEFGH"[unit_idx] if 0 <= unit_idx < 8 else str(unit_idx + 1)
            zh = entry.get("zh", "").replace("AMS A", f"AMS {unit_letter}")
            en = entry.get("en", "").replace("AMS A", f"AMS {unit_letter}")
            return zh, en
    return "", ""


def _extract_slot_from_code_and_text(
    compact: str, source: str, zh_text: str
) -> tuple[int | None, int | None, int | None]:
    """Return (slot_1based, ams_id_0based, tray_num_1based) inferred from code/text."""
    ams_id: int | None = None
    tray_num: int | None = None

    if compact.startswith("07") and len(compact) >= 8:
        try:
            unit_hex = int(compact[2:4], 16)
            if 0 <= unit_hex <= 3:
                ams_id = unit_hex
        except ValueError:
            pass
        if source == "hms" and len(compact) == 16:
            sub = compact[4:8]
            # 070X_2000 -> slot 1, 2100 -> slot 2, 2200 -> slot 3, 2300 -> slot 4
            if sub in ("2000", "2100", "2200", "2300"):
                tray_num = int(sub[1], 16) + 1
            elif sub in ("0000", "0100", "0200", "0300"):
                # Some AMS slot-level codes encode slot in 0000..0300; verify via text if possible
                m_txt = _AMS_TEXT_SLOT_RE.search(zh_text or "")
                if m_txt:
                    ams_id = "ABCD".index(m_txt.group(1).upper())
                    tray_num = int(m_txt.group(2))

    if tray_num is None and zh_text:
        m = _AMS_TEXT_SLOT_RE.search(zh_text)
        if m:
            ams_id = "ABCD".index(m.group(1).upper())
            tray_num = int(m.group(2))
        elif ams_id is None:
            m_u = _AMS_TEXT_UNIT_RE.search(zh_text)
            if m_u:
                ams_id = "ABCD".index(m_u.group(1).upper())

    if ams_id is not None and tray_num is not None:
        return ams_id * 4 + tray_num, ams_id, tray_num
    return None, ams_id, tray_num


def _build_tray_index(trays: list[dict[str, Any]] | None) -> dict[int, dict[str, Any]]:
    """Index AMS tray metadata by 1-based slot (1..16, 254)."""
    index: dict[int, dict[str, Any]] = {}
    if not trays:
        return index
    for t in trays:
        if not isinstance(t, dict):
            continue
        slot_val = t.get("slot")
        if slot_val is None and "ams_id" in t and "tray_id" in t:
            try:
                slot_val = int(t["ams_id"]) * 4 + int(t["tray_id"]) + 1
            except (TypeError, ValueError):
                slot_val = None
        if slot_val is None:
            continue
        try:
            slot = int(slot_val)
        except (TypeError, ValueError):
            continue
        if t.get("empty"):
            continue
        mat = str(t.get("type") or t.get("material_type") or "").strip()
        series = str(t.get("series_name") or t.get("sub_brands") or t.get("name") or "").strip()
        fid = str(t.get("filament_id") or t.get("tray_info_idx") or "").strip()
        color_hex = str(t.get("color_hex") or t.get("color") or t.get("tray_color") or "").strip()
        color_name = str(t.get("color_name") or "").strip()
        meta = resolve_catalog_metadata(
            filament_id=fid,
            material_type=mat,
            series_name=series,
            color_name=color_name,
            color_hex=color_hex,
        )
        index[slot] = {
            "slot": slot,
            "material": meta["series_name"] or meta["material_type"],
            "material_type": meta["material_type"],
            "color_name": meta["color_name"],
            "color_hex": meta["color_hex"],
        }
    return index


def _format_slot_info(
    slot: int | None,
    ams_id: int | None,
    tray_num: int | None,
    tray_index: dict[int, dict[str, Any]],
) -> dict[str, Any] | None:
    if slot is not None and 1 <= slot <= 16:
        unit_idx = (slot - 1) // 4
        t_num = ((slot - 1) % 4) + 1
        unit_letter = "ABCD"[unit_idx]
        label = f"AMS {unit_letter}{t_num}"
        info = tray_index.get(slot) or {}
        color_name = info.get("color_name") or ""
        material = info.get("material") or ""
        desc_parts = [p for p in (color_name, material) if p]
        filament_desc = " ".join(desc_parts)
        display = f"{label}（{filament_desc}）" if filament_desc else label
        return {
            "slot": slot,
            "label": label,
            "ams_unit": f"AMS {unit_letter}",
            "tray_num": t_num,
            "material": material,
            "color_name": color_name,
            "display": display,
        }
    if ams_id is not None and 0 <= ams_id <= 3:
        unit_letter = "ABCD"[ams_id]
        return {
            "slot": None,
            "label": f"AMS {unit_letter}",
            "ams_unit": f"AMS {unit_letter}",
            "tray_num": None,
            "material": "",
            "color_name": "",
            "display": f"AMS {unit_letter}",
        }
    return None


def _hms_severity(compact: str, source: str) -> str:
    if source == "print_error":
        return "error"
    if len(compact) == 16:
        level = compact[8:12]
        if level in ("0001", "0002"):
            return "error"
        if level == "0003":
            return "warning"
        if level == "0004":
            return "info"
    return "error"


def _classify_item(
    *,
    compact: str,
    display_code: str,
    source: str,
    official_zh: str,
    official_en: str,
    slot_info: dict[str, Any] | None,
    occurred_at: str | None,
) -> dict[str, Any]:
    """Classify a single normalized error into semantic category, title, summary, suggestion."""
    clean_zh = _clean_official_zh(official_zh)
    hay = f"{clean_zh} {official_en}".lower()
    slot_short = slot_info["label"] if slot_info else "AMS"
    slot_disp = slot_info["display"] if slot_info else "AMS"
    ams_unit = slot_info["ams_unit"] if slot_info else "AMS"
    severity = _hms_severity(compact, source)

    category = "general"
    title = ""
    summary = ""
    suggestion = ""
    specificity = 10  # Higher = more specific root cause

    if slot_info and slot_info.get("slot") is not None:
        specificity += 20
    elif slot_info:
        specificity += 5
    if source == "hms":
        specificity += 10

    # 1. AMS retract / spool rotation failure
    if (
        (compact.startswith("07") and compact.endswith("8004"))
        or "退回ams" in hay
        or "pull back filament" in hay
        or "pulling filament back" in hay
        or "转动料盘失败" in hay
    ):
        category = "ams_retract"
        title = f"{slot_short} 退料失败"
        if "转动料盘" in hay or "rotate the filament spool" in hay:
            summary = f"{slot_disp} 退料时料盘未转动，耗材未能从工具头退回 AMS。"
            specificity += 15
        else:
            summary = f"{slot_disp} 耗材从工具头退回失败（料盘卡住或料头卡在路径中）。"
        suggestion = f"检查 {slot_disp} 料盘是否卡住或缠线，轻拉理顺后点击「继续打印」。"

    # 2. AMS feed / load failure
    elif (
        (compact.startswith("07") and compact.endswith(("8005", "8006")))
        or "送出ams失败" in hay
        or "送往挤出机失败" in hay
        or "failed to feed" in hay
    ):
        category = "ams_feed"
        title = f"{slot_short} 进料失败"
        summary = f"{slot_disp} 进料受阻，耗材未能顺利送达挤出机。"
        suggestion = f"检查 {slot_disp} 料盘是否缠线、料头是否弯曲或料管卡阻，修平料头重插后点「继续打印」。"

    # 3. AMS filament runout
    elif (
        (compact.startswith("07") and compact.endswith("8011"))
        or "耗材用尽" in hay
        or "run out" in hay
        or "ran out" in hay
    ):
        category = "filament_runout"
        title = f"{slot_short} 耗材用尽"
        summary = f"{slot_disp} 耗材已用尽，打印暂停等待续料。"
        suggestion = f"在 {slot_disp} 装入同材质新料后点击「继续打印」。"

    # 4. AMS drying conflict
    elif (compact.startswith("07") and compact.endswith("8017")) or "烘干中" in hay:
        category = "ams_drying_conflict"
        title = f"{ams_unit} 烘干中无法进退料"
        summary = f"{ams_unit} 当前处于烘干状态，暂时禁止进退料。"
        suggestion = f"如需使用 {ams_unit} 槽位请先停止其烘干，或改选另一台 AMS 槽位。"

    # 5. AMS motor overload / tangled spool
    elif (
        (compact.startswith("07") and compact.endswith("8010"))
        or "助力电机过载" in hay
        or "overloaded" in hay
        or "缠住" in hay
    ):
        category = "ams_overload"
        title = f"{slot_short} 料盘阻力过大"
        summary = f"{slot_disp} 助力电机过载，耗材可能缠绕打结或料盘卡住。"
        suggestion = f"检查 {slot_disp} 料卷是否缠绕打结或滚轮卡阻，理顺后点「继续打印」。"

    # 6. AMS PTFE tube disconnected
    elif (compact.startswith("07") and compact.endswith("800A")) or "特氟龙管断开" in hay:
        category = "ams_ptfe"
        title = f"{ams_unit} 料管断开"
        summary = f"检测到 {ams_unit} 到挤出机的特氟龙料管断开或松脱。"
        suggestion = f"检查 {ams_unit} 料管接头是否插紧，复位后点「继续打印」。"

    # 7. Cutter stuck / failed
    elif (
        compact.endswith(("8001", "8002"))
        or "切刀" in hay
        or "切料" in hay
        or "cutter" in hay
    ):
        category = "cutter"
        title = "切刀异常"
        summary = clean_zh or "检测到切刀卡住或切料失败。"
        suggestion = "拨出并复位工具头左侧切刀柄，检查料道后点击「继续打印」。"

    # 8. Nozzle clog / extrusion failure
    elif (
        compact.endswith(("4006", "8003", "8007", "8013", "8016"))
        or "堵头" in hay
        or "堵塞" in hay
        or "挤出失败" in hay
        or "无法挤出" in hay
        or "退出挤出机失败" in hay
        or "clog" in hay
    ):
        category = "extruder_clog"
        title = "喷嘴/挤出机堵塞"
        summary = clean_zh or "喷嘴或挤出机出料受阻。"
        suggestion = "检查喷嘴是否堵头或断料卡在挤出机内，清理通畅后再继续打印。"

    # 9. Front cover falling
    elif "前盖" in hay or "front cover" in hay:
        category = "front_cover"
        title = "工具头前盖脱落"
        summary = clean_zh or "工具头前盖脱落，任务已暂停。"
        suggestion = "检查是否撞件导致脱落，装回前盖并确认模型未移位后再点「继续打印」。"

    # 10. AI / Vision / Spaghetti / First layer / Clumping
    elif (
        compact.startswith("0C")
        or "炒面" in hay
        or "裹料" in hay
        or "首层" in hay
        or "摄像头" in hay
        or "spaghetti" in hay
        or "first layer" in hay
    ):
        category = "vision_ai"
        if "炒面" in hay or "spaghetti" in hay:
            title = "炒面检测告警"
        elif "裹料" in hay:
            title = "喷嘴裹料告警"
        elif "首层" in hay or "first layer" in hay:
            title = "首层检测异常"
        else:
            title = "视觉检测异常"
        summary = clean_zh or "视觉/AI 监测触发异常告警。"
        suggestion = "查看舱内实时监控确认喷嘴与首层状态，确认无碍再点「继续打印」。"

    # 11. Thermal / heater / sensor issues
    elif (
        "温控" in hay
        or "加热器" in hay
        or "热敏" in hay
        or "过温" in hay
        or "temperature" in hay
        or "heater" in hay
    ):
        category = "thermal"
        if "热床" in hay or "heatbed" in hay:
            title = "热床温控异常"
        elif "喷嘴" in hay or "热端" in hay or "nozzle" in hay or "hotend" in hay:
            title = "喷嘴温控异常"
        elif "腔" in hay or "chamber" in hay:
            title = "腔体温控异常"
        else:
            title = "设备温控异常"
        summary = clean_zh or "检测到温度传感器或加热模块异常。"
        suggestion = "立即查看喷嘴/热床温度读数，必要时停止任务并断电检查接线。"

    # 12. Fan abnormality
    elif "风扇" in hay or "fan" in hay:
        category = "fan"
        title = "散热风扇异常"
        summary = clean_zh or "检测到风扇转速异常。"
        suggestion = "检查对应风扇是否被耗材细丝缠绕或接口松动。"

    # 13. Motion / homing / leveling
    elif "回零" in hay or "调平" in hay or "丢步" in hay or "homing" in hay or "leveling" in hay:
        category = "motion"
        if "调平" in hay or "leveling" in hay:
            title = "热床调平失败"
        elif "回零" in hay or "homing" in hay:
            title = "轴回零失败"
        else:
            title = "运动控制异常"
        summary = clean_zh or "运动或调平校准失败。"
        suggestion = "检查热床是否有异物、打印板是否放正或导轨卡阻，清理后重试。"

    # 14. Storage / SD / USB / file
    elif (
        compact.startswith("05")
        or "sd卡" in hay
        or "microsd" in hay
        or "u盘" in hay
        or "3mf" in hay
    ):
        category = "system_storage"
        if "microsd" in hay or "sd卡" in hay or "u盘" in hay:
            title = "外置存储提示"
        elif "3mf" in hay:
            title = "切片文件解析失败"
        else:
            title = "系统/任务异常"
        summary = clean_zh or "系统或存储报告异常。"
        suggestion = "检查 U 盘连接与切片文件完整性后重试。"

    # 15. General fallback using official Chinese text
    else:
        mod_label, mod_hint = _MODULE_HINTS.get(
            compact[:2], ("设备", "查看打印机屏幕与舱内状态后按提示处理")
        )
        if clean_zh:
            first_clause = re.split(r"[。！？；!?;]", clean_zh, maxsplit=1)[0].strip()
            title = first_clause if len(first_clause) <= 18 else f"{mod_label}异常"
            summary = clean_zh
        else:
            title = f"{mod_label}告警（{display_code}）"
            summary = f"打印机报告未知错误码 {display_code}。"
        suggestion = mod_hint

    return {
        "title": title,
        "summary": summary,
        "suggestion": suggestion,
        "severity": severity,
        "category": category,
        "code": display_code,
        "source": source,
        "slot_info": slot_info,
        "occurred_at": occurred_at,
        "specificity": specificity,
    }


def extract_live_trays_from_status(status_payload: Any) -> list[dict[str, Any]]:
    """Extract normalized tray dicts from either raw MQTT print dict or summarized status dict."""
    if not isinstance(status_payload, dict):
        return []
    root = status_payload.get("print") if isinstance(status_payload.get("print"), dict) else status_payload
    if not isinstance(root, dict):
        return []
    ams = root.get("ams")
    if not isinstance(ams, dict):
        return []

    units = ams.get("units") if isinstance(ams.get("units"), list) else ams.get("ams")
    if not isinstance(units, list):
        return []

    trays: list[dict[str, Any]] = []
    for unit in units:
        if not isinstance(unit, dict):
            continue
        try:
            uid = int(str(unit.get("id", -1)))
        except (TypeError, ValueError):
            continue
        if not 0 <= uid <= 3:
            continue
        raw_trays = unit.get("trays") if isinstance(unit.get("trays"), list) else unit.get("tray")
        for raw_t in raw_trays or []:
            if not isinstance(raw_t, dict):
                continue
            try:
                tid = int(str(raw_t.get("id", -1)))
            except (TypeError, ValueError):
                continue
            if not 0 <= tid <= 3:
                continue
            ttype = str(raw_t.get("type") or raw_t.get("tray_type") or "").strip()
            empty = bool(raw_t.get("empty")) or not ttype or ttype.lower() in ("empty", "none")
            trays.append(
                {
                    "slot": uid * 4 + tid + 1,
                    "ams_id": uid,
                    "tray_id": tid,
                    "empty": empty,
                    "type": ttype,
                    "name": str(raw_t.get("name") or raw_t.get("tray_sub_brands") or "").strip(),
                    "filament_id": str(raw_t.get("filament_id") or raw_t.get("tray_info_idx") or "").strip(),
                    "color": str(raw_t.get("color") or raw_t.get("tray_color") or "").strip(),
                }
            )
    return trays


def summarize_printer_errors(
    *,
    codes: list[Any] | None = None,
    print_error: Any = None,
    hms_items: list[dict[str, Any]] | None = None,
    stage: str | None = None,
    print_status: str | None = None,
    task_name: str | None = None,
    trays: list[dict[str, Any]] | None = None,
    ignored_codes: Any = None,
    include_ignored: bool = False,
) -> dict[str, Any]:
    """Build a concise, deduplicated, Chinese semantic report for active printer errors."""
    ignored_set = normalize_ignored_codes(ignored_codes)
    tray_index = _build_tray_index(trays)

    raw_candidates: list[tuple[dict[str, str], str | None, str | None]] = []
    seen_compacts: set[str] = set()

    def _add_candidate(parsed: dict[str, str] | None, ts_iso: str | None = None, ts_short: str | None = None) -> None:
        if not parsed:
            return
        comp = parsed["compact"]
        if comp in seen_compacts:
            return
        seen_compacts.add(comp)
        raw_candidates.append((parsed, ts_iso, ts_short))

    # 1. Raw HMS items (carry attr/code and optional ts_unix)
    for item in hms_items or []:
        if not isinstance(item, dict):
            continue
        ts_iso, ts_short = _parse_ts_unix(item.get("ts_unix"))
        if "attr" in item and "code" in item:
            try:
                hex16 = f"{int(item['attr']):08X}{int(item['code']):08X}"
            except (TypeError, ValueError):
                continue
            _add_candidate(normalize_error_code(hex16), ts_iso, ts_short)
        elif item.get("code"):
            _add_candidate(normalize_error_code(item.get("code")), ts_iso, ts_short)

    # 2. print_error integer / hex
    if print_error not in (None, 0, "0", ""):
        _add_candidate(normalize_error_code(print_error))

    # 3. Caller-supplied codes (e.g. from HA binary_sensor attributes or summarized status errors)
    for c in codes or []:
        if isinstance(c, dict):
            ts_iso, ts_short = _parse_ts_unix(c.get("ts_unix"))
            _add_candidate(normalize_error_code(c.get("code")), ts_iso, ts_short)
        else:
            _add_candidate(normalize_error_code(c))

    active_classified: list[dict[str, Any]] = []
    ignored_list: list[str] = []
    latest_iso: str | None = None
    latest_short: str | None = None

    for parsed, ts_iso, ts_short in raw_candidates:
        if parsed["norm_key"] in ignored_set:
            ignored_list.append(parsed["display"])
            if not include_ignored:
                continue
        zh, en = _lookup_official(parsed["compact"], parsed["source"])
        slot, ams_id, tray_num = _extract_slot_from_code_and_text(
            parsed["compact"], parsed["source"], zh
        )
        slot_info = _format_slot_info(slot, ams_id, tray_num, tray_index)
        classified = _classify_item(
            compact=parsed["compact"],
            display_code=parsed["display"],
            source=parsed["source"],
            official_zh=zh,
            official_en=en,
            slot_info=slot_info,
            occurred_at=ts_iso,
        )
        active_classified.append(classified)
        if ts_iso and (latest_iso is None or ts_iso > latest_iso):
            latest_iso = ts_iso
            latest_short = ts_short

    # Deduplicate companion errors in the same semantic category while preserving distinct fault slots
    merged_issues: list[dict[str, Any]] = []
    by_slot_group: dict[tuple[str, str], dict[str, Any]] = {}
    by_unit_first: dict[tuple[str, str], dict[str, Any]] = {}
    by_cat_first: dict[str, dict[str, Any]] = {}
    sev_rank = {"info": 1, "warning": 2, "error": 3}
    # Sort by severity first, then specificity, so critical root causes always win
    active_classified.sort(
        key=lambda x: (-sev_rank.get(x["severity"], 0), -x["specificity"], x["code"])
    )

    for item in active_classified:
        cat = item["category"]
        slot_info = item["slot_info"] or {}
        unit_key = str(slot_info.get("ams_unit") or "")
        slot_label = str(slot_info.get("label") or "")
        has_specific_slot = slot_info.get("slot") is not None
        if cat == "general":
            existing = by_slot_group.get((f"general:{item['code']}", ""))
        elif has_specific_slot:
            # Explicit slot (e.g. "AMS B2"): merge only with same slot, never collapse AMS B1 & AMS B2
            existing = by_slot_group.get((cat, slot_label))
            if existing is None and unit_key:
                unit_first = by_unit_first.get((cat, unit_key))
                if unit_first is not None and (unit_first.get("slot_info") or {}).get("slot") is None:
                    # Claim a higher-severity unit-only companion issue for this unit
                    existing = unit_first
                    existing["slot_info"] = item["slot_info"]
                    by_slot_group[(cat, slot_label)] = existing
        elif unit_key:
            # Unit-only companion error (e.g. print_error on AMS B): attach to first issue on that unit
            existing = by_unit_first.get((cat, unit_key))
        else:
            # Generic companion code without AMS unit (e.g. 07FF_8004) merges into same-category issue
            existing = by_cat_first.get(cat)

        if existing is None:
            issue = {
                "title": item["title"],
                "summary": item["summary"],
                "suggestion": item["suggestion"],
                "severity": item["severity"],
                "category": cat,
                "codes": [item["code"]],
                "slot_info": item["slot_info"],
                "occurred_at": item["occurred_at"],
                "_specificity": item["specificity"],
            }
            if cat == "general":
                by_slot_group[(f"general:{item['code']}", "")] = issue
            else:
                if has_specific_slot:
                    by_slot_group[(cat, slot_label)] = issue
                if unit_key:
                    by_unit_first.setdefault((cat, unit_key), issue)
                by_cat_first.setdefault(cat, issue)
            merged_issues.append(issue)
        else:
            if item["code"] not in existing["codes"]:
                existing["codes"].append(item["code"])
            if sev_rank.get(item["severity"], 0) > sev_rank.get(existing["severity"], 0):
                existing["severity"] = item["severity"]
            if not existing["occurred_at"] and item["occurred_at"]:
                existing["occurred_at"] = item["occurred_at"]
            if existing["slot_info"] is None and item["slot_info"] is not None:
                existing["slot_info"] = item["slot_info"]

    stage_norm = str(stage or "").strip().lower()
    stage_zh = translate_stage(stage)
    pstatus_norm = str(print_status or "").strip().lower()
    clean_task = clean_task_name(task_name)

    # If no error codes present, synthesize semantic issue from abnormal pause/failed stage
    if not merged_issues and stage_norm in _STAGE_PAUSED_SEMANTICS:
        cat, title, cause, hint = _STAGE_PAUSED_SEMANTICS[stage_norm]
        merged_issues.append(
            {
                "title": title,
                "summary": cause,
                "suggestion": hint,
                "severity": "error",
                "category": cat,
                "codes": [],
                "slot_info": None,
                "occurred_at": None,
            }
        )
    elif not merged_issues and pstatus_norm == "failed":
        merged_issues.append(
            {
                "title": "打印任务失败",
                "summary": f"打印任务异常中止（当前阶段：{stage_zh or '未知'}）。",
                "suggestion": "查看舱内监控与打印机屏幕，确认热床状态后再决定是否重打。",
                "severity": "error",
                "category": "print_failed",
                "codes": [],
                "slot_info": None,
                "occurred_at": None,
            }
        )

    if not merged_issues:
        return {
            "has_error": False,
            "severity": "ok",
            "headline": "正常",
            "summary": "当前无活动报错。",
            "suggestion": "",
            "category": "none",
            "affected_slot": None,
            "codes": [],
            "codes_text": "",
            "occurred_at": None,
            "occurred_time": None,
            "stage_zh": stage_zh,
            "task_name_clean": clean_task,
            "ignored_count": len(ignored_list),
            "ignored_codes": ignored_list,
            "issues": [],
        }

    merged_issues.sort(
        key=lambda iss: (-sev_rank.get(iss["severity"], 0), -int(iss.get("_specificity", 0)))
    )
    primary = merged_issues[0]
    affected_slot = primary.get("slot_info")
    # Build crisp headline: include filament color/material when slot is known and not yet in title
    headline = primary["title"]
    if affected_slot and affected_slot.get("color_name"):
        fil_parts = " ".join(
            p for p in (affected_slot.get("color_name"), affected_slot.get("material")) if p
        )
        if fil_parts and fil_parts not in headline:
            headline = f"{headline}（{fil_parts}）"
    if len(merged_issues) > 1:
        headline = f"{headline} 等 {len(merged_issues)} 项异常"

    all_codes: list[str] = []
    public_issues: list[dict[str, Any]] = []
    overall_severity = "info"
    sev_rank = {"info": 1, "warning": 2, "error": 3}

    for iss in merged_issues:
        if sev_rank.get(iss["severity"], 0) > sev_rank.get(overall_severity, 0):
            overall_severity = iss["severity"]
        for c in iss["codes"]:
            if c not in all_codes:
                all_codes.append(c)
        public_issues.append(
            {
                "title": iss["title"],
                "summary": iss["summary"],
                "suggestion": iss["suggestion"],
                "severity": iss["severity"],
                "category": iss["category"],
                "codes": iss["codes"],
                "affected_slot": iss["slot_info"],
                "occurred_at": iss["occurred_at"],
            }
        )

    summary_text = primary["summary"]
    if len(merged_issues) > 1:
        extra_titles = "；".join(iss["title"] for iss in merged_issues[1:])
        summary_text = f"{summary_text} 另伴随：{extra_titles}。"

    return {
        "has_error": True,
        "severity": overall_severity,
        "headline": headline,
        "summary": summary_text,
        "suggestion": primary["suggestion"],
        "category": primary["category"],
        "affected_slot": affected_slot,
        "codes": all_codes,
        "codes_text": " / ".join(all_codes),
        "occurred_at": latest_iso,
        "occurred_time": latest_short,
        "stage_zh": stage_zh,
        "task_name_clean": clean_task,
        "ignored_count": len(ignored_list),
        "ignored_codes": ignored_list,
        "issues": public_issues,
    }


def summarize_printer_errors_from_status(
    status_payload: Any,
    *,
    trays: list[dict[str, Any]] | None = None,
    ignored_codes: Any = None,
    include_ignored: bool = False,
) -> dict[str, Any]:
    """Convenience wrapper accepting either raw MQTT {'print': ...} or summarized status dict."""
    if not isinstance(status_payload, dict):
        return summarize_printer_errors(ignored_codes=ignored_codes, include_ignored=include_ignored)

    is_raw = isinstance(status_payload.get("print"), dict)
    root = status_payload["print"] if is_raw else status_payload

    live_trays = extract_live_trays_from_status(status_payload)
    merged_trays = live_trays if live_trays else (trays or [])

    if is_raw:
        job_stage = root.get("stg_cur", root.get("mc_print_stage"))
        # Convert numeric stg_cur via bambu_lan_cli stages table when available
        stage_slug = ""
        if job_stage is not None:
            try:
                from bambu_lan_cli.state import STAGES

                stage_slug = str(STAGES.get(str(job_stage), ""))
            except Exception:
                stage_slug = str(job_stage)
        return summarize_printer_errors(
            print_error=root.get("print_error"),
            hms_items=root.get("hms") if isinstance(root.get("hms"), list) else None,
            stage=stage_slug,
            print_status=root.get("gcode_state"),
            task_name=root.get("subtask_name") or root.get("gcode_file"),
            trays=merged_trays,
            ignored_codes=ignored_codes,
            include_ignored=include_ignored,
        )

    job = root.get("job") if isinstance(root.get("job"), dict) else {}
    return summarize_printer_errors(
        codes=root.get("errors") if isinstance(root.get("errors"), list) else None,
        print_error=root.get("print_error"),
        stage=job.get("stage_name"),
        print_status=root.get("print_state") or root.get("gcode_state"),
        task_name=job.get("name"),
        trays=merged_trays,
        ignored_codes=ignored_codes,
        include_ignored=include_ignored,
    )


def build_brief_status(
    status_data: dict[str, Any],
    error_summary: dict[str, Any],
    *,
    gateway_job: dict[str, Any] | None = None,
    lock_holder: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Return a clean, compact, human-readable status projection without raw firmware/device noise."""
    job = status_data.get("job") if isinstance(status_data.get("job"), dict) else {}
    state_raw = str(status_data.get("print_state") or "").upper()
    state_zh_map = {
        "IDLE": "待机",
        "RUNNING": "打印中",
        "PREPARE": "准备中",
        "INIT": "初始化",
        "PAUSE": "已暂停",
        "FINISH": "已完成",
        "FAILED": "打印失败",
    }
    ams_brief: list[dict[str, Any]] = []
    ams_root = status_data.get("ams") if isinstance(status_data.get("ams"), dict) else {}
    for unit in ams_root.get("units") or []:
        if not isinstance(unit, dict):
            continue
        try:
            uid = int(str(unit.get("id", 0)))
        except (TypeError, ValueError):
            uid = 0
        unit_letter = "ABCD"[uid] if 0 <= uid <= 3 else str(uid)
        trays_brief: list[dict[str, Any]] = []
        for t in unit.get("trays") or []:
            if not isinstance(t, dict):
                continue
            try:
                tid = int(str(t.get("id", 0)))
            except (TypeError, ValueError):
                tid = 0
            label = f"{unit_letter}{tid + 1}"
            if t.get("empty"):
                trays_brief.append({"slot": label, "empty": True})
                continue
            meta = resolve_catalog_metadata(
                filament_id=str(t.get("filament_id") or ""),
                material_type=str(t.get("type") or ""),
                series_name=str(t.get("name") or ""),
                color_hex=str(t.get("color") or ""),
            )
            trays_brief.append(
                {
                    "slot": label,
                    "material": meta["series_name"],
                    "color": meta["color_name"],
                    "remain_percent": t.get("remain_percent"),
                }
            )
        ams_brief.append(
            {
                "unit": f"AMS {unit_letter}",
                "model": unit.get("model"),
                "humidity_percent": unit.get("humidity_percent"),
                "temperature_c": unit.get("temperature_c"),
                "drying_state": unit.get("drying_state"),
                "trays": trays_brief,
            }
        )

    return {
        "print_state": state_raw or "UNKNOWN",
        "print_state_zh": state_zh_map.get(state_raw, state_raw or "未知"),
        "stage_zh": translate_stage(job.get("stage_name")),
        "task_name": clean_task_name(job.get("name")),
        "progress_percent": job.get("progress_percent"),
        "layers": (
            f"{job.get('current_layer')}/{job.get('total_layers')}"
            if job.get("total_layers")
            else None
        ),
        "remaining_minutes": job.get("remaining_minutes"),
        "estimated_finish_cst": job.get("estimated_finish_cst"),
        "temperatures_c": {
            "nozzle": status_data.get("nozzle_temperature_c"),
            "nozzle_target": status_data.get("nozzle_target_c"),
            "bed": status_data.get("bed_temperature_c"),
            "bed_target": status_data.get("bed_target_c"),
            "chamber": status_data.get("chamber_temperature_c"),
        },
        "speed": status_data.get("speed_name"),
        "error": error_summary,
        "ams": ams_brief,
        "gateway_job": gateway_job,
        "lock_holder": lock_holder,
    }


def explain_transport_exception(
    exc: BaseException,
    printer_lan: Any,
    *,
    action: str = "操作打印机",
) -> tuple[str, str, int, str]:
    """Map low-level MQTT / TCP 6000 / OS exceptions into (message, hint, http_status, code)."""
    if isinstance(exc, AckTimeout):
        return (
            f"{action}指令已发送但未收到打印机确认",
            "结果未知，请先查 status 确认状态，切勿盲目重试",
            504,
            "PRINTER_ACK_TIMEOUT",
        )

    raw = redact(str(exc), printer_lan)

    if isinstance(exc, TunnelError):
        if "result=17" in raw or "未挂载" in raw:
            return (
                "打印机未检测到可用的外置 U 盘",
                "请检查打印机 U 盘是否插稳，或改用 --storage internal",
                502,
                "PRINTER_STORAGE_UNAVAILABLE",
            )
        if "未找到唯一匹配文件" in raw:
            return (
                raw,
                "请先刷新打印机文件列表确认文件名",
                404,
                "REMOTE_FILE_NOT_FOUND",
            )
        if "login 失败" in raw or "凭证失败" in raw:
            return (
                "打印机本地存储认证失败",
                "请核对网关配置中的局域网访问码是否与打印机屏幕一致",
                502,
                "PRINTER_AUTH_FAILED",
            )
        if "超过总时限" in raw or "连接已关闭" in raw:
            return (
                "打印机文件传输连接中断或超时",
                "请确认打印机在线且未在忙，稍后重试",
                502,
                "PRINTER_TUNNEL_TIMEOUT",
            )
        if "上传能力" in raw:
            return (
                "打印机当前不支持向所选存储写入文件",
                "请检查 U 盘连接或改用内置存储",
                502,
                "PRINTER_STORAGE_UNAVAILABLE",
            )
        return (
            f"打印机文件通道异常：{raw}",
            "请确认打印机在线并重试；若持续出现请检查局域网连接",
            502,
            "PRINTER_TUNNEL_ERROR",
        )

    if isinstance(exc, CliError):
        if "CONNACK" in raw or "SUBACK" in raw or "超时" in raw:
            return (
                "连接打印机 MQTT 控制通道超时",
                "确认打印机已通电开机、处于局域网开发者模式且网络正常",
                504,
                "PRINTER_MQTT_TIMEOUT",
            )
        if "拒绝命令" in raw:
            return (
                "打印机拒绝执行该操作",
                "请先检查打印机当前报错或屏幕提示，切勿盲目重发",
                502,
                "PRINTER_COMMAND_REJECTED",
            )
        if "未收到打印状态" in raw:
            return (
                "已连接打印机但未收到状态回报",
                "请核对打印机序列号与局域网开发者模式开关",
                502,
                "PRINTER_STATUS_EMPTY",
            )
        return (
            raw,
            "请查看打印机当前状态后重试",
            502,
            "PRINTER_CLI_ERROR",
        )

    if isinstance(exc, TimeoutError):
        return (
            f"{action}时连接打印机超时",
            "请确认打印机已开机且局域网连通正常",
            504,
            "PRINTER_NETWORK_TIMEOUT",
        )
    if isinstance(exc, ConnectionRefusedError):
        return (
            "打印机拒绝网络连接",
            "请确认打印机已开机并开启局域网开发者模式",
            502,
            "PRINTER_CONNECTION_REFUSED",
        )
    if isinstance(exc, OSError):
        return (
            f"无法连接到打印机（{type(exc).__name__}）",
            "请检查打印机电源与家庭局域网连接",
            502,
            "PRINTER_NETWORK_ERROR",
        )

    return (
        f"{action}失败",
        "请查看网关日志了解详情",
        500,
        "INTERNAL_ERROR",
    )
