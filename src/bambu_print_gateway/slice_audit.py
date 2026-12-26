# SPDX-License-Identifier: AGPL-3.0-or-later
"""Server-side sliced .gcode.3mf safety auditor (P2S templates, AMS load, Brim, bounds).

Streams G-code line-by-line with O(1) memory footprint so 256 MiB containers can audit large
3MF files without loading uncompressed G-code strings or coordinate lists into RAM.
"""

from __future__ import annotations

import io
import re
import xml.etree.ElementTree as ET
import zipfile
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .tools.p2s_slice import (
    AuditError,
    _ToolpathQualityTracker,
    bed_report,
    format_recommended_slice_args,
    plate_failures,
    quality_issues,
    read_plate_bed,
    scan_bed_command,
)
from .tools.p2s_slice import (
    max_profile_value as max_profile_value,
)

MAX_GCODE_MEMBER_BYTES = 256 * 1024 * 1024
MAX_XML_MEMBER_BYTES = 8 * 1024 * 1024

REQUIRED_P2S_TOKENS = (
    "P2S start gcode",
    "M620 M",
    "M620 S0A",
    "T0",
    "M621 S0A",
)

_PROCESS_PROFILE_KEYS: tuple[str, ...] = (
    "layer_height",
    "initial_layer_print_height",
    "wall_generator",
    "wall_loops",
    "bottom_shell_layers",
    "top_shell_layers",
    "top_surface_speed",
    "internal_solid_infill_speed",
    "only_one_wall_top",
    "top_one_wall_type",
    "wall_infill_order",
    "wall_sequence",
    "outer_wall_line_width",
    "inner_wall_line_width",
    "overhang_1_4_speed",
    "overhang_2_4_speed",
    "overhang_3_4_speed",
    "overhang_4_4_speed",
    "seam_placement_away_from_overhangs",
    "slow_down_layer_time",
    "fan_cooling_layer_time",
    "outer_wall_speed",
    "inner_wall_speed",
    "sparse_infill_density",
    "sparse_infill_pattern",
    "reduce_crossing_wall",
    "retraction_length",
    "wipe",
    "wipe_distance",
    "fan_min_speed",
    "fan_max_speed",
    "overhang_fan_speed",
    "overhang_fan_threshold",
    "additional_cooling_fan_speed",
    "during_print_exhaust_fan_speed",
    "close_fan_the_first_x_layers",
    "temperature_vitrification",
    "nozzle_temperature",
    "nozzle_temperature_initial_layer",
    "curr_bed_type",
    "supertack_plate_temp",
    "supertack_plate_temp_initial_layer",
    "cool_plate_temp",
    "cool_plate_temp_initial_layer",
    "hot_plate_temp",
    "hot_plate_temp_initial_layer",
    "eng_plate_temp",
    "eng_plate_temp_initial_layer",
    "filament_flow_ratio",
    "filament_retraction_length",
    "filament_wipe",
    "filament_wipe_distance",
    "pre_start_fan_time",
    "initial_layer_flow_ratio",
    "only_one_wall_first_layer",
    "initial_layer_speed",
    "initial_layer_infill_speed",
    "top_surface_pattern",
    "bottom_surface_pattern",
    "infill_wall_overlap",
    "elefant_foot_compensation",
    "textured_plate_temp",
    "textured_plate_temp_initial_layer",
    "filament_max_volumetric_speed",
    "filament_settings_id",
    "print_settings_id",
    "enable_support",
    "support_type",
    "print_sequence",
    "enable_prime_tower",
)
_PROCESS_PROFILE_SET = frozenset(_PROCESS_PROFILE_KEYS)
_HEADER_META_KEYS = frozenset(
    {
        "printer_model",
        "nozzle_diameter",
        "filament_type",
        "filament_ids",
        "nozzle_temperature",
        "textured_plate_temp",
        "brim_type",
        "brim_width",
    }
)
_ALL_KV_KEYS = _PROCESS_PROFILE_SET | _HEADER_META_KEYS

_KV_LINE_RE = re.compile(r"^;\s*([a-zA-Z0-9_]+)\s*=\s*(.+)$")
_LAYERS_RE = re.compile(r"^;\s*total layer number:\s*(\d+)")
_TIME_RE = re.compile(r"^;\s*model printing time:\s*([^;]+);\s*total estimated time:\s*(.+)")
_M620_S_RE = re.compile(r"\bM620\s+S\d+A\b")
_M621_S_RE = re.compile(r"\bM621\s+S\d+A\b")
_T_SLOT_RE = re.compile(r"^T\d+\b")
_M145_RE = re.compile(r"^(M145\s+P\d+)")
_M142_RE = re.compile(r"^(M142\s+P\d+[^\r\n]*)")
_M106_P2_RE = re.compile(r"^M106\s+P2\s+S([1-9]\d*)\b")


class SliceAuditError(ValueError):
    """Raised when a sliced .gcode.3mf cannot be parsed or fails safety checks."""

    def __init__(self, message: str, report: dict[str, Any] | None = None):
        super().__init__(message)
        self.report = report


def _strip_gcode_val(raw: str | None) -> str | None:
    if raw is None:
        return None
    val = raw.strip()
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        val = val[1:-1].strip()
    return val or None


_FEEDBACK_SKIP_RISK_IDS = frozenset(
    {"aux_fan", "default_flow", "prime_line_proximity", "avoidable_by_layer_swaps"}
)


def quality_risks(profile: dict[str, Any], *, petg_matte: bool) -> dict[str, str]:
    """Shared diagnostic rules for current slices and recording manifests."""
    return {
        item["id"]: item["message"]
        for item in quality_issues(profile, petg_matte=petg_matte)
        if item["id"] not in _FEEDBACK_SKIP_RISK_IDS
    }


def _scan_gcode_lines(lines: Iterable[str]) -> dict[str, Any]:
    """Single-pass streaming G-code scanner with O(1) memory."""
    kv_meta: dict[str, str] = {}
    profile: dict[str, Any] = {}
    layers_val: int | None = None
    estimated_time: str | None = None

    in_config_block = False
    tracker = _ToolpathQualityTracker()

    found_tokens: set[str] = set()
    has_m620_s = False
    has_m621_s = False
    has_t_slot = False
    brim_hits = 0

    m145_set: set[str] = set()
    m142_set: set[str] = set()
    has_aux_m106 = False
    has_aux_m142 = False
    in_end_gcode = False

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue

        if line.startswith(";"):
            if line.startswith("; CONFIG_BLOCK_START"):
                in_config_block = True
                tracker.in_model = False
                continue
            if line.startswith("; CONFIG_BLOCK_END"):
                in_config_block = False
                continue

            if not in_config_block:
                if "P2S start gcode" in line:
                    found_tokens.add("P2S start gcode")
                if "P2S end gcode" in line:
                    in_end_gcode = True
                if "FEATURE: Brim" in line or ";TYPE:Brim" in line or "; TYPE:Brim" in line:
                    brim_hits += 1
                tracker.on_comment(line)

            if layers_val is None and "total layer number" in line:
                ml = _LAYERS_RE.match(line)
                if ml:
                    layers_val = int(ml.group(1))
                    continue
            if estimated_time is None and "total estimated time" in line:
                mt = _TIME_RE.match(line)
                if mt:
                    estimated_time = mt.group(2).strip()
                    continue
            if "=" in line:
                mkv = _KV_LINE_RE.match(line)
                if mkv:
                    key = mkv.group(1)
                    if key in _ALL_KV_KEYS:
                        val = _strip_gcode_val(mkv.group(2))
                        if val is not None:
                            if key in _HEADER_META_KEYS and key not in kv_meta:
                                kv_meta[key] = val
                            if key in _PROCESS_PROFILE_SET and key not in profile:
                                profile[key] = val
            continue

        if in_config_block:
            continue

        # Executable G-code checks (excludes raw templates inside CONFIG_BLOCK_START)
        first_ch = line[0]
        if line.startswith(("M140", "M190", "G29.1", "m140", "m190", "g29.1")):
            scan_bed_command(line, profile)
            continue
        if first_ch == "G":
            tracker.on_command(line)
            continue

        if first_ch == "M":
            if line.startswith(("M620 ", "M620\t")):
                if "M620 M" in line:
                    found_tokens.add("M620 M")
                if "M620 S0A" in line:
                    found_tokens.add("M620 S0A")
                if _M620_S_RE.search(line):
                    has_m620_s = True
            elif line.startswith(("M621 ", "M621\t")):
                if "M621 S0A" in line:
                    found_tokens.add("M621 S0A")
                if _M621_S_RE.search(line):
                    has_m621_s = True
            elif line.startswith(("M145 ", "M145\t")):
                m145 = _M145_RE.match(line)
                if m145:
                    m145_set.add(m145.group(1).strip())
            elif line.startswith(("M142 ", "M142\t")):
                m142 = _M142_RE.match(line)
                if m142:
                    cleaned_cmd = re.sub(r"\s+", " ", m142.group(1).split(";", 1)[0]).strip()
                    if re.match(r"^M142 P1\b", cleaned_cmd):
                        has_aux_m142 = True
                    if cleaned_cmd and len(m142_set) < 12:
                        m142_set.add(cleaned_cmd)
            elif line.startswith(("M106 ", "M106\t")):
                tracker.on_command(line)
                # P2S also uses P2 for start-up filtration and post-print air purification.
                if (
                    not has_aux_m106
                    and not in_end_gcode
                    and "filter fan" not in line.lower()
                    and _M106_P2_RE.match(line)
                ):
                    has_aux_m106 = True
        elif first_ch == "T":
            tracker.on_command(line)
            if line == "T0" or line.startswith(("T0 ", "T0\t", "T0;")):
                found_tokens.add("T0")
                has_t_slot = True
            elif _T_SLOT_RE.match(line):
                has_t_slot = True

    m145_cmds = sorted(m145_set)
    m142_cmds = sorted(m142_set)
    if m145_cmds:
        profile["emitted_m145"] = m145_cmds
    if m142_cmds:
        profile["emitted_m142"] = m142_cmds[:12]
    profile["emitted_aux_fan"] = has_aux_m106 or has_aux_m142

    xy_bounds = tracker.finalize_into_profile(profile)

    return {
        "kv_meta": kv_meta,
        "profile": profile,
        "layers": layers_val,
        "estimated_time": estimated_time,
        "found_tokens": found_tokens,
        "has_any_ams": (
            "P2S start gcode" in found_tokens
            and "M620 M" in found_tokens
            and has_m620_s
            and has_t_slot
            and has_m621_s
        ),
        "brim_path_count": brim_hits,
        "xy_bounds": xy_bounds,
    }


def _extract_xy_bounds(gcode_text: str) -> dict[str, float] | None:
    return _scan_gcode_lines(gcode_text.splitlines())["xy_bounds"]


def extract_slice_process_profile(gcode_text: str) -> dict[str, Any]:
    """Extract process/cooling/airduct parameters from sliced Bambu G-code for closed-loop tuning."""
    return _scan_gcode_lines(gcode_text.splitlines())["profile"]


class _BoundedBinaryReader(io.RawIOBase):
    """Wraps a ZipExtFile stream and enforces a strict decompressed byte limit while streaming."""

    def __init__(self, inner: Any, max_bytes: int, member_name: str):
        self._inner = inner
        self._max_bytes = max_bytes
        self._member = member_name
        self._read_bytes = 0

    def readable(self) -> bool:
        return True

    def readinto(self, b: bytearray | memoryview) -> int:
        data = self._inner.read(len(b))
        if not data:
            return 0
        self._read_bytes += len(data)
        if self._read_bytes > self._max_bytes:
            raise SliceAuditError(f"3MF 成员 {self._member} 实际体积超出安全上限")
        n = len(data)
        b[:n] = data
        return n


def _read_member_bounded(zf: zipfile.ZipFile, name: str, max_bytes: int) -> str:
    info = zf.getinfo(name)
    if info.file_size > max_bytes:
        raise SliceAuditError(f"3MF 成员 {name} 解压体积超出安全上限 ({max_bytes} bytes)")
    with zf.open(info, "r") as stream:
        raw = stream.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise SliceAuditError(f"3MF 成员 {name} 实际体积超出安全上限")
    return raw.decode("utf-8", errors="replace")


def audit_gcode_3mf(
    path: Path,
    *,
    plate: int = 1,
    expected_model: str = "p2s",
    bed_size_mm: float = 256.0,
    enforce_p2s_templates: bool = True,
    forbid_brim: bool = True,
    active_plate: dict | None = None,
    allow_plate_mismatch: bool = False,
    allow_quality_warnings: bool = False,
) -> dict[str, Any]:
    """Validate a sliced .gcode.3mf before uploading or starting a print (streaming O(1) RAM)."""
    if not path.is_file() or path.stat().st_size <= 0:
        raise SliceAuditError("切片文件为空或不存在")

    failures: list[str] = []
    warnings: list[str] = []

    try:
        zf_ctx = zipfile.ZipFile(path, "r")
    except zipfile.BadZipFile as exc:
        raise SliceAuditError("文件不是合法的 .gcode.3mf ZIP 归档") from exc

    with zf_ctx as zf:
        names = zf.namelist()
        gcode_member = f"Metadata/plate_{plate}.gcode"
        if names.count(gcode_member) != 1:
            raise SliceAuditError(f"3MF 中未找到唯一的 {gcode_member}（请确认已切片且盘号正确）")
        if "Metadata/slice_info.config" not in names:
            raise SliceAuditError("3MF 缺少 Metadata/slice_info.config，无法核验切片参数")

        slice_info_raw = _read_member_bounded(
            zf, "Metadata/slice_info.config", MAX_XML_MEMBER_BYTES
        )

        info = zf.getinfo(gcode_member)
        if info.file_size > MAX_GCODE_MEMBER_BYTES:
            raise SliceAuditError(
                f"3MF 成员 {gcode_member} 解压体积超出安全上限 ({MAX_GCODE_MEMBER_BYTES} bytes)"
            )
        with zf.open(info, "r") as raw_stream:
            bounded = _BoundedBinaryReader(raw_stream, MAX_GCODE_MEMBER_BYTES, gcode_member)
            text_stream = io.TextIOWrapper(
                io.BufferedReader(bounded, buffer_size=65536),
                encoding="utf-8",
                errors="replace",
            )
            try:
                raw_bed = read_plate_bed(zf, plate, MAX_XML_MEMBER_BYTES)
                scanned = _scan_gcode_lines(text_stream)
            except AuditError as exc:
                raise SliceAuditError(str(exc)) from exc

    try:
        slice_root = ET.fromstring(slice_info_raw)
    except ET.ParseError as exc:
        raise SliceAuditError("Metadata/slice_info.config XML 解析失败") from exc

    kv = scanned["kv_meta"]
    printer_model = kv.get("printer_model")
    nozzle_dia = kv.get("nozzle_diameter")
    filament_type_gc = kv.get("filament_type")
    filament_ids_gc = kv.get("filament_ids")
    nozzle_temp = kv.get("nozzle_temperature")
    bed_temp = kv.get("textured_plate_temp")
    brim_type_gc = kv.get("brim_type")
    brim_width_gc = kv.get("brim_width")

    if expected_model.lower() == "p2s":
        if not printer_model or "p2s" not in printer_model.lower():
            failures.append(f"切片目标机型不匹配：期望 Bambu Lab P2S，实际 {printer_model!r}")

    plate_nodes = slice_root.findall(".//plate")
    target_node = None
    for idx, node in enumerate(plate_nodes, start=1):
        meta = {
            m.attrib["key"]: m.attrib.get("value", "")
            for m in node.findall("metadata")
            if "key" in m.attrib
        }
        if meta.get("index") == str(plate) or (target_node is None and idx == plate):
            target_node = node
            if meta.get("index") == str(plate):
                break

    plate_meta: dict[str, str] = {}
    filaments_info: list[dict[str, str]] = []
    if target_node is not None:
        plate_meta = {
            m.attrib["key"]: m.attrib.get("value", "")
            for m in target_node.findall("metadata")
            if "key" in m.attrib
        }
        filaments_info = [dict(f.attrib) for f in target_node.findall("filament")]

    load_times: list[float] = []
    for item in filaments_info:
        if "total_load_time" in item:
            try:
                load_times.append(float(item["total_load_time"]))
            except ValueError:
                pass
    max_load_time = max(load_times) if load_times else 0.0

    if enforce_p2s_templates:
        found_tokens: set[str] = scanned["found_tokens"]
        missing_tokens = [tok for tok in REQUIRED_P2S_TOKENS if tok not in found_tokens]
        if missing_tokens:
            if not scanned["has_any_ams"]:
                failures.append(
                    f"缺少 P2S 启动/AMS 上料序列（防空打红线）：missing={missing_tokens}；"
                    "请使用 p2s_slice.py 合并全部 6 个 P2S 模板后重新切片"
                )
            else:
                warnings.append(
                    f"检测到非 T0 初始 AMS 槽位（缺少 {missing_tokens}，但存在完整 P2S M620/T/M621 序列）"
                )
        if max_load_time <= 0.0:
            failures.append(
                f"Metadata/slice_info.config 中 total_load_time={max_load_time}（必须 > 0，否则会导致无进料空打）"
            )

    brim_hits = int(scanned["brim_path_count"])
    if forbid_brim and brim_hits > 0:
        failures.append(
            f"检测到 {brim_hits} 处 Brim 粘附片路径（默认红线禁止 Brim；如确需打印请显式传 allow_brim=true）"
        )

    if plate_meta.get("outside") == "true":
        failures.append("切片超出打印板有效范围（outside=true）")

    xy_bounds = scanned["xy_bounds"]
    if xy_bounds:
        if (
            xy_bounds["x_min"] < 0.0
            or xy_bounds["x_max"] > bed_size_mm
            or xy_bounds["y_min"] < 0.0
            or xy_bounds["y_max"] > bed_size_mm
        ):
            failures.append(f"模型挤出 XY 边界 {xy_bounds} 超出 0..{bed_size_mm} mm 打印板范围")

    # Preserve ordered filament types by slice filament id (for ordered multi-material AMS validation)
    ordered_filaments: list[tuple[int, str]] = []
    for pos, f in enumerate(filaments_info, start=1):
        ftype = str(f.get("type", "")).strip().upper()
        if not ftype:
            continue
        fid_raw = str(f.get("id", "")).strip()
        fid = int(fid_raw) if fid_raw.isdigit() else pos
        ordered_filaments.append((fid, ftype))
    ordered_filaments.sort(key=lambda item: item[0])
    filament_types_ordered = [ftype for _, ftype in ordered_filaments]

    filament_types = sorted(set(filament_types_ordered))
    if not filament_types and filament_type_gc:
        gc_parts = [part.strip().upper() for part in re.split(r"[;,]", filament_type_gc) if part.strip()]
        filament_types_ordered = gc_parts
        filament_types = sorted(set(gc_parts))

    nozzle_float: float | None = None
    if nozzle_dia:
        try:
            nozzle_float = float(re.split(r"[;,]", nozzle_dia)[0].strip())
        except ValueError:
            nozzle_float = None

    profile = scanned["profile"]
    bed = bed_report(raw_bed, profile)
    plate_errors = plate_failures(bed, active_plate, allow_plate_mismatch)
    failures.extend(plate_errors)
    ids = [s.strip().upper() for s in re.split(r"[;,]", filament_ids_gc or "") if s.strip()]
    petg_matte = "PETG" in filament_types and "GFG03" in ids
    issues = quality_issues(profile, petg_matte=petg_matte, filament_ids=ids)
    warnings.extend(item["message"] for item in issues)
    quality_failures = (
        []
        if allow_quality_warnings
        else [f"QUALITY_RISK {item['message']}" for item in issues if item["blocking"]]
    )
    failures.extend(quality_failures)
    suggested_overrides = list(
        dict.fromkeys(ov for item in issues for ov in item.get("suggested_overrides", ()))
    )
    recommended_slice_args = format_recommended_slice_args(suggested_overrides)

    used_g_total = round(sum(float(f.get("used_g", 0.0) or 0.0) for f in filaments_info), 2)
    report: dict[str, Any] = {
        "pass": len(failures) == 0,
        "plate": plate,
        "file_bytes": path.stat().st_size,
        "printer_model": printer_model,
        "nozzle_diameter": nozzle_float,
        "filament_types": filament_types,
        "filament_types_ordered": filament_types_ordered,
        "filament_ids": filament_ids_gc,
        "nozzle_temperature": nozzle_temp,
        "textured_plate_temp": bed_temp,
        **bed,
        "plate_failures": plate_errors,
        "quality_failures": quality_failures,
        "suggested_overrides": suggested_overrides,
        "recommended_slice_args": recommended_slice_args,
        "layers": scanned["layers"],
        "used_g": used_g_total,
        "estimated_time": scanned["estimated_time"],
        "total_load_time": max_load_time,
        "brim_type": brim_type_gc,
        "brim_width": brim_width_gc,
        "brim_path_count": brim_hits,
        "support_used": plate_meta.get("support_used"),
        "outside": plate_meta.get("outside"),
        "xy_bounds_mm": xy_bounds,
        "process_profile": scanned["profile"],
        "warnings": warnings,
        "failures": failures,
    }
    return report
