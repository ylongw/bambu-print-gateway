#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unified headless BambuStudio CLI slicer & P2S Red-Line auditor.

Hosted and distributed by bambu-print-gateway (zero third-party dependencies):
  - Recursively flattens `inherits` + `include` and verifies all 6 Bambu Lab P2S
    0.4 nozzle G-code template JSON files are merged into machine.json.
  - Explicitly disables all brim (`brim_type=no_brim`, `brim_width=0`) unless
    `--allow-brim` is explicitly passed, and verifies zero Brim paths in G-code.
  - Audits every exported `.gcode.3mf` for P2S+AMS load tokens
    (`P2S start gcode`, `M620 M`, `M620 S0A`, `T0`, `M621 S0A`), `total_load_time > 0`,
    `outside == false`, support compliance, and XY print bounds, then extracts
    `plate_*.png` previews and writes `slice_audit.json`.

Examples:
  python3 p2s_slice.py part.stl --out-dir ./out --name my_part_v1
  python3 p2s_slice.py --audit-only ./out/my_part_v1.gcode.3mf
  python3 p2s_slice.py --list-presets
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import math
import os
import plistlib
import re
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import xml.etree.ElementTree as ET
import zipfile
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

EMBEDDED_GATEWAY_URL = ""
EMBEDDED_LAN_IP = ""
EMBEDDED_LAN_PORT = 443
EMBEDDED_DEFAULT_PRINTER = "p2s"
DEFAULT_PROFILE_CACHE = "~/.cache/bambu-print-gateway/profiles_cache.json"

DEFAULT_MACHINE = "Bambu Lab P2S 0.4 nozzle"
DEFAULT_BED_TYPE = "Textured PEI Plate"
P2S_BED_SIZE_MM = 256.0

FILAMENT_ALIASES: dict[str, str] = {
    "petg-matte": "Bambu PETG Matte @BBL P2S 0.4 nozzle",
    "petg": "Bambu PETG Basic @BBL P2S 0.4 nozzle",
    "petg-basic": "Bambu PETG Basic @BBL P2S 0.4 nozzle",
    "petg-hf": "Bambu PETG HF @BBL P2S 0.4 nozzle",
    "generic-petg-hf": "Generic PETG HF @BBL P2S 0.4 nozzle",
    "pla": "Bambu PLA Basic @BBL P2S",
    "pla-basic": "Bambu PLA Basic @BBL P2S",
    "pla-matte": "Bambu PLA Matte @BBL P2S",
}
for _id, _alias in {
    "gfg03": "petg-matte", "gfg00": "petg-basic", "gfg02": "petg-hf",
    "gfa00": "pla-basic", "gfa01": "pla-matte",
}.items():
    FILAMENT_ALIASES[_id] = FILAMENT_ALIASES[_alias]
    FILAMENT_ALIASES[_alias.replace("-", "_")] = FILAMENT_ALIASES[_alias]

SCENARIO_PROCESS = {"structural": "0.20", "dense_mesh": "0.16", "fine": "0.12"}

PROCESS_ALIASES: dict[str, str] = {
    "0.08": "0.08mm High Quality @BBL P2S",
    "0.12": "0.12mm High Quality @BBL P2S",
    "0.16": "0.16mm Standard @BBL P2S",
    "0.16-hq": "0.16mm High Quality @BBL P2S",
    "0.20": "0.20mm Standard @BBL P2S",
    "0.20-hq": "0.20mm High Quality @BBL P2S",
    "0.24": "0.24mm Standard @BBL P2S",
}

REQUIRED_MACHINE_TEMPLATES = (
    "machine_start_gcode",
    "machine_end_gcode",
    "change_filament_gcode",
    "layer_change_gcode",
    "time_lapse_gcode",
    "wrapping_detection_gcode",
)

REQUIRED_GCODE_TOKENS = (
    "P2S start gcode",
    "M620 M",
    "M620 S0A",
    "T0",
    "M621 S0A",
)

SKIP_INCLUDE_KEYS = frozenset(
    ("type", "name", "from", "instantiation", "inherits", "include")
)


class AuditError(RuntimeError):
    """Raised when a mandatory P2S slicing safety check fails."""


# Shared with the gateway's streaming auditor. Keep these helpers stdlib-only
# so the downloaded script can audit a 3MF without importing the gateway.
BED_TYPES = {
    "textured_plate": ("Textured PEI Plate", "pei"),
    "supertack_plate": ("Supertack Plate", "cold"),
    "cool_plate": ("Cool Plate", "other"),
    "hot_plate": ("High Temp Plate", "other"),
    "eng_plate": ("Engineering Plate", "other"),
}
_BED_NAMES = {label.casefold(): key for key, (label, _) in BED_TYPES.items()}
_BED_NAMES.update({"hot plate": "hot_plate", "smooth pei plate": "hot_plate"})
_BED_TARGET = re.compile(r"^M1[49]0\s*(?:[^;]*?\s)?S\s*([+-]?(?:\d+\.?\d*|\.\d+))", re.I)
_Z_TRIM = re.compile(r"^G29\.1\s*Z\s*([+-]?(?:\d+\.?\d*|\.\d+))", re.I)


def bed_key(raw: str) -> str:
    name = raw.strip().strip('"').casefold()
    return _BED_NAMES.get(name, name)


def read_plate_bed(zf: zipfile.ZipFile, plate: int, limit: int = 8 * 1024 * 1024) -> str:
    member = f"Metadata/plate_{plate}.json"
    if member not in zf.namelist():
        return ""
    if zf.namelist().count(member) > 1 or zf.getinfo(member).file_size > limit:
        raise AuditError(f"{member} 重复或解压体积超过安全上限")
    with zf.open(member) as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise AuditError(f"{member} 实际体积超过安全上限")
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise AuditError(f"{member} JSON 解析失败") from exc
    value = data.get("bed_type") if isinstance(data, dict) else None
    return value.strip() if isinstance(value, str) else ""


def scan_bed_command(line: str, profile: dict[str, Any]) -> None:
    """Only call for executable commands, outside the slicer's config templates."""
    if match := _BED_TARGET.match(line):
        temp = float(match[1])
        if not math.isfinite(temp):
            raise AuditError("无效热床温度")
        if temp > profile.get("emitted_bed_temp_c", 0):
            profile["emitted_bed_temp_c"] = temp
    elif match := _Z_TRIM.match(line):
        offset = float(match[1])
        if not math.isfinite(offset):
            raise AuditError("无效 Z 偏置")
        if offset or "emitted_z_offset" not in profile:
            profile["emitted_z_offset"] = offset
        if offset < 0:
            profile["negative_z_detected"] = True


def bed_report(raw: str, profile: dict[str, Any]) -> dict[str, Any]:
    configured = profile.get("curr_bed_type", "")
    if bed_key(configured) in BED_TYPES and bed_key(raw) not in BED_TYPES:
        raw = configured
    raw = raw or configured
    key = bed_key(raw)
    label, group = BED_TYPES.get(key, (raw or None, "other" if raw else "unknown"))
    emitted = profile.get("emitted_bed_temp_c")
    temperature = emitted
    if temperature is None and key in BED_TYPES:
        values = [
            float(number)
            for suffix in ("_temp", "_temp_initial_layer")
            for number in re.findall(r"\d{1,4}(?:\.\d+)?", profile.get(key + suffix, ""))
        ]
        temperature = max(values, default=None)
    return {
        "bed_type": label,
        "bed_type_raw": raw or None,
        "plate_group": group,
        "bed_temperature_c": temperature,
        "emitted_bed_temp_c": emitted,
        "z_offset_mm": profile.get("emitted_z_offset"),
        "emitted_z_offset": profile.get("emitted_z_offset"),
        "negative_z_detected": profile.get("negative_z_detected", False),
        "bed_type_conflict": key in BED_TYPES
        and bed_key(configured) in BED_TYPES
        and bed_key(configured) != key,
    }


def plate_failures(
    report: dict, active_plate: dict | None, allow_plate_mismatch: bool = False
) -> list[str]:
    failures = []
    if report.get("bed_type_conflict"):
        failures.append("打印板元数据与 curr_bed_type 冲突")
    if not active_plate:
        return failures
    active = active_plate["plate_group"]
    sliced = report.get("plate_group")
    # Older PEI jobs can lack plate metadata. A cold plate requires a positive match.
    if not allow_plate_mismatch and active != sliced and (
        active == "cold" or sliced in ("pei", "cold")
    ):
        failures.append(f"PLATE_MISMATCH 打印板不匹配，装机为 {active}，切片为 {sliced}")
    temp = report.get("bed_temperature_c")
    if active == "pei" and temp is not None and temp > active_plate.get("max_bed_temp_c", 120):
        failures.append(f"PLATE_TEMP_EXCEEDED 纹理板床温 {temp:g}°C 超过上限")
    if active == "cold":
        limit = min(100, active_plate.get("max_bed_temp_c", 100))
        if temp is not None and temp > limit:
            failures.append(f"COLD_PLATE_TEMP_EXCEEDED 冷打板床温 {temp:g}°C 超过 {limit}°C")
        if report.get("negative_z_detected") or (report.get("z_offset_mm") or 0) < 0:
            failures.append("COLD_PLATE_NEGATIVE_Z 冷打板禁止负 Z 偏置")
        if report.get("bed_type") == "Cool Plate":
            failures.append("冷打板禁止使用旧 Cool Plate，请使用 Supertack Plate")
    return failures


_GCODE_NUM = r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)"
_GCODE_MOVE_RE = re.compile(r"^G[0123]\s+([^;]+)")
_GCODE_X_RE = re.compile(rf"(?:^|\s)X({_GCODE_NUM})")
_GCODE_Y_RE = re.compile(rf"(?:^|\s)Y({_GCODE_NUM})")
_GCODE_F_RE = re.compile(rf"(?:^|\s)F({_GCODE_NUM})")
_GCODE_E_POS_RE = re.compile(
    r"(?:^|\s)E\+?(?:0*\.[0-9]*[1-9][0-9]*|[1-9][0-9]*(?:\.[0-9]*)?)"
)
_GCODE_FAN_S_RE = re.compile(rf"(?:P0\s+)?S({_GCODE_NUM})")
_GCODE_T_SLOT_RE = re.compile(r"^T(\d+)\b")
_SUPPORT_FEATURES = frozenset({"Support", "Support interface", "Support transition"})
_FILAMENT_OVERRIDE_KEYS = frozenset(
    {
        "close_fan_the_first_x_layers",
        "additional_cooling_fan_speed",
        "filament_flow_ratio",
        "nozzle_temperature",
        "nozzle_temperature_initial_layer",
        "fan_min_speed",
        "fan_max_speed",
        "overhang_fan_speed",
        "overhang_fan_threshold",
        "pre_start_fan_time",
        "filament_retraction_length",
        "filament_wipe_distance",
    }
)


def max_profile_value(raw: Any) -> float:
    """Read the highest finite setting across extruders, skipping nil or malformed values."""
    values = raw if isinstance(raw, (list, tuple)) else (raw,)
    highest = 0.0
    for value in values:
        if not isinstance(value, (str, int, float)):
            continue
        for part in re.split(r"[;,]", str(value)):
            token = part.strip().strip('"').removesuffix("%").strip()
            if not re.fullmatch(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)", token):
                continue
            number = float(token)
            if math.isfinite(number):
                highest = max(highest, number)
    return highest


def format_recommended_slice_args(overrides: list[str]) -> str:
    """Format KEY=VALUE overrides into ready-to-run p2s_slice.py --set / --set-filament flags."""
    parts: list[str] = []
    for item in overrides:
        key, _, _ = item.partition("=")
        flag = "--set-filament" if key.strip() in _FILAMENT_OVERRIDE_KEYS else "--set"
        parts.append(f"{flag} {shlex.quote(item)}")
    return " ".join(parts)


class _ToolpathQualityTracker:
    """Streaming O(1)-memory geometric toolpath risk tracker (bounded to <= 64 objects)."""

    def __init__(self) -> None:
        self.in_model = False
        self.cur_feat = ""
        self.cur_layer = 0
        self.cur_z = 0.0
        self.cur_obj = "0"
        self.cur_obj_layer = 0
        self.obj_layer_seen: dict[str, tuple[int, int]] = {}
        self.cur_part_fan = 0.0
        self.cur_x: float | None = None
        self.cur_y: float | None = None
        self.x_min: float | None = None
        self.x_max: float | None = None
        self.y_min: float | None = None
        self.y_max: float | None = None

        self.obj_l1_outer: dict[str, list[float]] = {}
        self.obj_l2_outer: dict[str, list[float]] = {}
        self.obj_l2_zero_fan: set[str] = set()

        self.top_short_cur = 0
        self.top_tot_cur = 0
        self.max_top_short = 0
        self.max_top_short_tot = 0
        self.max_top_short_layer = 0
        self.max_top_short_z = 0.0

        self.prev_obj_outer: dict[str, list[float]] = {}
        self.cur_obj_outer: dict[str, list[float]] = {}
        self.cur_obj_top_short: dict[str, int] = {}
        self.cur_obj_fvs_max: dict[str, float] = {}
        self.streak_x: dict[str, int] = {}
        self.streak_y: dict[str, int] = {}
        self.dome_top_streak = 0
        self.dome_max_step = 0.0
        self.dome_top_short = 0
        self.dome_crown_layer = 0
        self.dome_crown_z = 0.0
        self.dome_fvs_max = 0.0
        self.prime_line_min_y = 999.0

        self.cur_tool: int | None = None
        self.filament_swaps = 0
        self.active_tools: set[int] = set()
        self.cur_layer_obj_tools: dict[str, set[int]] = {}
        self.avoidable_swap_layers = 0
        self.avoidable_swap_obj_count = 0

        self.cur_f_mms = 50.0
        self.cmd_fan_pct = 0.0
        self.eff_fan_pct = 0.0
        self.layer_base_fan_pct = -1.0
        self.global_ref_outer_v = 0.0
        self.layer_ref_outer_v = 0.0
        self.prev_wall_ux = 0.0
        self.prev_wall_uy = 0.0
        self.prev_wall_was_oh = False
        self.prev_wall_v = 0.0
        self.layer_oh_starved = False
        self.layer_oh_fast_corner = False
        self.oh_starved_layers = 0
        self.oh_starved_segs = 0
        self.oh_fast_corner_layers = 0
        self.oh_fast_corners = 0
        self.oh_min_eff_fan_pct = 100.0
        self.oh_target_fan_pct = 0.0
        self.oh_corner_max_v = 0.0

    def flush_layer(self) -> None:
        if self.layer_oh_starved:
            self.oh_starved_layers += 1
        if self.layer_oh_fast_corner:
            self.oh_fast_corner_layers += 1
        self.layer_oh_starved = False
        self.layer_oh_fast_corner = False

        if self.cur_layer_obj_tools:
            if all(len(ts) == 1 for ts in self.cur_layer_obj_tools.values()):
                layer_tools: set[int] = set().union(*self.cur_layer_obj_tools.values())
                if len(layer_tools) >= 2:
                    self.avoidable_swap_layers += 1
                    if len(self.cur_layer_obj_tools) > self.avoidable_swap_obj_count:
                        self.avoidable_swap_obj_count = len(self.cur_layer_obj_tools)
            self.cur_layer_obj_tools = {}

        if (
            self.top_tot_cur >= 20
            and self.top_short_cur / self.top_tot_cur >= 0.65
            and self.top_short_cur > self.max_top_short
        ):
            self.max_top_short = self.top_short_cur
            self.max_top_short_tot = self.top_tot_cur
            self.max_top_short_layer = self.cur_layer
            self.max_top_short_z = self.cur_z

        for oid, cb in self.cur_obj_outer.items():
            if oid in self.prev_obj_outer:
                pb = self.prev_obj_outer[oid]
                in_y0, in_y1 = cb[2] - pb[2], pb[3] - cb[3]
                in_x0, in_x1 = cb[0] - pb[0], pb[1] - cb[1]
                step = 0.0
                if 0.22 <= in_y0 <= 2.50 and 0.22 <= in_y1 <= 2.50 and abs(in_y0 - in_y1) <= 0.35:
                    self.streak_y[oid] = self.streak_y.get(oid, 0) + 1
                    step = max(in_y0, in_y1)
                else:
                    self.streak_y[oid] = 0
                if 0.22 <= in_x0 <= 2.50 and 0.22 <= in_x1 <= 2.50 and abs(in_x0 - in_x1) <= 0.35:
                    self.streak_x[oid] = self.streak_x.get(oid, 0) + 1
                    step = max(step, in_x0, in_x1)
                else:
                    self.streak_x[oid] = 0
                st = max(self.streak_x.get(oid, 0), self.streak_y.get(oid, 0))
                if st >= 3:
                    fvs = self.cur_obj_fvs_max.get(oid, 0.0)
                    if fvs > self.dome_fvs_max:
                        self.dome_fvs_max = fvs
                    t_short = self.cur_obj_top_short.get(oid, 0)
                    if t_short >= 80 and (
                        t_short > self.dome_top_short or st > self.dome_top_streak
                    ):
                        self.dome_top_streak = max(self.dome_top_streak, st)
                        self.dome_max_step = max(self.dome_max_step, step)
                        self.dome_top_short = max(self.dome_top_short, t_short)
                        self.dome_crown_layer = self.cur_layer
                        self.dome_crown_z = self.cur_z
            if len(self.prev_obj_outer) < 64 or oid in self.prev_obj_outer:
                self.prev_obj_outer[oid] = cb

        self.cur_obj_outer = {}
        self.cur_obj_top_short = {}
        self.cur_obj_fvs_max = {}
        self.top_short_cur = 0
        self.top_tot_cur = 0

    def on_comment(self, line: str) -> None:
        if line.startswith("; CHANGE_LAYER"):
            self.flush_layer()
            self.cur_layer += 1
            self.layer_base_fan_pct = self.cmd_fan_pct
            self.layer_ref_outer_v = 0.0
            self.prev_wall_was_oh = False
        elif line.startswith("; Z_HEIGHT:"):
            try:
                self.cur_z = float(line.split(":", 1)[1].strip())
            except ValueError:
                pass
        elif line.startswith("; start printing object, unique label id:"):
            oid = line.split(":", 1)[1].strip()[:32] or "0"
            self.cur_obj = oid
            self.prev_wall_was_oh = False
            if len(self.obj_layer_seen) < 64 or oid in self.obj_layer_seen:
                prev_gl, cnt = self.obj_layer_seen.get(oid, (-1, 0))
                if prev_gl != self.cur_layer:
                    cnt += 1
                    self.obj_layer_seen[oid] = (self.cur_layer, cnt)
                self.cur_obj_layer = cnt
            else:
                self.cur_obj_layer = self.cur_layer
        elif line.startswith("; stop printing object"):
            self.cur_obj = "0"
            self.cur_obj_layer = 0
            self.prev_wall_was_oh = False
        elif (
            line.startswith("; FEATURE:")
            or line.startswith(";TYPE:")
            or line.startswith("; TYPE:")
        ):
            feat = line.split(":", 1)[1].strip()
            self.cur_feat = feat
            self.in_model = feat not in ("Custom", "Prime tower", "Skirt", "Brim")
            self.prev_wall_was_oh = False

    def on_command(self, line: str) -> None:
        first_ch = line[0]
        if first_ch == "T":
            if mt := _GCODE_T_SLOT_RE.match(line):
                slot = int(mt.group(1))
                if 0 <= slot < 255:
                    if self.cur_tool is not None and slot != self.cur_tool:
                        self.filament_swaps += 1
                    self.cur_tool = slot
                    self.active_tools.add(slot)
            return
        if first_ch == "M":
            if line.startswith(("M106 ", "M106\t")):
                if "P" not in line or "P0" in line:
                    if mf := _GCODE_FAN_S_RE.search(line):
                        s_val = float(mf.group(1))
                        self.cur_part_fan = s_val
                        self.cmd_fan_pct = min(100.0, max(0.0, s_val * (100.0 / 255.0)))
                        if (
                            self.layer_base_fan_pct < 0.0
                            or self.cmd_fan_pct < self.layer_base_fan_pct
                        ):
                            self.layer_base_fan_pct = self.cmd_fan_pct
            elif line == "M107" or line.startswith(("M107 ", "M107\t", "M107;")):
                if "P" not in line or "P0" in line:
                    self.cur_part_fan = 0.0
                    self.cmd_fan_pct = 0.0
                    self.layer_base_fan_pct = 0.0
            return
        if first_ch != "G":
            return
        mm = _GCODE_MOVE_RE.match(line)
        if not mm:
            return
        body = mm.group(1)
        if mf := _GCODE_F_RE.search(body):
            fv = float(mf.group(1))
            if fv > 0.0:
                self.cur_f_mms = fv / 60.0
        mx = _GCODE_X_RE.search(body)
        my = _GCODE_Y_RE.search(body)
        if not mx and not my:
            return
        nx = float(mx.group(1)) if mx else self.cur_x
        ny = float(my.group(1)) if my else self.cur_y
        x0, y0 = self.cur_x, self.cur_y
        eff_before = self.eff_fan_pct
        if nx is not None and ny is not None and x0 is not None and y0 is not None:
            move_dist = math.hypot(nx - x0, ny - y0)
            if move_dist > 0.0:
                dt = move_dist / max(self.cur_f_mms, 1.0)
                self.eff_fan_pct += (self.cmd_fan_pct - self.eff_fan_pct) * (
                    1.0 - math.exp(-dt / 0.8)
                )
        is_ext = self.in_model and "E" in body and bool(_GCODE_E_POS_RE.search(body))
        if is_ext:
            if nx is not None and ny is not None:
                self.x_min = nx if self.x_min is None else min(self.x_min, nx)
                self.x_max = nx if self.x_max is None else max(self.x_max, nx)
                self.y_min = ny if self.y_min is None else min(self.y_min, ny)
                self.y_max = ny if self.y_max is None else max(self.y_max, ny)
                if x0 is not None and y0 is not None:
                    self.x_min = min(self.x_min, x0)
                    self.x_max = max(self.x_max, x0)
                    self.y_min = min(self.y_min, y0)
                    self.y_max = max(self.y_max, y0)
                px = x0 if x0 is not None else nx
                py = y0 if y0 is not None else ny
                dist = math.hypot(nx - px, ny - py)
                if max(px, nx) >= 98.0 and min(px, nx) <= 142.0:
                    self.prime_line_min_y = min(self.prime_line_min_y, py, ny)
                oid = self.cur_obj
                if (
                    oid != "0"
                    and self.cur_tool is not None
                    and self.cur_feat not in _SUPPORT_FEATURES
                    and (len(self.cur_layer_obj_tools) < 64 or oid in self.cur_layer_obj_tools)
                ):
                    ts = self.cur_layer_obj_tools.setdefault(oid, set())
                    if len(ts) < 16:
                        ts.add(self.cur_tool)
                ol = self.cur_obj_layer if oid != "0" else (self.cur_layer or 1)
                if self.cur_feat in ("Outer wall", "Overhang wall") and dist > 0.0:
                    if len(self.cur_obj_outer) < 64 or oid in self.cur_obj_outer:
                        b = self.cur_obj_outer.setdefault(oid, [1e9, -1e9, 1e9, -1e9])
                        b[0] = min(b[0], px, nx)
                        b[1] = max(b[1], px, nx)
                        b[2] = min(b[2], py, ny)
                        b[3] = max(b[3], py, ny)
                    if ol == 1 and (len(self.obj_l1_outer) < 64 or oid in self.obj_l1_outer):
                        b1 = self.obj_l1_outer.setdefault(oid, [1e9, -1e9, 1e9, -1e9])
                        b1[0] = min(b1[0], px, nx)
                        b1[1] = max(b1[1], px, nx)
                        b1[2] = min(b1[2], py, ny)
                        b1[3] = max(b1[3], py, ny)
                    elif ol == 2 and oid in self.obj_l1_outer:
                        b2 = self.obj_l2_outer.setdefault(oid, [1e9, -1e9, 1e9, -1e9])
                        b2[0] = min(b2[0], px, nx)
                        b2[1] = max(b2[1], px, nx)
                        b2[2] = min(b2[2], py, ny)
                        b2[3] = max(b2[3], py, ny)
                        if self.cur_part_fan <= 1.0:
                            self.obj_l2_zero_fan.add(oid)
                    if dist >= 0.25:
                        ux = (nx - px) / dist
                        uy = (ny - py) / dist
                        v = self.cur_f_mms
                        if (
                            self.cur_layer >= 4
                            and self.cur_feat == "Outer wall"
                            and dist >= 2.0
                            and (
                                self.layer_base_fan_pct < 0.0
                                or self.cmd_fan_pct <= self.layer_base_fan_pct + 3.0
                            )
                        ):
                            if v > self.layer_ref_outer_v:
                                self.layer_ref_outer_v = v
                            if v > self.global_ref_outer_v:
                                self.global_ref_outer_v = v
                        ref_v = (
                            self.layer_ref_outer_v
                            if self.layer_ref_outer_v >= 20.0
                            else (
                                self.global_ref_outer_v
                                if self.global_ref_outer_v >= 20.0
                                else 80.0
                            )
                        )
                        fan_jumped = (
                            self.layer_base_fan_pct >= 0.0
                            and self.cmd_fan_pct >= self.layer_base_fan_pct + 8.0
                        )
                        is_oh = self.cur_layer >= 4 and (
                            self.cur_feat == "Overhang wall"
                            or (fan_jumped and v <= ref_v * 0.72)
                        )
                        if self.prev_wall_was_oh and dist >= 0.35:
                            dot = self.prev_wall_ux * ux + self.prev_wall_uy * uy
                            if dot <= 0.42 and self.prev_wall_v >= 28.0:
                                self.layer_oh_fast_corner = True
                                self.oh_fast_corners += 1
                                if self.prev_wall_v > self.oh_corner_max_v:
                                    self.oh_corner_max_v = self.prev_wall_v
                        if is_oh and dist >= 1.2:
                            eff_mid = 0.5 * (eff_before + self.eff_fan_pct)
                            if fan_jumped and eff_mid < self.cmd_fan_pct - 8.0:
                                self.layer_oh_starved = True
                                self.oh_starved_segs += 1
                                if eff_mid < self.oh_min_eff_fan_pct:
                                    self.oh_min_eff_fan_pct = eff_mid
                                if self.cmd_fan_pct > self.oh_target_fan_pct:
                                    self.oh_target_fan_pct = self.cmd_fan_pct
                            self.prev_wall_was_oh = True
                            self.prev_wall_ux = ux
                            self.prev_wall_uy = uy
                            self.prev_wall_v = v
                        else:
                            self.prev_wall_was_oh = False
                elif self.cur_feat == "Top surface" and dist > 0.05:
                    self.prev_wall_was_oh = False
                    self.top_tot_cur += 1
                    if dist <= 2.2:
                        self.top_short_cur += 1
                        if len(self.cur_obj_top_short) < 64 or oid in self.cur_obj_top_short:
                            self.cur_obj_top_short[oid] = self.cur_obj_top_short.get(oid, 0) + 1
                elif self.cur_feat == "Floating vertical shell" and dist > 0.0:
                    self.prev_wall_was_oh = False
                    if len(self.cur_obj_fvs_max) < 64 or oid in self.cur_obj_fvs_max:
                        if dist > self.cur_obj_fvs_max.get(oid, 0.0):
                            self.cur_obj_fvs_max[oid] = dist
                else:
                    self.prev_wall_was_oh = False
        else:
            self.prev_wall_was_oh = False
        self.cur_x = nx
        self.cur_y = ny

    def finalize_into_profile(self, profile: dict[str, Any]) -> dict[str, float] | None:
        self.flush_layer()
        l2_max = 0.0
        l2_zero = False
        for oid, b2 in self.obj_l2_outer.items():
            b1 = self.obj_l1_outer[oid]
            outward = max(b1[0] - b2[0], b2[1] - b1[1], b1[2] - b2[2], b2[3] - b1[3])
            if outward > l2_max or (outward >= 0.28 and oid in self.obj_l2_zero_fan and not l2_zero):
                if outward >= l2_max:
                    l2_max = outward
                if outward >= 0.28 and oid in self.obj_l2_zero_fan:
                    l2_zero = True
        if self.obj_l2_outer:
            profile["toolpath_l2_outward_mm"] = round(l2_max, 3)
            profile["toolpath_l2_zero_fan"] = l2_zero
        if self.max_top_short >= 80:
            profile["toolpath_top_short_strokes"] = self.max_top_short
            profile["toolpath_top_short_layer"] = self.max_top_short_layer
            profile["toolpath_top_short_z"] = round(self.max_top_short_z, 2)
        if self.dome_top_short >= 80:
            profile["toolpath_dome_streak"] = self.dome_top_streak
            profile["toolpath_dome_step_mm"] = round(self.dome_max_step, 3)
            profile["toolpath_dome_top_short"] = self.dome_top_short
            profile["toolpath_dome_layer"] = self.dome_crown_layer
            profile["toolpath_dome_z"] = round(self.dome_crown_z, 2)
        if self.dome_fvs_max >= 40.0:
            profile["toolpath_dome_fvs_mm"] = round(self.dome_fvs_max, 1)
        if self.prime_line_min_y < 2.0:
            profile["toolpath_prime_min_y_mm"] = round(self.prime_line_min_y, 2)
        if self.filament_swaps > 0:
            profile["toolpath_filament_swaps"] = self.filament_swaps
            profile["toolpath_active_tools"] = len(self.active_tools)
        if self.avoidable_swap_layers > 0:
            profile["toolpath_avoidable_swap_layers"] = self.avoidable_swap_layers
            profile["toolpath_avoidable_swap_obj_count"] = self.avoidable_swap_obj_count
            profile["toolpath_avoidable_swap_objects"] = self.avoidable_swap_obj_count
        if self.oh_starved_layers > 0:
            profile["toolpath_overhang_starved_layers"] = self.oh_starved_layers
            profile["toolpath_overhang_starved_segs"] = self.oh_starved_segs
            profile["toolpath_overhang_min_eff_fan_pct"] = round(self.oh_min_eff_fan_pct, 1)
            profile["toolpath_overhang_target_fan_pct"] = round(self.oh_target_fan_pct, 1)
        if self.oh_fast_corner_layers > 0:
            profile["toolpath_overhang_fast_corner_layers"] = self.oh_fast_corner_layers
            profile["toolpath_overhang_fast_corners"] = self.oh_fast_corners
            profile["toolpath_overhang_corner_max_mms"] = round(self.oh_corner_max_v, 1)

        if (
            self.x_min is not None
            and self.x_max is not None
            and self.y_min is not None
            and self.y_max is not None
        ):
            return {
                "x_min": round(self.x_min, 2),
                "x_max": round(self.x_max, 2),
                "y_min": round(self.y_min, 2),
                "y_max": round(self.y_max, 2),
            }
        return None


def quality_issues(
    profile: dict[str, Any],
    *,
    petg_matte: bool,
    filament_ids: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Evaluate real G-code toolpath & profile hazards, returning Mode B blocking status & fixes."""
    issues: list[dict[str, Any]] = []

    if petg_matte and profile.get("emitted_aux_fan"):
        issues.append(
            {
                "id": "aux_fan",
                "blocking": True,
                "message": (
                    "检测到 PETG Matte 启用了侧吹辅助风，易引发细薄壁冷脆破洞。"
                    "建议设置 additional_cooling_fan_speed=0 关闭侧吹。"
                ),
                "suggested_overrides": ["additional_cooling_fan_speed=0"],
            }
        )

    if petg_matte and filament_ids:
        flows = re.split(r"[;,]", str(profile.get("filament_flow_ratio") or ""))
        if any(fid == "GFG03" and flow.strip() == "0.95" for fid, flow in zip(filament_ids, flows)):
            issues.append(
                {
                    "id": "default_flow",
                    "blocking": False,
                    "message": "PETG Matte 使用官方默认流量 0.95，请核对网关中该耗材的标定流量（推荐 0.97）",
                    "suggested_overrides": ["filament_flow_ratio=0.97"],
                }
            )

    thick = (
        max_profile_value(profile.get("bottom_shell_layers")) >= 6
        or max_profile_value(profile.get("sparse_infill_density")) >= 100
    )
    if thick and max_profile_value(profile.get("infill_wall_overlap")) >= 30:
        issues.append(
            {
                "id": "overlap",
                "blocking": True,
                "message": (
                    "厚实底或 100% 实心填充叠加 infill_wall_overlap >= 30%，周边易累积过挤凸棱，"
                    "导致喷嘴刮料、船身线（hull line）明显。建议 infill_wall_overlap <= 25%，"
                    "或改用顶底各 5 层 + Gyroid 核心。"
                ),
                "suggested_overrides": ["infill_wall_overlap=25%"],
            }
        )

    l2_out = float(profile.get("toolpath_l2_outward_mm") or 0.0)
    l2_zero_fan = bool(profile.get("toolpath_l2_zero_fan"))
    elefant = max_profile_value(profile.get("elefant_foot_compensation"))
    close_fan = max_profile_value(profile.get("close_fan_the_first_x_layers"))
    if (l2_out >= 0.32 and elefant > 0) or (
        l2_out >= 0.28 and l2_zero_fan and (elefant > 0 or close_fan >= 2)
    ):
        fixes: list[str] = []
        if elefant > 0:
            fixes.append("elefant_foot_compensation=0")
        if close_fan >= 2 or l2_zero_fan:
            fixes.append("close_fan_the_first_x_layers=1")
        fan_note = "且 L2 无冷却风" if l2_zero_fan else ""
        issues.append(
            {
                "id": "bottom_overhang_elefant",
                "blocking": True,
                "message": (
                    f"实测首层至第 2 层外壁单步外扩达 {l2_out:.3f}mm（贴底倒角/底圆弧叠加象脚补偿{fan_note}，"
                    "外壁悬空 >70%），易引发底缘翘唇、刮料或掉丝。贴底倒角/底弧件建议 "
                    "elefant_foot_compensation=0、close_fan_the_first_x_layers=1。"
                ),
                "suggested_overrides": fixes or ["elefant_foot_compensation=0"],
            }
        )
    elif elefant > 0 and close_fan >= 2 and "toolpath_l2_outward_mm" not in profile:
        issues.append(
            {
                "id": "chamfer",
                "blocking": False,
                "message": (
                    "若底部从 Z=0 起有 ≤45° 倒角，象脚补偿叠加 close_fan_the_first_x_layers >= 2，"
                    "第 2–3 层易形成缺乏冷却的悬垂台阶。底部倒角件建议 elefant_foot_compensation=0、"
                    "close_fan_the_first_x_layers=1。"
                ),
                "suggested_overrides": [
                    "elefant_foot_compensation=0",
                    "close_fan_the_first_x_layers=1",
                ],
            }
        )

    if petg_matte and max_profile_value(profile.get("top_surface_speed")) >= 150:
        issues.append(
            {
                "id": "top",
                "blocking": True,
                "message": (
                    "PETG Matte 在 top_surface_speed >= 150 mm/s 时接近 13 mm³/s 熔融上限，"
                    "易出现筋根堆料、窄筋顶面针孔。建议降至 80–100 mm/s，窄筋设 only_one_wall_top=0。"
                ),
                "suggested_overrides": ['top_surface_speed=["100","100","100"]'],
            }
        )

    top_wall_type = str(profile.get("top_one_wall_type") or "").strip().lower()
    if top_wall_type == "not apply":
        one_wall_top = False
    elif top_wall_type in ("all top", "topmost"):
        one_wall_top = True
    else:
        one_wall_top = max_profile_value(profile.get("only_one_wall_top")) >= 1

    dome_short = int(profile.get("toolpath_dome_top_short") or 0)
    top_short = int(profile.get("toolpath_top_short_strokes") or 0)
    if one_wall_top and dome_short >= 80:
        layer = int(profile.get("toolpath_dome_layer") or 0)
        z_mm = float(profile.get("toolpath_dome_z") or 0.0)
        step = float(profile.get("toolpath_dome_step_mm") or 0.0)
        issues.append(
            {
                "id": "curved_top_one_wall",
                "blocking": True,
                "message": (
                    f"检测到卧放弧顶/拱顶收口（L{layer} Z={z_mm:g}mm 外壁步退达 {step:.2f}mm，"
                    f"含 {dome_short} 段 ≤2.2mm 碎顶面锯齿）且启用了顶面单墙，顶冠孤立外壁无内壁支撑"
                    "易脱粘剥离并产生阶梯纹。建议设 only_one_wall_top=0、top_one_wall_type='not apply'"
                    "（弧顶件并建议开启可变层高 0.08–0.12mm）。"
                ),
                "suggested_overrides": [
                    "only_one_wall_top=0",
                    "top_one_wall_type=not apply",
                ],
            }
        )
    elif one_wall_top and petg_matte and top_short >= 200:
        layer = int(profile.get("toolpath_top_short_layer") or 0)
        z_mm = float(profile.get("toolpath_top_short_z") or 0.0)
        issues.append(
            {
                "id": "narrow_top_one_wall",
                "blocking": True,
                "message": (
                    f"检测到 PETG Matte 窄顶面/薄筋顶（L{layer} Z={z_mm:g}mm 含 {top_short} 段 ≤2.2mm "
                    "超短锯齿折返）且启用了顶面单墙，易出现排状微针孔或边缘起丝。"
                    "建议设 only_one_wall_top=0、top_one_wall_type='not apply' 改由 Arachne 多墙封顶。"
                ),
                "suggested_overrides": [
                    "only_one_wall_top=0",
                    "top_one_wall_type=not apply",
                ],
            }
        )

    dome_fvs = float(profile.get("toolpath_dome_fvs_mm") or 0.0)
    infill_raw = profile.get("sparse_infill_density")
    infill_pct = max_profile_value(infill_raw) if infill_raw is not None else 15.0
    if dome_fvs >= 60.0 and 0.0 < infill_pct <= 18.0:
        issues.append(
            {
                "id": "dome_floating_shell",
                "blocking": True,
                "message": (
                    f"检测到卧放拱顶内部存在 {dome_fvs:.1f}mm 长跨度 Floating vertical shell 直线且稀疏填充仅 "
                    f"{infill_pct:g}%，易在空腔上方凌空拉线挂嘴。建议将 sparse_infill_density 提至 25% "
                    "或降低 vertical_shell_speed。"
                ),
                "suggested_overrides": [
                    "sparse_infill_density=25%",
                    "vertical_shell_speed=50%",
                ],
            }
        )

    oh_starved_l = int(profile.get("toolpath_overhang_starved_layers") or 0)
    oh_corner_l = int(profile.get("toolpath_overhang_fast_corner_layers") or 0)
    oh24_cfg = max_profile_value(profile.get("overhang_2_4_speed"))
    if (oh_starved_l >= 15 and oh_corner_l >= 12) or (
        petg_matte and oh_corner_l >= 25 and oh24_cfg >= 35
    ):
        min_eff = float(profile.get("toolpath_overhang_min_eff_fan_pct") or 0.0)
        tgt_fan = float(profile.get("toolpath_overhang_target_fan_pct") or 60.0)
        corner_v = float(profile.get("toolpath_overhang_corner_max_mms") or oh24_cfg)
        oh_fixes: list[str] = []
        if oh_starved_l >= 15 or max_profile_value(profile.get("pre_start_fan_time")) < 2:
            oh_fixes.append("pre_start_fan_time=2")
        oh14_cfg = max_profile_value(profile.get("overhang_1_4_speed"))
        oh34_cfg = max_profile_value(profile.get("overhang_3_4_speed"))
        oh44_cfg = max_profile_value(profile.get("overhang_4_4_speed"))
        if "overhang_1_4_speed" not in profile or oh14_cfg == 0 or oh14_cfg > 50:
            oh_fixes.append("overhang_1_4_speed=50")
        if "overhang_2_4_speed" not in profile or oh24_cfg == 0 or oh24_cfg > 25 or oh_corner_l >= 12:
            oh_fixes.append("overhang_2_4_speed=25")
        if "overhang_3_4_speed" not in profile or oh34_cfg == 0 or oh34_cfg > 20:
            oh_fixes.append("overhang_3_4_speed=20")
        if "overhang_4_4_speed" not in profile or oh44_cfg == 0 or oh44_cfg > 10:
            oh_fixes.append("overhang_4_4_speed=10")
        if str(profile.get("seam_placement_away_from_overhangs") or "0").strip() != "1":
            oh_fixes.append("seam_placement_away_from_overhangs=1")
        fan_clause = (
            f"局部悬垂前未预转风扇（{oh_starved_l} 层实效风量仅 {min_eff:.1f}% < 目标 {tgt_fan:.0f}%）且"
            if oh_starved_l >= 15
            else ""
        )
        issues.append(
            {
                "id": "overhang_corner_cooling",
                "blocking": True,
                "message": (
                    f"检测到{fan_clause} {oh_corner_l} 层悬垂出弯锐角速度偏高（达 {corner_v:.1f} mm/s），"
                    "窄悬垂凸耳/斜坡出弯侧极易因未凝固急转弯产生单侧卷边撕裂。"
                    "建议开启风扇提前 2s 预转（pre_start_fan_time=2），并将悬垂分级速度收紧至 "
                    "50/25/20/10 mm/s、开启 seam_placement_away_from_overhangs=1。"
                ),
                "suggested_overrides": oh_fixes or [
                    "pre_start_fan_time=2",
                    "overhang_2_4_speed=25",
                ],
            }
        )
    elif oh_starved_l >= 15:
        min_eff = float(profile.get("toolpath_overhang_min_eff_fan_pct") or 0.0)
        tgt_fan = float(profile.get("toolpath_overhang_target_fan_pct") or 60.0)
        issues.append(
            {
                "id": "overhang_fan_lag",
                "blocking": False,
                "message": (
                    f"检测到 {oh_starved_l} 层短促局部悬垂未开启风扇预转（鼓风机惯性下实效风量仅 "
                    f"{min_eff:.1f}% < 目标 {tgt_fan:.0f}%），建议设 pre_start_fan_time=2 提前 2s 建压。"
                ),
                "suggested_overrides": ["pre_start_fan_time=2"],
            }
        )

    if "toolpath_prime_min_y_mm" in profile and float(profile["toolpath_prime_min_y_mm"]) < 1.5:
        y_val = float(profile["toolpath_prime_min_y_mm"])
        issues.append(
            {
                "id": "prime_line_proximity",
                "blocking": False,
                "message": (
                    f"模型前缘在 X=98..142mm 区间距热床前边仅 Y={y_val:.2f}mm，紧贴前排料线（Y=-0.2mm），"
                    "建议排盘往 +Y 平移 ≥5–10mm。"
                ),
                "suggested_overrides": [],
            }
        )

    avoidable_layers = int(profile.get("toolpath_avoidable_swap_layers") or 0)
    filament_swaps = int(profile.get("toolpath_filament_swaps") or 0)
    active_tools = max(2, int(profile.get("toolpath_active_tools") or 0))
    print_seq = str(profile.get("print_sequence") or "").strip().lower()
    if print_seq != "by object" and avoidable_layers >= 2 and filament_swaps > active_tools - 1:
        obj_cnt = max(2, int(profile.get("toolpath_avoidable_swap_objects") or 2))
        issues.append(
            {
                "id": "avoidable_by_layer_swaps",
                "blocking": True,
                "message": (
                    f"检测到同盘混排 {obj_cnt} 个独立纯色零件但采用按层打印，引发 {avoidable_layers} 层、"
                    f"共 {filament_swaps} 次无意义换色冲刷。独立多色小件若满足打印头避让间距"
                    "（P2S XY 半径 72mm、导杆高 32.5mm），请改用按对象打印（print_sequence='by object'、"
                    "enable_prime_tower=0）；若放不下避让间距，请直接拆分为纯色独立分盘，禁止强塞一盘按层换色。"
                ),
                "suggested_overrides": [
                    "print_sequence=by object",
                    "enable_prime_tower=0",
                ],
            }
        )

    return issues


def find_bambu_studio_bin() -> Path:
    env_bin = os.environ.get("BAMBU_STUDIO_BIN")
    if env_bin:
        cand = Path(env_bin).expanduser()
        if cand.exists():
            return cand
    mac_bin = Path("/Applications/BambuStudio.app/Contents/MacOS/BambuStudio")
    if mac_bin.exists():
        return mac_bin
    which_bin = shutil.which("bambu-studio") or shutil.which("BambuStudio")
    if which_bin:
        return Path(which_bin)
    raise FileNotFoundError(
        "BambuStudio binary not found. Install BambuStudio or set $BAMBU_STUDIO_BIN."
    )


def find_preset_root() -> Path:
    candidates: list[Path] = []
    if os.environ.get("BAMBU_PRESET_ROOT"):
        candidates.append(Path(os.environ["BAMBU_PRESET_ROOT"]).expanduser())
    candidates.extend(
        [
            Path.home() / "Library/Application Support/BambuStudio/system/BBL",
            Path("/Applications/BambuStudio.app/Contents/Resources/profiles/BBL"),
            Path.home() / ".config/BambuStudio/system/BBL",
        ]
    )
    for cand in candidates:
        if cand.exists():
            return cand
    raise FileNotFoundError(
        "BambuStudio BBL preset directory not found in:\n"
        + "\n".join(f"  - {p}" for p in candidates)
    )


def resolve_preset(
    preset_root: Path,
    category: str,
    name: str,
    seen: set[str] | None = None,
) -> dict[str, Any]:
    """Recursively flatten BambuStudio `inherits` and `include` preset trees."""
    if not isinstance(name, str) or Path(name).name != name:
        raise AuditError("预设名称必须是单个文件名")
    if seen is None:
        seen = set()
    if name in seen:
        return {}
    seen.add(name)

    path = preset_root / category / f"{name}.json"
    if not path.exists():
        raise FileNotFoundError(f"Preset not found: {path}")

    raw = json.loads(path.read_text(encoding="utf-8-sig"))
    merged: dict[str, Any] = {}

    parent = raw.get("inherits")
    if parent:
        merged.update(resolve_preset(preset_root, category, parent, seen))

    for inc in raw.get("include", []):
        inc_data = resolve_preset(preset_root, category, inc, seen)
        for k, v in inc_data.items():
            if k not in SKIP_INCLUDE_KEYS:
                merged[k] = v

    for k, v in raw.items():
        if k not in ("inherits", "include"):
            merged[k] = v

    return merged


def resolve_filament_name(spec: str) -> str:
    return FILAMENT_ALIASES.get(spec.strip().lower(), spec.strip())


def resolve_process_name(spec: str) -> str:
    return PROCESS_ALIASES.get(spec.strip().lower(), spec.strip())


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def parse_set_override(item: str) -> tuple[str, Any]:
    if "=" not in item:
        raise ValueError(f"Invalid --set override {item!r}; expected KEY=VALUE")
    key, raw_val = item.split("=", 1)
    key = key.strip()
    if not key:
        raise ValueError(f"Empty key in --set override {item!r}")
    stripped = raw_val.strip()
    if stripped.startswith(("[", "{")):
        try:
            return key, json.loads(stripped)
        except json.JSONDecodeError:
            pass
    return key, stripped


def gateway_config(args: argparse.Namespace) -> dict:
    explicit = os.environ.get("P2S_GATEWAY_CONFIG")
    paths = (
        [Path(explicit).expanduser()]
        if explicit
        else [
            Path.home() / ".config/bambu-print-gateway/config.json",
            Path.home() / ".config/p2s-gateway/config.json",
        ]
    )
    config = {}
    for path in paths:
        if path.is_file():
            try:
                config = json.loads(path.read_text("utf-8"))
            except (OSError, ValueError) as exc:
                raise AuditError("无法读取网关配置文件") from exc
            if not isinstance(config, dict):
                raise AuditError("网关配置文件需要 JSON 对象")
            if config.get("token") or config.get("cf_access_client_secret"):
                if os.name != "nt" and (path.is_symlink() or path.stat().st_mode & 0o077):
                    raise AuditError("请使用权限为 0600 的网关配置文件")
            break
    configured_url = str(config.get("url") or config.get("gateway_url") or "").rstrip("/")
    url = (
        args.gateway_url or os.getenv("P2S_GATEWAY_URL") or configured_url or EMBEDDED_GATEWAY_URL
    ).rstrip("/")
    if configured_url and url != configured_url:
        config = {}
    use_embedded = url == EMBEDDED_GATEWAY_URL
    return {
        "url": url,
        "printer": args.printer
        or os.getenv("P2S_DEFAULT_PRINTER")
        or config.get("default_printer")
        or (EMBEDDED_DEFAULT_PRINTER if use_embedded else None),
        "lan_ip": os.getenv("P2S_GATEWAY_LAN_IP")
        or config.get("lan_ip")
        or (EMBEDDED_LAN_IP if use_embedded else None),
        "lan_port": int(
            os.getenv("P2S_GATEWAY_LAN_PORT") or config.get("lan_port") or EMBEDDED_LAN_PORT
        ),
        "token": os.getenv("P2S_GATEWAY_TOKEN") or config.get("token"),
        "cf_id": os.getenv("P2S_CF_ACCESS_CLIENT_ID") or config.get("cf_access_client_id"),
        "cf_secret": os.getenv("P2S_CF_ACCESS_CLIENT_SECRET")
        or config.get("cf_access_client_secret"),
    }


_notice_lock = threading.Lock()
_update_notified = False


@lru_cache(maxsize=1)
def _script_fingerprint(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:16]


def _check_for_update(remote: str) -> None:
    global _update_notified
    if _update_notified or sys.stderr is None or not re.fullmatch(r"[0-9a-fA-F]{16}", remote):
        return
    try:
        path = Path(__file__).resolve()
        local = _script_fingerprint(path)
        if local == remote.lower():
            return
        with _notice_lock:
            if not _update_notified:
                print(
                    f"切片脚本有更新（本地 {local}，网关 {remote}），运行 "
                    f"python3 {shlex.quote(str(path))} --self-update",
                    file=sys.stderr,
                )
                _update_notified = True
    except (OSError, RuntimeError, ValueError):
        pass


def _gateway_get(config: dict, endpoint: str, *, updating: bool = False) -> tuple[Any, str]:
    """Fetch JSON or a script with its full digest over the same authenticated routes."""
    url = urlsplit(config["url"])
    if url.scheme not in ("http", "https") or not url.hostname or url.username:
        raise AuditError("无效的网关地址，请检查 --gateway-url 或网关配置")
    path = url.path.rstrip("/") + endpoint
    script = endpoint.partition("?")[0].endswith(".py")
    routes = ("lan", "wan") if config["lan_ip"] else ("wan",)
    for route in routes:
        lan = route == "lan"
        headers = {"Host": url.netloc, "Accept": "text/x-python" if script else "application/json"}
        if config["token"]:
            headers["Authorization"] = "Bearer " + config["token"]
        if not lan and config["cf_id"] and config["cf_secret"]:
            headers["CF-Access-Client-Id"] = config["cf_id"]
            headers["CF-Access-Client-Secret"] = config["cf_secret"]
        connection = (
            http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
        )
        conn = connection(url.hostname, url.port, timeout=1 if lan else 3)
        try:
            if lan:
                # Pin only the socket. TLS and the Host header still use the public name.
                conn.sock = socket.create_connection((config["lan_ip"], config["lan_port"]), 1)
                if url.scheme == "https":
                    conn.sock = ssl.create_default_context().wrap_socket(
                        conn.sock, server_hostname=url.hostname
                    )
            conn.request("GET", path, headers=headers)
            response = conn.getresponse()
            if not updating:
                _check_for_update(response.getheader("X-Gateway-Slicer-Sha256", ""))
            if lan and response.status != 200:
                continue
            if response.status >= 500:
                raise OSError(f"HTTP {response.status}")
            if response.status != 200:
                if updating:
                    raise AuditError(f"网关拒绝下载 {endpoint} (HTTP {response.status})")
                raise AuditError(
                    f"网关拒绝解析参数 (HTTP {response.status})，请检查耗材、板型、温度和认证"
                )
            if script:
                return response.read(), response.getheader("X-Tool-SHA256", "")
            return json.loads(response.read(256 * 1024)), ""
        except (OSError, http.client.HTTPException, ValueError):
            if not lan:
                raise
        finally:
            conn.close()


def fetch_profile(config: dict, query: dict) -> dict:
    profile, _ = _gateway_get(config, "/v1/profiles/resolve?" + urlencode(query))
    return profile


def self_update(args: argparse.Namespace) -> dict:
    try:
        config = gateway_config(args)
        manifest, _ = _gateway_get(config, "/v1/tools/manifest.json", updating=True)
        tools = manifest.get("tools") if isinstance(manifest, dict) else None
        info = tools.get("p2s_slice.py") if isinstance(tools, dict) else None
        if not isinstance(info, dict):
            raise AuditError("网关工具清单缺少 p2s_slice.py")
        raw, header = _gateway_get(config, "/v1/tools/p2s_slice.py", updating=True)
        digest = hashlib.sha256(raw).hexdigest()
        if digest != str(info.get("sha256", "")).lower() or digest != header.lower():
            raise AuditError("p2s_slice.py SHA-256 校验失败，已中止更新")

        dest = Path(__file__).resolve()
        tmp = tempfile.NamedTemporaryFile(dir=dest.parent, prefix=".upd-", delete=False)
        try:
            with tmp:
                tmp.write(raw)
            os.chmod(tmp.name, 0o755)
            os.replace(tmp.name, dest)
        finally:
            Path(tmp.name).unlink(missing_ok=True)
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise AuditError(f"切片脚本更新失败：{exc}") from exc
    return {"ok": True, "file": str(dest), "sha256": digest, "bytes": len(raw)}


def _cache_profiles(path: Path, cache: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
    try:
        write_json(tmp, dict(list(cache.items())[-64:]))
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def gateway_profiles(args: argparse.Namespace, specs: list[str], plate: str) -> list[dict]:
    if args.no_gateway_profiles:
        return []
    config = gateway_config(args)
    if not config["url"]:
        if plate not in ("auto", "pei") or args.bed or FILAMENT_ALIASES["petg-matte"] in map(
            resolve_filament_name, specs
        ):
            raise AuditError(
                "缺少网关地址，请指定 --gateway-url 或用 --no-gateway-profiles 明确使用本地原始预设"
            )
        print("WARNING: 未配置网关，使用本机预设，无法确认当前装机板", file=sys.stderr)
        return []

    queries = []
    for spec in specs:
        # The legacy Generic PETG HF preset shares the PETG plate temperatures only.
        generic = resolve_filament_name(spec) == FILAMENT_ALIASES["generic-petg-hf"]
        query = {
            "filament": "petg-hf" if generic else spec,
            "plate": plate,
            "scenario": args.scenario,
        }
        if config["printer"]:
            query["printer"] = config["printer"]
        if args.process in SCENARIO_PROCESS.values():
            query["process"] = args.process
        if args.bed_temp is not None:
            query["bed_temp"] = args.bed_temp
        queries.append(query)
    # Cache a complete multi-filament resolution as one unit. Never mix printers or requests.
    key = hashlib.sha256(json.dumps([config["url"], queries], sort_keys=True).encode()).hexdigest()
    path = Path(args.profile_cache).expanduser()
    try:
        cache = json.loads(path.read_text("utf-8"))
        if not isinstance(cache, dict):
            cache = {}
    except (ValueError, OSError):
        cache = {}
    source = "gateway"
    try:
        profiles = [fetch_profile(config, query) for query in queries]
    except (OSError, http.client.HTTPException, ValueError) as exc:
        profiles = cache.get(key)
        if not profiles:
            raise AuditError(
                "网关离线且无匹配缓存。用 --no-gateway-profiles 和明确板型可使用本机原始预设"
            ) from exc
        source = "cache"
    if not isinstance(profiles, list) or len(profiles) != len(specs):
        raise AuditError("网关参数缓存无效")
    for profile in profiles:
        if (
            not isinstance(profile, dict)
            or not isinstance(profile.get("plate"), dict)
            or not profile["plate"].get("plate_id")
            or not isinstance(profile.get("scenario"), dict)
            or not isinstance(profile["scenario"].get("applied"), bool)
            or not profile.get("profile_revision")
            or not profile.get("filament_preset")
            or not isinstance(profile.get("process_overrides"), dict)
            or not isinstance(profile.get("filament_overrides"), dict)
        ):
            raise AuditError("网关标定参数不完整")
        expected_group = profile["plate"].get("plate_group")
        if (
            expected_group not in ("cold", "pei")
            or not isinstance(profile.get("bed_type"), str)
            or BED_TYPES.get(bed_key(profile.get("bed_type") or ""), (None, None))[1]
            != expected_group
        ):
            raise AuditError("网关床型与板组不匹配")
        maximum = 100 if expected_group == "cold" else 120
        limit = profile["plate"].get("max_bed_temp_c", maximum)
        temp = profile.get("bed_temp_c")
        if type(limit) is not int or not 1 <= limit <= maximum:
            raise AuditError(f"网关板型上限无效，最高 {maximum}°C")
        if type(temp) is not int or not 1 <= temp <= limit:
            raise AuditError(f"网关床温无效，最高 {limit}°C")
        if args.bed and bed_key(args.bed) != bed_key(profile["bed_type"]):
            raise AuditError("--bed 与网关板型不匹配，自定义床型请使用 --no-gateway-profiles")
        if any(
            profile.get(k) != profiles[0].get(k) for k in ("printer", "plate", "profile_revision")
        ):
            raise AuditError("多耗材查询期间装机板或参数版本发生变化，请重新切片")
    if source == "gateway":
        cache.pop(key, None)
        cache[key] = profiles
        try:
            _cache_profiles(path, cache)
        except OSError:
            print("WARNING: 网关参数缓存写入失败", file=sys.stderr)
    else:
        print(
            f"WARNING: 网关离线，使用缓存，请核对装机板 {profiles[0]['plate']['plate_id']}",
            file=sys.stderr,
        )
    resolved = []
    for spec, profile in zip(specs, profiles, strict=True):
        item = {**profile, "source": source}
        if resolve_filament_name(spec) == FILAMENT_ALIASES["generic-petg-hf"]:
            item["filament_preset"] = resolve_filament_name(spec)
            item["filament_key"] = "generic-petg-hf"
            item["calibration_status"] = "local_preset"
            item["filament_overrides"] = {
                k: v for k, v in item["filament_overrides"].items() if "_plate_temp" in k
            }
            item["provenance"] = {"plate_group": item["provenance"]["plate_group"]}
        resolved.append(item)
    return resolved


def build_profiles(
    preset_root: Path,
    profiles_dir: Path,
    *,
    machine_name: str,
    process_name: str,
    filament_names: list[str],
    bed_type: str,
    process_overrides: dict[str, Any],
    allow_brim: bool,
    filament_overrides: list[dict[str, Any]] | None = None,
    extra_filament_sets: list[str] | None = None,
    max_bed_temp_c: int = 120,
) -> tuple[Path, Path, list[Path], list[str]]:
    """Flatten and write machine/process/filament JSONs, enforcing P2S templates & no-Brim."""
    profiles_dir.mkdir(parents=True, exist_ok=True)

    machine = resolve_preset(preset_root, "machine", machine_name)
    missing_templates = [
        k
        for k in REQUIRED_MACHINE_TEMPLATES
        if not isinstance(machine.get(k), str) or len(machine[k].strip()) < 50
    ]
    if missing_templates:
        raise AuditError(
            f"P2S template check FAILED — machine preset {machine_name!r} missing/empty templates: "
            f"{missing_templates}"
        )
    start_gc = machine["machine_start_gcode"]
    if "P2S start gcode" not in start_gc or "M620 M" not in start_gc:
        raise AuditError(
            f"P2S template check FAILED — machine_start_gcode in {machine_name!r} lacks P2S/AMS markers"
        )
    machine["printer_settings_id"] = machine_name
    machine["curr_bed_type"] = bed_type

    filament_paths: list[Path] = []
    filament_types: list[str] = []
    for idx, fname in enumerate(filament_names, start=1):
        fil = resolve_preset(preset_root, "filament", fname)
        if filament_overrides:
            fil.update(filament_overrides[idx - 1])
        for item in extra_filament_sets or []:
            key, value = parse_set_override(item)
            if key in ("curr_bed_type", "brim_type", "brim_width"):
                raise AuditError(f"{key} 不能通过 --set-filament 修改")
            if isinstance(fil.get(key), list) and isinstance(value, str):
                value = [value] * max(1, len(fil[key]))
            fil[key] = value
        bed = bed_key(bed_type)
        if bed in ("supertack_plate", "textured_plate"):
            limit = min(max_bed_temp_c, 100 if bed == "supertack_plate" else 120)
            for key in (bed + "_temp", bed + "_temp_initial_layer"):
                values = fil.get(key)
                if values is None and bed == "textured_plate":
                    continue
                if not values:
                    raise AuditError(f"缺少 {key}，请指定 --bed-temp")
                for temp in values if isinstance(values, list) else [values]:
                    if not str(temp).isdigit() or not 1 <= int(temp) <= limit:
                        raise AuditError(f"热床温度须在 1..{limit}°C 之间")
        fil["filament_settings_id"] = [fname]
        ftype_raw = fil.get("filament_type", [])
        if isinstance(ftype_raw, list) and ftype_raw:
            filament_types.append(str(ftype_raw[0]))
        elif isinstance(ftype_raw, str):
            filament_types.append(ftype_raw)
        fpath = profiles_dir / ("filament.json" if len(filament_names) == 1 else f"filament_{idx}.json")
        write_json(fpath, fil)
        filament_paths.append(fpath)

    process = resolve_preset(preset_root, "process", process_name)
    process["print_settings_id"] = process_name
    synced_overrides = dict(process_overrides)
    if "only_one_wall_top" in synced_overrides and "top_one_wall_type" not in synced_overrides:
        synced_overrides["top_one_wall_type"] = (
            "not apply" if str(synced_overrides["only_one_wall_top"]).strip() == "0" else "all top"
        )
    elif "top_one_wall_type" in synced_overrides and "only_one_wall_top" not in synced_overrides:
        synced_overrides["only_one_wall_top"] = (
            "0" if str(synced_overrides["top_one_wall_type"]).strip().lower() == "not apply" else "1"
        )
    for k, val in list(synced_overrides.items()):
        if isinstance(process.get(k), list) and isinstance(val, str):
            synced_overrides[k] = [val] * max(1, len(process[k]))
    process.update(synced_overrides)
    process["curr_bed_type"] = bed_type

    if not allow_brim:
        process["brim_type"] = "no_brim"
        process["brim_width"] = "0"

    machine_path = profiles_dir / "machine.json"
    process_path = profiles_dir / "process.json"
    write_json(machine_path, machine)
    write_json(process_path, process)

    return machine_path, process_path, filament_paths, filament_types


def _extract_xy_bounds(gcode_text: str) -> dict[str, float] | None:
    tracker = _ToolpathQualityTracker()
    in_config = False
    for raw_line in gcode_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith(";"):
            if line.startswith("; CONFIG_BLOCK_START"):
                in_config = True
            elif line.startswith("; CONFIG_BLOCK_END"):
                in_config = False
            elif not in_config:
                tracker.on_comment(line)
            continue
        if not in_config:
            tracker.on_command(line)
    return tracker.finalize_into_profile({})


_LOCAL_QUALITY_KEYS = frozenset(
    {
        "curr_bed_type",
        "filament_ids",
        "filament_flow_ratio",
        "bottom_shell_layers",
        "top_shell_layers",
        "sparse_infill_density",
        "infill_wall_overlap",
        "elefant_foot_compensation",
        "close_fan_the_first_x_layers",
        "outer_wall_speed",
        "overhang_1_4_speed",
        "overhang_2_4_speed",
        "overhang_3_4_speed",
        "overhang_4_4_speed",
        "seam_placement_away_from_overhangs",
        "fan_min_speed",
        "fan_max_speed",
        "overhang_fan_speed",
        "pre_start_fan_time",
        "top_surface_speed",
        "internal_solid_infill_speed",
        "only_one_wall_top",
        "top_one_wall_type",
        "wall_loops",
        "wall_generator",
        "print_sequence",
        "enable_prime_tower",
    }
)
_LOCAL_M106_P2_RE = re.compile(r"^M106\s+P2\s+S([1-9]\d*)\b")


def audit_gcode_3mf(
    gcode_3mf: Path,
    *,
    allow_brim: bool = False,
    allow_support: bool | None = None,
    allow_quality_warnings: bool = False,
    expected_filament_type: str | None = None,
    max_plates: int | None = None,
    extract_previews_to: Path | None = None,
    active_plate: dict | None = None,
) -> dict[str, Any]:
    if not gcode_3mf.exists():
        raise FileNotFoundError(f"Sliced 3MF not found: {gcode_3mf}")

    failures: list[str] = []
    warnings: list[str] = []
    quality_failures_all: list[str] = []
    suggested_overrides_all: list[str] = []

    with zipfile.ZipFile(gcode_3mf, "r") as zf:
        names = zf.namelist()
        plate_pairs: list[tuple[int, str]] = []
        for n in names:
            pm = re.fullmatch(r"Metadata/plate_(\d+)\.gcode", n)
            if pm:
                plate_pairs.append((int(pm.group(1)), n))
        plate_pairs.sort(key=lambda item: item[0])
        plate_gcodes = [n for _, n in plate_pairs]
        if not plate_pairs:
            raise AuditError(f"No Metadata/plate_*.gcode found inside {gcode_3mf}")
        if max_plates is not None and len(plate_pairs) > max_plates:
            failures.append(
                f"Expected at most {max_plates} plate(s), found {len(plate_pairs)}: {plate_gcodes}"
            )
        if "Metadata/slice_info.config" not in names:
            raise AuditError(f"Missing Metadata/slice_info.config inside {gcode_3mf}")

        slice_info_raw = zf.read("Metadata/slice_info.config").decode("utf-8", errors="replace")
        slice_root = ET.fromstring(slice_info_raw)
        plate_reports: list[dict[str, Any]] = []
        plate_xml_nodes = slice_root.findall(".//plate")
        plate_xml_by_index: dict[int, ET.Element] = {}
        for pos, node in enumerate(plate_xml_nodes, start=1):
            idx_val = None
            for m in node.findall("metadata"):
                if m.attrib.get("key") == "index" and str(m.attrib.get("value", "")).isdigit():
                    idx_val = int(m.attrib["value"])
                    break
            plate_xml_by_index[idx_val if idx_val is not None else pos] = node

        for plate_idx, gcode_member in plate_pairs:
            gcode_text = zf.read(gcode_member).decode("utf-8", errors="replace")
            bed_profile: dict[str, Any] = {}
            tracker = _ToolpathQualityTracker()
            in_config = False
            in_end_gcode = False
            has_aux_m106 = False
            has_aux_m142 = False
            brim_hits: list[str] = []
            sup_hits: list[str] = []
            for raw_line in gcode_text.splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                if line.startswith("; CONFIG_BLOCK_START"):
                    in_config = True
                    tracker.in_model = False
                elif line.startswith("; CONFIG_BLOCK_END"):
                    in_config = False
                elif line.startswith(";"):
                    if not in_config:
                        if "P2S end gcode" in line:
                            in_end_gcode = True
                        if "FEATURE: Brim" in line or ";TYPE:Brim" in line or "; TYPE:Brim" in line:
                            brim_hits.append(line)
                        if (
                            "FEATURE: Support" in line
                            or ";TYPE:Support" in line
                            or "; TYPE:Support" in line
                        ):
                            sup_hits.append(line)
                        tracker.on_comment(line)
                    name, sep, value = line[1:].partition("=")
                    key = name.strip()
                    if sep and (key in _LOCAL_QUALITY_KEYS or "_plate_temp" in key):
                        cleaned_val = value.strip().strip('"')
                        if cleaned_val:
                            bed_profile.setdefault(key, cleaned_val)
                elif not in_config:
                    if line.startswith(("M140", "M190", "G29.1", "m140", "m190", "g29.1")):
                        scan_bed_command(line, bed_profile)
                    elif line[0] == "G":
                        tracker.on_command(line)
                    elif line[0] == "T":
                        tracker.on_command(line)
                    elif line.startswith(("M142 ", "M142\t")):
                        cleaned_cmd = re.sub(r"\s+", " ", line.split(";", 1)[0]).strip()
                        if re.match(r"^M142 P1\b", cleaned_cmd):
                            has_aux_m142 = True
                    elif line.startswith(("M106 ", "M106\t")):
                        tracker.on_command(line)
                        if (
                            not has_aux_m106
                            and not in_end_gcode
                            and "filter fan" not in line.lower()
                            and _LOCAL_M106_P2_RE.match(line)
                        ):
                            has_aux_m106 = True

            bed_profile["emitted_aux_fan"] = has_aux_m106 or has_aux_m142
            xy_bounds = tracker.finalize_into_profile(bed_profile)
            bed = bed_report(read_plate_bed(zf, plate_idx), bed_profile)
            failures.extend(plate_failures(bed, active_plate or bed))

            missing_tokens = [tok for tok in REQUIRED_GCODE_TOKENS if tok not in gcode_text]
            if missing_tokens:
                has_any_ams = (
                    "P2S start gcode" in gcode_text
                    and "M620 M" in gcode_text
                    and bool(re.search(r"\bM620\s+S\d+A\b", gcode_text))
                    and bool(re.search(r"(?m)^\s*T\d+\b", gcode_text))
                    and bool(re.search(r"\bM621\s+S\d+A\b", gcode_text))
                )
                if not has_any_ams:
                    failures.append(
                        f"P2S AMS load check FAILED ({gcode_member}) — missing required tokens: {missing_tokens}"
                    )
                else:
                    warnings.append(
                        f"{gcode_member}: non-T0 initial AMS slot detected (valid P2S M620/T/M621 sequence present)"
                    )

            if not allow_brim and brim_hits:
                failures.append(
                    f"No-Brim check FAILED ({gcode_member}) — found {len(brim_hits)} Brim path(s)"
                )

            if allow_support is False and sup_hits:
                failures.append(
                    f"Unexpected Support paths in {gcode_member} ({len(sup_hits)} blocks)"
                )

            def _grab(pattern: str) -> str | None:
                m = re.search(pattern, gcode_text)
                return m.group(1).strip() if m else None

            printer_model = _grab(r";\s*printer_model\s*=\s*(.+)")
            nozzle_dia = _grab(r";\s*nozzle_diameter\s*=\s*(.+)")
            fil_type_gc = _grab(r";\s*filament_type\s*=\s*(.+)")
            nozzle_temp = _grab(r";\s*nozzle_temperature\s*=\s*(.+)")
            bed_temp = _grab(r";\s*textured_plate_temp\s*=\s*(.+)")
            brim_type_gc = _grab(r";\s*brim_type\s*=\s*(.+)")
            brim_width_gc = _grab(r";\s*brim_width\s*=\s*(.+)")
            layers_gc = _grab(r";\s*total layer number:\s*(\d+)")
            weight_gc = _grab(r";\s*total filament weight \[g\]\s*:\s*([0-9., ]+)")
            time_match = re.search(
                r";\s*model printing time:\s*([^;]+);\s*total estimated time:\s*(.+)",
                gcode_text,
            )

            plate_meta: dict[str, str] = {}
            filaments_info: list[dict[str, Any]] = []
            pnode = plate_xml_by_index.get(plate_idx)
            if pnode is not None:
                plate_meta = {
                    m.attrib["key"]: m.attrib.get("value", "")
                    for m in pnode.findall("metadata")
                    if "key" in m.attrib
                }
                for fel in pnode.findall("filament"):
                    filaments_info.append(dict(fel.attrib))

            load_times = [
                float(f["total_load_time"])
                for f in filaments_info
                if "total_load_time" in f
            ]
            max_load_time = max(load_times) if load_times else 0.0
            if max_load_time <= 0.0:
                failures.append(
                    f"AMS load check FAILED (plate {plate_idx}) — total_load_time={max_load_time} (must be > 0)"
                )

            if plate_meta.get("outside") == "true":
                failures.append(f"Plate {plate_idx} reports outside=true (exceeds build plate)")
            if allow_support is False and plate_meta.get("support_used") == "true":
                failures.append(f"Plate {plate_idx} reports support_used=true while support is disabled")

            xml_types = {f.get("type", "").upper() for f in filaments_info if f.get("type")}
            if not xml_types and fil_type_gc:
                xml_types = {
                    part.strip().upper()
                    for part in re.split(r"[;,]", fil_type_gc)
                    if part.strip()
                }
            if expected_filament_type:
                if xml_types and expected_filament_type.upper() not in xml_types:
                    failures.append(
                        f"Plate {plate_idx} filament type mismatch: expected {expected_filament_type}, got {sorted(xml_types)}"
                    )

            ids = [
                s.strip().upper()
                for s in re.split(r"[;,]", str(bed_profile.get("filament_ids") or ""))
                if s.strip()
            ]
            petg_matte = "PETG" in xml_types and "GFG03" in ids
            issues = quality_issues(bed_profile, petg_matte=petg_matte, filament_ids=ids)
            plate_warnings = [item["message"] for item in issues]
            warnings.extend(plate_warnings)
            plate_q_failures = (
                []
                if allow_quality_warnings
                else [f"QUALITY_RISK {item['message']}" for item in issues if item["blocking"]]
            )
            quality_failures_all.extend(plate_q_failures)
            failures.extend(plate_q_failures)
            plate_overrides = list(
                dict.fromkeys(ov for item in issues for ov in item.get("suggested_overrides", ()))
            )
            for ov in plate_overrides:
                if ov not in suggested_overrides_all:
                    suggested_overrides_all.append(ov)

            if xy_bounds and (
                xy_bounds["x_min"] < 0.0
                or xy_bounds["x_max"] > P2S_BED_SIZE_MM
                or xy_bounds["y_min"] < 0.0
                or xy_bounds["y_max"] > P2S_BED_SIZE_MM
            ):
                failures.append(
                    f"Plate {plate_idx} extrusion XY bounds {xy_bounds} exceed 0..{P2S_BED_SIZE_MM} mm"
                )

            extracted_png: str | None = None
            if extract_previews_to is not None:
                extract_previews_to.mkdir(parents=True, exist_ok=True)
                for cand in (f"Metadata/plate_{plate_idx}.png", f"Metadata/top_{plate_idx}.png"):
                    if cand in names:
                        dst = extract_previews_to / f"plate_{plate_idx}.png"
                        dst.write_bytes(zf.read(cand))
                        extracted_png = str(dst)
                        break

            used_g_total = round(sum(float(f.get("used_g", 0.0)) for f in filaments_info), 2)
            used_m_total = round(sum(float(f.get("used_m", 0.0)) for f in filaments_info), 2)
            pred_sec = float(plate_meta.get("prediction", 0.0) or 0.0)

            plate_reports.append(
                {
                    "plate": plate_idx,
                    "gcode_member": gcode_member,
                    "printer_model": printer_model,
                    "nozzle_diameter": nozzle_dia,
                    "filament_type": fil_type_gc,
                    "nozzle_temperature": nozzle_temp,
                    "textured_plate_temp": bed_temp,
                    **bed,
                    "layers": int(layers_gc) if layers_gc else None,
                    "used_g": used_g_total if used_g_total > 0 else weight_gc,
                    "used_m": used_m_total,
                    "prediction_seconds": round(pred_sec, 1),
                    "estimated_time": time_match.group(2).strip() if time_match else None,
                    "total_load_time": max_load_time,
                    "brim_type": brim_type_gc,
                    "brim_width": brim_width_gc,
                    "brim_path_count": len(brim_hits),
                    "support_used": plate_meta.get("support_used"),
                    "support_path_count": len(sup_hits),
                    "outside": plate_meta.get("outside"),
                    "xy_bounds_mm": xy_bounds,
                    "quality_failures": plate_q_failures,
                    "suggested_overrides": plate_overrides,
                    "recommended_slice_args": format_recommended_slice_args(plate_overrides),
                    "filaments": filaments_info,
                    "preview_png": extracted_png,
                }
            )

    recommended_slice_args = format_recommended_slice_args(suggested_overrides_all)
    return {
        "audited_at_utc": datetime.now(UTC).isoformat(timespec="seconds"),
        "gcode_3mf": str(gcode_3mf.resolve()),
        "file_bytes": gcode_3mf.stat().st_size,
        "plate_count": len(plate_reports),
        "pass": len(failures) == 0,
        "failures": failures,
        "quality_failures": quality_failures_all,
        "suggested_overrides": suggested_overrides_all,
        "recommended_slice_args": recommended_slice_args,
        "warnings": list(dict.fromkeys(warnings)),
        "plates": plate_reports,
    }


BAMBU_MACOS_BUNDLE_ID = "com.bambulab.bambu-studio"
_macos_state_restoration_checked = False


def ensure_macos_no_state_restoration() -> None:
    """Disable macOS AppKit Window Restoration for BambuStudio CLI runs.

    BambuStudio CLI invokes glfwInit() -> +[NSApplication sharedApplication] on macOS
    to render plate thumbnails, which enters AppKit StateRestoration (talagentd) without
    ever running -[NSApplication run] or -[NSApplication terminate:]. After any single
    crash, AppKit latches into an endless blocking "Reopen windows?" modal prompt on
    every subsequent headless slice unless ApplePersistenceIgnoreState is enabled.
    """
    global _macos_state_restoration_checked
    if sys.platform != "darwin" or _macos_state_restoration_checked:
        return
    plist_path = Path.home() / "Library" / "Preferences" / f"{BAMBU_MACOS_BUNDLE_ID}.plist"
    try:
        if plist_path.is_file():
            prefs = plistlib.loads(plist_path.read_bytes())
            if (
                isinstance(prefs, dict)
                and prefs.get("ApplePersistenceIgnoreState") is True
                and prefs.get("NSQuitAlwaysKeepsWindows") is False
            ):
                _macos_state_restoration_checked = True
                return
    except (OSError, ValueError, plistlib.InvalidFileException):
        pass

    defaults_bin = shutil.which("defaults") or "/usr/bin/defaults"
    ok = True
    for key, val in (
        ("ApplePersistenceIgnoreState", "true"),
        ("NSQuitAlwaysKeepsWindows", "false"),
    ):
        try:
            res = subprocess.run(
                [defaults_bin, "write", BAMBU_MACOS_BUNDLE_ID, key, "-bool", val],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if res.returncode != 0:
                ok = False
        except (OSError, subprocess.SubprocessError):
            ok = False
    if ok:
        _macos_state_restoration_checked = True


def validate_slicer_inputs(inputs: list[Path]) -> None:
    """Catch malformed Bambu 3MF inputs before BambuStudio CLI segfaults (SIGSEGV)."""
    for path in inputs:
        if path.suffix.lower() != ".3mf":
            continue
        try:
            with zipfile.ZipFile(path, "r") as zf:
                names = set(zf.namelist())
                if "Metadata/model_settings.config" in names:
                    if "Metadata/project_settings.config" not in names:
                        raise AuditError(
                            f"3MF 输入 {path.name} 含 Metadata/model_settings.config 但缺少 "
                            "Metadata/project_settings.config"
                            "（直接传给 BambuStudio CLI 会触发空指针 SIGSEGV 崩溃）"
                        )
                    raw = zf.read("Metadata/project_settings.config")
                    try:
                        parsed = json.loads(raw.decode("utf-8-sig"))
                    except (UnicodeDecodeError, ValueError) as exc:
                        raise AuditError(
                            f"3MF 输入 {path.name} 的 Metadata/project_settings.config "
                            f"JSON 解析失败：{exc}"
                        ) from exc
                    if not isinstance(parsed, dict):
                        raise AuditError(
                            f"3MF 输入 {path.name} 的 Metadata/project_settings.config "
                            "必须是 JSON 对象"
                        )
        except zipfile.BadZipFile as exc:
            raise AuditError(f"3MF 输入 {path.name} 不是有效的 ZIP 归档：{exc}") from exc


def run_bambu_studio(
    inputs: list[Path],
    *,
    machine_json: Path,
    process_json: Path,
    filament_jsons: list[Path],
    out_3mf: Path,
    slice_plate: bool,
    arrange: int,
    orient: int,
    skip_modified_gcodes: bool,
) -> None:
    ensure_macos_no_state_restoration()
    validate_slicer_inputs(inputs)
    bambu_bin = find_bambu_studio_bin()
    out_3mf.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="p2s-slice-") as td:
        tmp = Path(td)
        cmd = [
            str(bambu_bin),
            *[str(p.resolve()) for p in inputs],
            "--datadir",
            str(tmp / "datadir"),
            "--load-settings",
            f"{process_json.resolve()};{machine_json.resolve()}",
            "--load-filaments",
            ";".join(str(p.resolve()) for p in filament_jsons),
            "--arrange",
            str(arrange),
            "--orient",
            str(orient),
        ]
        if skip_modified_gcodes:
            cmd.append("--skip-modified-gcodes")
        if slice_plate:
            cmd += ["--slice", "0"]
        cmd += ["--outputdir", str(tmp), "--export-3mf", out_3mf.name]

        proc = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True)
        built = tmp / out_3mf.name
        if proc.returncode != 0 or not built.exists():
            hint = ""
            if proc.returncode == -6 and sys.platform == "darwin":
                hint = (
                    "\nHINT: SIGABRT (-6) on macOS usually means BambuStudio CLI's glfwInit() "
                    "was blocked from WindowServer/LaunchServices in a sandboxed or non-GUI session."
                )
            elif proc.returncode == -11:
                hint = (
                    "\nHINT: SIGSEGV (-11) in BambuStudio CLI usually indicates a malformed input "
                    "3MF (e.g. missing Metadata/project_settings.config) or filament-only keys "
                    "placed in process.json."
                )
            raise RuntimeError(
                f"BambuStudio failed (exit {proc.returncode}).{hint}\n"
                f"--- STDERR (tail) ---\n{proc.stderr[-1500:]}\n"
                f"--- STDOUT (tail) ---\n{proc.stdout[-1500:]}"
            )
        shutil.copy2(built, out_3mf)


def list_presets(preset_root: Path) -> None:
    print(f"Preset root: {preset_root}\n")
    print("Machines (P2S):")
    for f in sorted((preset_root / "machine").glob("*P2S*.json")):
        if "template" not in f.stem:
            print(f"  - {f.stem}")
    print("\nProcesses (P2S 0.4 mm):")
    for f in sorted((preset_root / "process").glob("*P2S*.json")):
        if not any(nz in f.stem for nz in ("0.2 nozzle", "0.6 nozzle", "0.8 nozzle")):
            print(f"  - {f.stem}")
    print("\nFilament shortcuts (--filament):")
    for alias, full in FILAMENT_ALIASES.items():
        print(f"  - {alias:16s} -> {full}")
    print("\nProcess shortcuts (--process):")
    for alias, full in PROCESS_ALIASES.items():
        print(f"  - {alias:16s} -> {full}")


def print_report(report: dict[str, Any]) -> None:
    status = "PASS" if report["pass"] else "FAIL"
    print(f"\n[P2S Slice Audit: {status}] {report['gcode_3mf']} ({report['file_bytes']:,} bytes)")
    if resolution := report.get("profile_resolution"):
        print("  profile_resolution=" + json.dumps(resolution, ensure_ascii=False))
    for p in report["plates"]:
        temp = p["bed_temperature_c"]
        z = p["z_offset_mm"]
        bed_text = f"{temp:g}°C" if temp is not None else "unknown"
        z_text = f"Z{z:+g}" if z is not None else "Z unknown"
        print(
            f"  Plate {p['plate']}: printer={p['printer_model']} | type={p['filament_type']} "
            f"(noz {p['nozzle_temperature']}°C) | bed_type={p['bed_type']} (bed {bed_text}, {z_text})"
        )
        print(
            f"           weight={p['used_g']} g ({p['used_m']} m) | time={p['estimated_time']} "
            f"| layers={p['layers']} | load_time={p['total_load_time']} s"
        )
        print(
            f"           brim={p['brim_type']} (paths={p['brim_path_count']}) "
            f"| support={p['support_used']} (paths={p['support_path_count']}) "
            f"| outside={p['outside']} | xy={p['xy_bounds_mm']}"
        )
    for w in report["warnings"]:
        print(f"  WARNING: {w}")
    for f in report["failures"]:
        print(f"  FAILURE: {f}")
    if rec_args := report.get("recommended_slice_args"):
        print(f"  SUGGESTED RE-SLICE ARGS: {rec_args}")
    if report.get("quality_failures"):
        print(
            "  NOTE: Mode B quality gate blocked risky toolpath/profile settings "
            "(re-slice with suggested args above, or pass --allow-quality-warnings to bypass)."
        )

    if report["pass"]:
        print("\nNext step (ONLY after checking status/AMS/bed and getting user authorization):")
        print(
            f'  python3 p2s_client.py print "{report["gcode_3mf"]}" --plate 1 --ams-mapping <0|1|2|3> --bed-cleared'
        )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Unified Bambu Lab P2S headless slicer & safety auditor."
    )
    p.add_argument("inputs", nargs="*", help="Input .stl / .3mf / .obj / .amf file(s) to slice.")
    p.add_argument("--self-update", action="store_true", help="Verify and replace this slicer script")
    p.add_argument("--list-presets", action="store_true", help="List available P2S presets and shortcuts.")
    p.add_argument("--audit-only", metavar="GCODE_3MF", help="Audit an existing .gcode.3mf without slicing.")
    p.add_argument("--out-dir", help="Output directory (required when slicing).")
    p.add_argument("--name", help="Output base name without extension (safe ASCII, no spaces).")
    p.add_argument("--machine")
    p.add_argument("--filament", default="petg", help="Comma-separated presets or aliases (default petg = PETG Basic)")
    p.add_argument("--process", help="Override the scenario's official process preset")
    p.add_argument("--plate", default="auto", help="auto, cold, pei, or a gateway profiles YAML plate_id")
    p.add_argument("--scenario", choices=SCENARIO_PROCESS, default="structural")
    p.add_argument("--bed", help="Explicit BambuStudio bed type")
    p.add_argument("--bed-temp", type=int)
    p.add_argument("--gateway-url")
    p.add_argument("--printer")
    p.add_argument("--no-gateway-profiles", action="store_true", help="Use raw local presets without gateway or cache")
    p.add_argument("--profile-cache", default=DEFAULT_PROFILE_CACHE)
    p.add_argument("--set-filament", action="append", default=[], metavar="KEY=VALUE")
    p.add_argument("--walls", type=int)
    p.add_argument("--top-layers", type=int)
    p.add_argument("--bottom-layers", type=int)
    p.add_argument("--infill")
    p.add_argument("--infill-pattern")
    p.add_argument("--seam")
    p.add_argument("--elefant-foot", dest="elefant_foot")
    p.add_argument("--support", action="store_true")
    p.add_argument("--support-type")
    p.add_argument("--allow-brim", action="store_true")
    p.add_argument(
        "--allow-quality-warnings",
        action="store_true",
        help="Bypass Mode B toolpath/profile quality gate (hard plate/P2S red lines still apply).",
    )
    p.add_argument("--brim-width")
    p.add_argument("--set", dest="extra_sets", action="append", default=[], metavar="KEY=VALUE")
    p.add_argument("--arrange", type=int, choices=(0, 1), default=1)
    p.add_argument("--orient", type=int, choices=(0, 1), default=0)
    p.add_argument("--max-plates", type=int, default=1)
    p.add_argument("--export-project", action="store_true")
    p.add_argument("--skip-modified-gcodes", action="store_true")
    p.add_argument("--no-save-profiles", action="store_true")
    p.add_argument("--json", dest="as_json", action="store_true")
    return p


def _local_plate(plate: str, bed: str | None) -> dict:
    if plate not in ("auto", "cold", "pei"):
        raise AuditError("自定义板型 ID 需要网关或缓存，离线请指定 cold 或 pei")
    bed_type = bed or ("Supertack Plate" if plate == "cold" else DEFAULT_BED_TYPE)
    key = bed_key(bed_type)
    if key == "cool_plate":
        raise AuditError("请使用 Supertack Plate，禁止旧 Cool Plate")
    group = BED_TYPES.get(key, (None, "other"))[1]
    if plate != "auto" and plate != group:
        raise AuditError("--plate 与 --bed 冲突，冷打板必须使用 Supertack Plate")
    return {
        "plate_id": key if group == "other" else group,
        "plate_group": group,
        "bed_type": bed_type,
        "max_bed_temp_c": 100 if group == "cold" else 120,
    }


def resolve_slice_settings(args: argparse.Namespace) -> dict:
    specs = [x.strip() for x in args.filament.split(",") if x.strip()]
    if not specs:
        raise AuditError("请指定耗材")
    if args.bed and bed_key(args.bed) == "cool_plate":
        raise AuditError("请使用 Supertack Plate，禁止旧 Cool Plate")
    profiles = gateway_profiles(args, specs, args.plate)
    # A shared process must be safe for every filament. Prefer the official process
    # when any material lacks a calibrated scenario.
    profile = next(
        (p for p in profiles if not p["scenario"]["applied"]), profiles[0] if profiles else {}
    )
    plate = profile["plate"] if profile else _local_plate(args.plate, args.bed)
    bed_type = profile["bed_type"] if profile else plate["bed_type"]
    limit = plate.get("max_bed_temp_c", 100 if plate["plate_group"] == "cold" else 120)
    if args.bed_temp is not None and not 1 <= args.bed_temp <= limit:
        raise AuditError(f"热床温度须在 1..{limit}°C 之间")
    key = bed_key(bed_type)
    if key in ("textured_plate", "supertack_plate"):
        bed_type = BED_TYPES[key][0]
    if args.bed_temp is not None and key not in BED_TYPES:
        raise AuditError("自定义床型缺少 --bed-temp 对应的温度字段")
    filament_values = [dict(p["filament_overrides"]) for p in profiles] or [{} for _ in specs]
    if args.bed_temp is not None:
        for values in filament_values:
            values[key + "_temp"] = [str(args.bed_temp)]
            values[key + "_temp_initial_layer"] = [str(args.bed_temp)]

    summary = {
        "source": profile.get("source", "local"),
        "profile_revision": profile.get("profile_revision"),
        "calibration_status": profile.get("calibration_status", "local_preset"),
        "provisional_fields": profile.get("provisional_fields", []),
        "printer": profile.get("printer", args.printer),
        "filament_key": profile.get("filament_key"),
        "plate_id": plate["plate_id"],
        "plate_group": plate["plate_group"],
        "max_bed_temp_c": limit,
        "scenario": profile.get(
            "scenario", {"key": args.scenario, "applied": False, "reason": "本地预设"}
        ),
        "provenance": profile.get("provenance", {}),
        "evidence": profile.get("evidence", []),
        "notes": profile.get("notes", []),
        "warnings": profile.get("warnings", []),
    }
    if len(profiles) > 1:
        summary["filaments"] = [
            {k: p[k] for k in ("filament_key", "calibration_status", "provenance")}
            for p in profiles
        ]
    return {
        "bed_type": bed_type,
        "machine_name": args.machine or profile.get("machine_preset", DEFAULT_MACHINE),
        "process_name": resolve_process_name(
            args.process or profile.get("process_preset", SCENARIO_PROCESS[args.scenario])
        ),
        "filament_names": [p["filament_preset"] for p in profiles]
        or [resolve_filament_name(x) for x in specs],
        "process_overrides": dict(profile.get("process_overrides", {})),
        "filament_overrides": filament_values,
        "profile_resolution": summary,
    }


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.self_update:
        print(json.dumps(self_update(args), ensure_ascii=False))
        return 0

    if args.list_presets:
        list_presets(find_preset_root())
        return 0

    if args.audit_only:
        gcode_3mf = Path(args.audit_only)
        max_plates = None if args.max_plates == 0 else args.max_plates
        active_plate = None
        if args.plate != "auto" or args.bed:
            active_plate = resolve_slice_settings(args)["profile_resolution"]
        report = audit_gcode_3mf(
            gcode_3mf,
            active_plate=active_plate,
            allow_brim=args.allow_brim,
            allow_support=True if args.support else None,
            allow_quality_warnings=args.allow_quality_warnings,
            max_plates=max_plates,
        )
        if args.as_json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            print_report(report)
        return 0 if report["pass"] else 1

    if not args.inputs:
        parser.error("Provide input model file(s), or use --audit-only / --list-presets.")
    if not args.out_dir:
        parser.error("--out-dir is required when slicing.")

    inputs = [Path(p) for p in args.inputs]
    for p in inputs:
        if not p.exists():
            parser.error(f"Input file not found: {p}")

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = args.name or inputs[0].stem
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._-")
    if not stem:
        parser.error("Could not derive a safe output basename; pass --name.")
    if stem.endswith(".gcode"):
        stem = stem[: -len(".gcode")]

    gcode_3mf = out_dir / f"{stem}.gcode.3mf"
    project_3mf = out_dir / f"{stem}_project.3mf"
    settings = resolve_slice_settings(args)
    filament_names = settings["filament_names"]
    process_name = settings["process_name"]

    overrides: dict[str, Any] = {
        "enable_support": "1" if args.support else "0",
        "sparse_infill_pattern": "gyroid",
        "skirt_loops": "0",
        **settings["process_overrides"],
    }
    if args.infill_pattern:
        overrides["sparse_infill_pattern"] = args.infill_pattern
    if args.walls is not None:
        overrides["wall_loops"] = str(args.walls)
    if args.top_layers is not None:
        overrides["top_shell_layers"] = str(args.top_layers)
    if args.bottom_layers is not None:
        overrides["bottom_shell_layers"] = str(args.bottom_layers)
    if args.infill:
        overrides["sparse_infill_density"] = args.infill
    if args.seam:
        overrides["seam_position"] = args.seam
    if args.elefant_foot:
        overrides["elefant_foot_compensation"] = args.elefant_foot
    if args.support and args.support_type:
        overrides["support_type"] = args.support_type
    if args.allow_brim:
        overrides["brim_type"] = "outer_only"
        overrides["brim_width"] = str(args.brim_width or "5")
    else:
        overrides["brim_type"] = "no_brim"
        overrides["brim_width"] = "0"

    for item in args.extra_sets:
        k, v = parse_set_override(item)
        if k == "curr_bed_type" or "_plate_temp" in k:
            parser.error("Use --bed or --bed-temp for bed settings.")
        if k in _FILAMENT_OVERRIDE_KEYS or k in ("filament_colour", "default_filament_colour"):
            parser.error(
                f"{k!r} is a filament-scoped setting; "
                f"use --set-filament {item!r} instead of --set."
            )
        if not args.allow_brim and k in ("brim_type", "brim_width"):
            parser.error(f"Refusing --set {item!r} without --allow-brim.")
        overrides[k] = v

    preset_root = find_preset_root()
    with tempfile.TemporaryDirectory(prefix="p2s-profiles-") as tmp_prof:
        profiles_dir = Path(tmp_prof) if args.no_save_profiles else (out_dir / "profiles")
        machine_json, process_json, filament_jsons, fil_types = build_profiles(
            preset_root,
            profiles_dir,
            machine_name=settings["machine_name"],
            process_name=process_name,
            filament_names=filament_names,
            bed_type=settings["bed_type"],
            max_bed_temp_c=settings["profile_resolution"]["max_bed_temp_c"],
            process_overrides=overrides,
            filament_overrides=settings["filament_overrides"],
            extra_filament_sets=args.set_filament,
            allow_brim=args.allow_brim,
        )

        if args.export_project:
            run_bambu_studio(
                inputs,
                machine_json=machine_json,
                process_json=process_json,
                filament_jsons=filament_jsons,
                out_3mf=project_3mf,
                slice_plate=False,
                arrange=args.arrange,
                orient=args.orient,
                skip_modified_gcodes=args.skip_modified_gcodes,
            )

        run_bambu_studio(
            inputs,
            machine_json=machine_json,
            process_json=process_json,
            filament_jsons=filament_jsons,
            out_3mf=gcode_3mf,
            slice_plate=True,
            arrange=args.arrange,
            orient=args.orient,
            skip_modified_gcodes=args.skip_modified_gcodes,
        )

    expected_type = fil_types[0] if len(set(fil_types)) == 1 else None
    max_plates = None if args.max_plates == 0 else args.max_plates
    report = audit_gcode_3mf(
        gcode_3mf,
        allow_brim=args.allow_brim,
        allow_support=args.support,
        allow_quality_warnings=args.allow_quality_warnings,
        expected_filament_type=expected_type,
        active_plate=settings["profile_resolution"],
        max_plates=max_plates,
        extract_previews_to=out_dir,
    )
    report["profile_resolution"] = settings["profile_resolution"]
    report["warnings"].extend(settings["profile_resolution"]["warnings"])
    expected_bed = settings["bed_type"]
    for actual in report["plates"]:
        if actual["bed_type"] and bed_key(actual["bed_type"]) != bed_key(expected_bed):
            report["failures"].append(f"切片床型 {actual['bed_type']} 与预期 {expected_bed} 不一致")
    report["pass"] = not report["failures"]
    report["presets"] = {
        "machine": settings["machine_name"],
        "process": process_name,
        "filaments": filament_names,
        "bed_type": expected_bed,
        "overrides": overrides,
        "filament_overrides": settings["filament_overrides"],
        "set_filament": args.set_filament,
    }
    if args.export_project:
        report["project_3mf"] = str(project_3mf.resolve())

    audit_path = out_dir / "slice_audit.json"
    write_json(audit_path, report)

    if args.as_json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print_report(report)
        print(f"  Audit saved: {audit_path}")
    return 0 if report["pass"] else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AuditError as exc:
        print(f"AUDIT ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
