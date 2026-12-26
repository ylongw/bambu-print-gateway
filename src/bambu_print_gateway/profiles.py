# SPDX-License-Identifier: AGPL-3.0-or-later
"""P2S calibration registry. Only deltas live in the writable state directory."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import threading
from copy import deepcopy
from pathlib import Path
from typing import Any

import yaml

_DEFAULTS = yaml.safe_load(Path(__file__).with_name("profiles_defaults.yaml").read_text("utf-8"))
# Each vector specifies its length and inclusive bounds.
_FILAMENT_RANGES = {
    "nozzle_temperature": (3, 180, 300),
    "nozzle_temperature_initial_layer": (3, 180, 300),
    "filament_flow_ratio": (3, 0.8, 1.2),
    "filament_retraction_length": (3, 0, 2),
    "filament_wipe": (3, 0, 1),
    "filament_wipe_distance": (3, 0, 5),
    "fan_min_speed": (1, 0, 100),
    "fan_max_speed": (1, 0, 100),
    "overhang_fan_speed": (1, 0, 100),
    "overhang_fan_threshold": (1, 0, 100),
    "close_fan_the_first_x_layers": (1, 0, 20),
    "additional_cooling_fan_speed": (1, 0, 100),
    "pre_start_fan_time": (1, 0, 60),
    "temperature_vitrification": (1, 30, 150),
}
_SPEED_RANGES = {
    "outer_wall_speed": (3, 1, 500),
    "inner_wall_speed": (3, 1, 500),
    "top_surface_speed": (3, 1, 500),
    "internal_solid_infill_speed": (3, 1, 500),
    "overhang_1_4_speed": (3, 0, 500),
    "overhang_2_4_speed": (3, 1, 500),
    "overhang_3_4_speed": (3, 1, 500),
    "overhang_4_4_speed": (3, 1, 500),
}
_FIRST_LAYER_SPEEDS = {
    "initial_layer_speed": (3, 1, 150),
    "initial_layer_infill_speed": (3, 1, 150),
}


class ProfileError(ValueError):
    """An invalid lookup or unsafe delta."""


def _merge(base: dict, changes: dict) -> None:
    for key, value in changes.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _merge(base[key], value)
        else:
            base[key] = deepcopy(value)


def _mapping(value: Any, keys: Any) -> dict:
    if not isinstance(value, dict) or any(key not in keys for key in value):
        raise ProfileError(f"参数路径无效，允许的键为 {sorted(keys)}")
    return value


def _numeric_string(value: Any, low: float, high: float) -> None:
    if (
        not isinstance(value, str)
        or not re.fullmatch(r"\d{1,3}(?:\.\d{1,5})?", value)
        or not low <= float(value) <= high
    ):
        raise ProfileError(f"参数应为 {low}..{high} 的数字字符串")


def _percentage(value: Any) -> None:
    if not isinstance(value, str) or not value.endswith("%"):
        raise ProfileError("参数应为百分比")
    _numeric_string(value[:-1], 0, 100)


def _validate_vectors(values: Any, ranges: dict) -> None:
    for key, vector in _mapping(values, ranges).items():
        length, low, high = ranges[key]
        if not isinstance(vector, list) or len(vector) != length:
            raise ProfileError(f"{key} 需要 {length} 个值")
        for item in vector:
            if key == "overhang_fan_threshold":
                _percentage(item)
                continue
            _numeric_string(item, low, high)
            if (
                key
                not in {
                    "filament_flow_ratio",
                    "filament_retraction_length",
                    "filament_wipe_distance",
                }
                and not item.isdigit()
            ):
                raise ProfileError(f"{key} 需要整数")


def _check_temperature(value: Any, limit: int) -> None:
    if type(value) is not int or not 1 <= value <= limit:
        raise ProfileError(f"热床温度须在 1..{limit}°C 之间")


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip()) and value.isprintable()


def _strings(values: Any, field: str) -> None:
    if not isinstance(values, list) or not all(_text(item) for item in values):
        raise ProfileError(f"{field} 需要非空字符串组成的列表")


def _validate_id(key: Any) -> None:
    if not isinstance(key, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", key):
        raise ProfileError("板型或耗材 ID 格式无效")


def _validate_evidence(entry: dict) -> None:
    # Evidence may be a descriptive tag or a legacy numbered reference.
    _strings(entry["evidence"], "evidence")
    if entry["status"] == "calibrated" and not entry["evidence"]:
        raise ProfileError("已标定参数需要 evidence 标签")


def _validate_plates(data: dict, patches: dict) -> None:
    for key, patch in patches.items():
        _validate_id(key)
        _mapping(patch, {"label", "plate_group", "care_notes", "max_bed_temp_c"})
        plate = data["plates"][key]
        group = plate.get("plate_group")
        if (
            key == "auto"
            or group not in ("pei", "cold")
            or (key in ("pei", "cold") and key != group)
        ):
            raise ProfileError("打印板必须归属 pei 或 cold 板组，且不能改变内置板型或使用 auto")
        plate.setdefault("label", key)
        plate.setdefault("care_notes", [])
        if not _text(plate["label"]):
            raise ProfileError("label 必须为非空字符串")
        _strings(plate["care_notes"], "care_notes")
        if "max_bed_temp_c" in plate:
            _check_temperature(
                plate["max_bed_temp_c"], _DEFAULTS["plate_groups"][group]["max_bed_temp_c"]
            )


def _validate_groups(data: dict, patches: dict, deployment: bool) -> None:
    for key, patch in _mapping(patches, _DEFAULTS["plate_groups"]).items():
        allowed = {"bed_temps_by_family", "evidence", "process_overrides"}
        process_keys = {"elefant_foot_compensation"}
        if deployment:
            allowed.update({"max_bed_temp_c", "bed_temp_presets", "notes"})
        if key == "cold":
            allowed.add("provisional_fields")
            process_keys.update({*_FIRST_LAYER_SPEEDS, "initial_layer_flow_ratio"})
        _mapping(patch, allowed)
        group = data["plate_groups"][key]
        _validate_evidence(group)
        _strings(group.get("notes", []), "notes")
        limit = group["max_bed_temp_c"]
        _check_temperature(limit, _DEFAULTS["plate_groups"][key]["max_bed_temp_c"])
        presets = _mapping(group.get("bed_temp_presets", {}), {"summer", "winter"})
        for temperatures in (group["bed_temps_by_family"], *presets.values()):
            for temp in _mapping(temperatures, {"PLA", "PETG"}).values():
                _check_temperature(temp, limit)
        if patch.get("provisional_fields", []) not in ([], ["initial_layer_flow_ratio"]):
            raise ProfileError("无效的 provisional_fields")
        process = _mapping(patch.get("process_overrides", {}), process_keys)
        if "initial_layer_flow_ratio" in process:
            _numeric_string(process["initial_layer_flow_ratio"], 1.00, 1.08)
        if "elefant_foot_compensation" in process:
            _numeric_string(process["elefant_foot_compensation"], 0, 0.5)
        _validate_vectors(
            {k: v for k, v in process.items() if k in _FIRST_LAYER_SPEEDS}, _FIRST_LAYER_SPEEDS
        )


def _validate_filaments(base: dict, data: dict, patches: dict, deployment: bool) -> None:
    for key, patch in patches.items():
        _validate_id(key)
        previous = base["filaments"].get(key)
        allowed = {"status", "evidence", "filament_overrides"}
        if deployment:
            allowed.update({"drying_hint", "flow_cali_recommended", "aliases"})
        if previous is None:
            if not deployment:
                raise ProfileError("新增耗材请使用部署配置")
            allowed.update({"family", "base_preset", "filament_id"})
        _mapping(patch, allowed)
        material = data["filaments"][key]
        if previous is None:
            material.setdefault("aliases", [])
            material.setdefault("filament_overrides", {})
            material.setdefault("evidence", [])
            preset = material.get("base_preset")
            family = material.get("family")
            if family not in ("PETG", "PLA") or not _text(material.get("filament_id")):
                raise ProfileError("自定义耗材需要 family (PETG/PLA) 与 filament_id")
            if (
                not _text(preset)
                or "/" in preset
                or "\\" in preset
                or family not in preset.upper().split()
            ):
                raise ProfileError("base_preset 需要与耗材系列匹配的预设名称")
        _strings(material["aliases"], "aliases")
        if "drying_hint" in patch and not _text(patch["drying_hint"]):
            raise ProfileError("drying_hint 应为非空字符串")
        if "flow_cali_recommended" in patch and not isinstance(
            patch["flow_cali_recommended"], bool
        ):
            raise ProfileError("flow_cali_recommended 应为布尔值")
        status = material.get("status")
        if status not in ("calibrated", "official_baseline"):
            raise ProfileError("无效的耗材标定状态")
        _validate_evidence(material)
        if status == "official_baseline" and (
            patch.get("filament_overrides") or (previous and previous["status"] == "calibrated")
        ):
            raise ProfileError("官方基线禁止叠加标定参数")
        _validate_vectors(patch.get("filament_overrides", {}), _FILAMENT_RANGES)

    names = {}
    for key, material in data["filaments"].items():
        for name in [key, *material["aliases"]]:
            if names.setdefault(name.strip().casefold(), key) != key:
                raise ProfileError("耗材名称或别名重复")


def _validate_scenarios(data: dict, patches: dict, deployment: bool) -> None:
    for key, patch in _mapping(patches, _DEFAULTS["scenarios"]).items():
        allowed = {"process_overrides", "evidence"}
        if deployment:
            allowed.add("calibrated_for_filaments")
        _mapping(patch, allowed)
        scenario = data["scenarios"][key]
        _validate_evidence(scenario)
        _strings(scenario["calibrated_for_filaments"], "calibrated_for_filaments")
        for name in scenario["calibrated_for_filaments"]:
            if data["filaments"].get(name, {}).get("family") != "PETG":
                raise ProfileError("内置 PETG 工况仅适用于 PETG 耗材")
        process = _mapping(
            patch.get("process_overrides", {}),
            {
                *_SPEED_RANGES,
                "infill_wall_overlap",
                "only_one_wall_top",
                "top_one_wall_type",
                "seam_placement_away_from_overhangs",
            },
        )
        if process.get("seam_placement_away_from_overhangs", "1") not in ("0", "1"):
            raise ProfileError("seam_placement_away_from_overhangs 需要字符串 0 或 1")
        if process.get("only_one_wall_top", "0") not in ("0", "1"):
            raise ProfileError("only_one_wall_top 需要字符串 0 或 1")
        if process.get("top_one_wall_type", "not apply") not in (
            "not apply",
            "all top",
            "topmost",
        ):
            raise ProfileError("top_one_wall_type 需要 not apply、all top 或 topmost")
        if (
            "only_one_wall_top" in process
            and "top_one_wall_type" in process
            and (process["only_one_wall_top"] == "0") != (process["top_one_wall_type"] == "not apply")
        ):
            raise ProfileError("only_one_wall_top 与 top_one_wall_type 冲突")
        if "only_one_wall_top" in process and "top_one_wall_type" not in process:
            scenario["process_overrides"]["top_one_wall_type"] = (
                "not apply" if process["only_one_wall_top"] == "0" else "all top"
            )
        elif "top_one_wall_type" in process and "only_one_wall_top" not in process:
            scenario["process_overrides"]["only_one_wall_top"] = (
                "0" if process["top_one_wall_type"] == "not apply" else "1"
            )
        if "infill_wall_overlap" in process:
            _percentage(process["infill_wall_overlap"])
        _validate_vectors({k: v for k, v in process.items() if k in _SPEED_RANGES}, _SPEED_RANGES)


def _validate_tolerances(patch: dict, reference: dict) -> None:
    # Tolerances are reference data only. Keep the schema of the bundled table.
    for key, value in _mapping(patch, reference).items():
        example = reference[key]
        if key == "status":
            raise ProfileError("不能修改公差表标定状态")
        if key == "evidence":
            _strings(value, key)
        elif isinstance(example, dict):
            _validate_tolerances(value, example)
        elif isinstance(example, list):
            if (
                not isinstance(value, list)
                or len(value) != 2
                or not all(type(x) in (int, float) for x in value)
                or not 0 <= value[0] <= value[1] <= 10
            ):
                raise ProfileError(f"{key} 需要有序的毫米范围")
        elif isinstance(example, str):
            if not _text(value):
                raise ProfileError(f"{key} 应为非空字符串")
        elif type(value) not in (int, float) or not -100 <= value <= 100:
            raise ProfileError(f"{key} 应为有效的公差数值")


def _apply_delta(base: dict, delta: Any, *, deployment: bool = False) -> dict:
    sections = {"plate_groups", "filaments", "scenarios", "tolerances"}
    if deployment:
        sections.add("plates")
    for section in _mapping(delta, sections).values():
        if not isinstance(section, dict):
            raise ProfileError("标定配置段必须为映射")
    data = deepcopy(base)
    _merge(data, delta)
    _validate_plates(data, delta.get("plates", {}))
    _validate_groups(data, delta.get("plate_groups", {}), deployment)
    _validate_filaments(base, data, delta.get("filaments", {}), deployment)
    _validate_scenarios(data, delta.get("scenarios", {}), deployment)
    for key, patch in _mapping(delta.get("tolerances", {}), base["tolerances"]).items():
        _validate_tolerances(patch, _DEFAULTS["tolerances"][key])
        _validate_evidence(data["tolerances"][key])
    return data


def deployment_profiles(path: Path | None = None, inline: dict | None = None) -> dict:
    data = deepcopy(_DEFAULTS)
    if inline is not None:
        data = _apply_delta(data, inline, deployment=True)
    if path is not None:
        try:
            delta = yaml.safe_load(path.read_text("utf-8"))
        except (OSError, UnicodeError, yaml.YAMLError, RecursionError) as exc:
            raise ProfileError("无法读取或解析 server.profiles_file") from exc
        data = _apply_delta(data, delta, deployment=True)
    return data


def _revision(data: dict) -> str:
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"))
    return _DEFAULTS["version"] + "-" + hashlib.sha256(canonical.encode()).hexdigest()[:12]


class ProfileRegistry:
    """Read a fresh validated snapshot for each resolution, shared by both listeners."""

    def __init__(self, state_dir: Path, base: dict | None = None):
        self.path = state_dir / "profiles.override.yaml"
        self.base = base if base is not None else _DEFAULTS
        self._lock = threading.Lock()

    def _read(self) -> dict:
        try:
            delta = yaml.safe_load(self.path.read_text("utf-8"))
        except FileNotFoundError:
            return {}
        except (yaml.YAMLError, UnicodeError, RecursionError) as exc:
            raise ProfileError("profiles.override.yaml 格式无效") from exc
        if not isinstance(delta, dict):
            raise ProfileError("profiles.override.yaml 必须为映射")
        return delta

    def update(self, patch: dict | None) -> dict:
        with self._lock:
            if patch is None:
                self.path.unlink(missing_ok=True)
                return self._snapshot({})
            patch = deepcopy(patch)
            if isinstance(patch, dict) and isinstance(patch.get("scenarios"), dict):
                for sc_patch in patch["scenarios"].values():
                    if isinstance(sc_patch, dict) and isinstance(sc_patch.get("process_overrides"), dict):
                        po = sc_patch["process_overrides"]
                        if po.get("only_one_wall_top") in ("0", "1") and "top_one_wall_type" not in po:
                            po["top_one_wall_type"] = (
                                "not apply" if po["only_one_wall_top"] == "0" else "all top"
                            )
                        elif (
                            po.get("top_one_wall_type") in ("not apply", "all top", "topmost")
                            and "only_one_wall_top" not in po
                        ):
                            po["only_one_wall_top"] = (
                                "0" if po["top_one_wall_type"] == "not apply" else "1"
                            )
            delta = self._read()
            if isinstance(patch, dict) and isinstance(patch.get("scenarios"), dict):
                for sc_key, sc_patch in patch["scenarios"].items():
                    if (
                        isinstance(sc_patch, dict)
                        and isinstance(sc_patch.get("process_overrides"), dict)
                        and isinstance(delta.get("scenarios", {}).get(sc_key, {}).get("process_overrides"), dict)
                    ):
                        d_po = delta["scenarios"][sc_key]["process_overrides"]
                        p_po = sc_patch["process_overrides"]
                        if "only_one_wall_top" in p_po and "top_one_wall_type" not in p_po:
                            d_po.pop("top_one_wall_type", None)
                        elif "top_one_wall_type" in p_po and "only_one_wall_top" not in p_po:
                            d_po.pop("only_one_wall_top", None)
            _merge(delta, patch)
            snapshot = self._snapshot(delta)
            with tempfile.NamedTemporaryFile(
                mode="w", dir=self.path.parent, encoding="utf-8", delete=False
            ) as stream:
                tmp = Path(stream.name)
                try:
                    yaml.safe_dump(delta, stream, allow_unicode=True)
                    stream.flush()
                    os.fsync(stream.fileno())
                    os.replace(tmp, self.path)
                finally:
                    tmp.unlink(missing_ok=True)
            snapshot["has_overrides"] = True
            return snapshot

    def snapshot(self) -> dict:
        with self._lock:
            return self._snapshot(self._read())

    def _snapshot(self, delta: dict) -> dict:
        data = _apply_delta(self.base, delta)
        data["profile_revision"] = _revision(data)
        data["has_overrides"] = self.path.is_file()
        cold = data["plate_groups"]["cold"]
        if cold["provisional_fields"]:
            ratio = cold["process_overrides"]["initial_layer_flow_ratio"]
            cold["notes"].append(cold["provisional_note"].format(ratio=ratio))
        del cold["provisional_note"]
        for material in data["filaments"].values():
            material["aliases"].append(material["base_preset"])
        for scenario in data["scenarios"].values():
            if parent := scenario.get("extends"):
                scenario["process_overrides"] = {
                    **data["scenarios"][parent]["process_overrides"],
                    **scenario["process_overrides"],
                }
        for section in ("filaments", "plate_groups", "scenarios", "tolerances"):
            for entry in data[section].values():
                entry.setdefault("provisional_fields", [])
                entry["revision"] = _revision(entry)
                entry["provenance"] = {
                    "status": entry["status"],
                    "evidence": entry["evidence"],
                    "revision": entry["revision"],
                    "provisional_fields": entry["provisional_fields"],
                    "field_status": {field: "provisional" for field in entry["provisional_fields"]},
                }
        for plate in data["plates"].values():
            group = data["plate_groups"][plate["plate_group"]]
            plate["max_bed_temp_c"] = min(group["max_bed_temp_c"], plate.get("max_bed_temp_c", 120))
            plate["status"] = group["status"]
            plate["provisional_fields"] = group["provisional_fields"]
            plate["provenance"] = group["provenance"]
        return data


def plate_details(plate_id: str, data: dict) -> dict:
    if plate_id not in data["plates"]:
        raise ProfileError(f"未知打印板 {plate_id!r}，请在部署配置中定义或重新登记打印板")
    plate = data["plates"][plate_id]
    group = data["plate_groups"][plate["plate_group"]]
    return {
        "plate_id": plate_id,
        **plate,
        "bed_type": group["bed_type"],
        "max_bed_temp_c": min(
            group["max_bed_temp_c"], plate.get("max_bed_temp_c", group["max_bed_temp_c"])
        ),
        "recommended_marker_detector": group["recommended_marker_detector"],
    }


def filament_key(data: dict, name: str) -> str:
    for key, entry in data["filaments"].items():
        if any(name.strip().casefold() == alias.casefold() for alias in [key, *entry["aliases"]]):
            return key
    raise ProfileError(f"未知耗材 {name!r}")


def resolve_profile(
    data: dict,
    active_plate: dict,
    *,
    filament: str,
    plate: str,
    scenario: str,
    process: str | None,
    bed_temp: int | None,
) -> dict:
    key = filament_key(data, filament)
    material = data["filaments"][key]
    family = material["family"]
    if scenario not in data["scenarios"]:
        raise ProfileError(f"未知工况 {scenario!r}")
    mode = data["scenarios"][scenario]
    if plate == "auto" or (plate == "cold" and active_plate["plate_group"] == "cold"):
        selected = plate_details(active_plate["plate_id"], data)
    else:
        selected = plate_details(plate, data)
    selected["source"] = "active_plate" if plate == "auto" else "explicit"
    group = data["plate_groups"][selected["plate_group"]]
    temp = group["bed_temps_by_family"][family] if bed_temp is None else bed_temp
    _check_temperature(temp, selected["max_bed_temp_c"])
    preset = mode["base_process"]
    if process is not None:
        presets = data["process_presets"]
        preset = presets.get(process, process)
        if preset not in presets.values():
            raise ProfileError(f"未知工艺预设 {process!r}")

    status = material["status"]
    applied = status == "calibrated" and key in mode["calibrated_for_filaments"]
    reason = (
        "耗材匹配实测工况" if applied else "该耗材未标定此工况，仅使用官方工艺、通用设置和板型参数"
    )
    process_values = dict(data["common_process"])
    filament_values = dict(material["filament_overrides"])
    provenance = {"filament": material["provenance"], "plate_group": group["provenance"]}
    warnings = []
    if applied:
        process_values.update(mode["process_overrides"])
        filament_values.update(mode.get("filament_overrides", {}))
        provenance["scenario"] = mode["provenance"]
        if mode["status"] == "experimental":
            warnings.append("fine 为实验工况")
    process_values.update(group["process_overrides"])
    temp_key = group["bed_temp_key"]
    filament_values[temp_key] = [str(temp)]
    filament_values[temp_key + "_initial_layer"] = [str(temp)]
    provisional = group["provisional_fields"]
    if provisional and status == "calibrated":
        status = "calibrated_with_provisional"
    notes = list(group.get("notes", []))
    if hint := material.get("drying_hint"):
        notes.append(hint)
    evidence = sorted({case for source in provenance.values() for case in source["evidence"]})
    return {
        "profile_revision": data["profile_revision"],
        "calibration_status": status,
        "provisional_fields": provisional,
        "provenance": provenance,
        "evidence": evidence,
        "notes": notes,
        "warnings": warnings,
        "printer": active_plate["printer"],
        "machine_preset": data["machine_preset"],
        "process_preset": preset,
        "filament_preset": material["base_preset"],
        "filament_key": key,
        "filament_family": family,
        "filament_id": material["filament_id"],
        "plate": selected,
        "scenario": {
            "key": scenario,
            "status": mode["status"],
            "applied": applied,
            "reason": reason,
        },
        "scenario_applied": applied,
        "bed_type": group["bed_type"],
        "bed_temp_c": temp,
        "process_overrides": process_values,
        "filament_overrides": filament_values,
        "recommended_print_flags": {"flow_cali": material.get("flow_cali_recommended", True)},
    }
