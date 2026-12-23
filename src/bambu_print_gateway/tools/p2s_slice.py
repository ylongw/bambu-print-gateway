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
    process.update(process_overrides)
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
    xs: list[float] = []
    ys: list[float] = []
    in_model = False
    move_re = re.compile(r"^G1\s+[^;]*X(-?[0-9.]+)\s+Y(-?[0-9.]+)[^;]*\sE[0-9.]")

    for line in gcode_text.splitlines():
        if line.startswith("; FEATURE:") or line.startswith(";TYPE:") or line.startswith("; TYPE:"):
            feat = line.split(":", 1)[1].strip()
            in_model = feat not in ("Custom", "Prime tower", "Skirt", "Brim")
            continue
        if in_model:
            m = move_re.match(line)
            if m:
                xs.append(float(m.group(1)))
                ys.append(float(m.group(2)))

    if not xs:
        return None
    return {
        "x_min": round(min(xs), 2),
        "x_max": round(max(xs), 2),
        "y_min": round(min(ys), 2),
        "y_max": round(max(ys), 2),
    }


def audit_gcode_3mf(
    gcode_3mf: Path,
    *,
    allow_brim: bool = False,
    allow_support: bool | None = None,
    expected_filament_type: str | None = None,
    max_plates: int | None = None,
    extract_previews_to: Path | None = None,
    active_plate: dict | None = None,
) -> dict[str, Any]:
    if not gcode_3mf.exists():
        raise FileNotFoundError(f"Sliced 3MF not found: {gcode_3mf}")

    failures: list[str] = []
    warnings: list[str] = []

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
            bed_profile = {}
            in_config = False
            for line in gcode_text.splitlines():
                line = line.strip()
                if line.startswith("; CONFIG_BLOCK_START"):
                    in_config = True
                elif line.startswith("; CONFIG_BLOCK_END"):
                    in_config = False
                elif line.startswith(";"):
                    name, sep, value = line[1:].partition("=")
                    key = name.strip()
                    if sep and (key == "curr_bed_type" or "_plate_temp" in key):
                        bed_profile.setdefault(key, value.strip().strip('"'))
                elif not in_config and line.startswith(("M140", "M190", "G29.1", "m140", "m190", "g29.1")):
                    scan_bed_command(line, bed_profile)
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

            brim_hits = [
                ln.strip()
                for ln in gcode_text.splitlines()
                if "FEATURE: Brim" in ln or ";TYPE:Brim" in ln or "; TYPE:Brim" in ln
            ]
            if not allow_brim and brim_hits:
                failures.append(
                    f"No-Brim check FAILED ({gcode_member}) — found {len(brim_hits)} Brim path(s)"
                )

            sup_hits = [
                ln.strip()
                for ln in gcode_text.splitlines()
                if "FEATURE: Support" in ln or ";TYPE:Support" in ln or "; TYPE:Support" in ln
            ]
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

            if expected_filament_type:
                xml_types = {f.get("type", "").upper() for f in filaments_info if f.get("type")}
                if xml_types and expected_filament_type.upper() not in xml_types:
                    failures.append(
                        f"Plate {plate_idx} filament type mismatch: expected {expected_filament_type}, got {sorted(xml_types)}"
                    )

            xy_bounds = _extract_xy_bounds(gcode_text)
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
                    "filaments": filaments_info,
                    "preview_png": extracted_png,
                }
            )

    return {
        "audited_at_utc": datetime.now(UTC).isoformat(timespec="seconds"),
        "gcode_3mf": str(gcode_3mf.resolve()),
        "file_bytes": gcode_3mf.stat().st_size,
        "plate_count": len(plate_reports),
        "pass": len(failures) == 0,
        "failures": failures,
        "warnings": warnings,
        "plates": plate_reports,
    }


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
            raise RuntimeError(
                f"BambuStudio failed (exit {proc.returncode}).\n"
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
