# SPDX-License-Identifier: AGPL-3.0-or-later
"""Core printer execution engine bridging bambu-lan-cli with locking, auditing, and safety rules."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from bambu_lan_cli import camera as bambu_camera
from bambu_lan_cli import cli as bambu_cli
from bambu_lan_cli.commands import WRITE_COMMANDS
from bambu_lan_cli.commands import ams_mapping as parse_ams_mapping
from bambu_lan_cli.errors import AckTimeout, CliError
from bambu_lan_cli.mqtt import MqttConnection
from bambu_lan_cli.protocol import CATALOG
from bambu_lan_cli.safety import Authorization, private_fields, redact, remote_filename
from bambu_lan_cli.tunnel import TunnelError

from .config import GatewayConfig, PrinterEntry
from .error_semantics import (
    build_brief_status,
    explain_transport_exception,
    summarize_printer_errors,
    summarize_printer_errors_from_status,
)
from .filaments import FilamentLedger
from .preview_cache import PreviewCache
from .profiles import ProfileRegistry
from .recorder import PrintRecorder, RecordingStore, default_fetch_jpeg
from .scheduler import ScheduleDispatcher, ScheduleStore
from .services.feedback_ops import FeedbackEngineMixin
from .services.filaments_ops import FilamentEngineMixin
from .services.profiles_ops import ProfileEngineMixin
from .services.recordings_ops import RecordingEngineMixin
from .services.schedules_ops import ScheduleEngineMixin
from .services.storage_ops import StorageEngineMixin
from .slice_audit import SliceAuditError, audit_gcode_3mf, plate_failures
from .state import GatewayStateStore, PrinterBusyError, PrinterLockManager
from .tools.p2s_slice import AuditError, scan_bed_command
from .tunnel_storage import (
    delete_storage_entry,  # noqa: F401 (used via _eng() by StorageEngineMixin)
    fetch_model_archive_members,  # noqa: F401 (used via _eng() by StorageEngineMixin)
    is_safe_model_basename,
    list_storage_entries,
    open_storage_download_stream,
    supports_tcp6000_storage,
    upload_and_verify_model,
    validate_storage,
    verify_model_entry,
)

_FORBIDDEN_CLI_FLAGS = frozenset(
    {
        "--config",
        "--via",
        "--printer",
        "--confirm-serial",
        "--execute",
    }
)

_ACTIVE_JOB_DISRUPTIVE_COMMANDS = frozenset(
    {
        "print",
        "pause",
        "resume",
        "stop",
        "skip-objects",
        "speed",
        "temp",
        "gcode",
        "load",
        "unload",
        "ams-control",
        "ams-drying",
        "calibration",
        "select-tool",
    }
)


class GatewayError(RuntimeError):
    """Base structured error mapped to HTTP status codes."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 400,
        code: str = "BAD_REQUEST",
        hint: str | None = None,
        detail: dict[str, Any] | None = None,
        command_dispatched: bool = False,
    ):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code
        self.hint = hint
        self.detail = detail or {}
        self.command_dispatched = command_dispatched


def _sanitize_stem(raw: str) -> str:
    stem = Path(raw).name
    for suffix in (".gcode.3mf", ".3mf"):
        if stem.lower().endswith(suffix):
            stem = stem[: -len(suffix)]
            break
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._-")
    return (stem or "model")[:80]


def make_remote_name(owner: str, sha256_hex: str, original_name: str) -> str:
    safe_owner = re.sub(r"[^a-zA-Z0-9_-]+", "", owner)[:16] or "user"
    stem = _sanitize_stem(original_name)
    candidate = f"gw-{safe_owner}-{sha256_hex[:10]}-{stem}.gcode.3mf"
    return remote_filename(candidate)


def _redact_obj(value: Any, printer: PrinterEntry) -> Any:
    text = redact(value, printer.lan)
    try:
        return json.loads(text)
    except ValueError:
        return private_fields(value)


def _build_safe_parser() -> argparse.ArgumentParser:
    parser = bambu_cli.build_parser()

    class _NoExitError(Exception):
        pass

    def _raise_error(self, message):
        raise _NoExitError(message)

    parser.error = _raise_error.__get__(parser)
    sub_action = next(
        a for a in parser._actions if isinstance(a, argparse._SubParsersAction)
    )
    for sub in sub_action.choices.values():
        sub.error = _raise_error.__get__(sub)
    parser._no_exit_exc = _NoExitError  # type: ignore[attr-defined]
    return parser


def _check_cli_plate_safety(parsed: argparse.Namespace, active_plate: dict[str, Any]) -> None:
    temperature = None
    code = ""
    if parsed.command == "temp" and parsed.target == "bed":
        temperature = parsed.temperature
    elif parsed.command == "gcode":
        code = parsed.code
    elif parsed.command == "mqtt" and parsed.name in ("print.set_bed_temp", "print.gcode_line"):
        try:
            params = json.loads(parsed.params)
        except (ValueError, RecursionError):
            raise GatewayError("MQTT 参数必须为 JSON 对象", code="INVALID_ARGS") from None
        if not isinstance(params, dict):
            raise GatewayError("MQTT 参数必须为 JSON 对象", code="INVALID_ARGS")
        if parsed.name == "print.set_bed_temp":
            temperature = params.get("temp")
            if type(temperature) is not int:
                raise GatewayError("热床参数 temp 必须为整数", code="INVALID_ARGS")
        else:
            code = params.get("param")
            if not isinstance(code, str):
                raise GatewayError("G-code 参数 param 必须为字符串", code="INVALID_ARGS")
    else:
        return

    cold = active_plate["plate_group"] == "cold"
    limit = int(active_plate.get("max_bed_temp_c", 100 if cold else 120))
    profile: dict[str, Any] = {}
    if code:
        try:
            for line in code.splitlines():
                scan_bed_command(line.strip(), profile)
        except AuditError as exc:
            raise GatewayError(str(exc), status_code=422, code="INVALID_ARGS") from None
        temperature = profile.get("emitted_bed_temp_c")
    if temperature is not None and temperature > limit:
        raise GatewayError(
            f"热床温度超过登记板上限 {limit}°C",
            status_code=422,
            code="COLD_PLATE_TEMP_EXCEEDED" if cold else "PLATE_TEMP_EXCEEDED",
        )
    if cold and profile.get("negative_z_detected"):
        raise GatewayError("冷打板禁止负 Z 偏置", status_code=422, code="COLD_PLATE_NEGATIVE_Z")


def describe_cli_capabilities(config: GatewayConfig) -> dict[str, Any]:
    """Introspect bambu-lan-cli dynamically so upstream command additions flow automatically."""
    parser = bambu_cli.build_parser()
    sub_action = next(
        a for a in parser._actions if isinstance(a, argparse._SubParsersAction)
    )
    commands: dict[str, dict[str, Any]] = {}
    for cmd_name, sub in sorted(sub_action.choices.items()):
        if cmd_name in config.policy.blocked_commands:
            continue
        options: list[dict[str, Any]] = []
        positionals: list[dict[str, Any]] = []
        for action in sub._actions:
            if action.dest == "help" or any(
                opt in _FORBIDDEN_CLI_FLAGS for opt in action.option_strings
            ):
                continue
            item: dict[str, Any] = {
                "dest": action.dest,
                "required": bool(getattr(action, "required", False)),
            }
            if action.choices is not None:
                item["choices"] = list(action.choices)
            if action.help and action.help != argparse.SUPPRESS:
                item["help"] = action.help
            if action.option_strings:
                item["flags"] = list(action.option_strings)
                options.append(item)
            else:
                positionals.append(item)
        commands[cmd_name] = {
            "write": cmd_name in WRITE_COMMANDS,
            "positionals": positionals,
            "options": options,
        }

    mqtt_catalog = {
        name: {
            "readonly": bool(meta.get("readonly", False)),
            "section": meta.get("section"),
            "command": meta.get("command"),
        }
        for name, meta in sorted(CATALOG.items())
        if not any(name.startswith(prefix) for prefix in config.policy.blocked_mqtt_prefixes)
    }

    return {
        "upstream_cli_commands": commands,
        "upstream_mqtt_catalog_count": len(mqtt_catalog),
        "upstream_mqtt_commands": mqtt_catalog,
        "blocked_commands": sorted(config.policy.blocked_commands),
        "blocked_mqtt_prefixes": list(config.policy.blocked_mqtt_prefixes),
    }


def _extract_trays_from_raw_status(
    raw_status: Any,
) -> tuple[list[dict[str, Any]], str, str, int | None]:
    """Extract normalized AMS/external tray dicts (including in-memory tray_uuid) from raw printer JSON."""
    if not isinstance(raw_status, dict):
        return [], "", "", None
    p = raw_status.get("print") if isinstance(raw_status.get("print"), dict) else raw_status
    if not isinstance(p, dict):
        return [], "", "", None
    print_status = str(p.get("gcode_state") or "").strip()
    current_stage = str(p.get("current_stage") or "").strip()

    ams_root = p.get("ams")
    ams_units: list[Any] = []
    tray_now_raw: Any = None
    if isinstance(ams_root, dict):
        ams_units = ams_root.get("ams") or []
        tray_now_raw = ams_root.get("tray_now")
    elif isinstance(ams_root, list):
        ams_units = ams_root

    active_slot: int | None = None
    try:
        tn = int(str(tray_now_raw)) if tray_now_raw is not None else 255
        if 0 <= tn <= 15:
            active_slot = tn + 1
        elif tn == 254:
            active_slot = 254
    except (TypeError, ValueError):
        active_slot = None

    trays: list[dict[str, Any]] = []
    for unit in ams_units:
        if not isinstance(unit, dict):
            continue
        try:
            uid = int(str(unit.get("id", -1)))
        except (TypeError, ValueError):
            continue
        if not 0 <= uid <= 3:
            continue
        for raw_t in unit.get("tray") or []:
            if not isinstance(raw_t, dict):
                continue
            try:
                tid = int(str(raw_t.get("id", -1)))
            except (TypeError, ValueError):
                continue
            if not 0 <= tid <= 3:
                continue
            slot = uid * 4 + tid + 1
            ttype = str(raw_t.get("tray_type") or "").strip()
            empty = not ttype or ttype.lower() in ("empty", "none")
            trays.append(
                {
                    "slot": slot,
                    "ams_id": uid,
                    "tray_id": tid,
                    "empty": empty,
                    "active": (active_slot == slot) and not empty,
                    "tray_uuid": str(raw_t.get("tray_uuid") or "").strip(),
                    "filament_id": str(raw_t.get("tray_info_idx") or raw_t.get("filament_id") or "").strip(),
                    "type": ttype,
                    "sub_brands": str(raw_t.get("tray_sub_brands") or "").strip(),
                    "color": str(raw_t.get("tray_color") or "").strip(),
                    "tray_weight": raw_t.get("tray_weight"),
                    "remain": raw_t.get("remain"),
                }
            )

    vir_slot = p.get("vir_slot")
    if isinstance(vir_slot, list):
        for v in vir_slot:
            if not isinstance(v, dict):
                continue
            ttype = str(v.get("tray_type") or "").strip()
            if not ttype or ttype.lower() in ("empty", "none"):
                continue
            trays.append(
                {
                    "slot": 254,
                    "empty": False,
                    "active": active_slot == 254,
                    "tray_uuid": str(v.get("tray_uuid") or "").strip(),
                    "filament_id": str(v.get("tray_info_idx") or v.get("filament_id") or "").strip(),
                    "type": ttype,
                    "sub_brands": str(v.get("tray_sub_brands") or "").strip(),
                    "color": str(v.get("tray_color") or "").strip(),
                    "tray_weight": v.get("tray_weight"),
                    "remain": v.get("remain"),
                }
            )
            break

    return trays, print_status, current_stage, active_slot


class GatewayEngine(
    StorageEngineMixin,
    FilamentEngineMixin,
    ProfileEngineMixin,
    ScheduleEngineMixin,
    RecordingEngineMixin,
    FeedbackEngineMixin,
):
    """Thread-safe printer orchestrator shared across LAN and WAN FastAPI servers."""

    def __init__(
        self,
        config: GatewayConfig,
        state: GatewayStateStore,
        locks: PrinterLockManager | None = None,
        previews: PreviewCache | None = None,
    ):
        self.config = config
        self.state = state
        self.locks = locks or PrinterLockManager()
        self.previews = previews or PreviewCache(config.server.state_dir / "previews")
        self.filaments = FilamentLedger(state.db_path)
        self.profiles = ProfileRegistry(state.state_dir, config.profiles)
        self.schedules = ScheduleStore(state.db_path)
        self.scheduler = ScheduleDispatcher(self, self.schedules)
        self.recording_store = RecordingStore(state.db_path, config.server.state_dir / "recordings")
        self.feedback_store = self.recording_store.feedback_store
        self.recorder = PrintRecorder(self, self.recording_store)

    def get_printer(self, printer_name: str | None) -> PrinterEntry:
        name = printer_name or self.config.server.default_printer
        entry = self.config.printers.get(name)
        if entry is None:
            raise GatewayError(
                f"未知打印机：{name!r}，可用：{sorted(self.config.printers)}",
                status_code=404,
                code="UNKNOWN_PRINTER",
            )
        return entry

    def _dispatch_raw(
        self,
        printer: PrinterEntry,
        argv: list[str],
        *,
        execute: bool = False,
        timeout: float = 15.0,
    ) -> Any:
        parser = _build_safe_parser()
        full_argv = [*argv, "--timeout", str(timeout)]
        if execute:
            full_argv.extend(["--execute", "--confirm-serial", printer.lan.serial])
        try:
            args = parser.parse_args(full_argv)
        except parser._no_exit_exc as exc:  # type: ignore[attr-defined]
            raise GatewayError(f"命令参数无效：{exc}", status_code=400, code="INVALID_ARGS") from None
        args.via = None
        try:
            return bambu_cli.dispatch(printer.lan, args)
        except (AckTimeout, CliError, TunnelError, OSError) as exc:
            msg, hint, status_code, code = explain_transport_exception(
                exc, printer.lan, action=f"执行 {argv[0] if argv else '命令'}"
            )
            raise GatewayError(msg, status_code=status_code, code=code, hint=hint) from None

    def _dispatch_internal(
        self,
        printer: PrinterEntry,
        argv: list[str],
        *,
        execute: bool = False,
        timeout: float = 15.0,
    ) -> Any:
        return _redact_obj(
            self._dispatch_raw(printer, argv, execute=execute, timeout=timeout),
            printer,
        )

    def _check_other_owner_guard(
        self,
        printer: PrinterEntry,
        *,
        user: str,
        force_owner_override: bool,
        live_status: dict[str, Any] | None = None,
    ) -> None:
        if not self.config.policy.protect_other_owner_active_job or force_owner_override:
            return
        active = self.state.get_active_job(printer.name)
        if not active or active.get("owner") == user:
            return
        status = live_status or self._dispatch_internal(printer, ["status"])
        state_val = str(status.get("print_state") or status.get("gcode_state") or "").upper()
        if state_val in {"RUNNING", "PREPARE", "PAUSE"}:
            raise GatewayError(
                f"打印机 {printer.name} 当前正在执行 {active['owner']} 的任务（{active['remote_file']}，状态 {state_val}）；"
                "如需协同接管或紧急干预，请显式传入 force_owner_override=true",
                status_code=409,
                code="ACTIVE_JOB_OWNED_BY_OTHER",
                detail={
                    "active_owner": active["owner"],
                    "remote_file": active["remote_file"],
                    "started_at": active["started_at"],
                    "print_state": state_val,
                },
            )

    def _ledger_trays_for_printer(self, printer_name: str) -> list[dict[str, Any]]:
        """Build cached AMS tray metadata from FilamentLedger SQLite (zero MQTT)."""
        try:
            summary = self.filaments.get_summary(printer=printer_name, include_events=False)
        except Exception:
            return []
        trays: list[dict[str, Any]] = []
        for sku in summary.get("skus") or []:
            for sp in sku.get("spools") or []:
                slot = sp.get("ams_slot")
                if slot is None:
                    continue
                sp_printer = sp.get("printer")
                if sp_printer and sp_printer != printer_name:
                    continue
                trays.append(
                    {
                        "slot": int(slot),
                        "empty": False,
                        "filament_id": sku.get("filament_id", ""),
                        "material_type": sku.get("material_type", ""),
                        "series_name": sku.get("series_name", ""),
                        "color_name": sku.get("color_name", ""),
                        "color_hex": sku.get("color_hex", ""),
                    }
                )
        return trays

    def query_status(
        self, *, printer_name: str | None, raw: bool = False, brief: bool = False
    ) -> dict[str, Any]:
        printer = self.get_printer(printer_name)
        argv = ["status", "--json"] if raw else ["status"]
        data = self._dispatch_internal(printer, argv)
        gw_job = self.state.get_active_job(printer.name)
        holder = self.locks.current_holder(printer.name)
        if raw:
            return {
                "printer": printer.name,
                "model": printer.lan.model,
                "data": data,
                "gateway_job": gw_job,
                "lock_holder": holder,
            }
        err_summary = summarize_printer_errors_from_status(
            data,
            trays=self._ledger_trays_for_printer(printer.name),
            ignored_codes=self.config.policy.ignored_hms_codes,
        )
        if brief:
            pending_items, _ = self.schedules.list_jobs(
                printer=printer.name, status="pending", limit=5
            )
            return {
                "printer": printer.name,
                "model": printer.lan.model,
                **build_brief_status(
                    data if isinstance(data, dict) else {},
                    err_summary,
                    gateway_job=gw_job,
                    lock_holder=holder,
                ),
                "pending_schedules": [
                    {
                        "schedule_id": s["schedule_id"],
                        "run_at": s["run_at"],
                        "remote_file": s["job_params"]["remote_file"],
                        "plate": s["job_params"]["plate"],
                        "ams_mapping": s["job_params"]["ams_mapping"],
                        "on_busy": s["on_busy"],
                        "note": s["note"],
                    }
                    for s in pending_items
                ],
                "active_recording": self.recorder.active_summary(printer.name),
            }
        return {
            "printer": printer.name,
            "model": printer.lan.model,
            "error_summary": err_summary,
            "data": data,
            "gateway_job": gw_job,
            "lock_holder": holder,
        }

    def query_ams(self, *, printer_name: str | None, raw: bool = False) -> dict[str, Any]:
        printer = self.get_printer(printer_name)
        argv = ["ams-status", "--json"] if raw else ["ams-status"]
        return {
            "printer": printer.name,
            "data": self._dispatch_internal(printer, argv),
        }

    def _query_errors_core(
        self,
        *,
        printer_name: str | None,
        include_ignored: bool = False,
    ) -> tuple[PrinterEntry, Any, dict[str, Any]]:
        printer = self.get_printer(printer_name)
        raw_status = self._dispatch_internal(printer, ["status", "--json"])
        summary = summarize_printer_errors_from_status(
            raw_status,
            trays=self._ledger_trays_for_printer(printer.name),
            ignored_codes=self.config.policy.ignored_hms_codes,
            include_ignored=include_ignored,
        )
        return printer, raw_status, summary

    def query_errors(
        self,
        *,
        printer_name: str | None,
        include_ignored: bool = False,
        include_raw: bool = False,
    ) -> dict[str, Any]:
        printer, raw_status, summary = self._query_errors_core(
            printer_name=printer_name, include_ignored=include_ignored
        )
        out: dict[str, Any] = {
            "printer": printer.name,
            "model": printer.lan.model,
            **summary,
        }
        if include_raw and isinstance(raw_status, dict):
            p = raw_status.get("print") if isinstance(raw_status.get("print"), dict) else raw_status
            out["raw"] = {
                "print_error": p.get("print_error"),
                "hms": p.get("hms") or [],
                "gcode_state": p.get("gcode_state"),
                "stg_cur": p.get("stg_cur"),
            }
        return out

    def query_hms(
        self,
        *,
        printer_name: str | None,
        include_ignored: bool = False,
        include_raw: bool = False,
    ) -> dict[str, Any]:
        printer, raw_status, summary = self._query_errors_core(
            printer_name=printer_name, include_ignored=include_ignored
        )
        compat_errors = [
            {
                "code": iss["codes"][0] if iss["codes"] else "",
                "codes": iss["codes"],
                "title": iss["title"],
                "zh": iss["summary"],
                "suggestion": iss["suggestion"],
                "severity": iss["severity"],
            }
            for iss in summary["issues"]
        ]
        out: dict[str, Any] = {
            "printer": printer.name,
            **summary,
            "data": {"errors": compat_errors},
        }
        if include_raw and isinstance(raw_status, dict):
            p = raw_status.get("print") if isinstance(raw_status.get("print"), dict) else raw_status
            out["raw"] = {
                "print_error": p.get("print_error"),
                "hms": p.get("hms") or [],
            }
        return out

    def explain_errors(
        self,
        *,
        printer_name: str | None = None,
        codes: list[Any] | None = None,
        print_error: Any = None,
        hms_items: list[dict[str, Any]] | None = None,
        stage: str | None = None,
        print_status: str | None = None,
        task_name: str | None = None,
        trays: list[dict[str, Any]] | None = None,
        include_ignored: bool = False,
    ) -> dict[str, Any]:
        """Pure-local semantic error explanation enriched with cached ledger AMS trays (zero MQTT)."""
        printer = self.get_printer(printer_name)
        eff_trays = trays if trays is not None else self._ledger_trays_for_printer(printer.name)
        summary = summarize_printer_errors(
            codes=codes,
            print_error=print_error,
            hms_items=hms_items,
            stage=stage,
            print_status=print_status,
            task_name=task_name,
            trays=eff_trays,
            ignored_codes=self.config.policy.ignored_hms_codes,
            include_ignored=include_ignored,
        )
        return {
            "printer": printer.name,
            "model": printer.lan.model,
            **summary,
        }

    def _resolve_storage(self, printer: PrinterEntry, storage: str | None) -> str:
        raw = storage if storage is not None and str(storage).strip() else printer.default_storage
        try:
            return validate_storage(raw)
        except ValueError as exc:
            raise GatewayError(str(exc), status_code=400, code="INVALID_STORAGE") from None

    def _dispatch_project_file_mqtt(
        self,
        printer: PrinterEntry,
        *,
        verified: dict[str, Any],
        plate: int,
        ams_mapping: str | None,
        flow_cali: bool,
        bed_leveling: bool,
        vibration_cali: bool,
        timelapse: bool,
        timeout: float = 20.0,
    ) -> dict[str, Any]:
        name = str(verified["name"])
        body: dict[str, Any] = {
            "command": "project_file",
            "param": f"Metadata/plate_{plate}.gcode",
            "url": str(verified["url"]),
            "file": name,
            "subtask_name": name.removesuffix(".gcode.3mf"),
            "md5": "from_sd_card",
            "project_id": "0",
            "profile_id": "0",
            "task_id": "0",
            "subtask_id": "0",
            "bed_type": "auto",
            "timelapse": timelapse,
            "bed_leveling": bed_leveling,
            "flow_cali": flow_cali,
            "vibration_cali": vibration_cali,
            "layer_inspect": False,
            **parse_ams_mapping(ams_mapping),
        }
        auth = Authorization(execute=True, serial=printer.lan.serial)
        dispatched = False
        try:
            with MqttConnection(printer.lan, timeout) as conn:
                dispatched = True
                res = conn.command(body, auth, "print")
        except AckTimeout:
            raise GatewayError(
                "起印命令已发送但未收到打印机确认",
                status_code=504,
                code="PRINT_ACK_TIMEOUT",
                hint="结果未知，请先查 status 确认是否已开始打印，切勿盲目重试",
                command_dispatched=True,
            ) from None
        except (CliError, TunnelError, OSError) as exc:
            msg, hint, status_code, code = explain_transport_exception(
                exc, printer.lan, action="发起打印"
            )
            explicit_refusal = "打印机拒绝命令" in str(exc)
            raise GatewayError(
                msg,
                status_code=status_code,
                code=code,
                hint=hint,
                command_dispatched=dispatched and not explicit_refusal,
            ) from None
        return _redact_obj(res, printer)

    def capture_snapshot(
        self,
        *,
        printer_name: str | None,
        transport: str = "auto",
        timeout: float = 15.0,
    ) -> tuple[bytes, str]:
        printer = self.get_printer(printer_name)
        if transport not in ("auto", "http", "jpeg", "rtsp"):
            raise GatewayError("transport 必须为 auto、http、jpeg 或 rtsp", status_code=400)
        if transport == "http":
            if not printer.snapshot_url:
                raise GatewayError(
                    "该打印机未配置 snapshot_url（如 go2rtc HTTP 抓帧接口）",
                    status_code=400,
                    code="SNAPSHOT_URL_NOT_CONFIGURED",
                )
            try:
                return default_fetch_jpeg(printer.snapshot_url, timeout=min(timeout, 10.0)), "http"
            except Exception as exc:
                raise GatewayError(
                    f"HTTP 快照抓取失败：{type(exc).__name__}",
                    status_code=502,
                    code="CAMERA_UNAVAILABLE",
                ) from None
        if transport == "auto" and printer.snapshot_url:
            try:
                return default_fetch_jpeg(printer.snapshot_url, timeout=min(timeout, 8.0)), "http"
            except Exception:
                # Fall through to direct printer camera transport if HTTP relay is temporarily unavailable.
                pass
        resolved = transport
        if resolved == "auto":
            model = printer.lan.model.lower().replace("_", "").replace(" ", "")
            resolved = "jpeg" if model.startswith(("a1", "p1")) else "rtsp"
        if resolved == "jpeg":
            args = SimpleNamespace(via=None, timeout=timeout, transport="jpeg")
            try:
                data = bambu_camera.jpeg_snapshot(printer.lan, args)
            except CliError as exc:
                raise GatewayError(
                    redact(str(exc), printer.lan),
                    status_code=502,
                    code="CAMERA_UNAVAILABLE",
                ) from None
            except OSError as exc:
                raise GatewayError(
                    f"相机连接失败：{type(exc).__name__}",
                    status_code=502,
                    code="CAMERA_NETWORK_ERROR",
                ) from None
            return data, resolved

        try:
            import io
            from urllib.parse import quote

            import av
        except ImportError:
            raise GatewayError(
                'RTSPS 截图需要安装相机依赖：pip install ".[camera]"',
                status_code=501,
                code="CAMERA_DEPENDENCY_MISSING",
            ) from None

        url = (
            f"rtsps://bblp:{quote(printer.lan.access_code, safe='')}"
            f"@{printer.lan.host}:322/streaming/live/1"
        )
        try:
            with av.logging.Capture(local=False):
                # LAN RTSPS uses the printer's self-signed certificate; disable CA verify on trusted LAN.
                with av.open(
                    url,
                    options={"rtsp_transport": "tcp", "tls_verify": "0"},
                    timeout=(timeout, timeout),
                ) as container:
                    for frame in container.decode(video=0):
                        buf = io.BytesIO()
                        frame.to_image().save(buf, format="JPEG")
                        return buf.getvalue(), resolved
        except Exception:
            raise GatewayError(
                "RTSPS 截图失败；请检查打印机本地 Liveview 开关与网络连通性",
                status_code=502,
                code="CAMERA_UNAVAILABLE",
            ) from None
        raise GatewayError("相机未返回视频帧", status_code=502, code="CAMERA_EMPTY")

    @staticmethod
    def _check_plate_errors(errors: list[str]) -> None:
        if errors:
            raise GatewayError(
                "切片打印板安检未通过：" + "；".join(errors),
                status_code=422, code="SLICE_AUDIT_FAILED", detail={"failures": errors},
            )

    def inspect_project_file(
        self,
        file_path: Path,
        *,
        printer_name: str | None,
        plate: int = 1,
        allow_brim: bool = False,
        allow_plate_mismatch: bool = False,
        allow_quality_warnings: bool = False,
    ) -> dict[str, Any]:
        printer = self.get_printer(printer_name)
        if not 1 <= plate <= 99:
            raise GatewayError("plate 必须在 1..99 之间", status_code=400)
        try:
            report = audit_gcode_3mf(
                file_path,
                plate=plate,
                expected_model=printer.lan.model,
                bed_size_mm=printer.bed_size_mm,
                enforce_p2s_templates=printer.enforce_p2s_templates,
                forbid_brim=printer.forbid_brim_by_default and not allow_brim,
                active_plate=self.get_active_plate(printer.name),
                allow_plate_mismatch=allow_plate_mismatch,
                allow_quality_warnings=allow_quality_warnings,
            )
        except SliceAuditError as exc:
            raise GatewayError(str(exc), status_code=422, code="SLICE_AUDIT_FAILED") from None
        self._check_plate_errors(report["plate_failures"])
        return {"printer": printer.name, "audit": report}

    def upload_project_file(
        self,
        file_path: Path,
        *,
        original_name: str,
        printer_name: str | None,
        user: str,
        ingress: str,
        plate: int = 1,
        allow_brim: bool = False,
        allow_plate_mismatch: bool = False,
        allow_quality_warnings: bool = False,
        requested_remote_name: str | None = None,
        storage: str | None = None,
    ) -> dict[str, Any]:
        printer = self.get_printer(printer_name)
        target_storage = self._resolve_storage(printer, storage)
        size = file_path.stat().st_size
        if size <= 0 or size > self.config.server.max_upload_bytes:
            raise GatewayError(
                f"上传文件大小须在 1 字节到 {self.config.server.max_upload_bytes // (1024 * 1024)} MiB 之间",
                status_code=413,
                code="FILE_TOO_LARGE",
            )

        # 1. Server-side slice safety audit before touching the printer.
        try:
            audit = self.inspect_project_file(
                file_path,
                printer_name=printer.name,
                plate=plate,
                allow_brim=allow_brim,
                allow_plate_mismatch=allow_plate_mismatch,
                allow_quality_warnings=allow_quality_warnings,
            )["audit"]
        except GatewayError as exc:
            self.state.append_audit(
                ingress=ingress,
                user=user,
                printer=printer.name,
                action="upload_project",
                ok=False,
                detail={"reason": str(exc), "original_name": Path(original_name).name},
            )
            raise

        if not audit["pass"]:
            self.state.append_audit(
                ingress=ingress,
                user=user,
                printer=printer.name,
                action="upload_project",
                ok=False,
                detail={"failures": audit["failures"], "original_name": Path(original_name).name},
            )
            rec_args = audit.get("recommended_slice_args") or ""
            if audit.get("quality_failures"):
                hint = (
                    f"请更新切片脚本并使用网关预设重切（建议参数：{rec_args}）；"
                    "若已确认需按当前刀路强行上传，请显式传 --allow-quality-warnings（allow_quality_warnings=true）"
                    if rec_args
                    else "检测到高置信度刀路质量风险；请按建议重切或显式传 --allow-quality-warnings（allow_quality_warnings=true）"
                )
            else:
                hint = "请使用 p2s_slice.py 重新切片，或确认盘号与 Brim 设置后再上传"
            raise GatewayError(
                "切片红线安检未通过：" + "；".join(audit["failures"]),
                status_code=422,
                code="SLICE_AUDIT_FAILED",
                hint=hint,
                detail={
                    "failures": audit["failures"],
                    "quality_failures": audit.get("quality_failures", []),
                    "suggested_overrides": audit.get("suggested_overrides", []),
                    "recommended_slice_args": rec_args,
                    "warnings": audit["warnings"],
                    "plate": audit["plate"],
                    "printer_model": audit["printer_model"],
                },
            )

        digest = hashlib.sha256()
        with file_path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        sha256_hex = digest.hexdigest()

        try:
            target_name = (
                remote_filename(requested_remote_name)
                if requested_remote_name
                else make_remote_name(user, sha256_hex, original_name)
            )
        except CliError as exc:
            raise GatewayError(str(exc), status_code=400, code="INVALID_FILENAME") from None

        # 2. Exclusive write lock + idempotent check + upload to printer.
        try:
            with self.locks.acquire(printer.name, user, f"upload:{target_name}"):
                # The installed plate may have changed during streaming audit or hashing.
                active_plate = self.get_active_plate(printer.name)
                self._check_plate_errors(plate_failures(audit, active_plate, allow_plate_mismatch))
                already_present = False
                upload_result: dict[str, Any]
                if supports_tcp6000_storage(printer.lan.model):
                    existing = list_storage_entries(
                        printer.lan, storage=target_storage, kind="model", timeout=15.0
                    )
                    if any(
                        entry.get("name") == target_name
                        or str(entry.get("path", "")).rsplit("/", 1)[-1] == target_name
                        for entry in existing
                    ):
                        try:
                            verified_existing = verify_model_entry(
                                existing, target_name, storage=target_storage, expected_size=size
                            )
                            already_present = True
                            upload_result = {
                                "transport": "TCP6000",
                                "storage": target_storage,
                                "remote_path": verified_existing["path"],
                                "bytes": size,
                                "already_present": True,
                            }
                        except TunnelError:
                            raise GatewayError(
                                f"打印机 {target_storage} 存储已存在同名但大小不一致的文件 {target_name}，拒绝覆盖",
                                status_code=409,
                                code="REMOTE_FILE_CONFLICT",
                            ) from None
                    else:
                        upload_result = upload_and_verify_model(
                            printer.lan,
                            file_path,
                            target_name,
                            storage=target_storage,
                            timeout=60.0,
                            max_bytes=self.config.server.max_upload_bytes,
                        )
                elif target_storage == "internal":
                    upload_result = self._dispatch_internal(
                        printer,
                        ["upload", str(file_path), "--internal", "--name", target_name],
                        execute=True,
                        timeout=60.0,
                    )
                else:
                    upload_result = self._dispatch_internal(
                        printer,
                        ["upload", str(file_path), "--name", target_name],
                        execute=True,
                        timeout=60.0,
                    )

                self.state.record_upload(
                    printer=printer.name,
                    remote_name=target_name,
                    owner=user,
                    sha256=sha256_hex,
                    file_bytes=size,
                    audit=audit,
                    storage=target_storage,
                )
        except PrinterBusyError as exc:
            raise GatewayError(
                str(exc), status_code=409, code="PRINTER_LOCKED", hint="等待当前写操作完成后重试"
            ) from None
        except (TunnelError, OSError) as exc:
            msg, hint, status_code, code = explain_transport_exception(
                exc, printer.lan, action="上传切片文件"
            )
            raise GatewayError(msg, status_code=status_code, code=code, hint=hint) from None

        try:
            self.previews.populate_from_3mf(
                printer.name,
                target_name,
                file_path,
                storage=target_storage,
                size=size,
            )
        except Exception:
            pass

        self.state.append_audit(
            ingress=ingress,
            user=user,
            printer=printer.name,
            action="upload_project",
            ok=True,
            detail={
                "remote_name": target_name,
                "storage": target_storage,
                "sha256": sha256_hex,
                "bytes": size,
                "already_present": already_present,
                "plate_id": active_plate["plate_id"],
                "allow_plate_mismatch": allow_plate_mismatch,
                "allow_quality_warnings": allow_quality_warnings,
            },
        )
        return {
            "printer": printer.name,
            "storage": target_storage,
            "remote_name": target_name,
            "sha256": sha256_hex,
            "bytes": size,
            "already_present": already_present,
            "upload": _redact_obj(upload_result, printer),
            "audit": audit,
        }

    def _read_remote_plate_audit(
        self, printer: PrinterEntry, storage: str, name: str, plate: int, allow_plate_mismatch: bool,
    ) -> dict[str, Any]:
        """Check a legacy or different plate without buffering the remote archive in memory."""
        try:
            with tempfile.NamedTemporaryFile(dir=self.state.tmp_root, suffix=".gcode.3mf") as tmp:
                _, stream = open_storage_download_stream(
                    printer.lan, storage=storage, kind="model", target=name,
                    max_bytes=self.config.server.max_upload_bytes,
                )
                try:
                    for chunk in stream:
                        tmp.write(chunk)
                finally:
                    stream.close()
                tmp.flush()
                return self.inspect_project_file(
                    Path(tmp.name), printer_name=printer.name, plate=plate,
                    allow_plate_mismatch=allow_plate_mismatch,
                )["audit"]
        except (OSError, TunnelError) as exc:
            raise GatewayError(
                "无法复核目标盘的打印板参数，请重新上传切片",
                status_code=422, code="SLICE_AUDIT_FAILED",
            ) from exc

    def start_job(
        self,
        *,
        printer_name: str | None,
        user: str,
        ingress: str,
        remote_file: str,
        plate: int = 1,
        ams_mapping: str | None = None,
        flow_cali: bool = True,
        bed_leveling: bool = True,
        vibration_cali: bool = True,
        timelapse: bool = False,
        bed_cleared_confirmed: bool = False,
        skip_material_check: bool = False,
        allow_plate_mismatch: bool = False,
        storage: str | None = None,
        audit_actor: str | None = None,
    ) -> dict[str, Any]:
        printer = self.get_printer(printer_name)
        explicit_storage = (
            self._resolve_storage(printer, storage)
            if storage is not None and str(storage).strip()
            else None
        )
        if supports_tcp6000_storage(printer.lan.model):
            if not is_safe_model_basename(remote_file):
                raise GatewayError(
                    "文件名必须为安全的 .gcode.3mf 基名", status_code=400, code="INVALID_FILENAME"
                )
            safe_file = remote_file
        else:
            try:
                safe_file = remote_filename(remote_file)
            except CliError as exc:
                raise GatewayError(str(exc), status_code=400, code="INVALID_FILENAME") from None
        if not 1 <= plate <= 99:
            raise GatewayError("plate 必须在 1..99 之间", status_code=400)
        if ams_mapping:
            try:
                parsed_ams = parse_ams_mapping(ams_mapping)
            except CliError as exc:
                raise GatewayError(str(exc), status_code=400, code="INVALID_AMS_MAPPING") from None
        else:
            parsed_ams = None

        try:
            with self.locks.acquire(printer.name, user, f"start:{safe_file}"):
                unredacted_status = self._dispatch_raw(printer, ["status", "--json"])
                raw_status = _redact_obj(unredacted_status, printer)
                pstate = raw_status.get("print", {}) if isinstance(raw_status, dict) else {}
                gcode_state = str(pstate.get("gcode_state") or "").upper()
                if gcode_state not in {"IDLE", "FINISH", "FAILED"}:
                    active = self.state.get_active_job(printer.name)
                    raise GatewayError(
                        f"打印机当前处于 {gcode_state or 'UNKNOWN'} 状态，无法发起新打印",
                        status_code=409,
                        code="PRINTER_NOT_IDLE",
                        hint="请先等待当前任务结束、恢复或停止后再发新单",
                        detail={"gcode_state": gcode_state, "gateway_job": active},
                    )
                if (
                    gcode_state == "FINISH"
                    and self.config.policy.require_bed_cleared_on_finish
                    and not bed_cleared_confirmed
                ):
                    raise GatewayError(
                        "上一单刚打印完成（FINISH），需先确认热床已清空再起印",
                        status_code=409,
                        code="BED_CLEAR_REQUIRED",
                        hint="查看实时监控或拍一张 snapshot 确认床面为空后，勾选「热床已清空」或传 --bed-cleared",
                        detail={"gcode_state": gcode_state},
                    )

                # Resolve actual storage & target file BEFORE looking up storage-scoped upload audit.
                hint_upload = self.state.get_upload(printer.name, safe_file, storage=explicit_storage)
                preferred_storage = (
                    explicit_storage
                    or (hint_upload.get("storage") if hint_upload else None)
                    or printer.default_storage
                )
                resolved_storage = preferred_storage
                remote_path: str | None = None
                verified: dict[str, Any] | None = None

                if supports_tcp6000_storage(printer.lan.model):
                    candidate_storages = (
                        [explicit_storage]
                        if explicit_storage is not None
                        else [
                            preferred_storage,
                            "internal" if preferred_storage == "external" else "external",
                        ]
                    )
                    last_err: str = ""
                    for cand in candidate_storages:
                        try:
                            entries = list_storage_entries(
                                printer.lan, storage=cand, kind="model", timeout=15.0
                            )
                            verified = verify_model_entry(entries, safe_file, storage=cand)
                            resolved_storage = cand
                            remote_path = str(verified["path"])
                            break
                        except TunnelError as exc:
                            last_err = str(exc)
                            continue
                        except OSError as exc:
                            raise GatewayError(
                                f"未发送打印命令，读取机内文件列表失败：{type(exc).__name__}",
                                status_code=502,
                                code="PRINTER_NETWORK_ERROR",
                            ) from None
                    if verified is None:
                        raise GatewayError(
                            f"未发送打印命令，校验目标文件失败：{last_err or safe_file}",
                            status_code=404,
                            code="REMOTE_FILE_NOT_FOUND",
                        )

                # Nozzle & AMS material compatibility verification scoped to (printer, resolved_storage, safe_file, plate).
                upload_rec = self.state.get_upload(printer.name, safe_file, storage=resolved_storage)
                active_plate = self.get_active_plate(printer.name)
                audit = upload_rec["audit"] if upload_rec else {}
                same_plate = audit.get("plate") is None or int(audit["plate"]) == plate
                # Preserve historical jobs on unregistered PEI printers. For registered
                # plates, check the actual file when the ledger lacks bed information.
                registered = active_plate["updated_at"] is not None or active_plate["plate_group"] == "cold"
                if verified and registered and upload_rec and upload_rec["file_bytes"] != verified["size"]:
                    audit = {}
                if verified and (not same_plate or (registered and "plate_group" not in audit)):
                    audit = self._read_remote_plate_audit(
                        printer, resolved_storage, safe_file, plate, allow_plate_mismatch
                    )
                    same_plate = True
                if same_plate:
                    self._check_plate_errors(plate_failures(audit, active_plate, allow_plate_mismatch))
                if audit and not skip_material_check:
                    slice_nozzle = audit.get("nozzle_diameter")
                    live_nozzle = pstate.get("nozzle_diameter")
                    if same_plate and slice_nozzle and live_nozzle:
                        try:
                            if abs(float(slice_nozzle) - float(live_nozzle)) > 0.01:
                                raise GatewayError(
                                    f"喷嘴直径不匹配：切片为 {slice_nozzle} mm，打印机当前安装为 {live_nozzle} mm",
                                    status_code=422,
                                    code="NOZZLE_MISMATCH",
                                )
                        except ValueError:
                            pass
                    expected_types = [str(t).upper() for t in audit.get("filament_types") or []]
                    expected_ordered = [
                        str(t).upper() for t in audit.get("filament_types_ordered") or []
                    ]
                    if same_plate and expected_types and parsed_ams and parsed_ams.get("use_ams"):
                        mapped_slots_ordered = [
                            v for v in parsed_ams["ams_mapping"] if 0 <= v <= 103
                        ]
                        use_positional = (
                            len(expected_ordered) > 1
                            and len(expected_ordered) == len(mapped_slots_ordered)
                        )
                        for slot_pos, mapped_slot in enumerate(mapped_slots_ordered):
                            ams_id, tray_id = mapped_slot // 4, mapped_slot % 4
                            matched_tray = None
                            for ams_unit in (pstate.get("ams") or {}).get("ams", []):
                                if str(ams_unit.get("id")) == str(ams_id):
                                    for tray in ams_unit.get("tray", []):
                                        if str(tray.get("id")) == str(tray_id):
                                            matched_tray = tray
                                            break
                            if matched_tray is not None:
                                tray_type = str(matched_tray.get("tray_type") or "").upper()
                                if use_positional:
                                    req_type = expected_ordered[slot_pos]
                                    mismatch = bool(tray_type and tray_type != req_type)
                                    expected_desc = f"第 {slot_pos + 1} 耗材位期望 {req_type}"
                                else:
                                    mismatch = bool(tray_type and tray_type not in expected_types)
                                    expected_desc = f"切片期望耗材 {expected_types}"
                                if mismatch:
                                    unit_tag = (
                                        f"AMS {'ABCD'[ams_id]}{tray_id + 1}（索引 {mapped_slot}）"
                                        if 0 <= ams_id <= 3
                                        else f"AMS 槽位 {mapped_slot}"
                                    )
                                    raise GatewayError(
                                        f"{unit_tag} 当前耗材为 {tray_type}，与{expected_desc}不一致；"
                                        "如确需忽略校验请传 skip_material_check=true",
                                        status_code=422,
                                        code="AMS_MATERIAL_MISMATCH",
                                    )

                if supports_tcp6000_storage(printer.lan.model):
                    assert verified is not None
                    # Never retry a print start command.
                    cmd_result = self._dispatch_project_file_mqtt(
                        printer,
                        verified=verified,
                        plate=plate,
                        ams_mapping=ams_mapping,
                        flow_cali=flow_cali,
                        bed_leveling=bed_leveling,
                        vibration_cali=vibration_cali,
                        timelapse=timelapse,
                        timeout=20.0,
                    )
                else:
                    argv = [
                        "print",
                        safe_file,
                        "--plate",
                        str(plate),
                        "--flow-cali" if flow_cali else "--no-flow-cali",
                        "--bed-leveling" if bed_leveling else "--no-bed-leveling",
                        "--vibration-cali" if vibration_cali else "--no-vibration-cali",
                    ]
                    if resolved_storage == "internal":
                        argv.append("--internal")
                    if timelapse:
                        argv.append("--timelapse")
                    if ams_mapping:
                        argv.extend(["--ams-mapping", ams_mapping])
                    # Never retry a print start command.
                    try:
                        cmd_result = self._dispatch_internal(printer, argv, execute=True, timeout=20.0)
                    except GatewayError as exc:
                        explicit_refusal = "打印机拒绝命令" in exc.message
                        exc.command_dispatched = not explicit_refusal
                        raise

                ledger_warnings: list[str] = []
                try:
                    job_record = self.state.record_job_start(
                        printer=printer.name,
                        owner=user,
                        remote_file=safe_file,
                        plate=plate,
                        ams_mapping=ams_mapping,
                    )
                except Exception as exc:
                    ledger_warnings.append(f"active_jobs 写入失败：{type(exc).__name__}")
                    job_record = {
                        "printer": printer.name,
                        "owner": user,
                        "remote_file": safe_file,
                        "plate": plate,
                        "ams_mapping": ams_mapping,
                    }
        except PrinterBusyError as exc:
            raise GatewayError(str(exc), status_code=409, code="PRINTER_LOCKED") from None

        eff_actor = audit_actor or user
        try:
            trays, _, _, live_active_slot = _extract_trays_from_raw_status(unredacted_status)
            weights = self._resolve_weights_for_task(
                printer, safe_file, plate=plate, ams_mapping=ams_mapping
            )
            self.filaments.handle_job_event(
                printer=printer.name,
                event="running",
                task_name=safe_file,
                active_slot=live_active_slot,
                slot_weights_g=weights,
                trays=trays if trays else None,
                actor=eff_actor,
            )
        except Exception as exc:
            ledger_warnings.append(f"耗材会话登记失败：{type(exc).__name__}")

        try:
            self.state.append_audit(
                ingress=ingress,
                user=eff_actor,
                printer=printer.name,
                action="start_job",
                ok=True,
                detail={
                    "owner": user,
                    "remote_file": safe_file,
                    "storage": resolved_storage,
                    "remote_path": remote_path,
                    "plate_id": active_plate["plate_id"],
                    "allow_plate_mismatch": allow_plate_mismatch,
                    "plate": plate,
                    "ams_mapping": ams_mapping,
                    "flow_cali": flow_cali,
                    "bed_leveling": bed_leveling,
                },
            )
        except Exception as exc:
            ledger_warnings.append(f"审计写入失败：{type(exc).__name__}")

        out: dict[str, Any] = {
            "printer": printer.name,
            "storage": resolved_storage,
            "remote_path": remote_path,
            "result": cmd_result,
            "job": job_record,
        }
        if ledger_warnings:
            out["warnings"] = ledger_warnings
        return out

    def job_control(
        self,
        *,
        printer_name: str | None,
        user: str,
        ingress: str,
        action: str,
        force_owner_override: bool = False,
    ) -> dict[str, Any]:
        if action not in ("pause", "resume", "stop"):
            raise GatewayError("仅支持 pause / resume / stop", status_code=400)
        printer = self.get_printer(printer_name)
        try:
            with self.locks.acquire(printer.name, user, f"job:{action}"):
                self._check_other_owner_guard(
                    printer, user=user, force_owner_override=force_owner_override
                )
                result = self._dispatch_internal(printer, [action], execute=True, timeout=15.0)
                self.state.record_job_action(printer=printer.name, actor=user, action=action)
        except PrinterBusyError as exc:
            raise GatewayError(str(exc), status_code=409, code="PRINTER_LOCKED") from None

        self.state.append_audit(
            ingress=ingress,
            user=user,
            printer=printer.name,
            action=f"job_{action}",
            ok=True,
            detail={"force_owner_override": force_owner_override},
        )
        return {
            "printer": printer.name,
            "action": action,
            "result": result,
            "job": self.state.get_active_job(printer.name),
        }

    def run_cli_command(
        self,
        *,
        printer_name: str | None,
        user: str,
        ingress: str,
        argv: list[str],
        execute: bool = False,
        timeout: float = 15.0,
        force_owner_override: bool = False,
        expected_plate_id: str | None = None,
    ) -> dict[str, Any]:
        """Generic reflection bridge to bambu-lan-cli with policy enforcement & concurrency lock."""
        printer = self.get_printer(printer_name)
        if not argv or not isinstance(argv, list) or not all(isinstance(x, str) for x in argv):
            raise GatewayError("argv 必须为非空字符串数组", status_code=400, code="INVALID_ARGV")
        if not 0 < timeout <= 60:
            raise GatewayError("timeout 必须在 0..60 秒之间", status_code=400)

        for token in argv:
            flag = token.split("=", 1)[0]
            if flag in _FORBIDDEN_CLI_FLAGS:
                raise GatewayError(
                    f"禁止在 argv 中传入受控参数 {flag}；请使用请求体字段指定 printer/execute",
                    status_code=400,
                    code="FORBIDDEN_FLAG",
                )

        parser = _build_safe_parser()
        try:
            parsed = parser.parse_args([*argv, "--timeout", str(timeout)])
        except parser._no_exit_exc as exc:  # type: ignore[attr-defined]
            raise GatewayError(f"CLI 参数解析失败：{exc}", status_code=400, code="INVALID_ARGS") from None

        cmd = parsed.command
        if cmd in self.config.policy.blocked_commands:
            raise GatewayError(
                f"命令 {cmd!r} 不允许通过通用 CLI 桥接执行（请使用对应高层安全端点或已被策略禁止）",
                status_code=403,
                code="COMMAND_BLOCKED",
            )

        if cmd == "mqtt":
            mqtt_name = parsed.name
            if any(mqtt_name.startswith(p) for p in self.config.policy.blocked_mqtt_prefixes):
                raise GatewayError(
                    f"高级 MQTT 命令 {mqtt_name!r} 已被网关安全策略禁止（防锁死 LAN 模式或泄露凭据）",
                    status_code=403,
                    code="MQTT_COMMAND_BLOCKED",
                )

        is_write = cmd in WRITE_COMMANDS or (
            cmd == "mqtt" and not CATALOG[parsed.name]["readonly"]
        )
        if is_write and not execute:
            raise GatewayError(
                f"写命令 {cmd!r} 必须显式传 execute=true 确认执行",
                status_code=400,
                code="EXECUTE_REQUIRED",
            )

        if not is_write:
            result = self._dispatch_internal(printer, argv, execute=False, timeout=timeout)
            return {
                "printer": printer.name,
                "command": cmd,
                "write": False,
                "result": result,
            }

        try:
            with self.locks.acquire(printer.name, user, f"cli:{cmd}"):
                active_plate = self.get_active_plate(printer.name)
                if expected_plate_id and active_plate["plate_id"] != expected_plate_id:
                    raise GatewayError("登记板已变更", status_code=409, code="PLATE_CHANGED")
                _check_cli_plate_safety(parsed, active_plate)
                if cmd in _ACTIVE_JOB_DISRUPTIVE_COMMANDS:
                    self._check_other_owner_guard(
                        printer, user=user, force_owner_override=force_owner_override
                    )
                result = self._dispatch_internal(printer, argv, execute=True, timeout=timeout)
                if cmd == "print":
                    self.state.record_job_start(
                        printer=printer.name,
                        owner=user,
                        remote_file=str(getattr(parsed, "remote_file", "")),
                        plate=int(getattr(parsed, "plate", 1)),
                        ams_mapping=getattr(parsed, "ams_mapping", None),
                    )
                elif cmd in ("pause", "resume", "stop", "skip-objects"):
                    self.state.record_job_action(printer=printer.name, actor=user, action=cmd)
        except PrinterBusyError as exc:
            raise GatewayError(str(exc), status_code=409, code="PRINTER_LOCKED") from None

        self.state.append_audit(
            ingress=ingress,
            user=user,
            printer=printer.name,
            action=f"cli:{cmd}",
            ok=True,
            detail={"argv_head": argv[:4], "force_owner_override": force_owner_override},
        )
        return {
            "printer": printer.name,
            "command": cmd,
            "write": True,
            "result": result,
        }

    def assemble_and_upload_session(
        self,
        *,
        upload_id: str,
        user: str,
        ingress: str,
        allow_plate_mismatch: bool | None = None,
        allow_quality_warnings: bool | None = None,
    ) -> dict[str, Any]:
        session, claim_status = self.state.claim_upload_session_for_assembly(upload_id, user)
        if claim_status == "NOT_FOUND" or session is None:
            raise GatewayError("分片上传会话不存在或已过期", status_code=404, code="SESSION_NOT_FOUND")
        if claim_status == "FORBIDDEN":
            raise GatewayError("无权完成他人创建的上传会话", status_code=403, code="SESSION_FORBIDDEN")
        if claim_status == "ALREADY_ASSEMBLING":
            raise GatewayError(
                "该上传会话正在合并上传中，请勿重复提交 complete",
                status_code=409,
                code="SESSION_ALREADY_ASSEMBLING",
            )

        expected_chunks = (session.total_bytes + session.chunk_size - 1) // session.chunk_size
        chunk_paths = [session.session_dir / f"chunk_{idx:06d}.part" for idx in range(expected_chunks)]
        missing = [idx for idx, p in enumerate(chunk_paths) if not p.is_file()]
        if missing:
            self.state.release_upload_session_from_assembly(upload_id)
            raise GatewayError(
                f"分片不完整，缺少索引：{missing[:10]}",
                status_code=400,
                code="CHUNKS_INCOMPLETE",
            )

        assembled_path: Path | None = None
        preserve_session = False
        try:
            with tempfile.NamedTemporaryFile(
                dir=session.session_dir, prefix="assembled-", suffix=".gcode.3mf", delete=False
            ) as out_stream:
                assembled_path = Path(out_stream.name)
                hasher = hashlib.sha256()
                total = 0
                for cp in chunk_paths:
                    with cp.open("rb") as in_stream:
                        while True:
                            buf = in_stream.read(1024 * 1024)
                            if not buf:
                                break
                            total += len(buf)
                            if total > self.config.server.max_upload_bytes:
                                raise GatewayError(
                                    "合并后文件超出大小上限", status_code=413, code="FILE_TOO_LARGE"
                                )
                            out_stream.write(buf)
                            hasher.update(buf)

            if total != session.total_bytes:
                raise GatewayError(
                    f"合并后字节数不匹配：expected={session.total_bytes}, actual={total}",
                    status_code=400,
                    code="SIZE_MISMATCH",
                )
            actual_sha = hasher.hexdigest()
            if session.expected_sha256 and actual_sha != session.expected_sha256.lower():
                raise GatewayError(
                    "合并后 SHA-256 校验失败",
                    status_code=400,
                    code="SHA256_MISMATCH",
                )

            try:
                return self.upload_project_file(
                    assembled_path,
                    original_name=session.remote_name,
                    printer_name=session.printer,
                    user=user,
                    ingress=ingress,
                    plate=session.plate,
                    allow_brim=session.allow_brim,
                    allow_plate_mismatch=(
                        session.allow_plate_mismatch if allow_plate_mismatch is None
                        else allow_plate_mismatch
                    ),
                    allow_quality_warnings=(
                        session.allow_quality_warnings if allow_quality_warnings is None
                        else allow_quality_warnings
                    ),
                    requested_remote_name=session.remote_name,
                    storage=session.storage,
                )
            except GatewayError as exc:
                # Preserve already-uploaded chunks on transient printer-busy / network retryable failures.
                if exc.code in ("PRINTER_LOCKED", "PRINTER_UNREACHABLE", "PRINTER_TIMEOUT"):
                    preserve_session = True
                raise
        finally:
            if assembled_path is not None:
                assembled_path.unlink(missing_ok=True)
            if preserve_session:
                self.state.release_upload_session_from_assembly(upload_id)
            else:
                self.state.delete_upload_session(upload_id)

