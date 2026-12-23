# SPDX-License-Identifier: AGPL-3.0-or-later
"""Scheduled print queue management operations for GatewayEngine."""

from __future__ import annotations

import sys
from typing import Any

from bambu_lan_cli.commands import ams_mapping as parse_ams_mapping
from bambu_lan_cli.errors import CliError
from bambu_lan_cli.safety import remote_filename
from bambu_lan_cli.tunnel import TunnelError

from ..config import PrinterEntry
from ..error_semantics import explain_transport_exception
from ..scheduler import (
    DEFAULT_GRACE_SECONDS,
    MAX_GRACE_SECONDS,
    MAX_PENDING_PER_PRINTER,
    MIN_GRACE_SECONDS,
    VALID_ON_BUSY,
    VALID_SCHEDULE_STATUSES,
    parse_schedule_time,
)
from ..tunnel_storage import (
    is_safe_model_basename,
    supports_tcp6000_storage,
)


def _eng() -> Any:
    return sys.modules["bambu_print_gateway.engine"]


class ScheduleEngineMixin:
    """Scheduled print CRUD and manual dispatch operations for GatewayEngine."""

    # --- Built-in scheduled print queue (SQLite persisted, single-fire via start_job) ---

    def _validate_schedule_remote_file(self, printer: PrinterEntry, remote_file: str) -> str:
        if supports_tcp6000_storage(printer.lan.model):
            if not is_safe_model_basename(remote_file):
                raise _eng().GatewayError(
                    "文件名必须为安全的 .gcode.3mf 基名",
                    status_code=400,
                    code="INVALID_FILENAME",
                )
            return remote_file
        try:
            return remote_filename(remote_file)
        except CliError as exc:
            raise _eng().GatewayError(str(exc), status_code=400, code="INVALID_FILENAME") from None

    def _verify_schedule_file_exists(
        self, printer: PrinterEntry, safe_file: str, explicit_storage: str | None
    ) -> str:
        upload_rec = self.state.get_upload(printer.name, safe_file)
        preferred = (
            explicit_storage
            or (upload_rec.get("storage") if upload_rec else None)
            or printer.default_storage
        )
        if not supports_tcp6000_storage(printer.lan.model):
            return preferred

        candidates = (
            [explicit_storage]
            if explicit_storage is not None
            else [preferred, "internal" if preferred == "external" else "external"]
        )
        last_err = ""
        for cand in candidates:
            try:
                entries = _eng().list_storage_entries(
                    printer.lan, storage=cand, kind="model", timeout=15.0
                )
                _eng().verify_model_entry(entries, safe_file, storage=cand)
                return cand
            except TunnelError as exc:
                last_err = str(exc)
                continue
            except OSError as exc:
                msg, hint, status_code, code = explain_transport_exception(
                    exc, printer.lan, action="校验预约文件"
                )
                raise _eng().GatewayError(msg, status_code=status_code, code=code, hint=hint) from None
        raise _eng().GatewayError(
            f"未在打印机存储中找到待预约文件：{last_err or safe_file}",
            status_code=404,
            code="REMOTE_FILE_NOT_FOUND",
            hint="请先上传文件或检查文件名，如确需跳过在线校验请传 verify_file=false",
        )

    def create_schedule(
        self,
        *,
        printer_name: str | None,
        user: str,
        ingress: str,
        remote_file: str,
        run_at: str | None = None,
        delay_minutes: float | None = None,
        plate: int = 1,
        ams_mapping: str | None = None,
        flow_cali: bool = True,
        bed_leveling: bool = True,
        vibration_cali: bool = True,
        timelapse: bool = False,
        bed_cleared_confirmed: bool = False,
        skip_material_check: bool = False,
        storage: str | None = None,
        on_busy: str = "fail",
        grace_seconds: int = DEFAULT_GRACE_SECONDS,
        verify_file: bool = True,
        note: str = "",
    ) -> dict[str, Any]:
        printer = self.get_printer(printer_name)
        safe_file = self._validate_schedule_remote_file(printer, remote_file)
        if not 1 <= plate <= 99:
            raise _eng().GatewayError("plate 必须在 1..99 之间", status_code=400, code="INVALID_PLATE")
        explicit_storage = (
            self._resolve_storage(printer, storage)
            if storage is not None and str(storage).strip()
            else None
        )
        if ams_mapping is not None and str(ams_mapping).strip():
            try:
                parse_ams_mapping(str(ams_mapping).strip())
            except CliError as exc:
                raise _eng().GatewayError(str(exc), status_code=400, code="INVALID_AMS_MAPPING") from None
            clean_ams = str(ams_mapping).strip()
        else:
            clean_ams = None

        on_busy_norm = str(on_busy or "fail").strip().lower()
        if on_busy_norm not in VALID_ON_BUSY:
            raise _eng().GatewayError("on_busy 必须为 fail 或 wait", status_code=400, code="INVALID_ON_BUSY")
        if not MIN_GRACE_SECONDS <= int(grace_seconds) <= MAX_GRACE_SECONDS:
            raise _eng().GatewayError(
                f"grace_seconds 必须在 {MIN_GRACE_SECONDS}..{MAX_GRACE_SECONDS} 之间",
                status_code=400,
                code="INVALID_GRACE_SECONDS",
            )

        try:
            run_at_iso, run_at_epoch = parse_schedule_time(
                run_at=run_at, delay_minutes=delay_minutes
            )
        except ValueError as exc:
            raise _eng().GatewayError(str(exc), status_code=400, code="INVALID_SCHEDULE_TIME") from None

        resolved_storage = (
            self._verify_schedule_file_exists(printer, safe_file, explicit_storage)
            if verify_file
            else explicit_storage
        )

        rec, status_code_tag, conflict = self.schedules.create_checked(
            printer=printer.name,
            owner=user,
            ingress=ingress,
            remote_file=safe_file,
            storage=resolved_storage,
            plate=plate,
            ams_mapping=clean_ams,
            flow_cali=flow_cali,
            bed_leveling=bed_leveling,
            vibration_cali=vibration_cali,
            timelapse=timelapse,
            bed_cleared_confirmed=bed_cleared_confirmed,
            skip_material_check=skip_material_check,
            run_at=run_at_iso,
            run_at_epoch=run_at_epoch,
            grace_seconds=int(grace_seconds),
            on_busy=on_busy_norm,
            note=str(note or "").strip()[:200],
            max_pending=MAX_PENDING_PER_PRINTER,
        )
        if status_code_tag == "QUEUE_FULL":
            raise _eng().GatewayError(
                f"打印机 {printer.name} 待执行预约已达上限（{MAX_PENDING_PER_PRINTER} 条）",
                status_code=409,
                code="SCHEDULE_QUEUE_FULL",
                hint="请先取消或清理不再需要的预约任务",
            )
        if status_code_tag == "TIME_CONFLICT" and conflict is not None:
            raise _eng().GatewayError(
                f"预约时间与现有任务 {conflict['schedule_id']}（{conflict['run_at']}）间隔不足 60 秒",
                status_code=409,
                code="SCHEDULE_TIME_CONFLICT",
                hint="请错开至少 1 分钟，或先取消/修改冲突任务",
                detail={"conflict_schedule_id": conflict["schedule_id"], "conflict_run_at": conflict["run_at"]},
            )
        assert rec is not None
        self.state.append_audit(
            ingress=ingress,
            user=user,
            printer=printer.name,
            action="schedule_create",
            ok=True,
            detail={
                "schedule_id": rec["schedule_id"],
                "remote_file": safe_file,
                "run_at": run_at_iso,
                "storage": resolved_storage,
                "plate": plate,
                "ams_mapping": clean_ams,
                "on_busy": on_busy_norm,
            },
        )
        return {"schedule": rec}

    def list_schedules(
        self,
        *,
        printer_name: str | None = None,
        status: str = "all",
        limit: int = 50,
    ) -> dict[str, Any]:
        target_printer = self.get_printer(printer_name).name if printer_name else None
        status_norm = str(status or "all").strip().lower()
        if status_norm != "all" and status_norm not in VALID_SCHEDULE_STATUSES:
            raise _eng().GatewayError(
                f"status 必须为 all 或 {', '.join(VALID_SCHEDULE_STATUSES)}",
                status_code=400,
                code="INVALID_SCHEDULE_STATUS",
            )
        clamped_limit = max(1, min(int(limit), 200))
        items, counts = self.schedules.list_jobs(
            printer=target_printer, status=status_norm, limit=clamped_limit
        )
        return {
            "printer": target_printer,
            "counts": counts,
            "schedules": items,
        }

    def get_schedule(self, schedule_id: str) -> dict[str, Any]:
        rec = self.schedules.get(schedule_id)
        if rec is None:
            raise _eng().GatewayError(
                f"未找到预约任务：{schedule_id}",
                status_code=404,
                code="SCHEDULE_NOT_FOUND",
            )
        return {"schedule": rec}

    def update_schedule(
        self,
        *,
        schedule_id: str,
        user: str,
        ingress: str,
        run_at: str | None = None,
        delay_minutes: float | None = None,
        plate: int | None = None,
        ams_mapping: str | None = None,
        ams_mapping_set: bool = False,
        flow_cali: bool | None = None,
        bed_leveling: bool | None = None,
        vibration_cali: bool | None = None,
        timelapse: bool | None = None,
        bed_cleared_confirmed: bool | None = None,
        skip_material_check: bool | None = None,
        storage: str | None = None,
        on_busy: str | None = None,
        grace_seconds: int | None = None,
        note: str | None = None,
    ) -> dict[str, Any]:
        existing = self.schedules.get(schedule_id)
        if existing is None:
            raise _eng().GatewayError(
                f"未找到预约任务：{schedule_id}",
                status_code=404,
                code="SCHEDULE_NOT_FOUND",
            )
        if existing["status"] != "pending":
            raise _eng().GatewayError(
                f"预约任务当前状态为 {existing['status']}，仅 pending 状态支持修改",
                status_code=409,
                code="SCHEDULE_NOT_EDITABLE",
            )
        printer = self.get_printer(existing["printer"])
        updates: dict[str, Any] = {}

        if run_at is not None or delay_minutes is not None:
            try:
                run_at_iso, run_at_epoch = parse_schedule_time(
                    run_at=run_at, delay_minutes=delay_minutes
                )
            except ValueError as exc:
                raise _eng().GatewayError(str(exc), status_code=400, code="INVALID_SCHEDULE_TIME") from None
            conflict = self.schedules.has_conflicting_slot(
                printer.name, run_at_epoch, exclude_schedule_id=schedule_id
            )
            if conflict is not None:
                raise _eng().GatewayError(
                    f"新预约时间与任务 {conflict['schedule_id']}（{conflict['run_at']}）间隔不足 60 秒",
                    status_code=409,
                    code="SCHEDULE_TIME_CONFLICT",
                )
            updates["run_at"] = run_at_iso
            updates["run_at_epoch"] = run_at_epoch
            updates["next_attempt_epoch"] = run_at_epoch

        if plate is not None:
            if not 1 <= plate <= 99:
                raise _eng().GatewayError("plate 必须在 1..99 之间", status_code=400, code="INVALID_PLATE")
            updates["plate"] = int(plate)
        if ams_mapping_set:
            if ams_mapping is not None and str(ams_mapping).strip():
                try:
                    parse_ams_mapping(str(ams_mapping).strip())
                except CliError as exc:
                    raise _eng().GatewayError(str(exc), status_code=400, code="INVALID_AMS_MAPPING") from None
                updates["ams_mapping"] = str(ams_mapping).strip()
            else:
                updates["ams_mapping"] = None
        if storage is not None:
            updates["storage"] = self._resolve_storage(printer, storage) if str(storage).strip() else None
        if on_busy is not None:
            ob = str(on_busy).strip().lower()
            if ob not in VALID_ON_BUSY:
                raise _eng().GatewayError("on_busy 必须为 fail 或 wait", status_code=400, code="INVALID_ON_BUSY")
            updates["on_busy"] = ob
        if grace_seconds is not None:
            if not MIN_GRACE_SECONDS <= int(grace_seconds) <= MAX_GRACE_SECONDS:
                raise _eng().GatewayError(
                    f"grace_seconds 必须在 {MIN_GRACE_SECONDS}..{MAX_GRACE_SECONDS} 之间",
                    status_code=400,
                    code="INVALID_GRACE_SECONDS",
                )
            updates["grace_seconds"] = int(grace_seconds)
        if note is not None:
            updates["note"] = str(note).strip()[:200]
        for key, val in (
            ("flow_cali", flow_cali),
            ("bed_leveling", bed_leveling),
            ("vibration_cali", vibration_cali),
            ("timelapse", timelapse),
            ("bed_cleared_confirmed", bed_cleared_confirmed),
            ("skip_material_check", skip_material_check),
        ):
            if val is not None:
                updates[key] = int(bool(val))

        updated = self.schedules.update_pending(schedule_id, updates)
        if updated is None:
            raise _eng().GatewayError(
                "预约任务已进入执行或已结束，无法修改",
                status_code=409,
                code="SCHEDULE_NOT_EDITABLE",
            )
        self.state.append_audit(
            ingress=ingress,
            user=user,
            printer=printer.name,
            action="schedule_update",
            ok=True,
            detail={"schedule_id": schedule_id, "fields": sorted(updates.keys())},
        )
        return {"schedule": updated}

    def cancel_schedule(
        self,
        *,
        schedule_id: str,
        user: str,
        ingress: str,
        purge: bool = False,
    ) -> dict[str, Any]:
        existing = self.schedules.get(schedule_id)
        if existing is None:
            raise _eng().GatewayError(
                f"未找到预约任务：{schedule_id}",
                status_code=404,
                code="SCHEDULE_NOT_FOUND",
            )
        if purge and existing["status"] not in ("pending", "running"):
            removed = self.schedules.purge_terminal(schedule_id)
            if not removed:
                raise _eng().GatewayError("无法清理该历史预约记录", status_code=409, code="SCHEDULE_NOT_PURGEABLE")
            self.state.append_audit(
                ingress=ingress,
                user=user,
                printer=existing["printer"],
                action="schedule_purge",
                ok=True,
                detail={"schedule_id": schedule_id},
            )
            return {"schedule_id": schedule_id, "purged": True}

        if existing["status"] != "pending":
            raise _eng().GatewayError(
                f"预约任务当前状态为 {existing['status']}，无法取消",
                status_code=409,
                code="SCHEDULE_NOT_CANCELLABLE",
                hint="如需删除已结束的历史记录，请传 purge=true",
            )
        cancelled = self.schedules.cancel_pending(schedule_id, actor=user)
        if cancelled is None:
            raise _eng().GatewayError(
                "预约任务已开始执行，无法取消",
                status_code=409,
                code="SCHEDULE_NOT_CANCELLABLE",
            )
        self.state.append_audit(
            ingress=ingress,
            user=user,
            printer=existing["printer"],
            action="schedule_cancel",
            ok=True,
            detail={"schedule_id": schedule_id},
        )
        return {"schedule": cancelled}

    def run_schedule_now(
        self,
        *,
        schedule_id: str,
        user: str,
        ingress: str,
    ) -> dict[str, Any]:
        existing = self.schedules.get(schedule_id)
        if existing is None:
            raise _eng().GatewayError(
                f"未找到预约任务：{schedule_id}",
                status_code=404,
                code="SCHEDULE_NOT_FOUND",
            )
        if existing["status"] != "pending":
            raise _eng().GatewayError(
                f"预约任务当前状态为 {existing['status']}，仅 pending 状态支持立即执行",
                status_code=409,
                code="SCHEDULE_NOT_RUNNABLE",
            )
        claimed = self.schedules.claim_specific_pending(schedule_id)
        if claimed is None:
            raise _eng().GatewayError(
                "预约任务正被调度执行中，请稍后查询状态",
                status_code=409,
                code="SCHEDULE_ALREADY_CLAIMED",
            )

        params = claimed["job_params"]
        try:
            start_res = self.start_job(
                printer_name=claimed["printer"],
                user=user,
                ingress=ingress,
                remote_file=params["remote_file"],
                plate=params["plate"],
                ams_mapping=params["ams_mapping"],
                flow_cali=params["flow_cali"],
                bed_leveling=params["bed_leveling"],
                vibration_cali=params["vibration_cali"],
                timelapse=params["timelapse"],
                bed_cleared_confirmed=params["bed_cleared_confirmed"],
                skip_material_check=params["skip_material_check"],
                storage=params["storage"],
            )
        except _eng().GatewayError as exc:
            if exc.command_dispatched or exc.code in ("PRINT_ACK_TIMEOUT", "PRINTER_ACK_TIMEOUT"):
                self.schedules.mark_terminal_error(
                    schedule_id,
                    status="uncertain",
                    error=exc.message,
                    code=exc.code,
                    hint=exc.hint or "起印命令可能已发出，请先查 status 确认打印机状态，切勿盲目重发",
                )
            else:
                # Preserve pending schedule ONLY when pre-dispatch safety checks rejected start
                self.schedules.restore_pending_after_rejection(
                    schedule_id,
                    error=exc.message,
                    code=exc.code,
                    hint=exc.hint,
                )
            raise

        done = self.schedules.mark_succeeded(schedule_id, start_res)
        self.state.append_audit(
            ingress=ingress,
            user=user,
            printer=claimed["printer"],
            action="schedule_run_now",
            ok=True,
            detail={"schedule_id": schedule_id, "remote_file": params["remote_file"]},
        )
        return {"schedule": done, "start": start_res}

