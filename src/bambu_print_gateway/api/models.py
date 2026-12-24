# SPDX-License-Identifier: AGPL-3.0-or-later
"""Request/response Pydantic schemas and streaming I/O helpers for gateway HTTP routes."""

from __future__ import annotations

import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from fastapi import UploadFile
from pydantic import BaseModel, Field

from ..engine import GatewayError
from ..feedback import DEFECT_TAGS, TriageStatus, Verdict
from ..security import AuthenticatedCaller
from ..state import now_cst_iso


def ok_payload(caller: AuthenticatedCaller, result: dict[str, Any]) -> dict[str, Any]:
    return {"ok": True, "time": now_cst_iso(), "ingress": caller.ingress, **result}


async def spool_upload_to_tempfile(
    upload: UploadFile, *, target_dir: Path, max_bytes: int
) -> Path:
    total = 0
    with tempfile.NamedTemporaryFile(
        dir=target_dir, prefix="upload-", suffix=".gcode.3mf", delete=False
    ) as stream:
        temp_path = Path(stream.name)
        try:
            while True:
                chunk = await upload.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise GatewayError(
                        f"上传文件超过大小上限 ({max_bytes // (1024 * 1024)} MiB)",
                        status_code=413,
                        code="FILE_TOO_LARGE",
                    )
                stream.write(chunk)
        except BaseException:
            temp_path.unlink(missing_ok=True)
            raise
    return temp_path


def iter_file_and_unlink(path: Path, chunk_size: int = 256 * 1024) -> Iterator[bytes]:
    try:
        with path.open("rb") as fh:
            while True:
                buf = fh.read(chunk_size)
                if not buf:
                    break
                yield buf
    finally:
        path.unlink(missing_ok=True)


class PlateRequest(BaseModel):
    printer: str | None = None
    plate_id: str
    note: str | None = Field(default=None, max_length=200)
    sync_marker_detector: bool = False


class UploadInitRequest(BaseModel):
    printer: str | None = None
    filename: str = Field(..., min_length=1, max_length=200)
    total_bytes: int = Field(..., ge=1)
    sha256: str = Field(..., pattern=r"^[0-9a-fA-F]{64}$")
    plate: int = Field(default=1, ge=1, le=99)
    allow_brim: bool = False
    allow_plate_mismatch: bool = False
    allow_quality_warnings: bool = False
    storage: str | None = None


class StartJobRequest(BaseModel):
    printer: str | None = None
    remote_file: str = Field(..., min_length=1, max_length=200)
    plate: int = Field(default=1, ge=1, le=99)
    ams_mapping: str | None = None
    flow_cali: bool = True
    bed_leveling: bool = True
    vibration_cali: bool = True
    timelapse: bool = False
    bed_cleared_confirmed: bool = False
    skip_material_check: bool = False
    allow_plate_mismatch: bool = False
    storage: str | None = None


class JobControlRequest(BaseModel):
    printer: str | None = None
    force_owner_override: bool = False


class CliRunRequest(BaseModel):
    printer: str | None = None
    argv: list[str] = Field(..., min_length=1, max_length=64)
    execute: bool = False
    timeout: float = Field(default=15.0, gt=0, le=60.0)
    force_owner_override: bool = False


class FilamentStockRequest(BaseModel):
    sku: str = Field(default="", max_length=64)
    count: int = Field(..., ge=0, le=1000)
    mode: str = Field(default="add", pattern=r"^(add|set)$")
    filament_id: str = Field(default="", max_length=24)
    material_type: str = Field(default="", max_length=24)
    series_name: str = Field(default="", max_length=64)
    color_name: str = Field(default="", max_length=64)
    color_code: str = Field(default="", max_length=32)
    color_hex: str = Field(default="", max_length=16)
    nominal_weight_g: float = Field(default=1000.0, gt=0, le=10000)
    is_core: bool = True
    note: str = Field(default="", max_length=200)


class FilamentSpoolAdjustRequest(BaseModel):
    action: str = Field(..., pattern=r"^(set_remain|mark_exhausted|add_opened)$")
    spool_id: str | None = Field(default=None, max_length=64)
    sku: str | None = Field(default=None, max_length=64)
    remain_g: float | None = Field(default=None, ge=0, le=10000)
    filament_id: str = Field(default="", max_length=24)
    material_type: str = Field(default="", max_length=24)
    series_name: str = Field(default="", max_length=64)
    color_name: str = Field(default="", max_length=64)
    color_hex: str = Field(default="", max_length=16)
    note: str = Field(default="", max_length=200)


class FilamentSyncAmsRequest(BaseModel):
    printer: str | None = None
    pull_live: bool = False
    trays: list[dict[str, Any]] | None = None
    print_status: str = Field(default="", max_length=32)
    current_stage: str = Field(default="", max_length=80)
    consume_unopened: bool = True


class FilamentJobEventRequest(BaseModel):
    printer: str | None = None
    event: str = Field(..., pattern=r"^(running|runout|ended)$")
    task_name: str = Field(default="", max_length=240)
    result: str | None = Field(default=None, max_length=32)
    active_slot: int | str | None = None
    progress_pct: float = Field(default=0.0, ge=0, le=100)
    current_layer: int = Field(default=0, ge=0)
    total_layers: int = Field(default=0, ge=0)
    slot_weights_g: dict[str, float] | None = None
    trays: list[dict[str, Any]] | None = None


class ExplainErrorsRequest(BaseModel):
    printer: str | None = None
    codes: list[Any] = Field(default_factory=list, max_length=64)
    print_error: int | str | None = None
    hms_items: list[dict[str, Any]] | None = None
    stage: str | None = Field(default=None, max_length=80)
    print_status: str | None = Field(default=None, max_length=32)
    task_name: str | None = Field(default=None, max_length=240)
    trays: list[dict[str, Any]] | None = None
    include_ignored: bool = False


class CreateScheduleRequest(BaseModel):
    printer: str | None = None
    remote_file: str = Field(..., min_length=1, max_length=200)
    run_at: str | None = Field(default=None, max_length=64)
    delay_minutes: float | None = Field(default=None, gt=0, le=43200)
    plate: int = Field(default=1, ge=1, le=99)
    ams_mapping: str | None = None
    flow_cali: bool = True
    bed_leveling: bool = True
    vibration_cali: bool = True
    timelapse: bool = False
    bed_cleared_confirmed: bool = False
    skip_material_check: bool = False
    storage: str | None = None
    on_busy: str = Field(default="fail", pattern=r"^(fail|wait)$")
    grace_seconds: int = Field(default=1800, ge=60, le=86400)
    verify_file: bool = True
    note: str = Field(default="", max_length=200)


class UpdateScheduleRequest(BaseModel):
    run_at: str | None = Field(default=None, max_length=64)
    delay_minutes: float | None = Field(default=None, gt=0, le=43200)
    plate: int | None = Field(default=None, ge=1, le=99)
    ams_mapping: str | None = None
    flow_cali: bool | None = None
    bed_leveling: bool | None = None
    vibration_cali: bool | None = None
    timelapse: bool | None = None
    bed_cleared_confirmed: bool | None = None
    skip_material_check: bool | None = None
    storage: str | None = None
    on_busy: str | None = Field(default=None, pattern=r"^(fail|wait)$")
    grace_seconds: int | None = Field(default=None, ge=60, le=86400)
    note: str | None = Field(default=None, max_length=200)


class UpdateRecordingRequest(BaseModel):
    pinned: bool | None = None
    note: str | None = Field(default=None, max_length=500)


class CreateFeedbackRequest(BaseModel, extra="forbid"):
    printer: str | None = None
    run_id: str | None = Field(default=None, max_length=64)
    verdict: Verdict
    defects: list[str] = Field(
        default_factory=list, max_length=16, description="常用缺陷标签：" + ", ".join(DEFECT_TAGS)
    )
    region: str = Field(default="", max_length=120)
    z_mm: str = Field(default="", max_length=40)
    note: str = Field(default="", max_length=2000)
    source_host: str = Field(default="", max_length=80)


class UpdateFeedbackRequest(BaseModel, extra="forbid"):
    triage_status: TriageStatus | None = None
    triage_note: str | None = Field(default=None, max_length=2000)
    root_cause: str | None = Field(default=None, max_length=1000)
    case_ref: str | None = Field(default=None, max_length=120)
    applied_profile_revision: str | None = Field(default=None, max_length=64)
