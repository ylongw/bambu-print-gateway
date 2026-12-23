# SPDX-License-Identifier: AGPL-3.0-or-later
"""Print job start and lifecycle control routes."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Depends

from ..security import AuthenticatedCaller
from .models import JobControlRequest, StartJobRequest, ok_payload

if TYPE_CHECKING:
    from ..app import GatewayRuntime


def build_jobs_router(
    runtime: GatewayRuntime,
    *,
    require_caller: Callable[..., AuthenticatedCaller],
) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/jobs/start")
    def start_job(
        body: StartJobRequest,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.start_job(
            printer_name=body.printer,
            user=caller.username,
            ingress=caller.ingress,
            remote_file=body.remote_file,
            plate=body.plate,
            ams_mapping=body.ams_mapping,
            flow_cali=body.flow_cali,
            bed_leveling=body.bed_leveling,
            vibration_cali=body.vibration_cali,
            timelapse=body.timelapse,
            bed_cleared_confirmed=body.bed_cleared_confirmed,
            skip_material_check=body.skip_material_check,
            allow_plate_mismatch=body.allow_plate_mismatch,
            storage=body.storage,
        )
        return ok_payload(caller, result)

    @router.post("/v1/jobs/{action}")
    def job_control(
        action: str,
        body: JobControlRequest | None = None,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        req = body or JobControlRequest()
        result = runtime.engine.job_control(
            printer_name=req.printer,
            user=caller.username,
            ingress=caller.ingress,
            action=action,
            force_owner_override=req.force_owner_override,
        )
        return ok_payload(caller, result)

    return router
