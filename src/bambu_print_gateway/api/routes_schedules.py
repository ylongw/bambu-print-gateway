# SPDX-License-Identifier: AGPL-3.0-or-later
"""Scheduled print queue routes."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Depends, Query

from ..security import AuthenticatedCaller
from .models import CreateScheduleRequest, UpdateScheduleRequest, ok_payload

if TYPE_CHECKING:
    from ..app import GatewayRuntime


def build_schedules_router(
    runtime: GatewayRuntime,
    *,
    require_caller: Callable[..., AuthenticatedCaller],
) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/schedules")
    def list_schedules(
        printer: str | None = Query(default=None),
        status: str = Query(default="all"),
        limit: int = Query(default=50, ge=1, le=200),
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.list_schedules(
            printer_name=printer, status=status, limit=limit
        )
        return ok_payload(caller, result)

    @router.post("/v1/schedules")
    def create_schedule(
        body: CreateScheduleRequest,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.create_schedule(
            printer_name=body.printer,
            user=caller.username,
            ingress=caller.ingress,
            remote_file=body.remote_file,
            run_at=body.run_at,
            delay_minutes=body.delay_minutes,
            plate=body.plate,
            ams_mapping=body.ams_mapping,
            flow_cali=body.flow_cali,
            bed_leveling=body.bed_leveling,
            vibration_cali=body.vibration_cali,
            timelapse=body.timelapse,
            bed_cleared_confirmed=body.bed_cleared_confirmed,
            skip_material_check=body.skip_material_check,
            storage=body.storage,
            on_busy=body.on_busy,
            grace_seconds=body.grace_seconds,
            verify_file=body.verify_file,
            note=body.note,
        )
        return ok_payload(caller, result)

    @router.get("/v1/schedules/{schedule_id}")
    def get_schedule(
        schedule_id: str,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.get_schedule(schedule_id)
        return ok_payload(caller, result)

    @router.patch("/v1/schedules/{schedule_id}")
    def update_schedule(
        schedule_id: str,
        body: UpdateScheduleRequest,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.update_schedule(
            schedule_id=schedule_id,
            user=caller.username,
            ingress=caller.ingress,
            run_at=body.run_at,
            delay_minutes=body.delay_minutes,
            plate=body.plate,
            ams_mapping=body.ams_mapping,
            ams_mapping_set="ams_mapping" in body.model_fields_set,
            flow_cali=body.flow_cali,
            bed_leveling=body.bed_leveling,
            vibration_cali=body.vibration_cali,
            timelapse=body.timelapse,
            bed_cleared_confirmed=body.bed_cleared_confirmed,
            skip_material_check=body.skip_material_check,
            storage=body.storage,
            on_busy=body.on_busy,
            grace_seconds=body.grace_seconds,
            note=body.note,
        )
        return ok_payload(caller, result)

    @router.delete("/v1/schedules/{schedule_id}")
    def delete_schedule(
        schedule_id: str,
        purge: bool = Query(default=False),
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.cancel_schedule(
            schedule_id=schedule_id,
            user=caller.username,
            ingress=caller.ingress,
            purge=purge,
        )
        return ok_payload(caller, result)

    @router.post("/v1/schedules/{schedule_id}/cancel")
    def cancel_schedule_post(
        schedule_id: str,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.cancel_schedule(
            schedule_id=schedule_id,
            user=caller.username,
            ingress=caller.ingress,
            purge=False,
        )
        return ok_payload(caller, result)

    @router.post("/v1/schedules/{schedule_id}/run-now")
    def run_schedule_now(
        schedule_id: str,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.run_schedule_now(
            schedule_id=schedule_id,
            user=caller.username,
            ingress=caller.ingress,
        )
        return ok_payload(caller, result)

    return router
