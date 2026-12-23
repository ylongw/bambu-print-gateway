# SPDX-License-Identifier: AGPL-3.0-or-later
"""Filament inventory, spool calibration, AMS sync, and consumption event routes."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Depends, Query

from ..engine import GatewayError
from ..security import AuthenticatedCaller
from .models import (
    FilamentJobEventRequest,
    FilamentSpoolAdjustRequest,
    FilamentStockRequest,
    FilamentSyncAmsRequest,
    ok_payload,
)

if TYPE_CHECKING:
    from ..app import GatewayRuntime


def build_filaments_router(
    runtime: GatewayRuntime,
    *,
    require_caller: Callable[..., AuthenticatedCaller],
) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/filaments/summary")
    def filaments_summary(
        printer: str | None = Query(default=None),
        include_events: bool = Query(default=False),
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.get_filament_summary(
            printer_name=printer, include_events=include_events
        )
        return ok_payload(caller, result)

    @router.post("/v1/filaments/stock")
    def filaments_stock(
        body: FilamentStockRequest,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.adjust_filament_stock(
            user=caller.username,
            ingress=caller.ingress,
            sku_or_query=body.sku,
            count=body.count,
            mode=body.mode,
            filament_id=body.filament_id,
            material_type=body.material_type,
            series_name=body.series_name,
            color_name=body.color_name,
            color_code=body.color_code,
            color_hex=body.color_hex,
            nominal_weight_g=body.nominal_weight_g,
            is_core=body.is_core,
            note=body.note,
        )
        return ok_payload(caller, result)

    @router.post("/v1/filaments/spools/adjust")
    def filaments_spool_adjust(
        body: FilamentSpoolAdjustRequest,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.adjust_filament_spool(
            user=caller.username,
            ingress=caller.ingress,
            action=body.action,
            spool_id=body.spool_id or None,
            sku_or_query=body.sku or None,
            remain_g=body.remain_g,
            filament_id=body.filament_id,
            material_type=body.material_type,
            series_name=body.series_name,
            color_name=body.color_name,
            color_hex=body.color_hex,
            note=body.note,
        )
        return ok_payload(caller, result)

    @router.post("/v1/filaments/sync-ams")
    def filaments_sync_ams(
        body: FilamentSyncAmsRequest,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.sync_filament_ams(
            printer_name=body.printer,
            user=caller.username,
            ingress=caller.ingress,
            pull_live=body.pull_live,
            trays=body.trays,
            print_status=body.print_status,
            current_stage=body.current_stage,
            consume_unopened=body.consume_unopened,
        )
        return ok_payload(caller, result)

    @router.post("/v1/filaments/job-event")
    def filaments_job_event(
        body: FilamentJobEventRequest,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        parsed_slot: int | None = None
        if body.active_slot is not None:
            raw_s = str(body.active_slot).strip()
            if raw_s and raw_s.lower() != "none":
                try:
                    parsed_slot = int(raw_s)
                except ValueError:
                    raise GatewayError("active_slot 必须为整数", status_code=400) from None
        result = runtime.engine.record_filament_job_event(
            printer_name=body.printer,
            user=caller.username,
            ingress=caller.ingress,
            event=body.event,
            task_name=body.task_name,
            result=body.result or None,
            active_slot=parsed_slot,
            progress_pct=body.progress_pct,
            current_layer=body.current_layer,
            total_layers=body.total_layers,
            slot_weights_g=body.slot_weights_g,
            trays=body.trays,
        )
        return ok_payload(caller, result)

    return router
