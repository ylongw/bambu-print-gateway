# SPDX-License-Identifier: AGPL-3.0-or-later
"""Printer status, telemetry, error semantics, snapshot, and CLI passthrough routes."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Depends, Query, Response

from .. import __version__
from ..security import AuthenticatedCaller
from ..state import now_cst_iso
from .models import CliRunRequest, ExplainErrorsRequest, PlateRequest, ok_payload

if TYPE_CHECKING:
    from ..app import GatewayRuntime


def build_printer_router(
    runtime: GatewayRuntime,
    *,
    ingress: str,
    require_caller: Callable[..., AuthenticatedCaller],
) -> APIRouter:
    router = APIRouter()

    @router.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {
            "ok": True,
            "service": "bambu-print-gateway",
            "version": __version__,
            "ingress": ingress,
        }

    @router.get("/v1/meta")
    def meta(caller: AuthenticatedCaller = Depends(require_caller)) -> dict[str, Any]:
        return {
            "ok": True,
            "time": now_cst_iso(),
            "service": "bambu-print-gateway",
            "version": __version__,
            "auth_mode": runtime.config.auth.mode,
            "user": caller.username,
            "ingress": caller.ingress,
            "public_url": runtime.config.server.public_url,
            "lan_hint_ip": runtime.config.server.lan_hint_ip,
            "lan_hint_port": runtime.config.server.lan_hint_port,
            "default_printer": runtime.config.server.default_printer,
            "max_upload_bytes": runtime.config.server.max_upload_bytes,
            "chunk_size_bytes": runtime.config.server.chunk_size_bytes,
            "schedules_enabled": True,
            "recorder_enabled": runtime.config.recorder.enabled,
            "printers": {
                name: {
                    "model": entry.lan.model,
                    "bed_size_mm": entry.bed_size_mm,
                    "enforce_p2s_templates": entry.enforce_p2s_templates,
                    "forbid_brim_by_default": entry.forbid_brim_by_default,
                    "default_storage": entry.default_storage,
                    "active_plate": {
                        key: value for key, value in runtime.engine.get_active_plate(name).items()
                        if key in ("plate_id", "plate_group", "bed_type")
                    },
                }
                for name, entry in runtime.config.printers.items()
            },
        }

    @router.get("/v1/printer/plate")
    def get_plate(
        printer: str | None = None,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        return ok_payload(caller, runtime.engine.get_active_plate(printer))

    @router.put("/v1/printer/plate")
    def set_plate(
        body: PlateRequest,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.set_active_plate(
            printer_name=body.printer, plate_id=body.plate_id, note=body.note,
            sync_marker_detector=body.sync_marker_detector,
            user=caller.username, ingress=caller.ingress,
        )
        return ok_payload(caller, result)

    @router.get("/v1/printer/status")
    def printer_status(
        printer: str | None = Query(default=None),
        raw: bool = Query(default=False),
        brief: bool = Query(default=False),
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.query_status(printer_name=printer, raw=raw, brief=brief)
        return ok_payload(caller, result)

    @router.get("/v1/printer/ams")
    def printer_ams(
        printer: str | None = Query(default=None),
        raw: bool = Query(default=False),
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.query_ams(printer_name=printer, raw=raw)
        return ok_payload(caller, result)

    @router.get("/v1/printer/errors")
    def printer_errors(
        printer: str | None = Query(default=None),
        include_ignored: bool = Query(default=False),
        include_raw: bool = Query(default=False),
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.query_errors(
            printer_name=printer, include_ignored=include_ignored, include_raw=include_raw
        )
        return ok_payload(caller, result)

    @router.post("/v1/errors/explain")
    def explain_errors(
        body: ExplainErrorsRequest,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.explain_errors(
            printer_name=body.printer,
            codes=body.codes,
            print_error=body.print_error,
            hms_items=body.hms_items,
            stage=body.stage,
            print_status=body.print_status,
            task_name=body.task_name,
            trays=body.trays,
            include_ignored=body.include_ignored,
        )
        return ok_payload(caller, result)

    @router.get("/v1/printer/hms")
    def printer_hms(
        printer: str | None = Query(default=None),
        include_ignored: bool = Query(default=False),
        include_raw: bool = Query(default=False),
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.query_hms(
            printer_name=printer, include_ignored=include_ignored, include_raw=include_raw
        )
        return ok_payload(caller, result)

    @router.get("/v1/printer/snapshot")
    def printer_snapshot(
        printer: str | None = Query(default=None),
        transport: str = Query(default="auto"),
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> Response:
        jpeg_bytes, used_transport = runtime.engine.capture_snapshot(
            printer_name=printer, transport=transport
        )
        return Response(
            content=jpeg_bytes,
            media_type="image/jpeg",
            headers={
                "X-Gateway-Ingress": caller.ingress,
                "X-Camera-Transport": used_transport,
                "Cache-Control": "no-store",
            },
        )

    @router.post("/v1/cli/run")
    def cli_run(
        body: CliRunRequest,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.run_cli_command(
            printer_name=body.printer,
            user=caller.username,
            ingress=caller.ingress,
            argv=body.argv,
            execute=body.execute,
            timeout=body.timeout,
            force_owner_override=body.force_owner_override,
        )
        return ok_payload(caller, result)

    return router
