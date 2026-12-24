# SPDX-License-Identifier: AGPL-3.0-or-later
"""Print black-box recordings, keyframes, markdown reports, and bundle export routes."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Depends, Query, Response
from fastapi.responses import PlainTextResponse, StreamingResponse
from starlette.background import BackgroundTask

from ..security import AuthenticatedCaller
from .models import UpdateRecordingRequest, iter_file_and_unlink, ok_payload

if TYPE_CHECKING:
    from ..app import GatewayRuntime


def recording_bundle_response(
    runtime: GatewayRuntime, run_id: str, caller: AuthenticatedCaller
) -> StreamingResponse:
    zip_path, folder = runtime.engine.get_recording_bundle_zip_file(run_id)
    return StreamingResponse(
        iter_file_and_unlink(zip_path),
        media_type="application/zip",
        headers={
            "Content-Length": str(zip_path.stat().st_size),
            "X-Gateway-Ingress": caller.ingress,
            "X-Case-Folder": folder,
            "Content-Disposition": f'attachment; filename="{folder}.zip"',
        },
        background=BackgroundTask(zip_path.unlink, missing_ok=True),
    )


def build_recordings_router(
    runtime: GatewayRuntime,
    *,
    require_caller: Callable[..., AuthenticatedCaller],
) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/recordings")
    def list_recordings(
        printer: str | None = Query(default=None),
        status: str = Query(default="all"),
        abnormal_only: bool = Query(default=False),
        pinned_only: bool = Query(default=False),
        limit: int = Query(default=30, ge=1, le=200),
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.list_recordings(
            printer_name=printer,
            status=status,
            abnormal_only=abnormal_only,
            pinned_only=pinned_only,
            limit=limit,
        )
        return ok_payload(caller, result)

    @router.get("/v1/recordings/health")
    def recordings_health(
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.get_recorder_health()
        return ok_payload(caller, result)

    @router.get("/v1/recordings/{run_id}")
    def get_recording(
        run_id: str,
        include_telemetry: bool = Query(default=False),
        include_events: bool = Query(default=True),
        telemetry_limit: int = Query(default=500, ge=1, le=5000),
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.get_recording(
            run_id,
            include_telemetry=include_telemetry,
            include_events=include_events,
            telemetry_limit=telemetry_limit,
        )
        return ok_payload(caller, result)

    @router.get("/v1/recordings/{run_id}/frames/{filename}")
    def get_recording_frame(
        run_id: str,
        filename: str,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> Response:
        raw, media_type = runtime.engine.get_recording_frame(run_id, filename)
        return Response(
            content=raw,
            media_type=media_type,
            headers={
                "X-Gateway-Ingress": caller.ingress,
                "Cache-Control": "private, max-age=300",
            },
        )

    @router.get("/v1/recordings/{run_id}/case-markdown", response_class=PlainTextResponse)
    def get_recording_case_markdown(
        run_id: str,
        _caller: AuthenticatedCaller = Depends(require_caller),
    ) -> PlainTextResponse:
        md = runtime.engine.get_recording_case_markdown(run_id)
        return PlainTextResponse(md, media_type="text/markdown; charset=utf-8")

    @router.get("/v1/recordings/{run_id}/bundle.zip")
    def get_recording_bundle_zip(
        run_id: str,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> StreamingResponse:
        return recording_bundle_response(runtime, run_id, caller)

    @router.patch("/v1/recordings/{run_id}")
    def update_recording(
        run_id: str,
        body: UpdateRecordingRequest,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.update_recording(
            run_id=run_id,
            user=caller.username,
            ingress=caller.ingress,
            pinned=body.pinned,
            note=body.note,
        )
        return ok_payload(caller, result)

    @router.delete("/v1/recordings/{run_id}")
    def delete_recording(
        run_id: str,
        force: bool = Query(default=False),
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.delete_recording(
            run_id=run_id,
            user=caller.username,
            ingress=caller.ingress,
            force=force,
        )
        return ok_payload(caller, result)

    return router
