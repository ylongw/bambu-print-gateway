# SPDX-License-Identifier: AGPL-3.0-or-later
"""Authenticated physical print quality reports and evidence."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any, Literal

from fastapi import APIRouter, Depends, File, Form, Header, Query, Response, UploadFile
from fastapi.responses import StreamingResponse

from ..feedback import MAX_PHOTO_BYTES, TriageStatus, Verdict
from ..security import AuthenticatedCaller
from .models import CreateFeedbackRequest, UpdateFeedbackRequest, ok_payload
from .routes_recordings import recording_bundle_response

if TYPE_CHECKING:
    from ..app import GatewayRuntime


def build_feedback_router(
    runtime: GatewayRuntime,
    *,
    require_caller: Callable[..., AuthenticatedCaller],
) -> APIRouter:
    router = APIRouter(prefix="/v1/feedback")
    engine = runtime.engine

    @router.post("")
    def create_feedback(
        body: CreateFeedbackRequest,
        x_caller: str = Header(default=""),
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = engine.create_feedback(
            printer_name=body.printer,
            user=caller.username,
            ingress=caller.ingress,
            source_host=body.source_host.strip() or x_caller,
            **body.model_dump(exclude={"printer", "source_host"}),
        )
        return ok_payload(caller, result)

    @router.get("")
    def list_feedback(
        printer: str | None = None,
        run_id: str | None = None,
        triage_status: TriageStatus | Literal["all"] = "all",
        verdict: Verdict | Literal["all"] = "all",
        limit: int = Query(default=30, ge=1, le=200),
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = engine.list_feedback(
            printer_name=printer,
            run_id=run_id,
            triage_status=triage_status,
            verdict=verdict,
            limit=limit,
        )
        return ok_payload(caller, result)

    @router.get("/{feedback_id}")
    def get_feedback(
        feedback_id: str, caller: AuthenticatedCaller = Depends(require_caller)
    ) -> dict[str, Any]:
        return ok_payload(caller, engine.get_feedback(feedback_id))

    @router.post("/{feedback_id}/photos")
    def upload_photo(
        feedback_id: str,
        file: UploadFile = File(...),
        label: str = Form(default="", max_length=120),
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = engine.add_feedback_photo(
            feedback_id,
            user=caller.username,
            ingress=caller.ingress,
            label=label.strip() or file.filename or "photo",
            data=file.file.read(MAX_PHOTO_BYTES + 1),
        )
        return ok_payload(caller, result)

    @router.get("/{feedback_id}/photos/{filename}")
    def get_photo(
        feedback_id: str, filename: str, caller: AuthenticatedCaller = Depends(require_caller)
    ) -> Response:
        data, media_type = engine.feedback_store.read_photo(feedback_id, filename)
        return Response(
            data,
            media_type=media_type,
            headers={
                "Cache-Control": "private, max-age=300",
                "X-Gateway-Ingress": caller.ingress,
                "X-Content-Type-Options": "nosniff",
            },
        )

    @router.get("/{feedback_id}/bundle.zip")
    def get_bundle(
        feedback_id: str, caller: AuthenticatedCaller = Depends(require_caller)
    ) -> StreamingResponse:
        item = engine.feedback_store.get(feedback_id)
        return recording_bundle_response(runtime, item["run_id"], caller)

    @router.patch("/{feedback_id}")
    def update_feedback(
        feedback_id: str,
        body: UpdateFeedbackRequest,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = engine.update_feedback(
            feedback_id,
            changes=body.model_dump(exclude_none=True),
            user=caller.username,
            ingress=caller.ingress,
        )
        return ok_payload(caller, result)

    @router.delete("/{feedback_id}")
    def delete_feedback(
        feedback_id: str,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = engine.delete_feedback(feedback_id, user=caller.username, ingress=caller.ingress)
        return ok_payload(caller, result)

    return router
