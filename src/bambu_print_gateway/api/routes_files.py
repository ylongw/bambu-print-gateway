# SPDX-License-Identifier: AGPL-3.0-or-later
"""Printer file management, streaming download, project inspection, and chunked upload routes."""

from __future__ import annotations

import asyncio
import hashlib
import os
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Depends, File, Form, Query, Request, Response, UploadFile
from fastapi.responses import StreamingResponse
from starlette.background import BackgroundTask

from ..engine import GatewayError, make_remote_name
from ..security import AuthenticatedCaller
from ..state import now_cst_iso
from .models import UploadInitRequest, ok_payload, spool_upload_to_tempfile

if TYPE_CHECKING:
    from ..app import GatewayRuntime


def build_files_router(
    runtime: GatewayRuntime,
    *,
    require_caller: Callable[..., AuthenticatedCaller],
    heavy_op_sem: asyncio.Semaphore,
) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/printer/files")
    def printer_files(
        printer: str | None = Query(default=None),
        storage: str | None = Query(default=None),
        kind: str = Query(default="model"),
        path: str = Query(default="/"),
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.list_files(
            printer_name=printer, storage=storage, kind=kind, path=path
        )
        return ok_payload(caller, result)

    @router.get("/v1/printer/files/meta")
    def printer_file_meta(
        remote_file: str = Query(..., min_length=1, max_length=200),
        printer: str | None = Query(default=None),
        storage: str | None = Query(default=None),
        size: int | None = Query(default=None, ge=1),
        mtime: int | None = Query(default=None, ge=0),
        refresh: bool = Query(default=False),
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.get_file_meta(
            printer_name=printer,
            remote_file=remote_file,
            storage=storage,
            size=size,
            mtime=mtime,
            refresh=refresh,
        )
        return ok_payload(caller, result)

    @router.get("/v1/printer/files/preview")
    def printer_file_preview(
        remote_file: str = Query(..., min_length=1, max_length=200),
        plate: int = Query(default=1, ge=1, le=99),
        printer: str | None = Query(default=None),
        storage: str | None = Query(default=None),
        size: int | None = Query(default=None, ge=1),
        mtime: int | None = Query(default=None, ge=0),
        refresh: bool = Query(default=False),
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> Response:
        png_bytes, cache_hit = runtime.engine.get_file_preview(
            printer_name=printer,
            remote_file=remote_file,
            plate=plate,
            storage=storage,
            size=size,
            mtime=mtime,
            refresh=refresh,
        )
        return Response(
            content=png_bytes,
            media_type="image/png",
            headers={
                "X-Gateway-Ingress": caller.ingress,
                "X-Preview-Cache": "hit" if cache_hit else "miss",
                "Cache-Control": "private, max-age=300",
            },
        )

    @router.get("/v1/printer/files/download")
    def download_printer_file(
        remote_file: str | None = Query(default=None, max_length=260),
        latest: bool = Query(default=False),
        printer: str | None = Query(default=None),
        storage: str | None = Query(default=None),
        kind: str = Query(default="timelapse"),
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> StreamingResponse:
        meta, stream, media_type, headers = runtime.engine.download_file(
            printer_name=printer,
            remote_file=remote_file,
            latest=latest,
            storage=storage,
            kind=kind,
            user=caller.username,
            ingress=caller.ingress,
        )

        def _finalize_download() -> None:
            close_fn = getattr(stream, "close", None)
            if callable(close_fn):
                close_fn()
            completed = bool(getattr(stream, "completed", True))
            err_msg = getattr(stream, "error", None)
            bytes_sent = getattr(stream, "bytes_sent", meta.get("size"))
            runtime.state.append_audit(
                ingress=caller.ingress,
                user=caller.username,
                printer=printer or runtime.config.server.default_printer,
                action="download_file",
                ok=completed and not err_msg,
                detail={
                    "remote_path": meta.get("path"),
                    "storage": meta.get("storage"),
                    "kind": meta.get("kind"),
                    "size": meta.get("size"),
                    "bytes_sent": bytes_sent,
                    "completed": completed,
                    **({"error": err_msg} if err_msg else {}),
                },
            )

        return StreamingResponse(
            stream,
            media_type=media_type,
            headers=headers,
            background=BackgroundTask(_finalize_download),
        )

    @router.delete("/v1/printer/files")
    def delete_printer_file(
        remote_file: str = Query(..., min_length=1, max_length=260),
        printer: str | None = Query(default=None),
        storage: str | None = Query(default=None),
        kind: str = Query(default="model"),
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.delete_file(
            printer_name=printer,
            remote_file=remote_file,
            user=caller.username,
            ingress=caller.ingress,
            storage=storage,
            kind=kind,
        )
        return ok_payload(caller, result)

    @router.post("/v1/projects/inspect")
    async def inspect_project(
        file: UploadFile = File(...),
        printer: str | None = Form(default=None),
        plate: int = Form(default=1),
        allow_brim: bool = Form(default=False),
        allow_plate_mismatch: bool = Form(default=False),
        allow_quality_warnings: bool = Form(default=False),
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        temp_path = await spool_upload_to_tempfile(
            file,
            target_dir=runtime.state.uploads_root,
            max_bytes=runtime.config.server.max_upload_bytes,
        )
        try:
            async with heavy_op_sem:
                result = await asyncio.to_thread(
                    runtime.engine.inspect_project_file,
                    temp_path,
                    printer_name=printer,
                    plate=plate,
                    allow_brim=allow_brim,
                    allow_plate_mismatch=allow_plate_mismatch,
                    allow_quality_warnings=allow_quality_warnings,
                )
            return ok_payload(caller, result)
        finally:
            temp_path.unlink(missing_ok=True)

    @router.post("/v1/projects/upload")
    async def upload_project(
        file: UploadFile = File(...),
        printer: str | None = Form(default=None),
        name: str | None = Form(default=None),
        plate: int = Form(default=1),
        allow_brim: bool = Form(default=False),
        allow_plate_mismatch: bool = Form(default=False),
        allow_quality_warnings: bool = Form(default=False),
        storage: str | None = Form(default=None),
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        temp_path = await spool_upload_to_tempfile(
            file,
            target_dir=runtime.state.uploads_root,
            max_bytes=runtime.config.server.max_upload_bytes,
        )
        try:
            async with heavy_op_sem:
                result = await asyncio.to_thread(
                    runtime.engine.upload_project_file,
                    temp_path,
                    original_name=name or file.filename or "model.gcode.3mf",
                    printer_name=printer,
                    user=caller.username,
                    ingress=caller.ingress,
                    plate=plate,
                    allow_brim=allow_brim,
                    allow_plate_mismatch=allow_plate_mismatch,
                    allow_quality_warnings=allow_quality_warnings,
                    storage=storage,
                )
            return ok_payload(caller, result)
        finally:
            temp_path.unlink(missing_ok=True)

    @router.post("/v1/uploads/init")
    def upload_init(
        body: UploadInitRequest,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        printer = runtime.engine.get_printer(body.printer)
        resolved_storage = runtime.engine._resolve_storage(printer, body.storage)
        if body.total_bytes > runtime.config.server.max_upload_bytes:
            raise GatewayError(
                f"文件超出大小上限 ({runtime.config.server.max_upload_bytes // (1024 * 1024)} MiB)",
                status_code=413,
                code="FILE_TOO_LARGE",
            )
        remote_name = make_remote_name(caller.username, body.sha256.lower(), body.filename)
        session = runtime.state.create_upload_session(
            owner=caller.username,
            printer=printer.name,
            remote_name=remote_name,
            total_bytes=body.total_bytes,
            chunk_size=runtime.config.server.chunk_size_bytes,
            expected_sha256=body.sha256.lower(),
            plate=body.plate,
            allow_brim=body.allow_brim,
            allow_plate_mismatch=body.allow_plate_mismatch,
            allow_quality_warnings=body.allow_quality_warnings,
            ttl_seconds=runtime.config.server.upload_session_ttl_seconds,
            storage=resolved_storage,
        )
        total_chunks = (session.total_bytes + session.chunk_size - 1) // session.chunk_size
        return ok_payload(
            caller,
            {
                "upload_id": session.upload_id,
                "remote_name": session.remote_name,
                "storage": resolved_storage,
                "chunk_size": session.chunk_size,
                "total_chunks": total_chunks,
            },
        )

    @router.put("/v1/uploads/{upload_id}/chunks/{index}")
    async def upload_chunk(
        upload_id: str,
        index: int,
        request: Request,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        session = runtime.state.get_upload_session(upload_id)
        if session is None:
            raise GatewayError("上传会话不存在或已过期", status_code=404, code="SESSION_NOT_FOUND")
        if session.owner != caller.username:
            raise GatewayError("无权写入他人创建的上传会话", status_code=403, code="SESSION_FORBIDDEN")
        if session.status != "open":
            raise GatewayError(
                "上传会话正在合并提交中，不能再写入分片",
                status_code=409,
                code="SESSION_ASSEMBLING",
            )
        total_chunks = (session.total_bytes + session.chunk_size - 1) // session.chunk_size
        if not 0 <= index < total_chunks:
            raise GatewayError("分片索引越界", status_code=400, code="INVALID_CHUNK_INDEX")
        expected_len = (
            session.total_bytes - index * session.chunk_size
            if index == total_chunks - 1
            else session.chunk_size
        )
        session.session_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        chunk_file = session.session_dir / f"chunk_{index:06d}.part"
        hasher = hashlib.sha256()
        received = 0
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                dir=session.session_dir, prefix=f".chunk_{index:06d}-", delete=False
            ) as tmp_stream:
                tmp_path = Path(tmp_stream.name)
                async for piece in request.stream():
                    if not piece:
                        continue
                    received += len(piece)
                    if received > expected_len:
                        raise GatewayError(
                            f"分片长度超出预期：expected={expected_len}, actual>={received}",
                            status_code=400,
                            code="CHUNK_SIZE_MISMATCH",
                        )
                    tmp_stream.write(piece)
                    hasher.update(piece)
            if received != expected_len:
                raise GatewayError(
                    f"分片长度不匹配：expected={expected_len}, actual={received}",
                    status_code=400,
                    code="CHUNK_SIZE_MISMATCH",
                )
            os.replace(tmp_path, chunk_file)
            tmp_path = None
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)
        return {
            "ok": True,
            "time": now_cst_iso(),
            "upload_id": upload_id,
            "index": index,
            "bytes": received,
            "sha256": hasher.hexdigest(),
        }

    @router.post("/v1/uploads/{upload_id}/complete")
    async def upload_complete(
        upload_id: str,
        allow_plate_mismatch: bool | None = Query(default=None),
        allow_quality_warnings: bool | None = Query(default=None),
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        async with heavy_op_sem:
            result = await asyncio.to_thread(
                runtime.engine.assemble_and_upload_session,
                upload_id=upload_id,
                allow_plate_mismatch=allow_plate_mismatch,
                allow_quality_warnings=allow_quality_warnings,
                user=caller.username,
                ingress=caller.ingress,
            )
        return ok_payload(caller, result)

    return router
