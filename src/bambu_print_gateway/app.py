# SPDX-License-Identifier: AGPL-3.0-or-later
"""FastAPI application factory for LAN (18090) and WAN (18091) listeners."""

from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from . import __version__
from .agent_assets import get_tool_sha256
from .api.routes_agent import build_agent_router
from .api.routes_feedback import build_feedback_router
from .api.routes_filaments import build_filaments_router
from .api.routes_files import build_files_router
from .api.routes_jobs import build_jobs_router
from .api.routes_printer import build_printer_router
from .api.routes_profiles import build_profiles_router
from .api.routes_recordings import build_recordings_router
from .api.routes_schedules import build_schedules_router
from .config import GatewayConfig
from .engine import GatewayEngine, GatewayError
from .feedback import FeedbackError
from .profiles import ProfileError
from .security import (
    AuthenticatedCaller,
    CloudflareAccessVerifier,
    TokenAuthenticator,
    authenticate_request,
)
from .state import GatewayStateStore, PrinterLockManager, now_cst_iso

_LOG = logging.getLogger("bambu_print_gateway")
if not _LOG.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(message)s"))
    _LOG.addHandler(_handler)
    _LOG.setLevel(logging.INFO)
    _LOG.propagate = False


@dataclass
class GatewayRuntime:
    config: GatewayConfig
    state: GatewayStateStore
    locks: PrinterLockManager
    engine: GatewayEngine
    token_auth: TokenAuthenticator
    cf_verifier: CloudflareAccessVerifier

    @classmethod
    def from_config(
        cls,
        config: GatewayConfig,
        *,
        cf_verifier: CloudflareAccessVerifier | None = None,
    ) -> GatewayRuntime:
        state = GatewayStateStore(config.server.state_dir)
        locks = PrinterLockManager()
        engine = GatewayEngine(config, state, locks)
        token_auth = TokenAuthenticator(config.users)
        verifier = cf_verifier or CloudflareAccessVerifier(config.cloudflare_access)
        return cls(
            config=config,
            state=state,
            locks=locks,
            engine=engine,
            token_auth=token_auth,
            cf_verifier=verifier,
        )


def create_app(runtime: GatewayRuntime, *, ingress: str = "lan") -> FastAPI:
    if ingress not in ("lan", "wan"):
        raise ValueError("ingress must be 'lan' or 'wan'")
    heavy_op_sem = asyncio.Semaphore(1)

    # Disable unauthenticated docs/openapi endpoints; serve schema only via /v1/agent/openapi.json.
    app = FastAPI(
        title="Bambu Print Gateway",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.middleware("http")
    async def _tool_fingerprints(request: Request, call_next):
        response = await call_next(request)
        # A deploy can change the file between rendering a download and sending its headers.
        download = request.scope["path"].rsplit("/", 1)[-1]
        if download == "p2s.py":
            download = "p2s_client.py"
        for name, header in (
            ("p2s_client.py", "X-Gateway-Client-Sha256"),
            ("p2s_slice.py", "X-Gateway-Slicer-Sha256"),
        ):
            digest = response.headers.get("X-Tool-SHA256") if download == name else None
            digest = digest or get_tool_sha256(name, runtime.config)
            if digest:
                response.headers[header] = digest[:16]
        return response

    @app.exception_handler(GatewayError)
    async def _handle_gateway_error(request: Request, exc: GatewayError) -> JSONResponse:
        ts = now_cst_iso()
        lvl = "ERROR" if exc.status_code >= 500 else "WARN"
        caller_hdr = re.sub(r"[^a-zA-Z0-9._-]", "", (request.headers.get("x-caller") or ""))[:32] or "-"
        hint_part = f" | 建议: {exc.hint}" if exc.hint else ""
        _LOG.warning(
            "%s [%s] [%s] caller=%s %s %s -> %d %s: %s%s",
            ts,
            lvl,
            ingress,
            caller_hdr,
            request.method,
            request.url.path,
            exc.status_code,
            exc.code,
            exc.message,
            hint_part,
        )
        payload: dict[str, Any] = {
            "ok": False,
            "time": ts,
            "code": exc.code,
            "error": exc.message,
        }
        if exc.hint:
            payload["hint"] = exc.hint
        if exc.detail:
            payload["detail"] = exc.detail
        return JSONResponse(status_code=exc.status_code, content=payload)

    @app.exception_handler(FeedbackError)
    async def _handle_feedback_error(_request: Request, exc: FeedbackError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"ok": False, "time": now_cst_iso(), "error": str(exc), "code": exc.code},
        )

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        if request.url.path.startswith("/v1/feedback"):
            # Validation errors otherwise echo submitted notes, labels and multipart data.
            return await _handle_feedback_error(
                request, FeedbackError("质量反馈参数无效", "INVALID_FEEDBACK")
            )
        return await request_validation_exception_handler(request, exc)

    @app.exception_handler(ProfileError)
    async def _handle_profile_error(request: Request, exc: ProfileError) -> JSONResponse:
        return await _handle_gateway_error(
            request, GatewayError(str(exc), status_code=422, code="INVALID_PROFILE")
        )

    @app.exception_handler(HTTPException)
    async def _handle_http_exception(_request: Request, exc: HTTPException) -> JSONResponse:
        ts = now_cst_iso()
        msg = exc.detail if isinstance(exc.detail, str) else str(exc.detail)
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "ok": False,
                "time": ts,
                "code": f"HTTP_{exc.status_code}",
                "error": msg,
                "detail": exc.detail,
            },
            headers=exc.headers,
        )

    def require_caller(request: Request) -> AuthenticatedCaller:
        return authenticate_request(
            request,
            ingress=ingress,
            auth_mode=runtime.config.auth.mode,
            token_auth=runtime.token_auth,
            cf_verifier=runtime.cf_verifier,
        )

    app.include_router(build_agent_router(runtime, require_caller=require_caller))
    app.include_router(build_profiles_router(runtime, require_caller=require_caller))
    app.include_router(
        build_printer_router(runtime, ingress=ingress, require_caller=require_caller)
    )
    app.include_router(
        build_files_router(
            runtime, require_caller=require_caller, heavy_op_sem=heavy_op_sem
        )
    )
    app.include_router(build_jobs_router(runtime, require_caller=require_caller))
    app.include_router(build_schedules_router(runtime, require_caller=require_caller))
    app.include_router(build_filaments_router(runtime, require_caller=require_caller))
    app.include_router(build_recordings_router(runtime, require_caller=require_caller))
    app.include_router(build_feedback_router(runtime, require_caller=require_caller))

    return app
