# SPDX-License-Identifier: AGPL-3.0-or-later
"""Agent-native guide, skill, OpenAPI schema, and single-file tool distribution routes."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse

from .. import __version__
from ..agent_assets import (
    get_tool_content,
    render_agent_guide,
    render_agent_skill,
    tools_manifest,
)
from ..engine import describe_cli_capabilities
from ..security import AuthenticatedCaller
from ..state import now_cst_iso
from .models import ok_payload

if TYPE_CHECKING:
    from ..app import GatewayRuntime


def build_agent_router(
    runtime: GatewayRuntime,
    *,
    require_caller: Callable[..., AuthenticatedCaller],
) -> APIRouter:
    router = APIRouter()

    @router.get("/", response_class=PlainTextResponse)
    @router.get("/guide", response_class=PlainTextResponse)
    def root_guide(caller: AuthenticatedCaller = Depends(require_caller)) -> PlainTextResponse:
        text = render_agent_guide(runtime.config, caller_user=caller.username)
        return PlainTextResponse(text, media_type="text/markdown; charset=utf-8")

    @router.get("/skill", response_class=PlainTextResponse)
    def root_skill(_caller: AuthenticatedCaller = Depends(require_caller)) -> PlainTextResponse:
        text = render_agent_skill(runtime.config)
        return PlainTextResponse(text, media_type="text/markdown; charset=utf-8")

    @router.get("/p2s.py", response_class=PlainTextResponse)
    def short_client(_caller: AuthenticatedCaller = Depends(require_caller)) -> PlainTextResponse:
        content, sha256_hex = get_tool_content("p2s_client.py", runtime.config)
        if content is None:
            raise HTTPException(status_code=404, detail="未找到客户端工具")
        return PlainTextResponse(
            content,
            media_type="text/x-python; charset=utf-8",
            headers={"X-Tool-SHA256": sha256_hex},
        )

    @router.get("/p2s_slice.py", response_class=PlainTextResponse)
    def short_slicer(_caller: AuthenticatedCaller = Depends(require_caller)) -> PlainTextResponse:
        content, sha256_hex = get_tool_content("p2s_slice.py", runtime.config)
        if content is None:
            raise HTTPException(status_code=404, detail="未找到切片脚本")
        return PlainTextResponse(
            content,
            media_type="text/x-python; charset=utf-8",
            headers={"X-Tool-SHA256": sha256_hex},
        )

    @router.get("/v1/agent/guide.md", response_class=PlainTextResponse)
    def agent_guide(caller: AuthenticatedCaller = Depends(require_caller)) -> PlainTextResponse:
        text = render_agent_guide(runtime.config, caller_user=caller.username)
        return PlainTextResponse(text, media_type="text/markdown; charset=utf-8")

    @router.get("/v1/agent/skill.md", response_class=PlainTextResponse)
    def agent_skill(_caller: AuthenticatedCaller = Depends(require_caller)) -> PlainTextResponse:
        text = render_agent_skill(runtime.config)
        return PlainTextResponse(text, media_type="text/markdown; charset=utf-8")

    @router.get("/v1/agent/capabilities.json")
    def agent_capabilities(caller: AuthenticatedCaller = Depends(require_caller)) -> dict[str, Any]:
        return {
            "ok": True,
            "time": now_cst_iso(),
            "version": __version__,
            "user": caller.username,
            "ingress": caller.ingress,
            **describe_cli_capabilities(runtime.config),
        }

    @router.get("/v1/agent/openapi.json")
    def agent_openapi(
        request: Request,
        _caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        return request.app.openapi()

    @router.get("/v1/tools/manifest.json")
    def get_tools_manifest(caller: AuthenticatedCaller = Depends(require_caller)) -> dict[str, Any]:
        return ok_payload(caller, tools_manifest(runtime.config))

    @router.get("/v1/tools/{tool_name}", response_class=PlainTextResponse)
    def download_tool(
        tool_name: str,
        _caller: AuthenticatedCaller = Depends(require_caller),
    ) -> PlainTextResponse:
        if not re.fullmatch(r"[a-zA-Z0-9_.-]+", tool_name):
            raise HTTPException(status_code=400, detail="非法工具名")
        content, sha256_hex = get_tool_content(tool_name, runtime.config)
        if content is None:
            raise HTTPException(status_code=404, detail=f"未找到工具：{tool_name}")
        return PlainTextResponse(
            content,
            media_type="text/x-python; charset=utf-8",
            headers={"X-Tool-SHA256": sha256_hex},
        )

    return router
