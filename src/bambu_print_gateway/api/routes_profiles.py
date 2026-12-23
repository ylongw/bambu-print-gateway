# SPDX-License-Identifier: AGPL-3.0-or-later
"""Gateway-hosted calibration profiles for local P2S slicing."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Depends

from ..security import AuthenticatedCaller
from .models import ok_payload

if TYPE_CHECKING:
    from ..app import GatewayRuntime


def build_profiles_router(
    runtime: GatewayRuntime,
    *,
    require_caller: Callable[..., AuthenticatedCaller],
) -> APIRouter:
    router = APIRouter(prefix="/v1/profiles")

    @router.get("")
    def profiles(
        printer: str | None = None,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        return ok_payload(caller, runtime.engine.list_profiles(printer))

    @router.get("/resolve")
    def resolve(
        filament: str = "petg-matte",
        plate: str = "auto",
        scenario: str = "structural",
        process: str | None = None,
        printer: str | None = None,
        bed_temp: int | None = None,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.resolve_profile(
            printer,
            filament=filament,
            plate=plate,
            scenario=scenario,
            process=process,
            bed_temp=bed_temp,
        )
        return ok_payload(caller, result)

    @router.get("/tolerances")
    def tolerances(
        filament: str | None = None,
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        return ok_payload(caller, runtime.engine.profile_tolerances(filament))

    @router.put("/overrides")
    def update(
        body: dict[str, Any],
        caller: AuthenticatedCaller = Depends(require_caller),
    ) -> dict[str, Any]:
        result = runtime.engine.update_profiles(body, user=caller.username, ingress=caller.ingress)
        return ok_payload(caller, result)

    @router.delete("/overrides")
    def reset(caller: AuthenticatedCaller = Depends(require_caller)) -> dict[str, Any]:
        result = runtime.engine.update_profiles(None, user=caller.username, ingress=caller.ingress)
        return ok_payload(caller, result)

    return router
