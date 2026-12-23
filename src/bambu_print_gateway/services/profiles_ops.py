# SPDX-License-Identifier: AGPL-3.0-or-later
"""Calibration lookup and per-printer physical plate registration."""

from __future__ import annotations

from typing import Any

from bambu_lan_cli.errors import AckTimeout

from ..profiles import filament_key, plate_details, resolve_profile
from ..state import PrinterBusyError


class ProfileEngineMixin:
    def get_active_plate(self, printer_name: str | None) -> dict[str, Any]:
        printer = self.get_printer(printer_name)
        record = self.state.get_active_plate(printer.name) or {
            "printer": printer.name,
            "plate_id": printer.default_plate,
            "updated_by": "config",
            "updated_at": None,
            "note": None,
        }
        return {**record, **plate_details(record["plate_id"], self.config.profiles)}

    def set_active_plate(
        self,
        *,
        printer_name: str | None,
        plate_id: str,
        user: str,
        ingress: str,
        note: str | None,
        sync_marker_detector: bool,
    ) -> dict[str, Any]:
        from ..engine import GatewayError

        printer = self.get_printer(printer_name)
        plate_details(plate_id, self.config.profiles)
        try:
            with self.locks.acquire(printer.name, user, "set_plate"):
                self.state.set_active_plate(
                    printer=printer.name, plate_id=plate_id, updated_by=user, note=note
                )
                result = self.get_active_plate(printer.name)
                self.state.append_audit(
                    ingress=ingress,
                    user=user,
                    printer=printer.name,
                    action="set_plate",
                    ok=True,
                    detail={"plate_id": plate_id, "sync_marker_detector": sync_marker_detector},
                )
        except PrinterBusyError as exc:
            raise GatewayError(str(exc), status_code=409, code="PRINTER_LOCKED") from None

        # The CLI bridge acquires the same printer mutex. Commit registration before dispatch.
        sync = {"attempted": sync_marker_detector, "ok": None, "detail": None}
        if sync_marker_detector:
            action = "enable" if result["recommended_marker_detector"] else "disable"
            try:
                self.run_cli_command(
                    printer_name=printer.name,
                    user=user,
                    ingress=ingress,
                    execute=True,
                    argv=["xcam", "buildplate_marker_detector", action],
                    expected_plate_id=plate_id,
                )
                sync.update(ok=True, detail=action)
            except (GatewayError, OSError, AckTimeout) as exc:
                reason = exc.code if isinstance(exc, GatewayError) else type(exc).__name__
                sync.update(ok=False, detail=f"{reason}，识别码检测状态未确认，设置可能已生效")
        return {**result, "marker_detector_sync": sync}

    def list_profiles(self, printer_name: str | None) -> dict:
        return {**self.profiles.snapshot(), "active_plate": self.get_active_plate(printer_name)}

    def resolve_profile(self, printer_name: str | None, **kwargs: Any) -> dict:
        return resolve_profile(
            self.profiles.snapshot(), self.get_active_plate(printer_name), **kwargs
        )

    def profile_tolerances(self, filament: str | None) -> dict:
        data = self.profiles.snapshot()
        tables = data["tolerances"]
        if filament is not None:
            key = filament_key(data, filament)
            tables = {key: tables[key]} if key in tables else {}
        return {"profile_revision": data["profile_revision"], "tolerances": tables}

    def update_profiles(self, patch: dict | None, *, user: str, ingress: str) -> dict:
        data = self.profiles.update(patch)
        self.state.append_audit(
            ingress=ingress,
            user=user,
            printer=None,
            action="reset_profiles" if patch is None else "update_profiles",
            ok=True,
            detail={"profile_revision": data["profile_revision"]},
        )
        return data
