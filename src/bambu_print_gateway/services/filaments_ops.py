# SPDX-License-Identifier: AGPL-3.0-or-later
"""Filament inventory, spool calibration, AMS sync, and consumption event operations."""

from __future__ import annotations

import sys
from typing import Any

from bambu_lan_cli.commands import ams_mapping as parse_ams_mapping
from bambu_lan_cli.errors import CliError

from ..config import PrinterEntry
from ..filaments import normalize_task_stem


def _eng() -> Any:
    return sys.modules["bambu_print_gateway.engine"]


class FilamentEngineMixin:
    """Filament stock, spool, AMS sync, and job-event operations for GatewayEngine."""

    def _resolve_weights_for_task(
        self,
        printer: PrinterEntry,
        task_name: str,
        *,
        plate: int | None = None,
        ams_mapping: str | None = None,
    ) -> dict[str, float]:
        """Resolve per-slot filament used_g from active_jobs + PreviewCache metadata."""
        target_stem = normalize_task_stem(task_name)
        remote_file: str | None = None
        eff_plate = plate or 1
        eff_mapping = ams_mapping

        active = self.state.get_active_job(printer.name)
        if active and normalize_task_stem(active.get("remote_file")) == target_stem:
            remote_file = str(active["remote_file"])
            if plate is None:
                eff_plate = int(active.get("plate") or 1)
            if eff_mapping is None:
                eff_mapping = active.get("ams_mapping")
        elif task_name.lower().endswith(".gcode.3mf"):
            remote_file = task_name
        elif target_stem:
            remote_file = f"{target_stem}.gcode.3mf"

        if not remote_file:
            return {}
        meta = self.previews.get_meta(printer.name, remote_file)
        if not meta or not isinstance(meta.get("plates"), list):
            return {}
        plates = meta["plates"]
        plate_info = next(
            (p for p in plates if isinstance(p, dict) and int(p.get("index") or 0) == eff_plate),
            plates[0] if plates else None,
        )
        if not isinstance(plate_info, dict):
            return {}
        filaments = plate_info.get("filaments") or []
        if not filaments or not eff_mapping:
            return {}
        try:
            parsed = parse_ams_mapping(eff_mapping)
        except CliError:
            return {}
        mapped_slots = parsed.get("ams_mapping") or []
        weights: dict[str, float] = {}
        for idx, fil in enumerate(filaments):
            if idx >= len(mapped_slots):
                break
            raw_slot = int(mapped_slots[idx])
            if raw_slot < 0:
                continue
            slot_key = "254" if raw_slot >= 254 else str(raw_slot + 1)
            used_g = float(fil.get("used_g") or 0.0)
            if used_g > 0:
                weights[slot_key] = round(weights.get(slot_key, 0.0) + used_g, 2)
        return weights

    def get_filament_summary(
        self, *, printer_name: str | None = None, include_events: bool = False
    ) -> dict[str, Any]:
        target_printer = self.get_printer(printer_name).name if printer_name else None
        return self.filaments.get_summary(printer=target_printer, include_events=include_events)

    def adjust_filament_stock(
        self, *, user: str, ingress: str, **kwargs: Any
    ) -> dict[str, Any]:
        try:
            sku = self.filaments.adjust_stock(actor=user, **kwargs)
        except ValueError as exc:
            raise _eng().GatewayError(str(exc), status_code=400, code="INVALID_FILAMENT_STOCK") from None
        self.state.append_audit(
            ingress=ingress,
            user=user,
            printer=None,
            action="filament_stock",
            ok=True,
            detail={
                "sku_key": sku.get("sku_key"),
                "unopened_count": sku.get("unopened_count"),
            },
        )
        return {"sku": sku, **self.filaments.get_summary(include_events=False)}

    def adjust_filament_spool(
        self, *, user: str, ingress: str, **kwargs: Any
    ) -> dict[str, Any]:
        try:
            spool = self.filaments.adjust_spool(actor=user, **kwargs)
        except LookupError as exc:
            raise _eng().GatewayError(str(exc), status_code=404, code="SPOOL_NOT_FOUND") from None
        except ValueError as exc:
            raise _eng().GatewayError(str(exc), status_code=400, code="INVALID_SPOOL_ADJUST") from None
        self.state.append_audit(
            ingress=ingress,
            user=user,
            printer=None,
            action="filament_spool_adjust",
            ok=True,
            detail={
                "spool_id": spool.get("spool_id"),
                "sku_key": spool.get("sku_key"),
                "status": spool.get("status"),
                "est_remain_g": spool.get("est_remain_g"),
            },
        )
        return {"spool": spool, **self.filaments.get_summary(include_events=False)}

    def sync_filament_ams(
        self,
        *,
        printer_name: str | None,
        user: str,
        ingress: str,
        pull_live: bool = False,
        trays: list[dict[str, Any]] | None = None,
        print_status: str = "",
        current_stage: str = "",
        consume_unopened: bool = True,
    ) -> dict[str, Any]:
        printer = self.get_printer(printer_name)
        eff_trays = trays
        eff_status = print_status
        eff_stage = current_stage
        if pull_live or eff_trays is None:
            raw_status = self._dispatch_raw(printer, ["status", "--json"])
            eff_trays, live_status, live_stage, _ = _eng()._extract_trays_from_raw_status(raw_status)
            eff_status = eff_status or live_status
            eff_stage = eff_stage or live_stage
        res = self.filaments.sync_ams(
            printer=printer.name,
            trays=eff_trays or [],
            print_status=eff_status,
            current_stage=eff_stage,
            consume_unopened=consume_unopened,
            actor=user,
        )
        self.state.append_audit(
            ingress=ingress,
            user=user,
            printer=printer.name,
            action="filament_sync_ams",
            ok=True,
            detail={
                "pull_live": pull_live or trays is None,
                "consume_unopened": consume_unopened,
                "changes": res.get("changes", []),
            },
        )
        return {"printer": printer.name, **res}

    def record_filament_job_event(
        self,
        *,
        printer_name: str | None,
        user: str,
        ingress: str,
        event: str,
        task_name: str = "",
        result: str | None = None,
        active_slot: int | None = None,
        progress_pct: float = 0.0,
        current_layer: int = 0,
        total_layers: int = 0,
        slot_weights_g: dict[str, float] | None = None,
        trays: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        printer = self.get_printer(printer_name)
        try:
            out = self.filaments.handle_job_event(
                printer=printer.name,
                event=event,
                task_name=task_name,
                result=result,
                active_slot=active_slot,
                progress_pct=progress_pct,
                current_layer=current_layer,
                total_layers=total_layers,
                slot_weights_g=slot_weights_g,
                trays=trays,
                fallback_weights_resolver=lambda tname: self._resolve_weights_for_task(printer, tname),
                actor=user,
            )
        except ValueError as exc:
            raise _eng().GatewayError(str(exc), status_code=400, code="INVALID_JOB_EVENT") from None
        self.state.append_audit(
            ingress=ingress,
            user=user,
            printer=printer.name,
            action=f"filament_job_{event}",
            ok=True,
            detail={
                "task_name": normalize_task_stem(task_name),
                "result": result,
                "deductions": out.get("deductions", []),
            },
        )
        return {"printer": printer.name, **out}

