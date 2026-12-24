# SPDX-License-Identifier: AGPL-3.0-or-later
"""Print black-box recording query, metadata, frame, markdown, and bundle operations."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from ..recorder import VALID_RECORDING_STATUSES, is_safe_frame_name, is_valid_run_id


def _eng() -> Any:
    return sys.modules["bambu_print_gateway.engine"]


class RecordingEngineMixin:
    """Black-box recording query, pin/note, export, and delete operations for GatewayEngine."""

    # --- Print black-box recordings ---
    def get_recorder_health(self) -> dict[str, Any]:
        return {"recorder": self.recorder.health()}

    def list_recordings(
        self,
        *,
        printer_name: str | None = None,
        status: str = "all",
        abnormal_only: bool = False,
        pinned_only: bool = False,
        limit: int = 30,
    ) -> dict[str, Any]:
        pname = self.get_printer(printer_name).name if printer_name else None
        st = str(status or "all").strip().lower()
        if st != "all" and st not in VALID_RECORDING_STATUSES:
            raise _eng().GatewayError(
                f"无效的 status：{status!r}，可选 all 或 {sorted(VALID_RECORDING_STATUSES)}",
                status_code=400,
                code="INVALID_RECORDING_STATUS",
            )
        items, counts = self.recording_store.list_runs(
            printer=pname,
            status=st,
            abnormal_only=abnormal_only,
            pinned_only=pinned_only,
            limit=limit,
        )
        return {
            "printer": pname or "all",
            "counts": counts,
            "recordings": items,
            "recorder": self.recorder.health(),
        }

    def get_recording(
        self,
        run_id: str,
        *,
        include_telemetry: bool = False,
        include_events: bool = True,
        telemetry_limit: int = 500,
    ) -> dict[str, Any]:
        if not is_valid_run_id(run_id):
            raise _eng().GatewayError("非法的 run_id 格式", status_code=400, code="INVALID_RUN_ID")
        detail = self.recording_store.get_run(
            run_id,
            include_telemetry=include_telemetry,
            include_events=include_events,
            telemetry_limit=telemetry_limit,
        )
        if detail is None:
            raise _eng().GatewayError(
                f"未找到打印记录：{run_id}",
                status_code=404,
                code="RECORDING_NOT_FOUND",
            )
        return detail

    def get_recording_frame(self, run_id: str, filename: str) -> tuple[bytes, str]:
        if not is_valid_run_id(run_id):
            raise _eng().GatewayError("非法的 run_id 格式", status_code=400, code="INVALID_RUN_ID")
        if not is_safe_frame_name(filename):
            raise _eng().GatewayError("非法的帧文件名", status_code=400, code="INVALID_FILENAME")
        res = self.recording_store.read_frame(run_id, filename)
        if res is None:
            raise _eng().GatewayError(
                f"未找到记录 {run_id} 的帧文件：{filename}",
                status_code=404,
                code="FRAME_NOT_FOUND",
            )
        return res

    def get_recording_case_markdown(self, run_id: str) -> str:
        if not is_valid_run_id(run_id):
            raise _eng().GatewayError("非法的 run_id 格式", status_code=400, code="INVALID_RUN_ID")
        md = self.recording_store.render_case_markdown(run_id)
        if md is None:
            raise _eng().GatewayError(
                f"未找到打印记录：{run_id}",
                status_code=404,
                code="RECORDING_NOT_FOUND",
            )
        return md

    def get_recording_bundle_zip_file(self, run_id: str) -> tuple[Path, str]:
        if not is_valid_run_id(run_id):
            raise _eng().GatewayError("非法的 run_id 格式", status_code=400, code="INVALID_RUN_ID")
        res = self.recording_store.build_bundle_zip_file(run_id)
        if res is None:
            raise _eng().GatewayError(
                f"未找到打印记录：{run_id}",
                status_code=404,
                code="RECORDING_NOT_FOUND",
            )
        return res

    def get_recording_bundle_zip(self, run_id: str) -> tuple[bytes, str]:
        if not is_valid_run_id(run_id):
            raise _eng().GatewayError("非法的 run_id 格式", status_code=400, code="INVALID_RUN_ID")
        res = self.recording_store.build_bundle_zip(run_id)
        if res is None:
            raise _eng().GatewayError(
                f"未找到打印记录：{run_id}",
                status_code=404,
                code="RECORDING_NOT_FOUND",
            )
        return res

    def update_recording(
        self,
        *,
        run_id: str,
        user: str,
        ingress: str,
        pinned: bool | None = None,
        note: str | None = None,
    ) -> dict[str, Any]:
        if not is_valid_run_id(run_id):
            raise _eng().GatewayError("非法的 run_id 格式", status_code=400, code="INVALID_RUN_ID")
        if pinned is None and note is None:
            raise _eng().GatewayError("至少需要提供 pinned 或 note 之一", status_code=400, code="EMPTY_UPDATE")
        updated = self.recording_store.update_metadata(run_id, pinned=pinned, note=note)
        if updated is None:
            raise _eng().GatewayError(
                f"未找到打印记录：{run_id}",
                status_code=404,
                code="RECORDING_NOT_FOUND",
            )
        self.state.append_audit(
            ingress=ingress,
            user=user,
            printer=updated.get("printer"),
            action="recording_update",
            ok=True,
            detail={"run_id": run_id, "pinned": updated.get("pinned")},
        )
        return {"recording": updated}

    def delete_recording(
        self,
        *,
        run_id: str,
        user: str,
        ingress: str,
        force: bool = False,
    ) -> dict[str, Any]:
        if not is_valid_run_id(run_id):
            raise _eng().GatewayError("非法的 run_id 格式", status_code=400, code="INVALID_RUN_ID")
        ok, code = self.recording_store.delete_run(run_id, force=force)
        if not ok:
            if code == "NOT_FOUND":
                raise _eng().GatewayError(f"未找到打印记录：{run_id}", status_code=404, code="RECORDING_NOT_FOUND")
            if code == "RECORDING_ACTIVE":
                raise _eng().GatewayError("该打印记录正在进行中，无法删除", status_code=409, code="RECORDING_ACTIVE")
            if code == "RECORDING_HAS_OPEN_FEEDBACK":
                raise _eng().GatewayError(
                    "该记录有待处理的质量反馈，强制删除会一并清除反馈和照片",
                    status_code=409, code=code,
                )
            if code == "RECORDING_PINNED":
                raise _eng().GatewayError(
                    "该记录已加星保护（pinned），如需删除请先取消加星或传 force=true",
                    status_code=409,
                    code="RECORDING_PINNED",
                )
            raise _eng().GatewayError("删除记录失败", status_code=409, code=code)
        self.state.append_audit(
            ingress=ingress,
            user=user,
            printer=None,
            action="recording_delete",
            ok=True,
            detail={"run_id": run_id, "force": force},
        )
        return {"run_id": run_id, "deleted": True}
