# SPDX-License-Identifier: AGPL-3.0-or-later
"""Quality feedback linked to recorded prints and authenticated gateway callers."""

from __future__ import annotations

import sys
from typing import Any

from ..feedback import FeedbackError, Verdict


def _eng() -> Any:
    return sys.modules["bambu_print_gateway.engine"]


def _summary(recording: dict[str, Any]) -> dict[str, Any]:
    return {
        key: recording.get(key)
        for key in (
            "run_id",
            "printer",
            "task_name_clean",
            "status",
            "pinned",
            "started_at",
            "finished_at",
            "final_layer",
            "total_layers",
            "start_ams",
            "slice_audit",
            "stats",
            "frames",
        )
    }


class FeedbackEngineMixin:
    def _feedback_audit(self, action: str, item: dict[str, Any], user: str, ingress: str) -> None:
        self.state.append_audit(
            ingress=ingress,
            user=user,
            printer=item["printer"],
            action=action,
            ok=True,
            detail={
                key: item[key] for key in ("feedback_id", "run_id", "verdict", "triage_status")
            },
        )

    def _feedback_recording(self, run_id: str | None, printer_name: str | None) -> dict[str, Any]:
        if run_id in (None, "latest"):
            printer_name = self.get_printer(printer_name).name
            runs, _ = self.recording_store.list_runs(printer=printer_name, limit=1)
            run_id = runs[0]["run_id"] if runs else None
        detail = self.recording_store.get_run(run_id, include_events=False) if run_id else None
        if not detail or (printer_name and detail["recording"]["printer"] != printer_name):
            raise FeedbackError("未找到对应的打印记录", "RECORDING_NOT_FOUND", 404)
        return detail["recording"]

    def create_feedback(
        self,
        *,
        user: str,
        ingress: str,
        verdict: Verdict,
        printer_name: str | None = None,
        run_id: str | None = None,
        defects: list[str] | None = None,
        region: str = "",
        z_mm: str = "",
        note: str = "",
        source_host: str = "",
    ) -> dict[str, Any]:
        recording = self._feedback_recording(run_id, printer_name)
        printer = self.get_printer(recording["printer"])
        fields = _eng()._redact_obj(
            {
                "defects": defects or [],
                "region": region,
                "z_mm": z_mm,
                "note": note,
                "source_host": source_host.strip(),
            },
            printer,
        )
        fields["source_host"] = fields["source_host"][:80]
        item = self.feedback_store.create(recording, verdict=verdict, submitted_by=user, **fields)
        if verdict != "pass":
            recording = self.recording_store.update_metadata(item["run_id"], pinned=True)
            if recording is None:
                raise FeedbackError("打印记录已删除", "RECORDING_NOT_FOUND", 404)
        self._feedback_audit("feedback_submit", item, user, ingress)
        return {"feedback": item, "recording": _summary(recording)}

    def list_feedback(
        self,
        *,
        printer_name: str | None = None,
        run_id: str | None = None,
        triage_status: str = "all",
        verdict: str = "all",
        limit: int = 30,
    ) -> dict[str, Any]:
        printer = self.get_printer(printer_name).name if printer_name else None
        items, counts = self.feedback_store.list_feedback(
            printer=printer,
            run_id=run_id,
            triage_status=triage_status,
            verdict=verdict,
            limit=limit,
        )
        return {"printer": printer or "all", "counts": counts, "feedback": items}

    def get_feedback(self, feedback_id: str) -> dict[str, Any]:
        item = self.feedback_store.get(feedback_id)
        recording = self._feedback_recording(item["run_id"], item["printer"])
        return {"feedback": item, "recording": _summary(recording)}

    def add_feedback_photo(
        self,
        feedback_id: str,
        *,
        data: bytes,
        label: str,
        user: str,
        ingress: str,
    ) -> dict[str, Any]:
        printer = self.get_printer(self.feedback_store.get(feedback_id)["printer"])
        clean = _eng()._redact_obj({"label": label}, printer)
        item = self.feedback_store.add_photo(feedback_id, data, clean["label"])
        self._feedback_audit("feedback_photo", item, user, ingress)
        return {"feedback": item, "photo": item["photos"][-1]}

    def update_feedback(
        self,
        feedback_id: str,
        *,
        changes: dict[str, str],
        user: str,
        ingress: str,
    ) -> dict[str, Any]:
        printer = self.get_printer(self.feedback_store.get(feedback_id)["printer"])
        item = self.feedback_store.update(
            feedback_id,
            user=user,
            changes=_eng()._redact_obj(changes, printer),
        )
        self._feedback_audit("feedback_update", item, user, ingress)
        return {"feedback": item}

    def delete_feedback(self, feedback_id: str, *, user: str, ingress: str) -> dict[str, Any]:
        item = self.feedback_store.delete(feedback_id)
        self._feedback_audit("feedback_delete", item, user, ingress)
        return {"feedback_id": feedback_id, "deleted": True}
