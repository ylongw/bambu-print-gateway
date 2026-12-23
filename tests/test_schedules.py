# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit tests for built-in SQLite scheduled print queue, dispatcher safety, and CLI."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from bambu_print_gateway import engine as engine_mod
from bambu_print_gateway.app import create_app
from bambu_print_gateway.engine import GatewayError
from bambu_print_gateway.scheduler import ScheduleDispatcher, parse_schedule_time

from .conftest import ALICE_TOKEN, BOB_TOKEN, make_sliced_3mf


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_parse_schedule_time_formats_and_bounds():
    base = 1797900000.0  # fixed reference epoch
    iso_cst, ep = parse_schedule_time(delay_minutes=15, now_epoch=base)
    assert iso_cst.endswith("+08:00")
    assert abs(ep - (base + 900)) < 1.0

    iso2, ep2 = parse_schedule_time(run_at="2026-12-22 09:00", now_epoch=base - 86400)
    assert iso2 == "2026-12-22T09:00:00+08:00"
    assert ep2 > base - 86400

    iso_utc, _ = parse_schedule_time(run_at="2026-12-22T01:00:00Z", now_epoch=base - 86400)
    assert iso_utc == "2026-12-22T09:00:00+08:00"

    with pytest.raises(ValueError, match="二选一"):
        parse_schedule_time(run_at="2026-12-22 09:00", delay_minutes=10, now_epoch=base - 86400)
    with pytest.raises(ValueError, match="必须指定"):
        parse_schedule_time(now_epoch=base)
    with pytest.raises(ValueError, match="至少需晚于"):
        parse_schedule_time(run_at="2020-01-01 09:00", now_epoch=base)
    with pytest.raises(ValueError, match="不能超过未来 30 天"):
        parse_schedule_time(delay_minutes=31 * 24 * 60, now_epoch=base)


def test_schedule_crud_conflict_and_file_verification(runtime_pair, monkeypatch):
    runtime, _, _ = runtime_pair
    client = TestClient(create_app(runtime, ingress="lan"))

    usb_files = [
        {"name": "part_a.gcode.3mf", "path": "/media/usb0/part_a.gcode.3mf", "size": 2048}
    ]
    monkeypatch.setattr(
        engine_mod,
        "list_storage_entries",
        lambda _cfg, *, storage, kind="model", timeout=15.0: list(usb_files)
        if storage == "external"
        else [],
    )

    # Missing file rejected at creation time when verify_file=True
    r_missing = client.post(
        "/v1/schedules",
        headers=_auth(ALICE_TOKEN),
        json={"remote_file": "missing.gcode.3mf", "delay_minutes": 30, "storage": "external"},
    )
    assert r_missing.status_code == 404
    assert r_missing.json()["code"] == "REMOTE_FILE_NOT_FOUND"

    # Valid creation resolves external storage and persists pending schedule
    r_ok = client.post(
        "/v1/schedules",
        headers=_auth(ALICE_TOKEN),
        json={
            "remote_file": "part_a.gcode.3mf",
            "delay_minutes": 30,
            "plate": 2,
            "ams_mapping": "0,5",
            "bed_cleared_confirmed": True,
            "on_busy": "wait",
            "note": "明早打印",
        },
    )
    assert r_ok.status_code == 200
    sch = r_ok.json()["schedule"]
    sid = sch["schedule_id"]
    assert sid.startswith("sch_")
    assert sch["status"] == "pending"
    assert sch["owner"] == "alice"
    assert sch["on_busy"] == "wait"
    assert sch["job_params"]["storage"] == "external"
    assert sch["job_params"]["ams_mapping"] == "0,5"
    assert sch["job_params"]["plate"] == 2
    assert sch["note"] == "明早打印"

    # Second schedule within 60 seconds rejected with 409 SCHEDULE_TIME_CONFLICT
    r_dup = client.post(
        "/v1/schedules",
        headers=_auth(BOB_TOKEN),
        json={"remote_file": "part_a.gcode.3mf", "delay_minutes": 30, "verify_file": False},
    )
    assert r_dup.status_code == 409
    assert r_dup.json()["code"] == "SCHEDULE_TIME_CONFLICT"

    # List & get
    r_list = client.get("/v1/schedules?status=pending", headers=_auth(BOB_TOKEN))
    assert r_list.status_code == 200
    assert r_list.json()["counts"]["pending"] == 1
    assert r_list.json()["schedules"][0]["schedule_id"] == sid

    r_get = client.get(f"/v1/schedules/{sid}", headers=_auth(BOB_TOKEN))
    assert r_get.status_code == 200
    assert r_get.json()["schedule"]["schedule_id"] == sid

    # Brief status surfaces pending_schedules
    monkeypatch.setattr(
        engine_mod.bambu_cli,
        "dispatch",
        lambda _cfg, _args: {"print_state": "IDLE", "job": {}},
    )
    r_brief = client.get("/v1/printer/status?brief=true", headers=_auth(ALICE_TOKEN))
    assert r_brief.status_code == 200
    assert len(r_brief.json()["pending_schedules"]) == 1
    assert r_brief.json()["pending_schedules"][0]["schedule_id"] == sid

    # PATCH updates pending schedule (including clearing ams_mapping and changing delay)
    r_patch = client.patch(
        f"/v1/schedules/{sid}",
        headers=_auth(BOB_TOKEN),
        json={"delay_minutes": 60, "ams_mapping": None, "note": "改到一小时后"},
    )
    assert r_patch.status_code == 200
    assert r_patch.json()["schedule"]["job_params"]["ams_mapping"] is None
    assert r_patch.json()["schedule"]["note"] == "改到一小时后"

    # Cancel via DELETE -> status='cancelled', further PATCH returns 409
    r_can = client.delete(f"/v1/schedules/{sid}", headers=_auth(BOB_TOKEN))
    assert r_can.status_code == 200
    assert r_can.json()["schedule"]["status"] == "cancelled"
    assert r_can.json()["schedule"]["cancelled_by"] == "bob"

    r_patch_after = client.patch(
        f"/v1/schedules/{sid}", headers=_auth(ALICE_TOKEN), json={"note": "too late"}
    )
    assert r_patch_after.status_code == 409
    assert r_patch_after.json()["code"] == "SCHEDULE_NOT_EDITABLE"

    # Purge removes cancelled history record
    r_purge = client.delete(f"/v1/schedules/{sid}?purge=true", headers=_auth(ALICE_TOKEN))
    assert r_purge.status_code == 200
    assert r_purge.json()["purged"] is True
    assert client.get(f"/v1/schedules/{sid}", headers=_auth(ALICE_TOKEN)).status_code == 404


def test_dispatcher_fires_once_respects_guards_wait_expiry_ack_and_crash(runtime_pair, monkeypatch):
    runtime, _, _ = runtime_pair
    client = TestClient(create_app(runtime, ingress="lan"))

    printer_state = {"gcode_state": "IDLE"}
    start_calls: list[dict] = []
    next_error: list[GatewayError | None] = [None]

    def fake_start_job(self, **kwargs):
        if next_error[0] is not None:
            err = next_error[0]
            next_error[0] = None
            raise err
        if printer_state["gcode_state"] == "RUNNING":
            raise GatewayError("打印机当前处于 RUNNING 状态", status_code=409, code="PRINTER_NOT_IDLE")
        if printer_state["gcode_state"] == "FINISH" and not kwargs.get("bed_cleared_confirmed"):
            raise GatewayError("需先确认热床已清空", status_code=409, code="BED_CLEAR_REQUIRED")
        start_calls.append(kwargs)
        return {
            "printer": "p2s",
            "storage": kwargs.get("storage") or "external",
            "remote_path": f"/media/usb0/{kwargs['remote_file']}",
            "job": {"owner": kwargs["user"], "remote_file": kwargs["remote_file"]},
        }

    monkeypatch.setattr(engine_mod.GatewayEngine, "start_job", fake_start_job)

    # 1. Normal due execution fires exactly once
    r1 = client.post(
        "/v1/schedules",
        headers=_auth(ALICE_TOKEN),
        json={"remote_file": "job1.gcode.3mf", "delay_minutes": 10, "verify_file": False},
    )
    s1 = r1.json()["schedule"]
    # Before due time -> zero dispatch
    assert runtime.engine.scheduler.tick_once(now_epoch=s1["run_at_epoch"] - 30) == []
    assert start_calls == []
    # At due time -> fires once
    res1 = runtime.engine.scheduler.tick_once(now_epoch=s1["run_at_epoch"] + 1)
    assert len(res1) == 1
    assert res1[0]["status"] == "succeeded"
    assert len(start_calls) == 1
    # Second tick does not re-fire
    assert runtime.engine.scheduler.tick_once(now_epoch=s1["run_at_epoch"] + 10) == []
    assert len(start_calls) == 1

    # 2. FINISH without bed_cleared_confirmed is safely blocked -> failed
    printer_state["gcode_state"] = "FINISH"
    r2 = client.post(
        "/v1/schedules",
        headers=_auth(ALICE_TOKEN),
        json={
            "remote_file": "job2.gcode.3mf",
            "delay_minutes": 15,
            "bed_cleared_confirmed": False,
            "verify_file": False,
        },
    )
    s2 = r2.json()["schedule"]
    res2 = runtime.engine.scheduler.tick_once(now_epoch=s2["run_at_epoch"] + 1)
    assert res2[0]["status"] == "failed"
    assert res2[0]["last_error_code"] == "BED_CLEAR_REQUIRED"

    # 3. on_busy='wait' defers while RUNNING, then runs once printer becomes IDLE
    printer_state["gcode_state"] = "RUNNING"
    r3 = client.post(
        "/v1/schedules",
        headers=_auth(ALICE_TOKEN),
        json={
            "remote_file": "job3.gcode.3mf",
            "delay_minutes": 20,
            "on_busy": "wait",
            "grace_seconds": 600,
            "verify_file": False,
        },
    )
    s3 = r3.json()["schedule"]
    res3a = runtime.engine.scheduler.tick_once(now_epoch=s3["run_at_epoch"] + 1)
    assert res3a[0]["status"] == "pending"
    assert res3a[0]["last_error_code"] == "PRINTER_NOT_IDLE"
    # Printer finishes & clears to IDLE before next retry
    printer_state["gcode_state"] = "IDLE"
    res3b = runtime.engine.scheduler.tick_once(now_epoch=s3["run_at_epoch"] + 40)
    assert res3b[0]["status"] == "succeeded"

    # 4. PRINT_ACK_TIMEOUT -> uncertain (never auto-retried)
    r4 = client.post(
        "/v1/schedules",
        headers=_auth(ALICE_TOKEN),
        json={"remote_file": "job4.gcode.3mf", "delay_minutes": 25, "verify_file": False},
    )
    s4 = r4.json()["schedule"]
    next_error[0] = GatewayError("起印未收到确认", status_code=504, code="PRINT_ACK_TIMEOUT")
    res4 = runtime.engine.scheduler.tick_once(now_epoch=s4["run_at_epoch"] + 1)
    assert res4[0]["status"] == "uncertain"
    assert res4[0]["last_error_code"] == "PRINT_ACK_TIMEOUT"
    assert runtime.engine.scheduler.tick_once(now_epoch=s4["run_at_epoch"] + 60) == []

    # 5. Past grace_seconds -> expired without invoking start_job
    r5 = client.post(
        "/v1/schedules",
        headers=_auth(ALICE_TOKEN),
        json={
            "remote_file": "job5.gcode.3mf",
            "delay_minutes": 30,
            "grace_seconds": 120,
            "verify_file": False,
        },
    )
    s5 = r5.json()["schedule"]
    before_count = len(start_calls)
    res5 = runtime.engine.scheduler.tick_once(now_epoch=s5["run_at_epoch"] + 300)
    assert res5[0]["status"] == "expired"
    assert res5[0]["last_error_code"] == "SCHEDULE_EXPIRED"
    assert len(start_calls) == before_count

    # 6. Crash recovery: leftover `running` row in SQLite becomes `uncertain` on startup
    r6 = client.post(
        "/v1/schedules",
        headers=_auth(ALICE_TOKEN),
        json={"remote_file": "job6.gcode.3mf", "delay_minutes": 35, "verify_file": False},
    )
    sid6 = r6.json()["schedule"]["schedule_id"]
    with sqlite3.connect(runtime.state.db_path) as conn:
        conn.execute("UPDATE scheduled_jobs SET status='running' WHERE schedule_id=?", (sid6,))
    ScheduleDispatcher(runtime.engine, runtime.engine.schedules)
    recovered = runtime.engine.schedules.get(sid6)
    assert recovered is not None
    assert recovered["status"] == "uncertain"
    assert recovered["last_error_code"] == "GATEWAY_RESTARTED_DURING_START"


def test_schedule_run_now_preserves_pending_on_guard_rejection(runtime_pair, monkeypatch):
    runtime, _, _ = runtime_pair
    client = TestClient(create_app(runtime, ingress="lan"))

    r = client.post(
        "/v1/schedules",
        headers=_auth(ALICE_TOKEN),
        json={"remote_file": "early.gcode.3mf", "delay_minutes": 60, "verify_file": False},
    )
    sid = r.json()["schedule"]["schedule_id"]

    # When printer is busy, run-now returns 409 AND keeps schedule pending
    def busy_start(self, **_kw):
        raise GatewayError("打印中", status_code=409, code="PRINTER_NOT_IDLE")

    monkeypatch.setattr(engine_mod.GatewayEngine, "start_job", busy_start)
    r_busy = client.post(f"/v1/schedules/{sid}/run-now", headers=_auth(ALICE_TOKEN))
    assert r_busy.status_code == 409
    still = client.get(f"/v1/schedules/{sid}", headers=_auth(ALICE_TOKEN)).json()["schedule"]
    assert still["status"] == "pending"
    assert still["last_error_code"] == "PRINTER_NOT_IDLE"

    # Once idle, run-now succeeds and marks schedule succeeded
    monkeypatch.setattr(
        engine_mod.GatewayEngine,
        "start_job",
        lambda self, **kw: {
            "printer": "p2s",
            "storage": "external",
            "remote_path": f"/media/usb0/{kw['remote_file']}",
            "job": {"owner": kw["user"]},
        },
    )
    r_go = client.post(f"/v1/schedules/{sid}/run-now", headers=_auth(ALICE_TOKEN))
    assert r_go.status_code == 200
    assert r_go.json()["schedule"]["status"] == "succeeded"


def test_p2s_client_schedule_cli_subcommands(tmp_path: Path, monkeypatch, capsys):
    from bambu_print_gateway.tools import p2s_client

    calls: list[tuple[str, str, dict]] = []

    def fake_request_json(self, method, path, *, query=None, json_body=None, **_kw):
        calls.append((method, path, json_body or query or {}))
        if path == "/v1/schedules" and method == "POST":
            return {"ok": True, "route": "lan", "schedule": {"schedule_id": "sch_112233445566"}}
        return {"ok": True, "route": "lan"}

    def fake_upload(self, file_path, **_kw):
        return {"remote_name": "gw-alice-deadbeef00-demo.gcode.3mf", "storage": "external"}

    monkeypatch.setattr(p2s_client.GatewayClient, "request_json", fake_request_json)
    monkeypatch.setattr(p2s_client.GatewayClient, "upload_file", fake_upload)

    rc = p2s_client.main(["--url", "https://p2s.example.com", "schedule", "list", "--status", "pending"])
    assert rc == 0
    assert calls[-1] == ("GET", "/v1/schedules", {"printer": "p2s", "status": "pending", "limit": 50})
    capsys.readouterr()

    rc = p2s_client.main(
        [
            "--url",
            "https://p2s.example.com",
            "schedule",
            "add",
            "demo.gcode.3mf",
            "--in",
            "90",
            "--ams-mapping",
            "2",
            "--bed-cleared",
            "--on-busy",
            "wait",
            "--note",
            "test",
        ]
    )
    assert rc == 0
    assert calls[-1][0] == "POST"
    assert calls[-1][1] == "/v1/schedules"
    assert calls[-1][2]["delay_minutes"] == 90.0
    assert calls[-1][2]["bed_cleared_confirmed"] is True
    assert calls[-1][2]["on_busy"] == "wait"
    capsys.readouterr()

    pkg = make_sliced_3mf(tmp_path / "demo.gcode.3mf")
    rc = p2s_client.main(
        [
            "--url",
            "https://p2s.example.com",
            "schedule",
            "upload",
            str(pkg),
            "--at",
            "2026-12-22 09:00",
            "--ams-mapping",
            "2",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["schedule"]["schedule_id"] == "sch_112233445566"
    assert calls[-1][2]["remote_file"] == "gw-alice-deadbeef00-demo.gcode.3mf"
    assert calls[-1][2]["verify_file"] is False

    rc = p2s_client.main(
        ["--url", "https://p2s.example.com", "schedule", "update", "sch_112233445566", "--in", "120"]
    )
    assert rc == 0
    assert calls[-1] == ("PATCH", "/v1/schedules/sch_112233445566", {"delay_minutes": 120.0})
    capsys.readouterr()

    rc = p2s_client.main(
        ["--url", "https://p2s.example.com", "schedule", "cancel", "sch_112233445566"]
    )
    assert rc == 0
    assert calls[-1] == ("DELETE", "/v1/schedules/sch_112233445566", {})
    capsys.readouterr()

    rc = p2s_client.main(
        ["--url", "https://p2s.example.com", "schedule", "run-now", "sch_112233445566"]
    )
    assert rc == 0
    assert calls[-1] == ("POST", "/v1/schedules/sch_112233445566/run-now", {})
    assert time.time() > 0
