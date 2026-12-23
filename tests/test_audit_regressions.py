# SPDX-License-Identifier: AGPL-3.0-or-later
"""Regression tests for gateway scheduling, storage, and print safety."""

from __future__ import annotations

import hashlib
import os
import time
import tracemalloc
import zipfile
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from bambu_print_gateway import engine as engine_mod
from bambu_print_gateway.app import GatewayRuntime, create_app
from bambu_print_gateway.config import parse_config_dict
from bambu_print_gateway.engine import GatewayError
from bambu_print_gateway.error_semantics import summarize_printer_errors
from bambu_print_gateway.filaments import FilamentLedger
from bambu_print_gateway.preview_cache import PNG_MAGIC, PreviewCache
from bambu_print_gateway.recorder import PrintRecorder
from bambu_print_gateway.scheduler import ScheduleDispatcher
from bambu_print_gateway.security import hash_token
from bambu_print_gateway.slice_audit import audit_gcode_3mf
from bambu_print_gateway.state import GatewayStateStore
from bambu_print_gateway.tools import p2s_slice
from bambu_print_gateway.tunnel_storage import DownloadStream

from .conftest import ALICE_TOKEN

FAKE_JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 64 + b"\xff\xd9"


def _make_runtime(tmp_path: Path) -> GatewayRuntime:
    cfg = parse_config_dict(
        {
            "server": {
                "public_url": "https://p2s.example.com",
                "lan_listen": "127.0.0.1:18090",
                "wan_listen": "127.0.0.1:18091",
                "state_dir": str(tmp_path / "state"),
                "max_upload_mib": 50,
                "chunk_size_mib": 1,
            },
            "users": {"alice": {"token_sha256": hash_token(ALICE_TOKEN)}},
            "printers": {
                "p2s": {
                    "host": "10.0.0.10",
                    "serial": "01P00A000000001",
                    "access_code": "12345678",
                    "model": "p2s",
                    "default_storage": "external",
                    "snapshot_url": "http://go2rtc.local:1984/api/frame.jpeg?src=p2s",
                }
            },
            "recorder": {
                "enabled": True,
                "max_normal_runs": 10,
                "max_abnormal_runs": 10,
                "max_total_mib": 50,
                "telemetry_interval_seconds": 60,
            },
        }
    )
    return GatewayRuntime.from_config(cfg)


_DEFAULT_SLICE_XML = (
    "<config><plate>"
    "<metadata key='index' value='1'/>"
    "<metadata key='prediction' value='900'/>"
    "<metadata key='weight' value='12.5'/>"
    "<filament id='1' type='PLA' used_g='12.5' total_load_time='60'/>"
    "</plate></config>"
)


def _build_3mf(path: Path, gcode_text: str, *, slice_xml: str | None = _DEFAULT_SLICE_XML, plate: int = 1) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"Metadata/plate_{plate}.gcode", gcode_text)
        if slice_xml is not None:
            zf.writestr("Metadata/slice_info.config", slice_xml)
    return path


def _valid_p2s_gcode(extra_lines: str = "") -> str:
    return (
        "; HEADER_BLOCK_START\n"
        "; BambuStudio 02.05.00.66\n"
        "; total layer number: 10\n"
        "; HEADER_BLOCK_END\n"
        ";===== machine: P2S =====\n"
        ";===== P2S start gcode =====\n"
        "M620 M\n"
        "M620 S0A\n"
        "T0\n"
        "M621 S0A\n"
        "G1 X50.0 Y50.0 E1.0\n"
        "G1 X120.0 Y120.0 E5.0\n"
        f"{extra_lines}\n"
        "; CONFIG_BLOCK_START\n"
        "; printer_model = Bambu Lab P2S\n"
        "; nozzle_diameter = 0.4\n"
        "; filament_type = PLA\n"
        "; brim_type = no_brim\n"
        "; CONFIG_BLOCK_END\n"
        "; total filament weight [g] : 12.5\n"
        "; model printing time: 10m 0s; total estimated time: 15m 0s\n"
        "; flush time: 1m 0s\n"
        "; total_load_time = 60\n"
    )


# ── Expired upload session must not deadlock ──────────────────────────
def test_expired_upload_session_does_not_deadlock(tmp_path: Path):
    store = GatewayStateStore(tmp_path / "state")
    sess = store.create_upload_session(
        owner="alice",
        printer="p2s",
        remote_name="gw-alice-1234567890-a.gcode.3mf",
        total_bytes=1024,
        chunk_size=1024,
        expected_sha256="a" * 64,
        plate=1,
        allow_brim=False,
        ttl_seconds=-10,
        storage="external",
    )
    sess.session_dir.mkdir(parents=True, exist_ok=True)
    (sess.session_dir / "chunk_000000.part").write_bytes(b"x" * 16)

    # Prior bug: get_upload_session called delete_upload_session while holding non-reentrant _db_lock.
    assert store.get_upload_session(sess.upload_id) is None
    assert not sess.session_dir.exists()

    sess2 = store.create_upload_session(
        owner="alice",
        printer="p2s",
        remote_name="gw-alice-1234567890-b.gcode.3mf",
        total_bytes=1024,
        chunk_size=1024,
        expected_sha256="b" * 64,
        plate=1,
        allow_brim=False,
        ttl_seconds=-5,
        storage="external",
    )
    claimed, status = store.claim_upload_session_for_assembly(sess2.upload_id, owner="alice")
    assert claimed is None
    assert status == "NOT_FOUND"
    assert not sess2.session_dir.exists()


# ── Chunked upload preserves chunks on lock & blocks concurrent complete ─
def test_chunked_upload_preserves_chunks_on_lock_and_rejects_concurrent_complete(
    tmp_path: Path, monkeypatch
):
    rt = _make_runtime(tmp_path)
    app = create_app(rt, ingress="lan")
    client = TestClient(app)
    hdrs = {"Authorization": f"Bearer {ALICE_TOKEN}"}

    archive = _build_3mf(tmp_path / "chunk_ok.gcode.3mf", _valid_p2s_gcode())
    raw = archive.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()

    init_r = client.post(
        "/v1/uploads/init",
        headers=hdrs,
        json={
            "filename": "chunk_ok.gcode.3mf",
            "total_bytes": len(raw),
            "sha256": digest,
            "plate": 1,
            "storage": "external",
        },
    )
    assert init_r.status_code == 200
    uid = init_r.json()["upload_id"]

    put_r = client.put(f"/v1/uploads/{uid}/chunks/0", headers=hdrs, content=raw)
    assert put_r.status_code == 200

    # Simulate another caller holding the printer write lock -> complete fails 409, preserves session
    with rt.locks.acquire("p2s", "bob", "start_job"):
        busy_r = client.post(f"/v1/uploads/{uid}/complete", headers=hdrs)
        assert busy_r.status_code == 409
        assert busy_r.json()["code"] == "PRINTER_LOCKED"

    # Session must still exist in 'open' status with chunk intact
    sess = rt.state.get_upload_session(uid)
    assert sess is not None
    assert sess.status == "open"
    assert (sess.session_dir / "chunk_000000.part").is_file()

    # While claimed as 'assembling', both chunk writes and duplicate complete claims are rejected
    claimed, st = rt.state.claim_upload_session_for_assembly(uid, owner="alice")
    assert claimed is not None and st == "OK"
    dup, st2 = rt.state.claim_upload_session_for_assembly(uid, owner="alice")
    assert dup is None and st2 == "ALREADY_ASSEMBLING"
    put_while_assembling = client.put(f"/v1/uploads/{uid}/chunks/0", headers=hdrs, content=raw)
    assert put_while_assembling.status_code == 409
    assert put_while_assembling.json()["code"] == "SESSION_ASSEMBLING"
    rt.state.release_upload_session_from_assembly(uid)

    # Now retry complete cleanly
    monkeypatch.setattr(engine_mod, "list_storage_entries", lambda *_a, **_kw: [])
    monkeypatch.setattr(
        engine_mod,
        "upload_and_verify_model",
        lambda _cfg, _src, remote_name, storage="external", **_kw: {
            "remote_name": remote_name,
            "storage": storage,
            "verified": True,
            "size": len(raw),
        },
    )
    ok_r = client.post(f"/v1/uploads/{uid}/complete", headers=hdrs)
    assert ok_r.status_code == 200
    assert ok_r.json()["ok"] is True
    assert rt.state.get_upload_session(uid) is None


# ── Active recorder pin/note preserved & deleted run never recreated ───
def test_active_recorder_pin_and_note_survive_and_deleted_run_not_recreated(tmp_path: Path):
    rt = _make_runtime(tmp_path)
    now_box = [1797910000.0]
    rec = PrintRecorder(
        rt.engine,
        rt.engine.recording_store,
        snapshot_fetcher=lambda _u, _t: FAKE_JPEG,
        clock=lambda: now_box[0],
    )
    rec.ingest_mqtt_payload(
        "p2s",
        {
            "print": {
                "gcode_state": "RUNNING",
                "subtask_name": "pin_preserve_case",
                "layer_num": 1,
                "total_layer_num": 50,
                "mc_percent": 2,
                "nozzle_temper": 220.0,
                "bed_temper": 60.0,
            }
        },
    )
    items, _ = rt.engine.recording_store.list_runs(limit=5)
    run_id = items[0]["run_id"]

    # User pins and annotates while recording is still active
    updated = rt.engine.recording_store.update_metadata(run_id, pinned=True, note="重要对比盘")
    assert updated is not None and updated["pinned"] is True and updated["note"] == "重要对比盘"

    # Subsequent telemetry, milestone frame, and finalization MUST preserve pinned & note
    now_box[0] += 180
    rec.ingest_mqtt_payload(
        "p2s",
        {
            "print": {
                "gcode_state": "RUNNING",
                "subtask_name": "pin_preserve_case",
                "layer_num": 25,
                "total_layer_num": 50,
                "mc_percent": 50,
            }
        },
    )
    now_box[0] += 180
    rec.ingest_mqtt_payload(
        "p2s",
        {
            "print": {
                "gcode_state": "FINISH",
                "subtask_name": "pin_preserve_case",
                "layer_num": 50,
                "total_layer_num": 50,
                "mc_percent": 100,
            }
        },
    )

    detail = rt.engine.recording_store.get_run(run_id, include_events=False, include_telemetry=False)
    assert detail is not None
    assert detail["recording"]["pinned"] is True
    assert detail["recording"]["note"] == "重要对比盘"

    # Force-delete finished run, then ensure late save_frame/update_manifest do NOT recreate dir
    ok, code = rt.engine.recording_store.delete_run(run_id, force=True)
    assert ok and code == "DELETED"
    assert not (rt.engine.recording_store.recordings_root / run_id).exists()
    assert rt.engine.recording_store.save_frame(run_id, "99_finish.jpg", FAKE_JPEG) is None
    assert rt.engine.recording_store.update_manifest(run_id, detail["recording"]) is False
    assert not (rt.engine.recording_store.recordings_root / run_id).exists()


# ── Filament late ended event ignored & auto-refill no double-deduct ───
def test_filament_late_ended_ignored_and_refill_does_not_rededuct_exhausted(tmp_path: Path):
    ledger = FilamentLedger(tmp_path / "filaments.sqlite3")
    tray_a = {
        "slot": 1,
        "tray_uuid": "AA" * 16,
        "filament_id": "GFG03",
        "material_type": "PETG",
        "color_hex": "FFFFFF",
        "remain_pct": 10,
    }
    tray_b = {
        "slot": 2,
        "tray_uuid": "BB" * 16,
        "filament_id": "GFG03",
        "material_type": "PETG",
        "color_hex": "000000",
        "remain_pct": 80,
    }
    ledger.sync_ams(printer="p2s", trays=[tray_a, tray_b], actor="test")

    # Start job A on slot 1, then replace with job B on slot 2
    ledger.handle_job_event(
        printer="p2s",
        event="running",
        task_name="job_alpha.gcode.3mf",
        active_slot=1,
        slot_weights_g={"1": 30.0},
        actor="test",
    )
    ledger.handle_job_event(
        printer="p2s",
        event="running",
        task_name="job_beta.gcode.3mf",
        active_slot=2,
        slot_weights_g={"2": 40.0},
        actor="test",
    )

    # Late ended event for job_alpha must NOT settle job_beta
    late = ledger.handle_job_event(
        printer="p2s",
        event="ended",
        task_name="job_alpha.gcode.3mf",
        result="finished",
        progress_pct=100.0,
        actor="test",
    )
    assert late.get("ignored_late_event") is True
    summary_mid = ledger.get_summary(printer="p2s")
    assert summary_mid["active_print"] is not None
    assert summary_mid["active_print"]["task_name"] == "job_beta"

    # Now finish job_beta cleanly
    ledger.handle_job_event(
        printer="p2s",
        event="ended",
        task_name="job_beta.gcode.3mf",
        result="finished",
        progress_pct=100.0,
        actor="test",
    )

    # Auto-refill scenario: slot 1 empties mid-print and AMS auto-refills from slot 2;
    # fallback_weights_resolver still reports original slot 1 -> exhausted spool must NOT be re-injected or re-deducted.
    tray_c1 = {
        "slot": 1,
        "tray_uuid": "CC" * 16,
        "filament_id": "GFG03",
        "material_type": "PETG",
        "color_hex": "FFFFFF",
        "remain_pct": 10,
        "active": True,
    }
    tray_c2 = {
        "slot": 2,
        "tray_uuid": "DD" * 16,
        "filament_id": "GFG03",
        "material_type": "PETG",
        "color_hex": "FFFFFF",
        "remain_pct": 100,
        "active": False,
    }
    ledger.sync_ams(printer="p2s", trays=[tray_c1, tray_c2], actor="test")
    ledger.handle_job_event(
        printer="p2s",
        event="running",
        task_name="refill_job.gcode.3mf",
        active_slot=1,
        progress_pct=40.0,
        slot_weights_g={"1": 100.0},
        actor="test",
    )
    # AMS auto-refill during running: slot 1 becomes empty, slot 2 becomes active
    ledger.sync_ams(
        printer="p2s",
        print_status="running",
        trays=[{"slot": 1, "empty": True}, {**tray_c2, "active": True}],
        actor="test",
    )
    # Subsequent running & finish events with stale fallback_weights_resolver returning original slot 1
    ledger.handle_job_event(
        printer="p2s",
        event="running",
        task_name="refill_job.gcode.3mf",
        active_slot=2,
        progress_pct=60.0,
        fallback_weights_resolver=lambda _t: {"1": 100.0},
        actor="test",
    )
    end_res = ledger.handle_job_event(
        printer="p2s",
        event="ended",
        task_name="refill_job.gcode.3mf",
        result="finish",
        progress_pct=100.0,
        fallback_weights_resolver=lambda _t: {"1": 100.0},
        actor="test",
    )
    deductions = end_res.get("deductions") or []
    assert len(deductions) == 1
    assert str(deductions[0]["slot"]) == "2"
    assert abs(deductions[0]["deducted_g"] - 60.0) < 0.5


# ── Scheduler safety, stale bed_clear, uncertain, CLI print block ─
def test_scheduler_bed_clear_invalidation_uncertain_owner_and_cli_print_block(
    tmp_path: Path, monkeypatch
):
    rt = _make_runtime(tmp_path)
    app = create_app(rt, ingress="lan")
    client = TestClient(app)
    hdrs = {"Authorization": f"Bearer {ALICE_TOKEN}"}

    # Hard block raw `print` via /v1/cli/run
    cli_r = client.post(
        "/v1/cli/run",
        headers=hdrs,
        json={"argv": ["print", "test.gcode.3mf", "--plate", "1"], "execute": True},
    )
    assert cli_r.status_code == 403
    assert cli_r.json()["code"] == "COMMAND_BLOCKED"

    now_box = [1797920000.0]
    disp = ScheduleDispatcher(rt.engine, rt.engine.schedules, clock=lambda: now_box[0])
    created, err, _conflict = rt.engine.schedules.create_checked(
        printer="p2s",
        owner="alice",
        ingress="lan",
        remote_file="demo.gcode.3mf",
        storage="external",
        plate=1,
        ams_mapping="0",
        flow_cali=True,
        bed_leveling=True,
        vibration_cali=True,
        timelapse=False,
        bed_cleared_confirmed=True,
        skip_material_check=False,
        run_at="2026-12-22T09:00:00+08:00",
        run_at_epoch=now_box[0] + 60,
        grace_seconds=1800,
        on_busy="wait",
        note="",
        max_pending=20,
    )
    assert created is not None and err == "OK"

    # Tick 1 at due time: printer is RUNNING -> defer AND invalidate stale bed_cleared_confirmed!
    now_box[0] += 65
    calls: list[dict[str, Any]] = []

    def fake_start_job(**kwargs: Any) -> dict[str, Any]:
        calls.append(kwargs)
        if len(calls) == 1:
            raise GatewayError("打印机忙", status_code=409, code="PRINTER_NOT_IDLE")
        if not kwargs.get("bed_cleared_confirmed"):
            raise GatewayError("需先清床", status_code=409, code="BED_CLEAR_REQUIRED")
        return {"started": True}

    monkeypatch.setattr(rt.engine, "start_job", fake_start_job)
    out1 = disp.tick_once()
    assert len(out1) == 1
    assert out1[0]["status"] == "pending"
    assert out1[0]["job_params"]["bed_cleared_confirmed"] is False
    # Verify real owner (NOT "schedule:alice") was passed to start_job!
    assert calls[0]["user"] == "alice"
    assert calls[0]["audit_actor"] == "schedule:alice"

    # Tick 2 after printer finishes: because bed_cleared_confirmed was invalidated, it MUST block!
    now_box[0] += 40
    out2 = disp.tick_once()
    assert len(out2) == 1
    assert out2[0]["status"] == "failed"
    assert out2[0]["last_error_code"] == "BED_CLEAR_REQUIRED"

    # Verify run_schedule_now marks 'uncertain' when command_dispatched=True on non-ACK error
    created2, err2, _conflict2 = rt.engine.schedules.create_checked(
        printer="p2s",
        owner="alice",
        ingress="lan",
        remote_file="demo2.gcode.3mf",
        storage="external",
        plate=1,
        ams_mapping="0",
        flow_cali=True,
        bed_leveling=True,
        vibration_cali=True,
        timelapse=False,
        bed_cleared_confirmed=True,
        skip_material_check=False,
        run_at="2026-12-22T10:00:00+08:00",
        run_at_epoch=now_box[0] + 600,
        grace_seconds=1800,
        on_busy="fail",
        note="",
        max_pending=20,
    )
    assert created2 is not None and err2 == "OK"

    def ambiguous_start(**_kwargs: Any) -> dict[str, Any]:
        raise GatewayError(
            "MQTT 已发出但断链",
            status_code=502,
            code="PRINTER_CLI_ERROR",
            command_dispatched=True,
        )

    monkeypatch.setattr(rt.engine, "start_job", ambiguous_start)
    run_now_r = client.post(f"/v1/schedules/{created2['schedule_id']}/run-now", headers=hdrs)
    assert run_now_r.status_code == 502
    after = rt.engine.schedules.get(created2["schedule_id"])
    assert after is not None and after["status"] == "uncertain"


# ── Streaming slice audit ignores CONFIG_BLOCK & stays O(1) RAM ─
def test_slice_audit_ignores_config_block_templates_and_streams_low_ram(tmp_path: Path):
    # Spoofed G-code: P2S start gcode + M620/T0/M621 appear ONLY inside CONFIG_BLOCK comments
    spoofed = (
        "; HEADER_BLOCK_START\n"
        "; HEADER_BLOCK_END\n"
        "G1 X50.0 Y50.0 E1.0\n"
        "; CONFIG_BLOCK_START\n"
        "; machine_start_gcode = ;===== P2S start gcode =====\\nM620 S0A\\nT0\\nM621 S0A\n"
        "; printer_model = Bambu Lab P2S\n"
        "; nozzle_diameter = 0.4\n"
        "; filament_type = PLA\n"
        "; brim_type = no_brim\n"
        "; CONFIG_BLOCK_END\n"
        "; total_load_time = 60\n"
    )
    spoof_path = _build_3mf(tmp_path / "spoofed.gcode.3mf", spoofed)
    spoof_res = audit_gcode_3mf(spoof_path, plate=1, enforce_p2s_templates=True)
    assert spoof_res["pass"] is False
    assert any("P2S" in e or "M620" in e for e in spoof_res["failures"])

    # Large valid ~4 MiB G-code: verify low peak RAM & ordered filament types
    filler = "G1 X60.0 Y60.0 E1.0\n" * 200_000  # ~4 MiB uncompressed
    big_gcode = _valid_p2s_gcode(filler).replace(
        "; filament_type = PLA", "; filament_type = PLA;PETG"
    )
    big_xml = (
        "<config><plate><metadata key='index' value='1'/>"
        "<filament id='1' type='PLA' used_g='6.0' total_load_time='60'/>"
        "<filament id='2' type='PETG' used_g='6.5' total_load_time='60'/>"
        "</plate></config>"
    )
    big_path = _build_3mf(tmp_path / "big.gcode.3mf", big_gcode, slice_xml=big_xml)

    tracemalloc.start()
    try:
        res = audit_gcode_3mf(big_path, plate=1, enforce_p2s_templates=True)
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert res["pass"] is True
    assert res["filament_types_ordered"] == ["PLA", "PETG"]
    assert peak_bytes < 4 * 1024 * 1024


def test_slice_audit_accepts_indented_p2s_template_commands(tmp_path: Path):
    """Official P2S start gcode indents M620/T0/M621/M145 with leading spaces; must pass."""
    indented_t0 = (
        "; HEADER_BLOCK_START\n"
        "; total layer number: 7\n"
        "; HEADER_BLOCK_END\n"
        "  ;===== P2S start gcode =====\n"
        "  M620 M\n"
        "  M620 S0A\n"
        "  T0\n"
        "  M621 S0A\n"
        "  M145 P1\n"
        "  M142 P1 R35 S40\n"
        "; FEATURE: Outer wall\n"
        "  G1 X50.0 Y50.0 E1.0\n"
        "  G1 X120.0 Y120.0 E5.0\n"
        "; CONFIG_BLOCK_START\n"
        "; printer_model = Bambu Lab P2S\n"
        "; nozzle_diameter = 0.4\n"
        "; filament_type = PETG\n"
        "; brim_type = no_brim\n"
        "; CONFIG_BLOCK_END\n"
    )
    p1 = _build_3mf(tmp_path / "indented_t0.gcode.3mf", indented_t0)
    res1 = audit_gcode_3mf(p1, plate=1, enforce_p2s_templates=True)
    assert res1["pass"] is True, res1.get("failures")
    assert res1["process_profile"]["emitted_m145"] == ["M145 P1"]
    assert res1["process_profile"]["emitted_aux_fan"] is True
    assert res1["xy_bounds_mm"] == {"x_min": 50.0, "x_max": 120.0, "y_min": 50.0, "y_max": 120.0}

    # Dual-AMS indented non-T0 slot (e.g. T4 / M620 S4A on AMS B1)
    indented_t4 = indented_t0.replace("M620 S0A", "M620 S4A").replace("  T0\n", "  T4\n").replace("M621 S0A", "M621 S4A")
    p2 = _build_3mf(tmp_path / "indented_t4.gcode.3mf", indented_t4)
    res2 = audit_gcode_3mf(p2, plate=1, enforce_p2s_templates=True)
    assert res2["pass"] is True, res2.get("failures")
    assert p2s_slice.audit_gcode_3mf(p2, allow_brim=False)["pass"] is True


# ── p2s_slice parses actual plate numbers and sorts numerically ────────
def test_p2s_slice_parses_plate_numbers_and_numeric_order(tmp_path: Path):
    xml = (
        "<config>"
        "<plate><metadata key='index' value='2'/><metadata key='prediction' value='600'/>"
        "<filament id='1' type='PLA' used_g='10.0'/></plate>"
        "<plate><metadata key='index' value='10'/><metadata key='prediction' value='1200'/>"
        "<filament id='1' type='PETG' used_g='25.0'/></plate>"
        "</config>"
    )
    path = tmp_path / "multiplate.gcode.3mf"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Metadata/plate_10.gcode", _valid_p2s_gcode())
        zf.writestr("Metadata/plate_2.gcode", _valid_p2s_gcode())
        zf.writestr("Metadata/slice_info.config", xml)

    audit = p2s_slice.audit_gcode_3mf(path, allow_brim=False)
    assert [p["plate"] for p in audit["plates"]] == [2, 10]
    assert audit["plates"][0]["prediction_seconds"] == 600.0
    assert audit["plates"][1]["prediction_seconds"] == 1200.0


# ── Dual-storage isolation & ordered multi-material validation ──
def test_dual_storage_isolation_and_ordered_multimaterial_check(tmp_path: Path, monkeypatch):
    rt = _make_runtime(tmp_path)
    # Same remote_name on internal vs external must NOT overwrite each other
    rt.state.record_upload(
        printer="p2s",
        remote_name="same.gcode.3mf",
        owner="alice",
        sha256="1" * 64,
        file_bytes=100,
        audit={"pass": True, "plate": 1, "filament_types": ["PLA"], "filament_types_ordered": ["PLA"]},
        storage="internal",
    )
    rt.state.record_upload(
        printer="p2s",
        remote_name="same.gcode.3mf",
        owner="alice",
        sha256="2" * 64,
        file_bytes=200,
        audit={
            "pass": True,
            "plate": 1,
            "filament_types": ["PETG", "PLA"],
            "filament_types_ordered": ["PLA", "PETG"],
        },
        storage="external",
    )
    rec_int = rt.state.get_upload("p2s", "same.gcode.3mf", storage="internal")
    rec_ext = rt.state.get_upload("p2s", "same.gcode.3mf", storage="external")
    assert rec_int is not None and rec_int["sha256"] == "1" * 64
    assert rec_ext is not None and rec_ext["sha256"] == "2" * 64

    # PreviewCache isolation across internal vs external
    pc = PreviewCache(tmp_path / "previews")
    pc.save_plate_png("p2s", "same.gcode.3mf", 1, PNG_MAGIC + b"INT", storage="internal")
    pc.save_plate_png("p2s", "same.gcode.3mf", 1, PNG_MAGIC + b"EXT", storage="external")
    assert pc.get_plate_png("p2s", "same.gcode.3mf", 1, storage="internal") == PNG_MAGIC + b"INT"
    assert pc.get_plate_png("p2s", "same.gcode.3mf", 1, storage="external") == PNG_MAGIC + b"EXT"
    pc.invalidate("p2s", "same.gcode.3mf", storage="internal")
    assert pc.get_plate_png("p2s", "same.gcode.3mf", 1, storage="internal") is None
    assert pc.get_plate_png("p2s", "same.gcode.3mf", 1, storage="external") == PNG_MAGIC + b"EXT"

    # Multi-material ordered check: slice expects [PLA, PETG], AMS slot 0=PETG, slot 1=PLA
    def fake_dispatch(_cfg, args):
        if args.command == "status":
            return {
                "print": {
                    "gcode_state": "IDLE",
                    "nozzle_diameter": "0.4",
                    "ams": {
                        "ams": [
                            {
                                "id": "0",
                                "tray": [
                                    {"id": "0", "tray_type": "PETG"},
                                    {"id": "1", "tray_type": "PLA"},
                                ],
                            }
                        ]
                    },
                }
            }
        raise AssertionError(f"Unexpected cmd: {args.command}")

    monkeypatch.setattr(engine_mod.bambu_cli, "dispatch", fake_dispatch)
    monkeypatch.setattr(
        engine_mod,
        "list_storage_entries",
        lambda *_a, **_kw: [{"name": "same.gcode.3mf", "path": "/udisk/same.gcode.3mf", "size": 200}],
    )
    monkeypatch.setattr(
        engine_mod,
        "verify_model_entry",
        lambda *_a, **_kw: {"name": "same.gcode.3mf", "path": "/udisk/same.gcode.3mf", "size": 200},
    )
    # Swapped mapping "0,1" (slot0=PETG for extruder1=PLA) MUST fail with AMS_MATERIAL_MISMATCH
    try:
        rt.engine.start_job(
            printer_name="p2s",
            user="alice",
            ingress="lan",
            remote_file="same.gcode.3mf",
            plate=1,
            ams_mapping="0,1",
            storage="external",
        )
        raise AssertionError("Expected AMS_MATERIAL_MISMATCH for swapped multi-material slots")
    except GatewayError as exc:
        assert exc.code == "AMS_MATERIAL_MISMATCH"


# ── DownloadStream deterministic close & error_semantics fixes ──
def test_download_stream_deterministic_close_and_error_semantics():
    closed = []

    class _FakeClient:
        def close(self) -> None:
            closed.append(True)

    stream = DownloadStream(
        client=_FakeClient(),  # type: ignore[arg-type]
        first_chunk=b"abc",
        finished=False,
        rest_iter=iter([b"def"]),
    )
    # Even if never iterated, explicit close() runs client.close() exactly once
    stream.close()
    stream.close()
    assert closed == [True]

    # Explicit empty ignored_codes=[] must NOT ignore 0500_0100_0003_0007
    res_no_ignore = summarize_printer_errors(
        hms_items=[{"code": "0500_0100_0003_0007"}],
        ignored_codes=[],
    )
    assert res_no_ignore["has_error"] is True
    assert "HMS_0500_0100_0003_0007" in res_no_ignore["codes"]

    # Distinct fault slots (AMS B1 + AMS B2) must stay 2 separate issues while unit companion merges
    res_two_slots = summarize_printer_errors(
        print_error=0x07018004,
        hms_items=[
            {"code": "0701_2000_0002_0024"},  # AMS B1 retract fail
            {"code": "0701_2100_0002_0024"},  # AMS B2 retract fail
        ],
    )
    assert len(res_two_slots["issues"]) == 2
    labels = sorted((i.get("affected_slot") or {}).get("label", "") for i in res_two_slots["issues"])
    assert labels == ["AMS B1", "AMS B2"]


# ── Disk space governance (audit rotation, recording byte budget, prune) ─
def test_disk_governance_audit_rotation_and_recording_budget(tmp_path: Path):
    # 1. audit.jsonl rotation
    store = GatewayStateStore(tmp_path / "state", audit_max_bytes=200, audit_max_backups=2)
    for i in range(10):
        store.append_audit(
            ingress="lan",
            user="alice",
            printer="p2s",
            action=f"op_{i}",
            ok=True,
            detail={"idx": i, "payload": "x" * 60},
        )
    assert store.audit_path.is_file()
    assert store.audit_path.with_name("audit.jsonl.1").is_file()
    assert not store.audit_path.with_name("audit.jsonl.3").exists()

    # 2. RecordingStore byte budget eviction (evicts oldest unpinned normal first, keeps pinned)
    rt = _make_runtime(tmp_path / "rec_budget")
    rs = rt.engine.recording_store
    now = time.time() - 3600
    for idx, (rid, pinned, abnormal) in enumerate(
        [
            ("rec_20261221_100001_aaaaaa", True, False),
            ("rec_20261221_100002_bbbbbb", False, False),
            ("rec_20261221_100003_cccccc", False, False),
        ]
    ):
        rs.create_run(
            {
                "run_id": rid,
                "printer": "p2s",
                "status": "finished",
                "abnormal": abnormal,
                "pinned": pinned,
                "started_at": "2026-12-21T10:00:00+08:00",
                "stats": {},
            },
            created_epoch=now + idx * 60,
        )
        # Write 40 KiB frame per run
        rs.save_frame(rid, "01_start.jpg", b"\xff\xd8" + b"0" * 40_000)

    # Create a stale export file older than 1h
    exports_dir = rs.recordings_root / ".exports"
    exports_dir.mkdir(parents=True, exist_ok=True)
    stale_zip = exports_dir / "old.zip"
    stale_zip.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    old_mtime = time.time() - 7200
    os.utime(stale_zip, (old_mtime, old_mtime))

    evicted = rs.prune_old_runs("p2s", max_normal=50, max_abnormal=30, max_total_bytes=85_000)
    assert "rec_20261221_100002_bbbbbb" in evicted
    assert "rec_20261221_100001_aaaaaa" not in evicted  # pinned protected
    assert not stale_zip.exists()

    # 3. Terminal schedule & filament event pruning + periodic maintenance entrypoint
    rt.engine.schedules.create_checked(
        printer="p2s",
        owner="alice",
        ingress="lan",
        remote_file="old.gcode.3mf",
        storage="external",
        plate=1,
        ams_mapping=None,
        flow_cali=True,
        bed_leveling=True,
        vibration_cali=True,
        timelapse=False,
        bed_cleared_confirmed=True,
        skip_material_check=False,
        run_at="2020-01-01T00:00:00+08:00",
        run_at_epoch=1577808000.0,
        grace_seconds=600,
        on_busy="fail",
        note="",
        max_pending=20,
    )
    with rt.engine.schedules._connect() as conn:
        conn.execute(
            "UPDATE scheduled_jobs SET status='succeeded', completed_at='2020-01-01T00:05:00+08:00'"
        )
    assert rt.engine.schedules.prune_terminal_older_than(days=90) == 1
    assert rt.engine.filaments.prune_events_older_than(days=365) == 0

    from bambu_print_gateway.__main__ import _run_periodic_maintenance

    _run_periodic_maintenance(rt)
