# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit tests for Print Black-Box Recorder, extended slice profile, REST API, and CLI."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from bambu_print_gateway import engine as engine_mod
from bambu_print_gateway import recorder as recorder_mod
from bambu_print_gateway.app import GatewayRuntime, create_app
from bambu_print_gateway.config import GatewayConfigError, parse_config_dict
from bambu_print_gateway.recorder import PrintRecorder
from bambu_print_gateway.security import hash_token
from bambu_print_gateway.slice_audit import audit_gcode_3mf, extract_slice_process_profile
from bambu_print_gateway.tools import p2s_client

from .conftest import (
    ALICE_TOKEN,
    BOB_TOKEN,
    TEST_CF_AUD,
    TEST_CF_DOMAIN,
    TEST_PRINTER_CODE,
    TEST_PRINTER_HOST,
    TEST_PRINTER_SERIAL,
)

FAKE_JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"


@pytest.fixture(autouse=True)
def _no_real_tcp6000(monkeypatch):
    def _stub(*_args, **_kwargs):
        return {}, {}

    monkeypatch.setattr(recorder_mod, "fetch_model_archive_members", _stub)


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _build_config_with_recorder(
    tmp_path: Path,
    *,
    snapshot_url: str | None = "http://go2rtc:1984/api/frame.jpeg?src=p2s",
    max_normal_runs: int = 50,
    max_abnormal_runs: int = 30,
    telemetry_interval_seconds: int = 60,
):
    raw: dict[str, Any] = {
        "server": {
            "public_url": "https://p2s.example.com",
            "lan_hint_ip": "127.0.0.1",
            "lan_hint_port": 443,
            "lan_listen": "127.0.0.1:18090",
            "wan_listen": "127.0.0.1:18091",
            "state_dir": str(tmp_path / "state"),
            "default_printer": "p2s",
        },
        "cloudflare_access": {
            "enabled": False,
            "team_domain": TEST_CF_DOMAIN,
            "aud": TEST_CF_AUD,
        },
        "users": {
            "alice": {"token_sha256": hash_token(ALICE_TOKEN)},
            "bob": {"token_sha256": hash_token(BOB_TOKEN)},
        },
        "recorder": {
            "enabled": True,
            "max_normal_runs": max_normal_runs,
            "max_abnormal_runs": max_abnormal_runs,
            "telemetry_interval_seconds": telemetry_interval_seconds,
            "milestone_percents": [20, 40, 60, 80],
            "capture_layer1": True,
            "capture_layer5": True,
        },
        "printers": {
            "p2s": {
                "host": TEST_PRINTER_HOST,
                "serial": TEST_PRINTER_SERIAL,
                "access_code": TEST_PRINTER_CODE,
                "model": "p2s",
                "bed_size_mm": 256.0,
                "snapshot_url": snapshot_url,
            }
        },
    }
    return parse_config_dict(raw)


def _sample_mqtt(
    *,
    gcode_state: str = "RUNNING",
    subtask_name: str = "gw-alice-0123456789-test_bracket_v1",
    layer_num: int = 1,
    total_layer_num: int = 100,
    mc_percent: int = 1,
    stg_cur: int = 0,
    nozzle_temper: float = 245.0,
    nozzle_target_temper: float = 245.0,
    bed_temper: float = 70.0,
    bed_target_temper: float = 70.0,
    chamber_temp: int = 40,
    airduct_mode: int = 1,
    part_fan_pct: int = 30,
    aux_fan_pct: int = 0,
    spd_lvl: int = 2,
    spd_mag: int = 100,
    tray_now: str = "2",
    humidity_a: str = "3",
    humidity_b: str = "12",
    chamber_light: str = "on",
    print_error: int = 0,
    hms: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "print": {
            "gcode_state": gcode_state,
            "subtask_name": subtask_name,
            "gcode_file": f"/data/Metadata/{subtask_name}.gcode.3mf",
            "layer_num": layer_num,
            "total_layer_num": total_layer_num,
            "mc_percent": mc_percent,
            "mc_remaining_time": max(0, 100 - mc_percent),
            "stg_cur": stg_cur,
            "nozzle_temper": nozzle_temper,
            "nozzle_target_temper": nozzle_target_temper,
            "bed_temper": bed_temper,
            "bed_target_temper": bed_target_temper,
            "spd_lvl": spd_lvl,
            "spd_mag": spd_mag,
            "cooling_fan_speed": "5",
            "big_fan1_speed": "0",
            "big_fan2_speed": "7",
            "heatbreak_fan_speed": "15",
            "lights_report": [{"node": "chamber_light", "mode": chamber_light}],
            "device": {
                "ctc": {"info": {"temp": chamber_temp}},
                "airduct": {
                    "modeCur": airduct_mode,
                    "parts": [
                        {"id": 16, "state": part_fan_pct, "tar_state": part_fan_pct},
                        {"id": 32, "state": aux_fan_pct, "tar_state": aux_fan_pct},
                    ],
                },
            },
            "ams": {
                "tray_now": tray_now,
                "ams": [
                    {
                        "id": "0",
                        "humidity": "5",
                        "humidity_raw": humidity_a,
                        "temp": "27.5",
                        "dry_time": 0,
                        "tray": [
                            {
                                "id": "2",
                                "tray_type": "PETG",
                                "tray_sub_brands": "PETG Matte",
                                "tray_color": "A7A4E0FF",
                                "tray_info_idx": "GFG03",
                                "tray_uuid": "SECRET-UUID-MUST-NOT-LEAK-9999",
                                "remain": 80,
                            }
                        ],
                    },
                    {
                        "id": "1",
                        "humidity": "4",
                        "humidity_raw": humidity_b,
                        "temp": "26.1",
                        "dry_time": 0,
                        "tray": [],
                    },
                ],
            },
            "xcam": {"spaghetti_detector": True, "first_layer_inspector": True},
            "print_error": print_error,
            "hms": hms or [],
        }
    }


def test_slice_process_profile_extraction_ignores_config_block_templates(tmp_path: Path):
    gcode = "\n".join(
        [
            "; printer_model = Bambu Lab P2S",
            "; nozzle_diameter = 0.4",
            "; filament_type = PETG",
            "; filament_ids = GFG03",
            "; nozzle_temperature = 250",
            "; textured_plate_temp = 70",
            "; brim_type = no_brim",
            "; brim_width = 0",
            "; total layer number: 88",
            "; model printing time: 1h 10m 0s; total estimated time: 1h 16m 0s",
            "; EXECUTABLE_BLOCK_START",
            ";===== P2S start gcode =====",
            "M620 M",
            "M620 S0A",
            "T0",
            "M621 S0A",
            "M145 P1",
            "M142 P6 R30 S40 U0.3 V0.8 ; exhaust control",
            "; FEATURE: Outer wall",
            "G1 X20.0 Y20.0 E1.0",
            "G1 X80.0 Y80.0 E2.0",
            "; CONFIG_BLOCK_START",
            "; layer_height = 0.16",
            "; initial_layer_print_height = 0.2",
            "; wall_generator = arachne",
            "; wall_loops = 3",
            "; outer_wall_speed = 60",
            "; inner_wall_speed = 70",
            "; sparse_infill_density = 15%",
            "; sparse_infill_pattern = gyroid",
            "; reduce_crossing_wall = 1",
            "; retraction_length = 0.4",
            "; wipe = 1",
            "; wipe_distance = 0.5",
            "; fan_min_speed = 35",
            "; fan_max_speed = 45",
            "; overhang_fan_speed = 65",
            "; additional_cooling_fan_speed = 0",
            "; during_print_exhaust_fan_speed = 70",
            "; temperature_vitrification = 70",
            '; filament_settings_id = "Bambu PETG Matte @BBL P2S 0.4 nozzle"',
            "M145 P0",  # inside raw CONFIG_BLOCK_START template; must be ignored!
            "M142 P1 R30 S40",  # inside raw CONFIG_BLOCK_START template; must be ignored!
            "; CONFIG_BLOCK_END",
        ]
    )
    profile = extract_slice_process_profile(gcode)
    assert profile["layer_height"] == "0.16"
    assert profile["wall_generator"] == "arachne"
    assert profile["outer_wall_speed"] == "60"
    assert profile["inner_wall_speed"] == "70"
    assert profile["retraction_length"] == "0.4"
    assert profile["additional_cooling_fan_speed"] == "0"
    assert profile["filament_settings_id"] == "Bambu PETG Matte @BBL P2S 0.4 nozzle"
    assert profile["emitted_m145"] == ["M145 P1"]
    assert profile["emitted_m142"] == ["M142 P6 R30 S40 U0.3 V0.8"]
    assert profile["emitted_aux_fan"] is False

    # End-to-end via audit_gcode_3mf
    mf = tmp_path / "rich.gcode.3mf"
    slice_info = """<?xml version="1.0" encoding="UTF-8"?>
<config><plate><metadata key="index" value="1"/><metadata key="outside" value="false"/>
<metadata key="support_used" value="false"/>
<filament id="1" type="PETG" used_g="45.2" total_load_time="26.0"/></plate></config>"""
    with zipfile.ZipFile(mf, "w") as zf:
        zf.writestr("Metadata/plate_1.gcode", gcode)
        zf.writestr("Metadata/slice_info.config", slice_info)
    report = audit_gcode_3mf(mf)
    assert report["pass"] is True
    assert report["process_profile"]["wall_generator"] == "arachne"
    assert report["process_profile"]["emitted_aux_fan"] is False


def test_recorder_config_validation(tmp_path: Path):
    cfg = _build_config_with_recorder(tmp_path)
    assert cfg.recorder.enabled is True
    assert cfg.recorder.max_normal_runs == 50
    assert cfg.printers["p2s"].snapshot_url == "http://go2rtc:1984/api/frame.jpeg?src=p2s"

    bad_raw = {
        "server": {"public_url": "https://p2s.example.com"},
        "auth": {"mode": "none"},
        "printers": {
            "p2s": {
                "host": TEST_PRINTER_HOST,
                "serial": TEST_PRINTER_SERIAL,
                "access_code": TEST_PRINTER_CODE,
                "snapshot_url": "ftp://invalid-scheme/frame.jpg",
            }
        },
    }
    with pytest.raises(GatewayConfigError, match="snapshot_url"):
        parse_config_dict(bad_raw)


def test_full_print_lifecycle_milestones_errors_redaction_and_api(tmp_path: Path):
    cfg = _build_config_with_recorder(tmp_path)
    runtime = GatewayRuntime.from_config(cfg)
    now_box = [1797900000.0]
    fetched_urls: list[str] = []
    finished_hooks: list[str] = []

    def fake_fetch(url: str, _timeout: float) -> bytes:
        fetched_urls.append(url)
        return FAKE_JPEG

    runtime.engine.recorder = PrintRecorder(
        runtime.engine,
        runtime.engine.recording_store,
        snapshot_fetcher=fake_fetch,
        clock=lambda: now_box[0],
        on_run_finished=[lambda rid, _m: finished_hooks.append(rid)],
    )
    rec = runtime.engine.recorder

    # Pre-seed upload audit + active_job so recorder links gateway origin & slice parameters
    remote_name = "gw-alice-0123456789-test_bracket_v1.gcode.3mf"
    runtime.state.record_upload(
        printer="p2s",
        remote_name=remote_name,
        owner="alice",
        sha256="0" * 64,
        file_bytes=4096,
        audit={
            "pass": True,
            "plate": 1,
            "printer_model": "Bambu Lab P2S",
            "nozzle_diameter": 0.4,
            "filament_types": ["PETG"],
            "used_g": 42.5,
            "process_profile": {
                "layer_height": "0.16",
                "wall_generator": "arachne",
                "outer_wall_speed": "60",
                "inner_wall_speed": "70",
                "retraction_length": "0.4",
                "additional_cooling_fan_speed": "0",
                "emitted_m145": ["M145 P1"],
                "emitted_aux_fan": False,
            },
        },
    )
    runtime.state.record_job_start(
        printer="p2s",
        owner="alice",
        remote_file=remote_name,
        plate=1,
        ams_mapping="2",
    )

    # 1. Idle boot should NOT create a recording
    rec.ingest_mqtt_payload("p2s", _sample_mqtt(gcode_state="IDLE", layer_num=0, mc_percent=0))
    runs, _ = runtime.engine.recording_store.list_runs()
    assert runs == []

    # 2. PREPARE starts a run + captures 00_pre_start.jpg
    now_box[0] += 10
    rec.ingest_mqtt_payload("p2s", _sample_mqtt(gcode_state="PREPARE", layer_num=0, mc_percent=0, chamber_temp=34))
    runs, _ = runtime.engine.recording_store.list_runs()
    assert len(runs) == 1
    run_id = runs[0]["run_id"]
    assert runs[0]["status"] == "recording"
    assert runs[0]["origin"] == "gateway"
    assert runs[0]["owner"] == "alice"
    assert runs[0]["task_name_clean"] == "test_bracket_v1"

    # 3. Transition to RUNNING L1 -> L2 (layer1_done) -> L5 (layer5_done) -> 20% -> 40%
    now_box[0] += 120
    rec.ingest_mqtt_payload("p2s", _sample_mqtt(gcode_state="RUNNING", layer_num=1, mc_percent=1, chamber_temp=37))
    now_box[0] += 90
    rec.ingest_mqtt_payload("p2s", _sample_mqtt(gcode_state="RUNNING", layer_num=2, mc_percent=2, chamber_temp=38))
    now_box[0] += 120
    rec.ingest_mqtt_payload("p2s", _sample_mqtt(gcode_state="RUNNING", layer_num=5, mc_percent=5, chamber_temp=40))
    now_box[0] += 300
    rec.ingest_mqtt_payload(
        "p2s",
        _sample_mqtt(
            gcode_state="RUNNING",
            layer_num=20,
            mc_percent=20,
            chamber_temp=43,
            airduct_mode=0,
            aux_fan_pct=20,
            spd_lvl=3,
        ),
    )

    # 4. Abnormal pause + HMS error (repeated twice -> must deduplicate!)
    hms_err = [{"attr": 0x07002000, "code": 0x00020002}]
    now_box[0] += 180
    rec.ingest_mqtt_payload(
        "p2s",
        _sample_mqtt(
            gcode_state="PAUSE",
            stg_cur=8,
            layer_num=35,
            mc_percent=35,
            chamber_temp=41,
            hms=hms_err,
        ),
    )
    now_box[0] += 5
    rec.ingest_mqtt_payload(
        "p2s",
        _sample_mqtt(
            gcode_state="PAUSE",
            stg_cur=8,
            layer_num=35,
            mc_percent=35,
            chamber_temp=41,
            hms=hms_err,
        ),
    )

    # 5. Resume + 60% + 80% + FINISH
    now_box[0] += 120
    rec.ingest_mqtt_payload("p2s", _sample_mqtt(gcode_state="RUNNING", layer_num=60, mc_percent=60, chamber_temp=40))
    now_box[0] += 300
    rec.ingest_mqtt_payload("p2s", _sample_mqtt(gcode_state="RUNNING", layer_num=80, mc_percent=80, chamber_temp=39))
    now_box[0] += 300
    rec.ingest_mqtt_payload("p2s", _sample_mqtt(gcode_state="FINISH", layer_num=100, mc_percent=100, chamber_temp=38))

    assert finished_hooks == [run_id]

    # Verify manifest, frames, events, stats, and ZERO secret/UUID leakage on disk
    detail = runtime.engine.get_recording(run_id, include_telemetry=True, include_events=True)
    m = detail["recording"]
    assert m["status"] == "finished"
    assert m["abnormal"] is True  # error occurred mid-print
    assert m["stats"]["error_count"] == 1  # deduplicated
    assert m["stats"]["pause_count"] == 1
    assert m["stats"]["chamber_c_min"] == 34.0
    assert m["stats"]["chamber_c_max"] == 43.0
    assert m["stats"]["airduct_modes_seen"] == [0, 1]
    assert m["stats"]["aux_fan_max_pct"] == 20
    assert "sport" in m["stats"]["speeds_seen"]

    frame_names = [f["filename"] for f in m["frames"]]
    assert "00_pre_start.jpg" in frame_names
    assert "01_layer1_done.jpg" in frame_names
    assert "02_layer5_done.jpg" in frame_names
    assert any(n.startswith("10_pct20_") for n in frame_names)
    assert any(n.startswith("err_01_") for n in frame_names)
    assert "99_finish.jpg" in frame_names

    # Strict privacy check across all files written to disk
    run_dir = runtime.engine.recording_store.run_dir(run_id)
    for txt_file in ("manifest.json", "events.jsonl", "telemetry.jsonl"):
        content = (run_dir / txt_file).read_text(encoding="utf-8")
        assert TEST_PRINTER_SERIAL not in content
        assert TEST_PRINTER_CODE not in content
        assert "SECRET-UUID-MUST-NOT-LEAK" not in content

    # Verify FastAPI REST API endpoints
    client = TestClient(create_app(runtime, ingress="lan"))

    r_list = client.get("/v1/recordings", headers=_auth(ALICE_TOKEN))
    assert r_list.status_code == 200
    assert r_list.json()["counts"]["total"] == 1
    assert r_list.json()["counts"]["abnormal"] == 1

    r_health = client.get("/v1/recordings/health", headers=_auth(ALICE_TOKEN))
    assert r_health.status_code == 200
    assert r_health.json()["recorder"]["printers"]["p2s"]["snapshot_configured"] is True

    r_get = client.get(f"/v1/recordings/{run_id}?include_telemetry=true", headers=_auth(BOB_TOKEN))
    assert r_get.status_code == 200
    assert len(r_get.json()["telemetry"]) >= 5
    assert len(r_get.json()["events"]) >= 5

    r_frame = client.get(f"/v1/recordings/{run_id}/frames/01_layer1_done.jpg", headers=_auth(ALICE_TOKEN))
    assert r_frame.status_code == 200
    assert r_frame.headers["content-type"] == "image/jpeg"
    assert r_frame.content == FAKE_JPEG

    # Reject path traversal on frame name
    r_bad = client.get(f"/v1/recordings/{run_id}/frames/..%2Fmanifest.json", headers=_auth(ALICE_TOKEN))
    assert r_bad.status_code in (400, 404)

    # Case markdown matches the export template & contains key process fields
    r_md = client.get(f"/v1/recordings/{run_id}/case-markdown", headers=_auth(ALICE_TOKEN))
    assert r_md.status_code == 200
    md_text = r_md.text
    assert "## 1. 基础工况与元数据" in md_text
    assert "arachne" in md_text
    assert "34.0–43.0°C" in md_text
    assert "images/01_layer1_done.jpg" in md_text
    assert TEST_PRINTER_SERIAL not in md_text

    # Bundle zip contains CASE.md, manifest, jsonl, images/*
    r_zip = client.get(f"/v1/recordings/{run_id}/bundle.zip", headers=_auth(ALICE_TOKEN))
    assert r_zip.status_code == 200
    assert r_zip.headers["content-type"] == "application/zip"
    with zipfile.ZipFile(io.BytesIO(r_zip.content)) as zf:
        names = set(zf.namelist())
        assert {"CASE.md", "manifest.json", "events.jsonl", "telemetry.jsonl"}.issubset(names)
        assert "images/01_layer1_done.jpg" in names
        assert "images/99_finish.jpg" in names

    # Pin & note protection
    r_pin = client.patch(
        f"/v1/recordings/{run_id}",
        headers=_auth(ALICE_TOKEN),
        json={"pinned": True, "note": "保留复盘"},
    )
    assert r_pin.status_code == 200
    assert r_pin.json()["recording"]["pinned"] is True
    assert r_pin.json()["recording"]["note"] == "保留复盘"

    # Deleting pinned run without force fails with 409
    r_del_block = client.delete(f"/v1/recordings/{run_id}", headers=_auth(ALICE_TOKEN))
    assert r_del_block.status_code == 409
    assert r_del_block.json()["code"] == "RECORDING_PINNED"

    # Deleting with force succeeds
    r_del_ok = client.delete(f"/v1/recordings/{run_id}?force=true", headers=_auth(ALICE_TOKEN))
    assert r_del_ok.status_code == 200
    assert r_del_ok.json()["deleted"] is True
    assert not run_dir.exists()


@pytest.mark.parametrize("hint,previous,total", [(130, 317, 130), (0, 4, 317)])
def test_prepare_discards_previous_counters_and_backfills_ams(tmp_path, hint, previous, total):
    runtime = GatewayRuntime.from_config(_build_config_with_recorder(tmp_path))
    store = runtime.engine.recording_store
    rec = PrintRecorder(runtime.engine, store, snapshot_fetcher=lambda *_: FAKE_JPEG)
    runtime.state.record_upload(
        printer="p2s",
        remote_name="quality.gcode.3mf",
        owner="tester",
        sha256="0" * 64,
        file_bytes=4096,
        audit={"layers": hint},
    )

    def report(state, layer, count, progress, tray="255"):
        rec.ingest_mqtt_payload(
            "p2s",
            _sample_mqtt(
                subtask_name="quality",
                gcode_state=state,
                layer_num=layer,
                total_layer_num=count,
                mc_percent=progress,
                tray_now=tray,
            ),
        )

    report("PREPARE", previous, previous, 0)
    report("PREPARE", previous, previous, 0)
    run_id = store.list_runs()[0][0]["run_id"]
    initial = store.get_run(run_id, include_telemetry=True)
    assert initial["events"][0]["type"] == "run_start"
    assert initial["events"][0]["layer"] == initial["telemetry"][0]["layer"] == 0
    frame = initial["recording"]["frames"][0]
    assert (frame["filename"], frame["layer"], frame["total_layers"]) == (
        "00_pre_start.jpg",
        0,
        hint,
    )
    rec.ingest_mqtt_payload("p2s", {"print": {"gcode_state": "RUNNING"}})
    report("RUNNING", previous, previous, 0)
    if previous > total:
        report("RUNNING", previous, total, 3)
    pending = store.get_run(run_id)["recording"]
    assert pending["final_layer"] == 0 and len(pending["frames"]) == 1
    report("RUNNING", 1, total, 0, "2")
    report("RUNNING", 2, total, 1, "254")
    report("RUNNING", 5, total, 2)
    report("FINISH", total, total, 100)
    result = store.get_run(run_id)["recording"]
    assert result["final_layer"] == result["total_layers"] == total
    assert [f["layer"] for f in result["frames"]] == [0, 2, 5, total]
    ams = result["start_ams"]
    assert (ams["active_slot"], ams["active_slot_num"], ams["active_unit"]) == ("A3", 3, "A")
    assert ams["active_tray"]["filament_id"] == "GFG03"
    summary = store.list_runs()[0][0]["summary"]
    assert summary["active_slot"] == "A3" and summary["active_tray"] == ams["active_tray"]
    case = store.render_case_markdown(run_id)
    assert "槽位 A3" in case and "GFG03" in case and "SECRET-UUID" not in case


def test_running_deltas_correct_late_total_and_tray(tmp_path):
    runtime = GatewayRuntime.from_config(_build_config_with_recorder(tmp_path))
    store = runtime.engine.recording_store
    rec = PrintRecorder(runtime.engine, store, snapshot_fetcher=lambda *_: FAKE_JPEG)
    rec.ingest_mqtt_payload(
        "p2s",
        _sample_mqtt(
            gcode_state="PREPARE",
            layer_num=4,
            total_layer_num=4,
            mc_percent=0,
            tray_now="255",
        ),
    )
    rec.ingest_mqtt_payload(
        "p2s",
        {
            "gcode_state": "RUNNING",
            "layer_num": 1,
            "total_layer_num": 4,
            "ams": {"tray_now": "2", "ams": []},
        },
    )
    rec.ingest_mqtt_payload("p2s", {"layer_num": 2})
    rec.ingest_mqtt_payload("p2s", {"total_layer_num": 317, "ams": _sample_mqtt()["print"]["ams"]})
    run = store.list_runs()[0][0]
    assert run["total_layers"] == 317 and run["final_layer"] == 2
    assert run["summary"]["active_tray"]["filament_id"] == "GFG03"


def test_boot_finish_discards_legacy_layer_high_water_mark(tmp_path):
    runtime = GatewayRuntime.from_config(_build_config_with_recorder(tmp_path))
    store = runtime.engine.recording_store
    run_id = "rec_20250101_120000_abcdef"
    store.create_run(
        {
            "run_id": run_id,
            "printer": "p2s",
            "status": "recording",
            "started_at": "2025-01-01",
            "task_name_clean": "sample",
            "final_gcode_state": "RUNNING",
            "final_layer": 317,
            "total_layers": 130,
            "slice_audit": {"layers": 130},
        },
        created_epoch=1,
    )
    rec = PrintRecorder(runtime.engine, store, clock=lambda: 2)
    rec.ingest_mqtt_payload(
        "p2s",
        _sample_mqtt(
            subtask_name="sample",
            gcode_state="FINISH",
            layer_num=130,
            total_layer_num=130,
            mc_percent=100,
        ),
    )
    detail = store.get_run(run_id)
    assert detail["recording"]["status"] == "finished"
    assert detail["recording"]["final_layer"] == detail["events"][0]["layer"] == 130


def test_unsynced_finish_and_external_spool(tmp_path):
    runtime = GatewayRuntime.from_config(_build_config_with_recorder(tmp_path))
    store = runtime.engine.recording_store
    rec = PrintRecorder(runtime.engine, store, snapshot_fetcher=lambda *_: FAKE_JPEG)
    rec.ingest_mqtt_payload(
        "p2s",
        _sample_mqtt(
            gcode_state="PREPARE",
            layer_num=317,
            total_layer_num=317,
            mc_percent=0,
            tray_now="255",
        ),
    )
    rec.ingest_mqtt_payload(
        "p2s",
        _sample_mqtt(
            gcode_state="RUNNING",
            layer_num=317,
            total_layer_num=130,
            mc_percent=0,
            tray_now="254",
        ),
    )
    rec.ingest_mqtt_payload(
        "p2s",
        _sample_mqtt(
            gcode_state="FINISH",
            layer_num=130,
            total_layer_num=130,
            mc_percent=100,
        ),
    )
    run = store.list_runs()[0][0]
    assert run["final_layer"] == run["total_layers"] == 130
    assert run["summary"]["active_slot"] == "EXT"


@pytest.mark.parametrize("override", ["nil", "", "0.4"])
def test_case_effective_filament_values(tmp_path, override):
    runtime = GatewayRuntime.from_config(_build_config_with_recorder(tmp_path))
    store = runtime.engine.recording_store
    profile = {
        "filament_retraction_length": override,
        "retraction_length": "0.8",
        "filament_wipe_distance": override,
        "wipe_distance": "1.2",
        "infill_wall_overlap": "25%",
        "top_surface_speed": "100",
        "bottom_shell_layers": "6",
    }
    run_id = "rec_20250101_120000_abcdef"
    store.create_run(
        {
            "run_id": run_id,
            "printer": "p2s",
            "status": "finished",
            "started_at": "2025-01-01",
            "slice_audit": {"process_profile": profile},
        },
        created_epoch=1,
    )
    case = store.render_case_markdown(run_id)
    assert ("回抽=0.4" if override == "0.4" else "回抽=0.8") in case
    assert ("擦拭=0.4" if override == "0.4" else "擦拭=1.2") in case
    assert "填充与墙重叠=25%" in case and "顶面速度=100" in case and "底壳层数=6" in case


def test_mid_print_attach_and_restart_resume(tmp_path: Path):
    cfg = _build_config_with_recorder(tmp_path)
    rt1 = GatewayRuntime.from_config(cfg)
    now_box = [1797901000.0]

    rec1 = PrintRecorder(
        rt1.engine,
        rt1.engine.recording_store,
        snapshot_fetcher=lambda _u, _t: FAKE_JPEG,
        clock=lambda: now_box[0],
    )
    # First packet after boot is already at 49% L144 -> attached_mid_print=True
    rec1.ingest_mqtt_payload(
        "p2s",
        _sample_mqtt(
            gcode_state="RUNNING",
            subtask_name="mid_print_model",
            layer_num=144,
            total_layer_num=370,
            mc_percent=49,
        ),
    )
    runs, _ = rt1.engine.recording_store.list_runs()
    assert len(runs) == 1
    run_id = runs[0]["run_id"]
    assert runs[0]["attached_mid_print"] is True
    d1 = rt1.engine.recording_store.get_run(run_id)
    assert d1 is not None
    assert [f["filename"] for f in d1["recording"]["frames"]] == ["00_attached_L144.jpg"]

    # Simulate gateway restart while the SAME print continues at 62%
    rt2 = GatewayRuntime.from_config(cfg)
    now_box[0] += 600
    rec2 = PrintRecorder(
        rt2.engine,
        rt2.engine.recording_store,
        snapshot_fetcher=lambda _u, _t: FAKE_JPEG,
        clock=lambda: now_box[0],
    )
    rec2.ingest_mqtt_payload(
        "p2s",
        _sample_mqtt(
            gcode_state="RUNNING",
            subtask_name="mid_print_model",
            layer_num=210,
            total_layer_num=370,
            mc_percent=62,
        ),
    )
    runs2, _ = rt2.engine.recording_store.list_runs()
    assert len(runs2) == 1  # Resumed same run_id, did NOT split!
    assert runs2[0]["run_id"] == run_id

    # Finish resumed run
    now_box[0] += 600
    rec2.ingest_mqtt_payload(
        "p2s",
        _sample_mqtt(
            gcode_state="FINISH",
            subtask_name="mid_print_model",
            layer_num=370,
            total_layer_num=370,
            mc_percent=100,
        ),
    )
    d2 = rt2.engine.recording_store.get_run(run_id, include_events=True)
    assert d2 is not None
    assert d2["recording"]["status"] == "finished"
    assert any(ev["type"] == "recorder_resumed" for ev in d2["events"])
    fnames = [f["filename"] for f in d2["recording"]["frames"]]
    assert "00_attached_L144.jpg" in fnames
    assert any(n.startswith("12_pct60_") for n in fnames)
    assert "99_finish.jpg" in fnames


def test_rolling_retention_protects_abnormal_and_pinned(tmp_path: Path):
    cfg = _build_config_with_recorder(
        tmp_path, snapshot_url=None, max_normal_runs=5, max_abnormal_runs=5
    )
    rt = GatewayRuntime.from_config(cfg)
    now_box = [1797910000.0]
    rec = PrintRecorder(
        rt.engine,
        rt.engine.recording_store,
        clock=lambda: now_box[0],
    )

    def _run_job(name: str, *, fail: bool = False) -> str:
        now_box[0] += 30
        rec.ingest_mqtt_payload("p2s", _sample_mqtt(gcode_state="PREPARE", subtask_name=name, layer_num=0, mc_percent=0))
        now_box[0] += 30
        rec.ingest_mqtt_payload("p2s", _sample_mqtt(gcode_state="RUNNING", subtask_name=name, layer_num=10, mc_percent=50))
        now_box[0] += 30
        if fail:
            rec.ingest_mqtt_payload(
                "p2s",
                _sample_mqtt(
                    gcode_state="FAILED",
                    subtask_name=name,
                    layer_num=10,
                    mc_percent=50,
                    hms=[{"attr": 0x07002000, "code": 0x00020002}],
                ),
            )
        else:
            rec.ingest_mqtt_payload("p2s", _sample_mqtt(gcode_state="FINISH", subtask_name=name, layer_num=100, mc_percent=100))
        items, _ = rt.engine.recording_store.list_runs(limit=1)
        return items[0]["run_id"]

    # 1 normal pinned run + 1 abnormal run + 7 more normal runs (normal cap=5)
    pinned_id = _run_job("pinned_normal")
    rt.engine.recording_store.update_metadata(pinned_id, pinned=True)
    failed_id = _run_job("failed_case", fail=True)

    normal_ids = [_run_job(f"normal_{i}") for i in range(7)]

    all_runs, counts = rt.engine.recording_store.list_runs(limit=50)
    kept_ids = {r["run_id"] for r in all_runs}

    # Pinned + failed + newest 5 normal runs must all survive; oldest 2 unpinned normals evicted
    assert pinned_id in kept_ids
    assert failed_id in kept_ids
    assert set(normal_ids[-5:]).issubset(kept_ids)
    assert normal_ids[0] not in kept_ids
    assert normal_ids[1] not in kept_ids
    assert counts["total"] == 7


def test_capture_snapshot_prefers_http_snapshot_url(tmp_path: Path, monkeypatch):
    cfg = _build_config_with_recorder(tmp_path)
    rt = GatewayRuntime.from_config(cfg)
    called: list[str] = []

    def fake_http(url: str, timeout: float = 8.0) -> bytes:
        called.append(url)
        return FAKE_JPEG

    monkeypatch.setattr(engine_mod, "default_fetch_jpeg", fake_http)
    monkeypatch.setattr(recorder_mod, "default_fetch_jpeg", fake_http)

    data, transport = rt.engine.capture_snapshot(printer_name="p2s", transport="auto")
    assert data == FAKE_JPEG
    assert transport == "http"
    assert called == ["http://go2rtc:1984/api/frame.jpeg?src=p2s"]


def test_cli_log_export_extracts_case_bundle(tmp_path: Path, monkeypatch, capsys):
    cfg = _build_config_with_recorder(tmp_path)
    rt = GatewayRuntime.from_config(cfg)
    rec = PrintRecorder(
        rt.engine,
        rt.engine.recording_store,
        snapshot_fetcher=lambda _u, _t: FAKE_JPEG,
    )
    rec.ingest_mqtt_payload("p2s", _sample_mqtt(gcode_state="PREPARE", subtask_name="cli_demo", layer_num=0, mc_percent=0))
    rec.ingest_mqtt_payload("p2s", _sample_mqtt(gcode_state="FINISH", subtask_name="cli_demo", layer_num=50, mc_percent=100))
    run_id = rt.engine.recording_store.list_runs(limit=1)[0][0]["run_id"]
    zip_bytes, folder = rt.engine.get_recording_bundle_zip(run_id)

    class _FakeClient:
        def __init__(self, *_a, **_kw):
            pass

        def download_to_file(self, path: str, out_path: Path, **_kw):
            assert path == f"/v1/recordings/{run_id}/bundle.zip"
            out_path.write_bytes(zip_bytes)
            return {"case_folder": folder, "bytes": len(zip_bytes), "route": "lan"}

        def request_json(self, method: str, path: str, **_kw):
            if path == "/v1/recordings/health":
                return {"ok": True, "recorder": rt.engine.recorder.health()}
            return {"ok": True}

    monkeypatch.setattr(p2s_client, "GatewayClient", _FakeClient)
    monkeypatch.setenv("P2S_GATEWAY_URL", "https://p2s.example.com")

    out_parent = tmp_path / "exports" / "cases"
    rc = p2s_client.main(["log", "export", run_id, "--out", str(out_parent)])
    assert rc == 0
    out_json = json.loads(capsys.readouterr().out)
    assert out_json["ok"] is True
    case_dir = Path(out_json["dir"])
    assert (case_dir / "CASE.md").is_file()
    assert (case_dir / "manifest.json").is_file()
    assert (case_dir / "images" / "99_finish.jpg").is_file()
