# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for printer engine workflows, concurrency locks, redaction, chunked upload, and CLI bridge."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from bambu_print_gateway import engine as engine_mod
from bambu_print_gateway.app import GatewayRuntime, create_app

from .conftest import (
    ALICE_TOKEN,
    BOB_TOKEN,
    TEST_PRINTER_CODE,
    TEST_PRINTER_HOST,
    TEST_PRINTER_SERIAL,
    make_sliced_3mf,
)


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_status_redacts_secrets_and_exposes_gateway_job(runtime_pair, monkeypatch):
    runtime, _, _ = runtime_pair
    client = TestClient(create_app(runtime, ingress="lan"))

    def fake_dispatch(_cfg, args):
        assert args.command == "status"
        return {
            "print_state": "IDLE",
            "leak_check": f"{TEST_PRINTER_HOST} {TEST_PRINTER_SERIAL} {TEST_PRINTER_CODE}",
        }

    monkeypatch.setattr(engine_mod.bambu_cli, "dispatch", fake_dispatch)
    resp = client.get("/v1/printer/status", headers=_auth(ALICE_TOKEN))
    assert resp.status_code == 200
    text = resp.text
    assert TEST_PRINTER_CODE not in text
    assert TEST_PRINTER_SERIAL not in text
    assert TEST_PRINTER_HOST not in text


def test_snapshot_endpoint_returns_jpeg(runtime_pair, monkeypatch):
    runtime, _, _ = runtime_pair
    client = TestClient(create_app(runtime, ingress="lan"))
    jpeg = b"\xff\xd8\xff\xe0MOCKJPEG\xff\xd9"
    monkeypatch.setattr(engine_mod.bambu_camera, "jpeg_snapshot", lambda _c, _a: jpeg)

    resp = client.get("/v1/printer/snapshot?transport=jpeg", headers=_auth(ALICE_TOKEN))
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "image/jpeg"
    assert resp.headers["x-camera-transport"] == "jpeg"
    assert resp.content == jpeg


def test_upload_start_bed_clear_material_check_and_owner_guard(runtime_pair, tmp_path: Path, monkeypatch):
    runtime, _, _ = runtime_pair
    client = TestClient(create_app(runtime, ingress="lan"))
    good_3mf = make_sliced_3mf(tmp_path / "bracket.gcode.3mf", filament_type="PETG")
    brim_3mf = make_sliced_3mf(tmp_path / "brim.gcode.3mf", include_brim=True)

    # 1. Inspect rejects Brim by default, accepts when allow_brim=true
    with brim_3mf.open("rb") as f:
        r_bad = client.post(
            "/v1/projects/inspect",
            headers=_auth(ALICE_TOKEN),
            files={"file": ("brim.gcode.3mf", f, "application/octet-stream")},
        )
    assert r_bad.status_code == 200
    assert r_bad.json()["audit"]["pass"] is False

    # Upload rejects Brim by default (422)
    with brim_3mf.open("rb") as f:
        r_up_bad = client.post(
            "/v1/projects/upload",
            headers=_auth(ALICE_TOKEN),
            files={"file": ("brim.gcode.3mf", f, "application/octet-stream")},
        )
    assert r_up_bad.status_code == 422
    assert r_up_bad.json()["code"] == "SLICE_AUDIT_FAILED"

    # 2. Mock TCP 6000 storage & MQTT dispatch for valid upload + start
    stored_files: dict[str, list[dict]] = {"internal": [], "external": []}
    printer_state = {
        "gcode_state": "FINISH",
        "nozzle_diameter": "0.4",
        "ams": {"ams": [{"id": "0", "tray": [{"id": "0", "tray_type": "PLA"}, {"id": "1", "tray_type": "PETG"}]}]},
    }
    dispatched: list[tuple[str, str | None]] = []
    started_urls: list[str] = []

    monkeypatch.setattr(
        engine_mod,
        "list_storage_entries",
        lambda _cfg, *, storage, kind="model", timeout=15.0: list(stored_files[storage]),
    )

    def fake_upload_model(_cfg, source, remote_name, *, storage, timeout=60.0, max_bytes=200 * 1024 * 1024):
        size = Path(source).stat().st_size
        prefix = "/media/usb0" if storage == "external" else "/userdata/model/history"
        remote_path = f"{prefix}/{remote_name}"
        stored_files[storage].append({"name": remote_name, "path": remote_path, "size": size})
        return {
            "transport": "TCP6000",
            "storage": storage,
            "wire_storage": "udisk" if storage == "external" else "emmc",
            "remote_path": remote_path,
            "bytes": size,
            "verified_fresh_connection": True,
        }

    monkeypatch.setattr(engine_mod, "upload_and_verify_model", fake_upload_model)

    def fake_project_mqtt(self, printer, *, verified, **kwargs):
        started_urls.append(verified["url"])
        printer_state["gcode_state"] = "RUNNING"
        return {"command": "project_file", "result": "SUCCESS"}

    monkeypatch.setattr(engine_mod.GatewayEngine, "_dispatch_project_file_mqtt", fake_project_mqtt)

    def fake_dispatch(cfg, args):
        dispatched.append((args.command, getattr(args, "confirm_serial", None)))
        if args.command == "status":
            if getattr(args, "json", False):
                return {"print": dict(printer_state), "info": {}}
            return {"print_state": printer_state["gcode_state"]}
        if args.command in ("pause", "resume", "stop"):
            return {"command": args.command, "result": "SUCCESS"}
        raise AssertionError(f"Unexpected command {args.command}")

    monkeypatch.setattr(engine_mod.bambu_cli, "dispatch", fake_dispatch)

    # First upload to external USB succeeds
    with good_3mf.open("rb") as f:
        r_up = client.post(
            "/v1/projects/upload",
            headers=_auth(ALICE_TOKEN),
            data={"storage": "external"},
            files={"file": ("bracket.gcode.3mf", f, "application/octet-stream")},
        )
    assert r_up.status_code == 200
    remote_name = r_up.json()["remote_name"]
    assert remote_name.startswith("gw-alice-")
    assert r_up.json()["storage"] == "external"
    assert r_up.json()["already_present"] is False

    # Re-uploading exact same file to external is idempotent (no redundant TCP 6000 upload)
    with good_3mf.open("rb") as f:
        r_up2 = client.post(
            "/v1/projects/upload",
            headers=_auth(ALICE_TOKEN),
            data={"storage": "external"},
            files={"file": ("bracket.gcode.3mf", f, "application/octet-stream")},
        )
    assert r_up2.status_code == 200
    assert r_up2.json()["already_present"] is True
    assert r_up2.json()["storage"] == "external"

    # 3. Start rejected while FINISH without bed_cleared_confirmed
    r_need_clear = client.post(
        "/v1/jobs/start",
        headers=_auth(ALICE_TOKEN),
        json={"remote_file": remote_name, "plate": 1, "ams_mapping": "1"},
    )
    assert r_need_clear.status_code == 409
    assert r_need_clear.json()["code"] == "BED_CLEAR_REQUIRED"

    # 4. Start rejected when AMS slot 0 is PLA vs slice PETG
    r_wrong_mat = client.post(
        "/v1/jobs/start",
        headers=_auth(ALICE_TOKEN),
        json={
            "remote_file": remote_name,
            "plate": 1,
            "ams_mapping": "0",
            "bed_cleared_confirmed": True,
        },
    )
    assert r_wrong_mat.status_code == 422
    assert r_wrong_mat.json()["code"] == "AMS_MATERIAL_MISMATCH"

    # 5. Start succeeds with matching AMS slot 1 (PETG) + bed_cleared_confirmed
    r_start = client.post(
        "/v1/jobs/start",
        headers=_auth(ALICE_TOKEN),
        json={
            "remote_file": remote_name,
            "plate": 1,
            "ams_mapping": "1",
            "bed_cleared_confirmed": True,
        },
    )
    assert r_start.status_code == 200
    assert r_start.json()["job"]["owner"] == "alice"
    assert r_start.json()["storage"] == "external"
    assert r_start.json()["remote_path"] == f"/media/usb0/{remote_name}"
    assert started_urls == [f"file:///media/usb0/{remote_name}"]

    # 6. While alice's print is RUNNING, bob cannot start a second print -> 409 PRINTER_NOT_IDLE
    r_bob_start = client.post(
        "/v1/jobs/start",
        headers=_auth(BOB_TOKEN),
        json={"remote_file": remote_name, "plate": 1, "ams_mapping": "1", "bed_cleared_confirmed": True},
    )
    assert r_bob_start.status_code == 409
    assert r_bob_start.json()["code"] == "PRINTER_NOT_IDLE"

    # 7. Bob cannot accidentally stop alice's active print without force_owner_override
    r_bob_stop = client.post("/v1/jobs/stop", headers=_auth(BOB_TOKEN), json={})
    assert r_bob_stop.status_code == 409
    assert r_bob_stop.json()["code"] == "ACTIVE_JOB_OWNED_BY_OTHER"

    # 8. With explicit force_owner_override=true, bob CAN emergency-stop (equal privilege!)
    r_bob_stop_ok = client.post(
        "/v1/jobs/stop", headers=_auth(BOB_TOKEN), json={"force_owner_override": True}
    )
    assert r_bob_stop_ok.status_code == 200

    # Verify audit log recorded entries cleanly without leaking secrets
    audit_text = runtime.state.audit_path.read_text(encoding="utf-8")
    lines = [json.loads(ln) for ln in audit_text.strip().splitlines()]
    assert len(lines) >= 3
    assert TEST_PRINTER_CODE not in audit_text
    assert TEST_PRINTER_SERIAL not in audit_text


def test_chunked_upload_end_to_end(runtime_pair, tmp_path: Path, monkeypatch):
    runtime, _, _ = runtime_pair
    client = TestClient(create_app(runtime, ingress="lan"))
    pkg = make_sliced_3mf(tmp_path / "chunked.gcode.3mf")
    raw_bytes = pkg.read_bytes()
    sha = hashlib.sha256(raw_bytes).hexdigest()

    monkeypatch.setattr(
        engine_mod, "list_storage_entries", lambda _c, *, storage, kind="model", timeout=15.0: []
    )
    captured_storage: list[str] = []

    def fake_upload(_c, _src, remote_name, *, storage, timeout=60.0, max_bytes=200 * 1024 * 1024):
        captured_storage.append(storage)
        return {
            "transport": "TCP6000",
            "storage": storage,
            "wire_storage": "udisk" if storage == "external" else "emmc",
            "remote_path": f"/media/usb0/{remote_name}",
            "bytes": len(raw_bytes),
        }

    monkeypatch.setattr(engine_mod, "upload_and_verify_model", fake_upload)

    init_r = client.post(
        "/v1/uploads/init",
        headers=_auth(BOB_TOKEN),
        json={
            "filename": "chunked.gcode.3mf",
            "total_bytes": len(raw_bytes),
            "sha256": sha,
            "plate": 1,
            "storage": "external",
        },
    )
    assert init_r.status_code == 200
    assert init_r.json()["storage"] == "external"
    uid = init_r.json()["upload_id"]

    # Another user cannot upload chunks to bob's session
    forbid = client.put(
        f"/v1/uploads/{uid}/chunks/0", headers=_auth(ALICE_TOKEN), content=raw_bytes
    )
    assert forbid.status_code == 403

    # Bob uploads chunk 0 and completes
    c0 = client.put(f"/v1/uploads/{uid}/chunks/0", headers=_auth(BOB_TOKEN), content=raw_bytes)
    assert c0.status_code == 200
    done = client.post(f"/v1/uploads/{uid}/complete", headers=_auth(BOB_TOKEN))
    assert done.status_code == 200
    assert done.json()["sha256"] == sha
    assert done.json()["storage"] == "external"
    assert done.json()["remote_name"].startswith("gw-bob-")
    assert captured_storage == ["external"]


@pytest.fixture
def plate_cli(make_config, custom_profiles_file, monkeypatch):
    runtime = GatewayRuntime.from_config(
        make_config(cf_enabled=False, profiles_file=custom_profiles_file)
    )
    client = TestClient(create_app(runtime), headers=_auth(ALICE_TOKEN))
    dispatched = []
    get_plate = runtime.engine.get_active_plate

    def locked_plate(printer):
        holder = runtime.locks.current_holder(printer)
        assert holder and holder["action"].startswith("cli:")
        return get_plate(printer)

    def run(plate, argv):
        assert client.put("/v1/printer/plate", json={"plate_id": plate}).is_success
        with monkeypatch.context() as patch:
            patch.setattr(runtime.engine, "get_active_plate", locked_plate)
            patch.setattr(
                engine_mod.bambu_cli, "dispatch", lambda config, args: dispatched.append(args)
            )
            dispatched.clear()
            response = client.post("/v1/cli/run", json={"argv": argv, "execute": True})
        assert len(dispatched) == (1 if response.is_success else 0)
        assert runtime.locks.current_holder("p2s") is None
        return response

    return run


@pytest.mark.parametrize(
    "plate,limit,error",
    [
        ("cold", 100, "COLD_PLATE_TEMP_EXCEEDED"),
        ("custom_cold_b", 65, "COLD_PLATE_TEMP_EXCEEDED"),
        ("pei", 120, "PLATE_TEMP_EXCEEDED"),
    ],
)
def test_cli_enforces_registered_limit_before_dispatch(plate_cli, plate, limit, error):
    multiline = f"G28\n M190 S{limit + 1}\nM190 S0"
    for argv in (
        ["temp", "bed", str(limit + 1)],
        ["mqtt", "print.set_bed_temp", "--params", json.dumps({"temp": limit + 1})],
        ["gcode", f"M104 S220\n  m140 S{limit}.5 ; heat\nM140 S0"],
        ["gcode", f"M190S{limit + 1}"],
        ["mqtt", "print.gcode_line", "--params", json.dumps({"param": f"M140 S{limit + 1}"})],
        ["mqtt", "print.gcode_line", "--params", json.dumps({"param": multiline})],
    ):
        result = plate_cli(plate, argv)
        assert result.status_code == 422 and result.json()["code"] == error


def test_cli_negative_z_is_sticky_and_cold_only(plate_cli):
    code = "G28\n  g29.1 Z-0.01\nG29.1 Z0.03"
    for argv in (
        ["gcode", code],
        ["mqtt", "print.gcode_line", "--params", json.dumps({"param": code})],
    ):
        result = plate_cli("cold", argv)
        assert result.status_code == 422 and result.json()["code"] == "COLD_PLATE_NEGATIVE_Z"
        assert plate_cli("pei", argv).status_code == 200


def test_cli_allows_cooling_limit_nozzle_and_comments(plate_cli):
    for argv in (
        ["temp", "bed", "0"],
        ["temp", "bed", "65"],
        ["temp", "nozzle", "250"],
        ["mqtt", "print.set_bed_temp", "--params", '{"temp": 0}'],
        ["mqtt", "print.set_bed_temp", "--params", '{"temp": 65}'],
        ["gcode", "M190 S65 ; M140 S120\n; G29.1 Z-0.1\nG29.1 Z0\nM140 S0"],
        ["mqtt", "print.gcode_line", "--params", '{"param": "M104 S250"}'],
    ):
        assert plate_cli("custom_cold_b", argv).status_code == 200


def test_cli_invalid_mqtt_plate_commands_are_rejected_before_dispatch(plate_cli):
    for command, params in (
        ("print.set_bed_temp", "{"),
        ("print.set_bed_temp", '{"bed_temp": 110}'),
        ("print.gcode_line", "[]"),
        ("print.gcode_line", '{"param": 123}'),
    ):
        result = plate_cli("cold", ["mqtt", command, "--params", params])
        assert result.status_code == 400 and result.json()["code"] == "INVALID_ARGS"


def test_cli_reflection_bridge_policy_and_locking(runtime_pair, monkeypatch):
    runtime, _, _ = runtime_pair
    client = TestClient(create_app(runtime, ingress="lan"))

    # Blocked commands (filesystem/config/discover)
    for blocked in (["config", "check"], ["discover"], ["upload", "/etc/passwd"], ["download", "/a", "/tmp/b"]):
        r = client.post("/v1/cli/run", headers=_auth(ALICE_TOKEN), json={"argv": blocked, "execute": True})
        assert r.status_code == 403
        assert r.json()["code"] == "COMMAND_BLOCKED"

    # Blocked firmware upgrade MQTT command
    r_upg = client.post(
        "/v1/cli/run",
        headers=_auth(ALICE_TOKEN),
        json={"argv": ["mqtt", "upgrade.start", "--params", "{}"], "execute": True},
    )
    assert r_upg.status_code == 403
    assert r_upg.json()["code"] == "MQTT_COMMAND_BLOCKED"

    # Forbidden flags rejected
    r_flag = client.post(
        "/v1/cli/run",
        headers=_auth(ALICE_TOKEN),
        json={"argv": ["status", "--via", "proxy"]},
    )
    assert r_flag.status_code == 400
    assert r_flag.json()["code"] == "FORBIDDEN_FLAG"

    # Write command without execute=true rejected
    r_no_exec = client.post(
        "/v1/cli/run",
        headers=_auth(ALICE_TOKEN),
        json={"argv": ["speed", "sport"], "execute": False},
    )
    assert r_no_exec.status_code == 400
    assert r_no_exec.json()["code"] == "EXECUTE_REQUIRED"

    # Write command with execute=true succeeds & injects confirm_serial
    captured = {}

    def fake_dispatch(_cfg, args):
        captured["cmd"] = args.command
        captured["serial"] = args.confirm_serial
        captured["level"] = getattr(args, "level", None)
        return {"command": "print_speed", "result": "SUCCESS"}

    monkeypatch.setattr(engine_mod.bambu_cli, "dispatch", fake_dispatch)
    r_ok = client.post(
        "/v1/cli/run",
        headers=_auth(BOB_TOKEN),
        json={"argv": ["speed", "sport"], "execute": True},
    )
    assert r_ok.status_code == 200
    assert captured == {"cmd": "speed", "serial": TEST_PRINTER_SERIAL, "level": "sport"}

    # Concurrency lock returns 409 PRINTER_LOCKED immediately when held
    with runtime.locks.acquire("p2s", "alice", "upload:test"):
        r_busy = client.post(
            "/v1/cli/run",
            headers=_auth(BOB_TOKEN),
            json={"argv": ["light", "chamber_light", "on"], "execute": True},
        )
        assert r_busy.status_code == 409
        assert r_busy.json()["code"] == "PRINTER_LOCKED"
        assert "alice" in r_busy.json()["error"]


def test_list_delete_and_start_utf8_usb_file(runtime_pair, monkeypatch):
    runtime, _, _ = runtime_pair
    client = TestClient(create_app(runtime, ingress="lan"))

    usb_files = [
        {"name": "示例料盘.gcode.3mf", "path": "/media/usb0/示例料盘.gcode.3mf", "size": 5670850}
    ]
    monkeypatch.setattr(
        engine_mod,
        "list_storage_entries",
        lambda _cfg, *, storage, kind="model", timeout=15.0: list(usb_files)
        if storage == "external"
        else [],
    )

    r_ls = client.get("/v1/printer/files?storage=external", headers=_auth(ALICE_TOKEN))
    assert r_ls.status_code == 200
    assert r_ls.json()["storage"] == "external"
    assert r_ls.json()["data"]["transport"] == "TCP6000"
    assert r_ls.json()["data"]["entries"][0]["path"] == "/media/usb0/示例料盘.gcode.3mf"

    started = {}

    def fake_dispatch(_cfg, args):
        if args.command == "status":
            return {"print": {"gcode_state": "IDLE"}, "info": {}}
        raise AssertionError(args.command)

    def fake_project_mqtt(self, printer, *, verified, **kwargs):
        started["url"] = verified["url"]
        started["name"] = verified["name"]
        return {"command": "project_file", "result": "SUCCESS"}

    monkeypatch.setattr(engine_mod.bambu_cli, "dispatch", fake_dispatch)
    monkeypatch.setattr(engine_mod.GatewayEngine, "_dispatch_project_file_mqtt", fake_project_mqtt)

    r_start = client.post(
        "/v1/jobs/start",
        headers=_auth(ALICE_TOKEN),
        json={"remote_file": "示例料盘.gcode.3mf", "storage": "external", "plate": 1},
    )
    assert r_start.status_code == 200
    assert r_start.json()["storage"] == "external"
    assert started == {
        "url": "file:///media/usb0/示例料盘.gcode.3mf",
        "name": "示例料盘.gcode.3mf",
    }

    monkeypatch.setattr(
        engine_mod,
        "delete_storage_entry",
        lambda _cfg, target, *, storage, kind="model", timeout=15.0: {
            "transport": "TCP6000",
            "storage": storage,
            "kind": kind,
            "remote_path": f"/media/usb0/{target}",
            "deleted": True,
            "verified_by_listing": True,
        },
    )
    r_del = client.delete(
        "/v1/printer/files",
        params={"remote_file": "示例料盘.gcode.3mf", "storage": "external"},
        headers=_auth(BOB_TOKEN),
    )
    assert r_del.status_code == 200
    assert r_del.json()["result"]["deleted"] is True


def test_sqlite_legacy_schema_migrates_storage_column(tmp_path: Path):
    import sqlite3

    from bambu_print_gateway.state import GatewayStateStore

    state_dir = tmp_path / "legacy_state"
    state_dir.mkdir(parents=True)
    db_path = state_dir / "gateway.sqlite3"
    with sqlite3.connect(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE uploaded_files (
                printer TEXT NOT NULL,
                remote_name TEXT NOT NULL,
                owner TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                file_bytes INTEGER NOT NULL,
                audit_json TEXT NOT NULL,
                uploaded_at TEXT NOT NULL,
                PRIMARY KEY (printer, remote_name)
            );
            CREATE TABLE upload_sessions (
                upload_id TEXT PRIMARY KEY,
                owner TEXT NOT NULL,
                printer TEXT NOT NULL,
                remote_name TEXT NOT NULL,
                total_bytes INTEGER NOT NULL,
                chunk_size INTEGER NOT NULL,
                expected_sha256 TEXT NOT NULL,
                plate INTEGER NOT NULL,
                allow_brim INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                expires_at REAL NOT NULL
            );
            INSERT INTO uploaded_files VALUES ('p2s','old.gcode.3mf','alice','aa',10,'{}','2026-12-09T00:00:00+08:00');
            """
        )

    store = GatewayStateStore(state_dir)
    old = store.get_upload("p2s", "old.gcode.3mf")
    assert old is not None
    assert old["storage"] == "internal"
    store.record_upload(
        printer="p2s",
        remote_name="new.gcode.3mf",
        owner="bob",
        sha256="bb",
        file_bytes=20,
        audit={},
        storage="external",
    )
    new = store.get_upload("p2s", "new.gcode.3mf")
    assert new is not None
    assert new["storage"] == "external"


def test_start_job_checks_all_multi_ams_slots_for_material_mismatch(
    runtime_pair, monkeypatch, tmp_path
):
    runtime, _, _ = runtime_pair
    client = TestClient(create_app(runtime, ingress="lan"))

    good_3mf = make_sliced_3mf(tmp_path / "dual_petg.gcode.3mf")
    uploaded_remote: dict[str, str] = {}

    def fake_upload_verify(lan, local_path, remote_name, *, storage="external", **_kw):
        uploaded_remote["name"] = remote_name
        return {
            "name": remote_name,
            "path": f"/media/usb0/{remote_name}",
            "url": f"file:///media/usb0/{remote_name}",
            "size": local_path.stat().st_size,
            "storage": storage,
            "already_present": False,
        }

    def fake_list(lan, *, storage="external", kind="model", path="/", timeout=15.0):
        name = uploaded_remote.get("name", "")
        return [{"name": name, "path": f"/media/usb0/{name}", "size": 1024}] if name else []

    def fake_dispatch(_cfg, args):
        if args.command == "status":
            return {
                "print": {
                    "gcode_state": "IDLE",
                    "nozzle_diameter": "0.4",
                    "ams": {
                        "ams": [
                            {"id": "0", "tray": [{"id": "1", "tray_type": "PETG"}]},
                            {"id": "1", "tray": [{"id": "2", "tray_type": "PLA"}]},
                        ]
                    },
                }
            }
        raise AssertionError(f"Unexpected command: {args.command}")

    monkeypatch.setattr(engine_mod, "upload_and_verify_model", fake_upload_verify)
    monkeypatch.setattr(engine_mod, "list_storage_entries", fake_list)
    monkeypatch.setattr(engine_mod.bambu_cli, "dispatch", fake_dispatch)

    with good_3mf.open("rb") as f:
        r_up = client.post(
            "/v1/projects/upload",
            headers=_auth(ALICE_TOKEN),
            data={"storage": "external"},
            files={"file": ("dual_petg.gcode.3mf", f, "application/octet-stream")},
        )
    assert r_up.status_code == 200
    remote_name = uploaded_remote["name"]

    # Slot 1 (AMS A2) is PETG, slot 6 (AMS B3) is PLA -> must reject the second slot mismatch
    r_bad = client.post(
        "/v1/jobs/start",
        headers=_auth(ALICE_TOKEN),
        json={"remote_file": remote_name, "plate": 1, "ams_mapping": "1,6"},
    )
    assert r_bad.status_code == 422
    assert r_bad.json()["code"] == "AMS_MATERIAL_MISMATCH"
    assert "AMS B3" in r_bad.json()["error"]

