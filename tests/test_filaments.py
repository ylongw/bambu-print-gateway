# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for filament SKU ledger, RFID spool lifecycle, auto-refill, runout, and privacy."""

from __future__ import annotations

import json
import sqlite3

from fastapi.testclient import TestClient

from bambu_print_gateway import engine as engine_mod
from bambu_print_gateway.app import create_app

from .conftest import ALICE_TOKEN

UUID_PINK = "A1B2C3D4E5F60718293A4B5C6D7E8F01"
UUID_VIOLET_1 = "11223344556677889900AABBCCDDEEF1"
UUID_VIOLET_2 = "11223344556677889900AABBCCDDEEF2"
UUID_BASIC_WHITE = "99887766554433221100FFEEDDCCBBA9"
UUID_BLUE = "AABBCCDDEEFF00112233445566778899"


def _auth() -> dict[str, str]:
    return {"Authorization": f"Bearer {ALICE_TOKEN}"}


def _tray(
    slot: int,
    *,
    tray_uuid: str = "",
    filament_id: str = "GFG03",
    ftype: str = "PETG",
    sub_brands: str = "PETG Matte",
    color: str = "#A7A4E0FF",
    remain: int = 100,
    empty: bool = False,
    active: bool = False,
) -> dict:
    return {
        "slot": slot,
        "empty": empty,
        "active": active,
        "tray_uuid": tray_uuid,
        "filament_id": filament_id,
        "type": ftype,
        "tray_sub_brands": sub_brands,
        "color": color,
        "tray_weight": 1000,
        "remain": remain,
    }


def test_stock_and_series_isolation(runtime_pair):
    runtime, _, _ = runtime_pair
    client = TestClient(create_app(runtime, ingress="lan"))

    # Add +6 Violet using Chinese color name alias and +1 Matte White
    r1 = client.post(
        "/v1/filaments/stock",
        headers=_auth(),
        json={"sku": "紫罗兰", "count": 6, "mode": "add"},
    )
    assert r1.status_code == 200
    assert r1.json()["sku"]["sku_key"] == "GFG03-A7A4E0"
    assert r1.json()["sku"]["unopened_count"] == 6
    assert r1.json()["sku"]["color_code"] == "G03-P02"

    r2 = client.post(
        "/v1/filaments/stock",
        headers=_auth(),
        json={"sku": "哑光白", "count": 1, "mode": "set"},
    )
    assert r2.status_code == 200
    assert r2.json()["sku"]["sku_key"] == "GFG03-FFFFFF"
    assert r2.json()["sku"]["unopened_count"] == 1

    # Sync live AMS containing PETG Basic White (GFG00-FFFFFF) & Matte Pink
    r3 = client.post(
        "/v1/filaments/sync-ams",
        headers=_auth(),
        json={
            "consume_unopened": False,
            "trays": [
                _tray(1, tray_uuid=UUID_PINK, filament_id="GFG03", color="#FABBCBFF", remain=86),
                _tray(
                    4,
                    tray_uuid=UUID_BASIC_WHITE,
                    filament_id="GFG00",
                    sub_brands="Bambu PETG Basic",
                    color="#FFFFFFFF",
                    remain=93,
                ),
            ],
        },
    )
    assert r3.status_code == 200
    summary = client.get("/v1/filaments/summary?include_events=true", headers=_auth()).json()
    by_sku = {s["sku_key"]: s for s in summary["skus"]}

    assert "GFG03-FFFFFF" in by_sku
    assert "GFG00-FFFFFF" in by_sku
    assert by_sku["GFG03-FFFFFF"]["unopened_count"] == 1
    assert by_sku["GFG03-FFFFFF"]["active_spool_count"] == 0
    assert by_sku["GFG00-FFFFFF"]["unopened_count"] == 0
    assert by_sku["GFG00-FFFFFF"]["active_remain_g"] == 930.0
    assert by_sku["GFG03-FABBCB"]["active_remain_g"] == 860.0

    # Set stock to 5 and verify override
    r4 = client.post(
        "/v1/filaments/stock",
        headers=_auth(),
        json={"sku": "GFG03-A7A4E0", "count": 5, "mode": "set"},
    )
    assert r4.status_code == 200
    assert r4.json()["sku"]["unopened_count"] == 5


def test_unbox_storage_move_and_reinsert_no_double_deduct(runtime_pair):
    runtime, _, _ = runtime_pair
    client = TestClient(create_app(runtime, ingress="lan"))

    client.post(
        "/v1/filaments/stock",
        headers=_auth(),
        json={"sku": "GFG03-A7A4E0", "count": 6, "mode": "add"},
    )
    # Initial sync with consume_unopened=False must NOT consume unopened rolls
    client.post(
        "/v1/filaments/sync-ams",
        headers=_auth(),
        json={
            "consume_unopened": False,
            "trays": [_tray(1, tray_uuid=UUID_PINK, color="#FABBCBFF", remain=86)],
        },
    )
    # Insert brand-new Violet roll into slot 2 -> unopened drops 6 -> 5
    r_unbox = client.post(
        "/v1/filaments/sync-ams",
        headers=_auth(),
        json={
            "consume_unopened": True,
            "trays": [
                _tray(1, tray_uuid=UUID_PINK, color="#FABBCBFF", remain=86),
                _tray(2, tray_uuid=UUID_VIOLET_1, color="#A7A4E0FF", remain=100),
            ],
        },
    )
    assert r_unbox.status_code == 200
    by_sku = {s["sku_key"]: s for s in r_unbox.json()["skus"]}
    assert by_sku["GFG03-A7A4E0"]["unopened_count"] == 5
    assert by_sku["GFG03-A7A4E0"]["active_remain_g"] == 1000.0
    assert by_sku["GFG03-A7A4E0"]["in_ams_slots"] == [2]

    # Pull out slot 2 while idle -> moves to in_storage_count=1, keeps 1000g
    r_pull = client.post(
        "/v1/filaments/sync-ams",
        headers=_auth(),
        json={
            "consume_unopened": True,
            "print_status": "idle",
            "trays": [
                _tray(1, tray_uuid=UUID_PINK, color="#FABBCBFF", remain=86),
                _tray(2, empty=True),
            ],
        },
    )
    by_sku = {s["sku_key"]: s for s in r_pull.json()["skus"]}
    assert by_sku["GFG03-A7A4E0"]["unopened_count"] == 5
    assert by_sku["GFG03-A7A4E0"]["in_ams_slots"] == []
    assert by_sku["GFG03-A7A4E0"]["in_storage_count"] == 1

    # Re-insert same RFID spool into slot 3 -> unopened stays 5, no duplicate spool
    r_reinsert = client.post(
        "/v1/filaments/sync-ams",
        headers=_auth(),
        json={
            "consume_unopened": True,
            "trays": [
                _tray(1, tray_uuid=UUID_PINK, color="#FABBCBFF", remain=86),
                _tray(3, tray_uuid=UUID_VIOLET_1, color="#A7A4E0FF", remain=100),
            ],
        },
    )
    by_sku = {s["sku_key"]: s for s in r_reinsert.json()["skus"]}
    assert by_sku["GFG03-A7A4E0"]["unopened_count"] == 5
    assert by_sku["GFG03-A7A4E0"]["active_spool_count"] == 1
    assert by_sku["GFG03-A7A4E0"]["in_ams_slots"] == [3]


def test_job_finish_failed_ratio_and_idempotency(runtime_pair):
    runtime, _, _ = runtime_pair
    client = TestClient(create_app(runtime, ingress="lan"))

    client.post("/v1/filaments/stock", headers=_auth(), json={"sku": "紫罗兰", "count": 2, "mode": "add"})
    trays = [_tray(2, tray_uuid=UUID_VIOLET_1, color="#A7A4E0FF", remain=100, active=True)]
    client.post("/v1/filaments/sync-ams", headers=_auth(), json={"trays": trays})

    # Print 1: running -> finish (50g)
    client.post(
        "/v1/filaments/job-event",
        headers=_auth(),
        json={
            "event": "running",
            "task_name": "bracket_v1",
            "active_slot": 2,
            "progress_pct": 10,
            "slot_weights_g": {"2": 50.0},
            "trays": trays,
        },
    )
    r_end1 = client.post(
        "/v1/filaments/job-event",
        headers=_auth(),
        json={
            "event": "ended",
            "task_name": "bracket_v1",
            "result": "finish",
            "progress_pct": 100,
        },
    )
    assert r_end1.status_code == 200
    assert r_end1.json()["deductions"][0]["deducted_g"] == 50.0
    assert r_end1.json()["skus"][0]["active_remain_g"] == 950.0

    # Duplicate ended callback for same task must NOT double-deduct
    r_dup = client.post(
        "/v1/filaments/job-event",
        headers=_auth(),
        json={
            "event": "ended",
            "task_name": "bracket_v1",
            "result": "finish",
            "progress_pct": 100,
            "slot_weights_g": {"2": 50.0},
        },
    )
    assert r_dup.status_code == 200
    assert r_dup.json()["deductions"] == []
    assert r_dup.json()["skus"][0]["active_remain_g"] == 950.0

    # Print 2: failed at layer 40 / 100 (weight 100g -> deduct 40g -> 910g)
    client.post(
        "/v1/filaments/job-event",
        headers=_auth(),
        json={
            "event": "running",
            "task_name": "failed_part",
            "active_slot": 2,
            "current_layer": 20,
            "total_layers": 100,
            "slot_weights_g": {"2": 100.0},
        },
    )
    r_fail = client.post(
        "/v1/filaments/job-event",
        headers=_auth(),
        json={
            "event": "ended",
            "task_name": "failed_part",
            "result": "failed",
            "current_layer": 40,
            "total_layers": 100,
            "progress_pct": 55,
        },
    )
    assert r_fail.status_code == 200
    assert r_fail.json()["deductions"][0]["deducted_g"] == 40.0
    assert r_fail.json()["skus"][0]["active_remain_g"] == 910.0


def test_runout_exhausts_old_spool_and_replacement_deducts_remainder(runtime_pair):
    runtime, _, _ = runtime_pair
    client = TestClient(create_app(runtime, ingress="lan"))

    client.post("/v1/filaments/stock", headers=_auth(), json={"sku": "紫罗兰", "count": 2, "mode": "add"})
    # Load first spool & calibrate down to 35g remaining
    r_init = client.post(
        "/v1/filaments/sync-ams",
        headers=_auth(),
        json={"trays": [_tray(1, tray_uuid=UUID_VIOLET_1, color="#A7A4E0FF", remain=100, active=True)]},
    )
    first_spool_id = r_init.json()["skus"][0]["spools"][0]["spool_id"]
    client.post(
        "/v1/filaments/spools/adjust",
        headers=_auth(),
        json={"action": "set_remain", "spool_id": first_spool_id, "remain_g": 35.0},
    )

    # Start 100g print
    client.post(
        "/v1/filaments/job-event",
        headers=_auth(),
        json={
            "event": "running",
            "task_name": "big_box",
            "active_slot": 1,
            "progress_pct": 5,
            "slot_weights_g": {"1": 100.0},
        },
    )
    # Runout at 30%
    r_runout = client.post(
        "/v1/filaments/job-event",
        headers=_auth(),
        json={
            "event": "runout",
            "task_name": "big_box",
            "active_slot": 1,
            "progress_pct": 30,
        },
    )
    assert r_runout.status_code == 200
    sku_after_runout = r_runout.json()["skus"][0]
    assert sku_after_runout["active_spool_count"] == 0
    assert sku_after_runout["unopened_count"] == 1

    # User loads brand-new second Violet roll into slot 1 & resumes
    r_swap = client.post(
        "/v1/filaments/sync-ams",
        headers=_auth(),
        json={
            "print_status": "running",
            "trays": [_tray(1, tray_uuid=UUID_VIOLET_2, color="#A7A4E0FF", remain=100, active=True)],
        },
    )
    assert r_swap.status_code == 200
    assert r_swap.json()["skus"][0]["unopened_count"] == 0
    assert r_swap.json()["skus"][0]["active_remain_g"] == 1000.0

    # Finish -> second spool only deducts remaining 70% = 70g -> 930g!
    r_fin = client.post(
        "/v1/filaments/job-event",
        headers=_auth(),
        json={"event": "ended", "task_name": "big_box", "result": "finish", "progress_pct": 100},
    )
    assert r_fin.status_code == 200
    assert r_fin.json()["deductions"][0]["deducted_g"] == 70.0
    assert r_fin.json()["skus"][0]["active_remain_g"] == 930.0


def test_ams_auto_refill_switches_slot_without_pause_and_exhausts_empty_spool(runtime_pair):
    runtime, _, _ = runtime_pair
    client = TestClient(create_app(runtime, ingress="lan"))

    client.post("/v1/filaments/stock", headers=_auth(), json={"sku": "紫罗兰", "count": 3, "mode": "add"})
    client.post(
        "/v1/filaments/sync-ams",
        headers=_auth(),
        json={
            "trays": [
                _tray(1, tray_uuid=UUID_VIOLET_1, color="#A7A4E0FF", remain=10, active=True),
                _tray(2, tray_uuid=UUID_VIOLET_2, color="#A7A4E0FF", remain=100, active=False),
                _tray(3, tray_uuid=UUID_PINK, color="#FABBCBFF", remain=80, active=False),
            ]
        },
    )
    # Multi-color print: slot 1 = 100g, slot 3 = 50g
    client.post(
        "/v1/filaments/job-event",
        headers=_auth(),
        json={
            "event": "running",
            "task_name": "multicolor_box",
            "active_slot": 1,
            "progress_pct": 40,
            "slot_weights_g": {"1": 100.0, "3": 50.0},
        },
    )
    # AMS auto-refills seamlessly during running: slot 1 becomes empty, slot 2 becomes active
    r_refill = client.post(
        "/v1/filaments/sync-ams",
        headers=_auth(),
        json={
            "print_status": "running",
            "trays": [
                _tray(1, empty=True),
                _tray(2, tray_uuid=UUID_VIOLET_2, color="#A7A4E0FF", remain=100, active=True),
                _tray(3, tray_uuid=UUID_PINK, color="#FABBCBFF", remain=80, active=False),
            ],
        },
    )
    assert r_refill.status_code == 200
    assert any(c["action"] == "auto_refill_exhausted" and c["slot"] == 1 for c in r_refill.json()["changes"])
    by_sku = {s["sku_key"]: s for s in r_refill.json()["skus"]}
    assert by_sku["GFG03-A7A4E0"]["active_spool_count"] == 1
    assert by_sku["GFG03-A7A4E0"]["in_ams_slots"] == [2]
    # Slot 3 settled 40% * 50g = 20g mid-refill (800 -> 780g)
    assert by_sku["GFG03-FABBCB"]["active_remain_g"] == 780.0

    # Print finishes -> slot 2 deducts 60% * 100g = 60g (1000 -> 940g), slot 3 deducts 60% * 50g = 30g (780 -> 750g)
    r_end = client.post(
        "/v1/filaments/job-event",
        headers=_auth(),
        json={"event": "ended", "task_name": "multicolor_box", "result": "finish", "progress_pct": 100},
    )
    assert r_end.status_code == 200
    by_sku = {s["sku_key"]: s for s in r_end.json()["skus"]}
    assert by_sku["GFG03-A7A4E0"]["active_remain_g"] == 940.0
    assert by_sku["GFG03-FABBCB"]["active_remain_g"] == 750.0


def test_privacy_zero_raw_tray_uuid_exposure(runtime_pair, monkeypatch):
    runtime, _, _ = runtime_pair
    client = TestClient(create_app(runtime, ingress="lan"))

    def fake_dispatch(_cfg, args):
        if args.command == "status" and getattr(args, "json", False):
            return {
                "print": {
                    "gcode_state": "IDLE",
                    "ams": {
                        "tray_now": "255",
                        "ams": [
                            {
                                "id": "0",
                                "tray": [
                                    {
                                        "id": "0",
                                        "tray_type": "PETG",
                                        "tray_sub_brands": "PETG Matte",
                                        "tray_info_idx": "GFG03",
                                        "tray_color": "B9D9EBFF",
                                        "tray_weight": "1000",
                                        "tray_uuid": UUID_BLUE,
                                        "remain": 75,
                                    }
                                ],
                            }
                        ],
                    },
                }
            }
        raise AssertionError(f"Unexpected {args.command}")

    monkeypatch.setattr(engine_mod.bambu_cli, "dispatch", fake_dispatch)

    r_sync = client.post(
        "/v1/filaments/sync-ams",
        headers=_auth(),
        json={"pull_live": True, "consume_unopened": False},
    )
    assert r_sync.status_code == 200
    assert UUID_BLUE not in r_sync.text
    assert UUID_BLUE.lower() not in r_sync.text

    r_sum = client.get("/v1/filaments/summary?include_events=true", headers=_auth())
    assert r_sum.status_code == 200
    assert UUID_BLUE not in r_sum.text
    assert UUID_BLUE.lower() not in r_sum.text

    # Also inspect raw SQLite tables & audit.jsonl directly
    with sqlite3.connect(runtime.state.db_path) as conn:
        for tbl in ("filament_skus", "filament_spools", "filament_job_sessions", "filament_events"):
            dump = json.dumps(conn.execute(f"SELECT * FROM {tbl}").fetchall())
            assert UUID_BLUE not in dump
            assert UUID_BLUE.lower() not in dump

    audit_text = runtime.state.audit_path.read_text(encoding="utf-8")
    assert UUID_BLUE not in audit_text
    assert UUID_BLUE.lower() not in audit_text


def test_p2s_client_filament_cli_subcommands(monkeypatch, capsys):
    from bambu_print_gateway.tools import p2s_client

    calls: list[tuple[str, str, dict | None, dict | None]] = []

    class DummyClient:
        def __init__(self, config, route_mode="auto"):
            self.config = config

        def request_json(self, method, path, *, query=None, json_body=None, **kwargs):
            calls.append((method, path, query, json_body))
            return {"ok": True, "path": path}

    monkeypatch.setattr(p2s_client, "GatewayClient", DummyClient)

    assert p2s_client.main(["--url", "https://p2s.example.com", "filament", "list", "--events"]) == 0
    assert p2s_client.main(["--url", "https://p2s.example.com", "filament", "stock", "紫罗兰", "6"]) == 0
    assert p2s_client.main(
        ["--url", "https://p2s.example.com", "filament", "spool", "--sku", "紫罗兰", "--remain-g", "450"]
    ) == 0
    assert p2s_client.main(
        ["--url", "https://p2s.example.com", "filament", "sync", "--no-consume-unopened"]
    ) == 0

    assert calls[0] == ("GET", "/v1/filaments/summary", {"printer": "p2s", "include_events": "true"}, None)
    assert calls[1][0:2] == ("POST", "/v1/filaments/stock")
    assert calls[1][3]["sku"] == "紫罗兰"
    assert calls[1][3]["count"] == 6
    assert calls[2][0:2] == ("POST", "/v1/filaments/spools/adjust")
    assert calls[2][3]["action"] == "set_remain"
    assert calls[2][3]["remain_g"] == 450.0
    assert calls[3][0:2] == ("POST", "/v1/filaments/sync-ams")
    assert calls[3][3]["consume_unopened"] is False
    _ = capsys.readouterr()


def test_dual_ams_extract_sync_and_consumption(tmp_path):
    from bambu_print_gateway.engine import _extract_trays_from_raw_status
    from bambu_print_gateway.filaments import FilamentLedger, format_ams_slot

    assert format_ams_slot(1) == "AMS A1槽"
    assert format_ams_slot(4) == "AMS A4槽"
    assert format_ams_slot(5) == "AMS B1槽"
    assert format_ams_slot(7) == "AMS B3槽"
    assert format_ams_slot(8) == "AMS B4槽"
    assert format_ams_slot(254) == "外置料盘"

    uuid_b3 = "ABCD0000000001000000000000000001"
    uuid_b4 = "ABCD0000000001000000000000000002"
    raw = {
        "print": {
            "gcode_state": "RUNNING",
            "current_stage": "printing",
            "ams": {
                "tray_now": "6",  # 0-based index 6 => AMS B3 => 1-based slot 7
                "ams": [
                    {
                        "id": "0",
                        "tray": [
                            {
                                "id": "0",
                                "tray_type": "PETG",
                                "tray_sub_brands": "PETG Matte",
                                "tray_info_idx": "GFG03",
                                "tray_color": "FABBCBFF",
                                "tray_weight": "1000",
                                "tray_uuid": UUID_PINK,
                                "remain": 90,
                            },
                        ],
                    },
                    {
                        "id": "1",
                        "tray": [
                            {"id": "0", "tray_type": ""},
                            {"id": "1", "tray_type": ""},
                            {
                                "id": "2",
                                "tray_type": "PLA",
                                "tray_sub_brands": "PLA Basic",
                                "tray_info_idx": "GFA00",
                                "tray_color": "000000FF",
                                "tray_weight": "1000",
                                "tray_uuid": uuid_b3,
                                "remain": 100,
                            },
                            {
                                "id": "3",
                                "tray_type": "PLA",
                                "tray_sub_brands": "PLA Basic",
                                "tray_info_idx": "GFA00",
                                "tray_color": "FFFFFFFF",
                                "tray_weight": "1000",
                                "tray_uuid": uuid_b4,
                                "remain": 100,
                            },
                        ],
                    },
                ],
            },
        }
    }

    trays, pstate, stage, active_slot = _extract_trays_from_raw_status(raw)
    assert pstate == "RUNNING"
    assert stage == "printing"
    assert active_slot == 7
    by_slot = {t["slot"]: t for t in trays}
    assert set(by_slot.keys()) == {1, 5, 6, 7, 8}
    assert by_slot[7]["active"] is True
    assert by_slot[7]["ams_id"] == 1
    assert by_slot[7]["tray_id"] == 2
    assert by_slot[8]["active"] is False

    ledger = FilamentLedger(tmp_path / "dual_ams.sqlite3")
    res = ledger.sync_ams(printer="p2s", trays=trays, consume_unopened=False, actor="test")
    assert set(res["slot_spools"].keys()) == {"1", "7", "8"}

    # Simulate a two-color print using AMS B3 (slot 7) and AMS B4 (slot 8)
    ledger.handle_job_event(
        printer="p2s",
        event="running",
        task_name="dual_pla_test.gcode.3mf",
        active_slot=7,
        progress_pct=10.0,
        slot_weights_g={"7": 42.5, "8": 17.5},
        trays=trays,
        actor="ha",
    )
    ended = ledger.handle_job_event(
        printer="p2s",
        event="ended",
        task_name="dual_pla_test.gcode.3mf",
        result="finish",
        progress_pct=100.0,
        actor="ha",
    )
    ded = {d["slot"]: d["deducted_g"] for d in ended["deductions"]}
    assert ded == {"7": 42.5, "8": 17.5}

    summary = ledger.get_summary(printer="p2s", include_events=True)
    sku_map = {s["sku_key"]: s for s in summary["skus"]}
    assert sku_map["GFA00-000000"]["in_ams_slots"] == [7]
    assert sku_map["GFA00-000000"]["active_remain_g"] == 957.5
    assert sku_map["GFA00-FFFFFF"]["in_ams_slots"] == [8]
    assert sku_map["GFA00-FFFFFF"]["active_remain_g"] == 982.5
    assert any("AMS B3槽" in ev["summary"] for ev in summary["recent_events"])

