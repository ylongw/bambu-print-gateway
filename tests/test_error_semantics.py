# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit tests for semantic printer error decoding, deduplication, and gateway error hints."""

from __future__ import annotations

import logging

from bambu_lan_cli.errors import AckTimeout, CliError
from bambu_lan_cli.tunnel import TunnelError
from fastapi.testclient import TestClient

from bambu_print_gateway import engine as engine_mod
from bambu_print_gateway.app import create_app
from bambu_print_gateway.error_semantics import (
    clean_task_name,
    normalize_error_code,
    summarize_printer_errors,
)

from .conftest import ALICE_TOKEN


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_code_normalization_and_task_cleaning():
    assert normalize_error_code(117538820) == {
        "compact": "07018004",
        "norm_key": "0701_8004",
        "display": "0701_8004",
        "source": "print_error",
    }
    assert normalize_error_code("HMS_0701_2100_0002_0024") == {
        "compact": "0701210000020024",
        "norm_key": "0701_2100_0002_0024",
        "display": "HMS_0701_2100_0002_0024",
        "source": "hms",
    }
    assert normalize_error_code(0) is None
    assert normalize_error_code("00000000") is None

    assert (
        clean_task_name(
            "gw-alice-MacBook--a8d97fd892-v6_1_all7_3color_pink_purple_white.gcode.3mf"
        )
        == "v6_1_all7_3color_pink_purple_white"
    )
    assert clean_task_name("/media/usb0/bracket_v2.gcode.3mf") == "bracket_v2"


def test_merges_companion_ams_retract_error_with_slot_color_context():
    summary = summarize_printer_errors(
        print_error=117538820,  # 0701_8004
        hms_items=[
            {
                "attr": 117514496,  # 0701_2100
                "code": 131108,  # 0002_0024
                "ts_unix": "20250101123456",
            }
        ],
        stage="changing_filament",
        print_status="PAUSE",
        task_name="gw-alice-host-a8d97fd892-demo_part",
        trays=[
            {
                "slot": 6,  # AMS B2
                "empty": False,
                "filament_id": "GFG03",
                "type": "PETG",
                "name": "PETG Matte",
                "color": "A7A4E0FF",
            }
        ],
    )
    assert summary["has_error"] is True
    assert summary["severity"] == "error"
    assert summary["category"] == "ams_retract"
    assert summary["headline"] == "AMS B2 退料失败（紫罗兰 PETG Matte）"
    assert "AMS B2（紫罗兰 PETG Matte）" in summary["summary"]
    assert "继续打印" in summary["suggestion"]
    assert summary["codes"] == ["HMS_0701_2100_0002_0024", "0701_8004"]
    assert summary["codes_text"] == "HMS_0701_2100_0002_0024 / 0701_8004"
    assert summary["occurred_at"] == "2025-01-01T12:34:56+08:00"
    assert summary["occurred_time"] == "12:34:56"
    assert summary["stage_zh"] == "更换耗材"
    assert summary["task_name_clean"] == "demo_part"
    # Companion print_error merged into the single root-cause issue
    assert len(summary["issues"]) == 1


def test_ignores_no_sd_noise_without_swallowing_real_errors():
    # Ignored code alone -> healthy / no active error
    quiet = summarize_printer_errors(codes=["HMS_0500_0100_0003_0007"])
    assert quiet["has_error"] is False
    assert quiet["severity"] == "ok"
    assert quiet["headline"] == "正常"
    assert quiet["ignored_count"] == 1
    assert quiet["ignored_codes"] == ["HMS_0500_0100_0003_0007"]

    # Ignored code + real error -> real error surfaces cleanly without SD noise
    mixed = summarize_printer_errors(codes=["HMS_0500_0100_0003_0007", "0700_8011"])
    assert mixed["has_error"] is True
    assert mixed["ignored_count"] == 1
    assert mixed["codes"] == ["0700_8011"]
    assert "耗材用尽" in mixed["headline"]
    assert "MicroSD" not in mixed["summary"]

    # include_ignored=True reveals the filtered code
    verbose = summarize_printer_errors(
        codes=["HMS_0500_0100_0003_0007"], include_ignored=True
    )
    assert verbose["has_error"] is True
    assert verbose["severity"] == "warning"
    assert verbose["codes"] == ["HMS_0500_0100_0003_0007"]


def test_stage_only_pause_and_manual_pause_distinction():
    manual = summarize_printer_errors(stage="paused_user", print_status="pause")
    assert manual["has_error"] is False
    assert manual["stage_zh"] == "人工暂停"

    clog = summarize_printer_errors(stage="paused_nozzle_clog", print_status="pause")
    assert clog["has_error"] is True
    assert clog["headline"] == "喷嘴堵塞"
    assert "喷嘴" in clog["suggestion"]


def test_api_printer_errors_hms_brief_status_and_explain_with_ledger(runtime_pair, monkeypatch):
    runtime, _, _ = runtime_pair
    client = TestClient(create_app(runtime, ingress="lan"))

    # Seed FilamentLedger with AMS B2 (slot 6) violet PETG Matte so /v1/errors/explain enriches zero-MQTT
    runtime.engine.filaments.sync_ams(
        printer="p2s",
        trays=[
            {
                "slot": 6,
                "empty": False,
                "active": True,
                "tray_uuid": "AABBCCDDEEFF00112233445566778899",
                "filament_id": "GFG03",
                "type": "PETG",
                "name": "PETG Matte",
                "color": "A7A4E0FF",
                "tray_weight": 1000,
                "remain": 100,
            }
        ],
        consume_unopened=False,
        actor="test",
    )

    # 1. POST /v1/errors/explain works purely locally (no bambu_cli.dispatch called!)
    def forbid_mqtt(_cfg, _args):
        raise AssertionError("explain_errors must not open MQTT connection")

    monkeypatch.setattr(engine_mod.bambu_cli, "dispatch", forbid_mqtt)
    r_exp = client.post(
        "/v1/errors/explain",
        headers=_auth(ALICE_TOKEN),
        json={
            "codes": ["0701_8004", "HMS_0701_2100_0002_0024", "HMS_0500_0100_0003_0007"],
            "stage": "changing_filament",
            "print_status": "pause",
            "task_name": "gw-alice-host-a8d97fd892-tray_v1",
        },
    )
    assert r_exp.status_code == 200
    body = r_exp.json()
    assert body["has_error"] is True
    assert body["headline"] == "AMS B2 退料失败（紫罗兰 PETG Matte）"
    assert body["ignored_count"] == 1
    assert body["codes"] == ["HMS_0701_2100_0002_0024", "0701_8004"]
    assert body["task_name_clean"] == "tray_v1"

    # 2. Live GET /v1/printer/errors, /v1/printer/hms, and /v1/printer/status?brief=true
    raw_mqtt = {
        "print": {
            "gcode_state": "PAUSE",
            "stg_cur": 4,
            "subtask_name": "gw-alice-host-a8d97fd892-tray_v1",
            "print_error": 117538820,
            "hms": [{"attr": 117514496, "code": 131108, "ts_unix": "20250101123456"}],
            "ams": {
                "ams": [
                    {
                        "id": "1",
                        "tray": [
                            {
                                "id": "1",
                                "tray_type": "PETG",
                                "tray_sub_brands": "PETG Matte",
                                "tray_info_idx": "GFG03",
                                "tray_color": "A7A4E0FF",
                            }
                        ],
                    }
                ]
            },
        },
        "info": {},
    }
    summarized = {
        "print_state": "PAUSE",
        "job": {
            "name": "gw-alice-host-a8d97fd892-tray_v1",
            "progress_percent": 12,
            "current_layer": 9,
            "total_layers": 78,
            "remaining_minutes": 40,
            "stage_name": "changing_filament",
        },
        "nozzle_temperature_c": 240.0,
        "nozzle_target_c": 250.0,
        "bed_temperature_c": 70.0,
        "bed_target_c": 70.0,
        "chamber_temperature_c": 33,
        "speed_name": "standard",
        "print_error": 117538820,
        "errors": [
            {"code": "07018004", "zh": "耗材从工具头退回AMS失败。", "en": "..."},
            {"code": "0701210000020024", "zh": "AMS B 槽 2 耗材退回AMS时转动料盘失败。", "en": "..."},
        ],
        "ams": {
            "units": [
                {
                    "id": "1",
                    "model": "AMS 2 Pro",
                    "humidity_percent": "30",
                    "temperature_c": "25.0",
                    "drying_state": "关闭",
                    "trays": [
                        {
                            "id": "1",
                            "type": "PETG",
                            "name": "PETG Matte",
                            "filament_id": "GFG03",
                            "color": "A7A4E0FF",
                            "remain_percent": 95,
                            "empty": False,
                        }
                    ],
                }
            ]
        },
    }

    def fake_dispatch(_cfg, args):
        if args.command == "status" and getattr(args, "json", False):
            return raw_mqtt
        if args.command == "status":
            return summarized
        raise AssertionError(args.command)

    monkeypatch.setattr(engine_mod.bambu_cli, "dispatch", fake_dispatch)

    r_err = client.get("/v1/printer/errors?include_raw=true", headers=_auth(ALICE_TOKEN))
    assert r_err.status_code == 200
    err_json = r_err.json()
    assert err_json["headline"] == "AMS B2 退料失败（紫罗兰 PETG Matte）"
    assert err_json["occurred_time"] == "12:34:56"
    assert err_json["raw"]["print_error"] == 117538820

    r_hms = client.get("/v1/printer/hms", headers=_auth(ALICE_TOKEN))
    assert r_hms.status_code == 200
    hms_json = r_hms.json()
    assert hms_json["has_error"] is True
    assert hms_json["headline"] == "AMS B2 退料失败（紫罗兰 PETG Matte）"
    assert len(hms_json["data"]["errors"]) == 1

    r_brief = client.get("/v1/printer/status?brief=true", headers=_auth(ALICE_TOKEN))
    assert r_brief.status_code == 200
    b_json = r_brief.json()
    assert b_json["print_state_zh"] == "已暂停"
    assert b_json["stage_zh"] == "更换耗材"
    assert b_json["task_name"] == "tray_v1"
    assert b_json["error"]["headline"] == "AMS B2 退料失败（紫罗兰 PETG Matte）"
    assert "device" not in b_json
    assert "firmware" not in b_json


def test_gateway_transport_errors_return_semantic_hint_and_log(runtime_pair, monkeypatch, caplog):
    runtime, _, _ = runtime_pair
    client = TestClient(create_app(runtime, ingress="lan"))

    def raise_timeout(_cfg, _args):
        raise TimeoutError("timed out")

    monkeypatch.setattr(engine_mod.bambu_cli, "dispatch", raise_timeout)
    with caplog.at_level(logging.WARNING, logger="bambu_print_gateway"):
        r_to = client.get("/v1/printer/status", headers=_auth(ALICE_TOKEN))
    assert r_to.status_code == 504
    body = r_to.json()
    assert body["code"] == "PRINTER_NETWORK_TIMEOUT"
    assert "超时" in body["error"]
    assert body.get("hint")

    def raise_udisk(_cfg, *, storage, kind="model", timeout=15.0):
        raise TunnelError("外置存储（U 盘/udisk）未挂载或不可用（result=17）")

    monkeypatch.setattr(engine_mod, "list_storage_entries", raise_udisk)
    r_usb = client.get("/v1/printer/files?storage=external", headers=_auth(ALICE_TOKEN))
    assert r_usb.status_code == 502
    usb_body = r_usb.json()
    assert usb_body["code"] == "PRINTER_STORAGE_UNAVAILABLE"
    assert "外置 U 盘" in usb_body["error"]
    assert "--storage internal" in usb_body["hint"]

    def raise_ack(_cfg, _args):
        raise AckTimeout("ack timeout")

    monkeypatch.setattr(engine_mod.bambu_cli, "dispatch", raise_ack)
    r_ack = client.get("/v1/printer/ams", headers=_auth(ALICE_TOKEN))
    assert r_ack.status_code == 504
    assert r_ack.json()["code"] == "PRINTER_ACK_TIMEOUT"

    def raise_cli(_cfg, _args):
        raise CliError("MQTT 等待 CONNACK / SUBACK 超时")

    monkeypatch.setattr(engine_mod.bambu_cli, "dispatch", raise_cli)
    r_mqtt = client.get("/v1/printer/ams", headers=_auth(ALICE_TOKEN))
    assert r_mqtt.status_code == 504
    assert r_mqtt.json()["code"] == "PRINTER_MQTT_TIMEOUT"


def test_p2s_client_errors_subcommand_and_semantic_error_output(monkeypatch, capsys):
    import json

    from bambu_print_gateway.tools import p2s_client

    called: list[tuple[str, str, dict]] = []

    def fake_request_json(self, method, path, *, query=None, **_kw):
        called.append((method, path, query or {}))
        if path == "/v1/printer/errors":
            return {"ok": True, "has_error": False, "headline": "正常"}
        raise p2s_client.ClientError(
            "上一单刚打印完成（FINISH），需先确认热床已清空再起印 (route=lan)",
            code="BED_CLEAR_REQUIRED",
            hint="拍一张 snapshot 确认床面为空后加 --bed-cleared",
        )

    monkeypatch.setattr(p2s_client.GatewayClient, "request_json", fake_request_json)

    rc = p2s_client.main(["--url", "https://p2s.example.com", "errors"])
    assert rc == 0
    assert called[-1] == (
        "GET",
        "/v1/printer/errors",
        {"printer": "p2s", "include_ignored": "false", "include_raw": "false"},
    )
    out = json.loads(capsys.readouterr().out)
    assert out["headline"] == "正常"

    rc_err = p2s_client.main(["--url", "https://p2s.example.com", "status", "--brief"])
    assert rc_err == 1
    err = json.loads(capsys.readouterr().err)
    assert err["ok"] is False
    assert err["code"] == "BED_CLEAR_REQUIRED"
    assert "--bed-cleared" in err["hint"]

