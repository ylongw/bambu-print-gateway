# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit tests for TCP 6000 streaming file/timelapse download, REST endpoint, and CLI."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import pytest
from bambu_lan_cli.config import validate as validate_printer_lan_config
from bambu_lan_cli.tunnel import TunnelError
from fastapi.testclient import TestClient

from bambu_print_gateway import engine as engine_mod
from bambu_print_gateway.app import create_app
from bambu_print_gateway.tools import p2s_client
from bambu_print_gateway.tunnel_storage import (
    P2STunnelClient,
    resolve_storage_entry,
)

from .conftest import (
    ALICE_TOKEN,
    TEST_PRINTER_CODE,
    TEST_PRINTER_HOST,
    TEST_PRINTER_SERIAL,
)


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _make_lan_cfg():
    return validate_printer_lan_config(
        {
            "host": TEST_PRINTER_HOST,
            "serial": TEST_PRINTER_SERIAL,
            "access_code": TEST_PRINTER_CODE,
            "model": "p2s",
        }
    )


def test_resolve_storage_entry_by_name_latest_and_security():
    entries = [
        {
            "name": "video_old.mp4",
            "path": "/userdata/media/timelapse/video_old.mp4",
            "size": 1000,
            "time": 1735617600,
            "model_name": "旧模型",
            "duration_ms": 2000,
        },
        {
            "name": "video_new.mp4",
            "path": "/userdata/media/timelapse/video_new.mp4",
            "size": 2500,
            "time": 1735704000,
            "model_name": "AMS_2_Pro干燥盒",
            "duration_ms": 4500,
        },
    ]

    picked_latest = resolve_storage_entry(entries, storage="internal", kind="timelapse", latest=True)
    assert picked_latest["name"] == "video_new.mp4"
    assert picked_latest["size"] == 2500
    assert picked_latest["model_name"] == "AMS_2_Pro干燥盒"
    assert picked_latest["duration_ms"] == 4500

    picked_by_name = resolve_storage_entry(
        entries, storage="internal", kind="timelapse", target="video_old.mp4"
    )
    assert picked_by_name["path"] == "/userdata/media/timelapse/video_old.mp4"

    # Reject wrong prefix for external storage
    with pytest.raises(TunnelError, match="不匹配的路径"):
        resolve_storage_entry(entries, storage="external", kind="timelapse", target="video_old.mp4")

    # Reject path traversal inside device listing
    bad_entries = [{"name": "x.mp4", "path": "/userdata/media/../etc/passwd", "size": 10}]
    with pytest.raises(TunnelError, match="不安全文件路径"):
        resolve_storage_entry(bad_entries, storage="internal", kind="timelapse", target="x.mp4")


def test_tunnel_start_download_raw_multichunk_md5_and_refusal():
    client = P2STunnelClient(_make_lan_cfg())
    sent: list[dict[str, Any]] = []
    client._send_json = lambda msg, binary=b"": sent.append(msg)  # type: ignore[method-assign]

    part1 = b"\x00\x00\x00\x18ftypmp42" + b"A" * 100
    part2 = b"B" * 80
    full = part1 + part2
    md5_hex = hashlib.md5(full).hexdigest()

    packets = iter(
        [
            (
                {"cmdtype": 4, "sequence": 1, "result": 1, "reply": {"offset": 0, "size": len(part1)}},
                part1,
            ),
            (
                {
                    "cmdtype": 4,
                    "sequence": 1,
                    "result": 0,
                    "reply": {
                        "offset": len(part1),
                        "size": len(part2),
                        "total": len(full),
                        "file_md5": md5_hex,
                    },
                },
                part2,
            ),
        ]
    )
    client._packet_receive = lambda: next(packets)  # type: ignore[method-assign]

    first, finished, rest = client.start_download_raw(
        "/userdata/media/timelapse/demo.mp4", expected_size=len(full)
    )
    assert finished is False
    assert first == part1
    collected = first + b"".join(rest)
    assert collected == full
    assert sent[0]["cmdtype"] == 4
    assert sent[0]["req"] == {"path": "/userdata/media/timelapse/demo.mp4", "offset": 0}

    # Firmware refusal (result=2) must fail immediately during start_download_raw
    client2 = P2STunnelClient(_make_lan_cfg())
    client2._send_json = lambda msg, binary=b"": None  # type: ignore[method-assign]
    client2._packet_receive = lambda: ({"cmdtype": 4, "sequence": 1, "result": 2}, b"")  # type: ignore[method-assign]
    with pytest.raises(TunnelError, match="下载被设备拒绝"):
        client2.start_download_raw("/userdata/model/secret.gcode.3mf", expected_size=100)

    # MD5 mismatch must raise TunnelError
    client3 = P2STunnelClient(_make_lan_cfg())
    client3._send_json = lambda msg, binary=b"": None  # type: ignore[method-assign]
    client3._packet_receive = lambda: (  # type: ignore[method-assign]
        {
            "cmdtype": 4,
            "sequence": 1,
            "result": 0,
            "reply": {"offset": 0, "size": 4, "total": 4, "file_md5": "0" * 32},
        },
        b"abcd",
    )
    with pytest.raises(TunnelError, match="MD5"):
        client3.start_download_raw("/userdata/media/timelapse/bad.mp4", expected_size=4)


def test_download_endpoint_streams_mp4_auto_storage_and_errors(runtime_pair, monkeypatch):
    runtime, _, _ = runtime_pair
    client = TestClient(create_app(runtime, ingress="lan"))

    mp4_bytes = b"\x00\x00\x00\x18ftypmp42" + b"\x11\x22" * 512

    def fake_open_stream(
        _cfg,
        *,
        storage: str,
        kind: str = "timelapse",
        target: str | None = None,
        latest: bool = False,
        **_kw,
    ):
        if target == "refused.gcode.3mf":
            raise TunnelError("下载被设备拒绝（result=2）；该固件可能禁止读取此存储路径")
        if storage == "internal" and target == "usb_only.mp4":
            raise TunnelError("在 internal 存储的 timelapse 列表中未找到唯一匹配文件：usb_only.mp4")
        if storage == "external" and target == "usb_only.mp4":
            meta = {
                "name": "usb_only.mp4",
                "path": "/media/usb0/timelapse/usb_only.mp4",
                "size": len(mp4_bytes),
                "storage": "external",
                "kind": kind,
                "mtime": 1735704000,
                "model_name": "U盘延时测试",
                "duration_ms": 3200,
            }
            return meta, iter([mp4_bytes[:200], mp4_bytes[200:]])
        if storage == "internal" and (target in ("demo.mp4", "/userdata/media/timelapse/demo.mp4") or latest):
            meta = {
                "name": "demo.mp4",
                "path": "/userdata/media/timelapse/demo.mp4",
                "size": len(mp4_bytes),
                "storage": "internal",
                "kind": kind,
                "mtime": 1735704000,
                "model_name": "紫罗兰干燥盒",
                "duration_ms": 2292,
            }
            return meta, iter([mp4_bytes[:300], mp4_bytes[300:]])
        raise TunnelError(f"在 {storage} 存储的 {kind} 列表中未找到唯一匹配文件：{target}")

    monkeypatch.setattr(engine_mod, "open_storage_download_stream", fake_open_stream)
    monkeypatch.setattr(
        engine_mod,
        "list_storage_entries",
        lambda _cfg, *, storage, kind="model", timeout=15.0: (
            [
                {
                    "name": "demo.mp4",
                    "path": "/userdata/media/timelapse/demo.mp4",
                    "size": len(mp4_bytes),
                    "time": 1735704000,
                }
            ]
            if storage == "internal"
            else []
        ),
    )

    # 1. Direct named download from internal timelapse
    r1 = client.get(
        "/v1/printer/files/download?remote_file=demo.mp4&kind=timelapse&storage=internal",
        headers=_auth(ALICE_TOKEN),
    )
    assert r1.status_code == 200
    assert r1.content == mp4_bytes
    assert r1.headers["content-type"] == "video/mp4"
    assert int(r1.headers["content-length"]) == len(mp4_bytes)
    assert r1.headers["x-storage"] == "internal"
    assert unquote(r1.headers["x-model-name"]) == "紫罗兰干燥盒"
    assert r1.headers["x-duration-ms"] == "2292"

    # 2. Auto storage fallback finds file on external USB
    r2 = client.get(
        "/v1/printer/files/download?remote_file=usb_only.mp4&kind=timelapse",
        headers=_auth(ALICE_TOKEN),
    )
    assert r2.status_code == 200
    assert r2.content == mp4_bytes
    assert r2.headers["x-storage"] == "external"

    # 3. latest=true auto-selects newest across storages
    r3 = client.get(
        "/v1/printer/files/download?latest=true&kind=timelapse",
        headers=_auth(ALICE_TOKEN),
    )
    assert r3.status_code == 200
    assert r3.content == mp4_bytes

    # 4. Firmware refusal -> 403 DOWNLOAD_REFUSED_BY_PRINTER
    r4 = client.get(
        "/v1/printer/files/download?remote_file=refused.gcode.3mf&kind=model&storage=internal",
        headers=_auth(ALICE_TOKEN),
    )
    assert r4.status_code == 403
    assert r4.json()["code"] == "DOWNLOAD_REFUSED_BY_PRINTER"

    # 5. Missing file -> 404
    r5 = client.get(
        "/v1/printer/files/download?remote_file=nope.mp4&kind=timelapse",
        headers=_auth(ALICE_TOKEN),
    )
    assert r5.status_code == 404
    assert r5.json()["code"] == "REMOTE_FILE_NOT_FOUND"

    # 6. Traversal rejected -> 400
    r6 = client.get(
        "/v1/printer/files/download?remote_file=../secret&kind=timelapse",
        headers=_auth(ALICE_TOKEN),
    )
    assert r6.status_code == 400
    assert r6.json()["code"] == "INVALID_FILENAME"

    # 7. Missing both remote_file and latest -> 400
    r7 = client.get("/v1/printer/files/download?kind=timelapse", headers=_auth(ALICE_TOKEN))
    assert r7.status_code == 400
    assert r7.json()["code"] == "MISSING_REMOTE_FILE"


def test_cli_download_streams_to_disk_and_respects_force(tmp_path: Path, monkeypatch, capsys):
    mp4_bytes = b"\x00\x00\x00\x18ftypmp42" + b"Z" * 1024

    class _FakeResp:
        status = 200

        def __init__(self, data: bytes):
            self._pos = 0
            self._data = data

        def getheaders(self):
            return [
                ("Content-Length", str(len(self._data))),
                ("X-Filename", "video_2025-01-01_12-00-00.mp4"),
                ("X-Storage", "internal"),
                ("X-Kind", "timelapse"),
                ("X-Remote-Path", "/userdata/media/timelapse/video_2025-01-01_12-00-00.mp4"),
                ("X-Duration-Ms", "2292"),
            ]

        def read(self, n: int = -1) -> bytes:
            if self._pos >= len(self._data):
                return b""
            end = len(self._data) if n < 0 else min(len(self._data), self._pos + n)
            chunk = self._data[self._pos : end]
            self._pos = end
            return chunk

    class _FakeConn:
        def request(self, *_a, **_kw):
            pass

        def getresponse(self):
            return _FakeResp(mp4_bytes)

        def close(self):
            pass

    monkeypatch.setattr(p2s_client.GatewayClient, "resolve_route", lambda self: "lan")
    monkeypatch.setattr(
        p2s_client.GatewayClient, "_open_connection", lambda self, _r, timeout: _FakeConn()
    )
    monkeypatch.setenv("P2S_GATEWAY_URL", "https://p2s.example.com")

    out_dir = tmp_path / "videos"
    out_dir.mkdir()
    rc = p2s_client.main(["download", "--latest", "--kind", "timelapse", "-o", str(out_dir)])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["bytes"] == len(mp4_bytes)
    assert payload["storage"] == "internal"
    saved = Path(payload["path"])
    assert saved.name == "video_2025-01-01_12-00-00.mp4"
    assert saved.read_bytes() == mp4_bytes

    # Second run without --force refuses overwrite
    rc2 = p2s_client.main(["download", "--latest", "--kind", "timelapse", "-o", str(out_dir)])
    assert rc2 == 1
    assert "目标文件已存在" in capsys.readouterr().err

    # With --force succeeds
    rc3 = p2s_client.main(
        ["download", "--latest", "--kind", "timelapse", "-o", str(out_dir), "--force"]
    )
    assert rc3 == 0
