# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit tests for plate metadata parsing, preview disk cache, TCP 6000 member reads, and API."""

from __future__ import annotations

import json
import struct
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from bambu_print_gateway.app import GatewayRuntime, create_app
from bambu_print_gateway.preview_cache import PNG_MAGIC, PreviewCache, parse_slice_info_xml
from bambu_print_gateway.tunnel_storage import P2STunnelClient
from tests.conftest import ALICE_TOKEN

SAMPLE_MULTIPLATE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<config>
  <plate>
    <metadata key="index" value="1"/>
    <metadata key="nozzle_diameters" value="0.4"/>
    <metadata key="prediction" value="7135"/>
    <metadata key="weight" value="43.88"/>
    <metadata key="support_used" value="true"/>
    <object identify_id="100" name="示例料盘-侧板" skipped="false"/>
    <filament id="1" type="PETG" color="#FFFFFF" used_g="43.88"/>
  </plate>
  <plate>
    <metadata key="index" value="2"/>
    <metadata key="nozzle_diameters" value="0.4"/>
    <metadata key="prediction" value="4714"/>
    <metadata key="weight" value="24.04"/>
    <metadata key="support_used" value="false"/>
    <object identify_id="111" name="示例料盘-中筒" skipped="false"/>
    <filament id="1" type="PETG" color="#B9D9EB" used_g="24.04"/>
  </plate>
</config>
""".encode()

FAKE_PNG_1 = PNG_MAGIC + b"\x00\x00\x00\rIHDR-plate1"
FAKE_PNG_2 = PNG_MAGIC + b"\x00\x00\x00\rIHDR-plate2"


def test_parse_slice_info_xml_multiplate():
    plates = parse_slice_info_xml(SAMPLE_MULTIPLATE_XML)
    assert len(plates) == 2
    assert plates[0]["index"] == 1
    assert plates[0]["name"] == "示例料盘-侧板"
    assert plates[0]["prediction_sec"] == 7135
    assert plates[0]["weight_g"] == 43.9
    assert plates[0]["support_used"] is True
    assert plates[0]["filaments"][0]["type"] == "PETG"
    assert plates[1]["index"] == 2
    assert plates[1]["name"] == "示例料盘-中筒"
    assert plates[1]["prediction_sec"] == 4714


def test_preview_cache_populate_invalidate_and_fingerprint(tmp_path: Path):
    cache = PreviewCache(tmp_path / "previews")
    src = tmp_path / "demo.gcode.3mf"
    with zipfile.ZipFile(src, "w") as zf:
        zf.writestr("Metadata/slice_info.config", SAMPLE_MULTIPLATE_XML)
        zf.writestr("Metadata/plate_1.png", FAKE_PNG_1)
        zf.writestr("Metadata/plate_2.png", FAKE_PNG_2)

    rec = cache.populate_from_3mf("p2s", "demo.gcode.3mf", src, storage="external", size=1234, mtime=500)
    assert rec is not None
    assert rec["plate_count"] == 2
    assert cache.get_meta("p2s", "demo.gcode.3mf", size=1234, mtime=500) is not None
    # Fingerprint mismatch invalidates cache hit cleanly
    assert cache.get_meta("p2s", "demo.gcode.3mf", size=9999, mtime=500) is None
    assert cache.get_plate_png("p2s", "demo.gcode.3mf", 1, size=1234) == FAKE_PNG_1
    assert cache.get_plate_png("p2s", "demo.gcode.3mf", 2, size=1234) == FAKE_PNG_2
    assert cache.get_plate_png("p2s", "demo.gcode.3mf", 3) is None

    cache.invalidate("p2s", "demo.gcode.3mf")
    assert cache.get_meta("p2s", "demo.gcode.3mf") is None
    assert cache.get_plate_png("p2s", "demo.gcode.3mf", 1) is None


class _FakeSocket:
    def __init__(self, frames: list[tuple[int, bytes]]):
        buf = bytearray()
        for seq, (magic, payload) in enumerate(frames):
            buf.extend(struct.pack("<IIII", len(payload), magic, seq, 0))
            buf.extend(payload)
        self._buf = bytes(buf)
        self._pos = 0
        self.sent: list[bytes] = []

    def settimeout(self, _t: float) -> None:
        pass

    def sendall(self, data: bytes) -> None:
        self.sent.append(data)

    def recv(self, n: int) -> bytes:
        chunk = self._buf[self._pos : self._pos + n]
        self._pos += len(chunk)
        return chunk


def test_read_archive_member_dirty_top_byte_and_missing(make_config):
    lan = make_config().printers["p2s"].lan
    part1 = FAKE_PNG_1[:10]
    part2 = FAKE_PNG_1[10:]
    # Dirty top-byte CTRL_RX 0x0b02013f across two chunks + result=14 missing member
    frames = [
        (0x0B02013F, json.dumps({"cmdtype": 2, "sequence": 1, "result": 1}).encode() + b"\n\n" + part1),
        (0x2202013F, json.dumps({"cmdtype": 2, "sequence": 1, "result": 0}).encode() + b"\n\n" + part2),
        (0x0002013F, json.dumps({"cmdtype": 2, "sequence": 2, "result": 14}).encode()),
        (0x0002013F, json.dumps({"cmdtype": 2, "sequence": 3, "result": 2}).encode()),
    ]
    client = P2STunnelClient(lan, timeout=5.0)
    client.sock = _FakeSocket(frames)  # type: ignore[assignment]

    data = client.read_archive_member("/media/usb0/demo.gcode.3mf", "Metadata/plate_1.png")
    assert data == FAKE_PNG_1
    assert client.read_archive_member("/media/usb0/demo.gcode.3mf", "Metadata/plate_9.png") is None
    assert client.read_archive_member("/userdata/model/history/a.gcode.3mf", "Metadata/plate_1.png") is None


def test_api_file_meta_and_preview_endpoints(make_config, monkeypatch):
    gateway_config = make_config(cf_enabled=False)
    calls: list[tuple[str, list[str]]] = []

    def fake_fetch(_lan, remote_name, members, *, storage="external", timeout=15.0, max_bytes=4 * 1024 * 1024):
        calls.append((remote_name, list(members)))
        out = {}
        for m in members:
            if m == "Metadata/slice_info.config":
                out[m] = SAMPLE_MULTIPLATE_XML
            elif m == "Metadata/plate_1.png":
                out[m] = FAKE_PNG_1
            elif m == "Metadata/plate_2.png":
                out[m] = FAKE_PNG_2
            else:
                out[m] = None
        return (
            {"name": remote_name, "size": 5670850, "path": f"/media/usb0/{remote_name}", "mtime": 1735704000},
            out,
        )

    monkeypatch.setattr("bambu_print_gateway.engine.fetch_model_archive_members", fake_fetch)

    runtime = GatewayRuntime.from_config(gateway_config)
    client = TestClient(create_app(runtime, ingress="lan"))
    headers = {"Authorization": f"Bearer {ALICE_TOKEN}"}

    # 1. Meta fetch (cache miss -> fetches slice_info + plate_1 in one session)
    r1 = client.get("/v1/printer/files/meta?remote_file=示例料盘.gcode.3mf&storage=external", headers=headers)
    assert r1.status_code == 200
    body1 = r1.json()
    assert body1["ok"] is True
    assert body1["plate_count"] == 2
    assert body1["cache_hit"] is False
    assert body1["plates"][1]["name"] == "示例料盘-中筒"
    assert len(calls) == 1

    # 2. Plate 1 preview -> instant cache hit!
    p1 = client.get("/v1/printer/files/preview?remote_file=示例料盘.gcode.3mf&plate=1&storage=external", headers=headers)
    assert p1.status_code == 200
    assert p1.headers["content-type"] == "image/png"
    assert p1.headers["x-preview-cache"] == "hit"
    assert p1.content == FAKE_PNG_1
    assert len(calls) == 1

    # 3. Plate 2 preview -> fetches plate_2 on demand, then caches
    p2 = client.get("/v1/printer/files/preview?remote_file=示例料盘.gcode.3mf&plate=2&storage=external", headers=headers)
    assert p2.status_code == 200
    assert p2.headers["x-preview-cache"] == "miss"
    assert p2.content == FAKE_PNG_2
    assert len(calls) == 2

    p2_hit = client.get("/v1/printer/files/preview?remote_file=示例料盘.gcode.3mf&plate=2&storage=external", headers=headers)
    assert p2_hit.status_code == 200
    assert p2_hit.headers["x-preview-cache"] == "hit"
    assert len(calls) == 2

    # 4. Missing plate 5 -> clean 404
    p5 = client.get("/v1/printer/files/preview?remote_file=示例料盘.gcode.3mf&plate=5&storage=external", headers=headers)
    assert p5.status_code == 404

    # 5. Unsafe filename -> 400
    bad = client.get("/v1/printer/files/preview?remote_file=../secret.gcode.3mf&plate=1", headers=headers)
    assert bad.status_code == 400
