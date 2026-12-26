# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for server-side P2S slice safety auditing."""

from __future__ import annotations

from pathlib import Path

import pytest

from bambu_print_gateway.slice_audit import SliceAuditError, audit_gcode_3mf

from .conftest import make_sliced_3mf


def test_valid_p2s_slice_passes(tmp_path: Path):
    pkg = make_sliced_3mf(tmp_path / "good.gcode.3mf")
    report = audit_gcode_3mf(pkg)
    assert report["pass"] is True
    assert report["failures"] == []
    assert report["nozzle_diameter"] == 0.4
    assert report["filament_types"] == ["PETG"]
    assert report["total_load_time"] == 26.0
    assert report["brim_path_count"] == 0


def test_missing_p2s_templates_rejected(tmp_path: Path):
    pkg = make_sliced_3mf(tmp_path / "no_tpl.gcode.3mf", include_p2s_tokens=False)
    report = audit_gcode_3mf(pkg)
    assert report["pass"] is False
    assert any("防空打红线" in msg for msg in report["failures"])


def test_zero_load_time_rejected(tmp_path: Path):
    pkg = make_sliced_3mf(tmp_path / "zero_load.gcode.3mf", total_load_time="0.00")
    report = audit_gcode_3mf(pkg)
    assert report["pass"] is False
    assert any("total_load_time" in msg for msg in report["failures"])


def test_brim_rejected_by_default_and_allowed_explicitly(tmp_path: Path):
    pkg = make_sliced_3mf(tmp_path / "with_brim.gcode.3mf", include_brim=True)
    r_strict = audit_gcode_3mf(pkg, forbid_brim=True)
    assert r_strict["pass"] is False
    assert r_strict["brim_path_count"] == 1
    assert any("Brim" in msg for msg in r_strict["failures"])

    r_override = audit_gcode_3mf(pkg, forbid_brim=False)
    assert r_override["pass"] is True


def test_out_of_bounds_and_wrong_model_rejected(tmp_path: Path):
    pkg = make_sliced_3mf(
        tmp_path / "bad_bounds.gcode.3mf",
        printer_model="Bambu Lab A1 mini",
        outside="true",
        max_x=290.0,
    )
    report = audit_gcode_3mf(pkg, bed_size_mm=256.0)
    assert report["pass"] is False
    assert len(report["failures"]) == 3


def test_corrupt_zip_raises_error(tmp_path: Path):
    corrupt = tmp_path / "corrupt.gcode.3mf"
    corrupt.write_bytes(b"not a zip archive")
    with pytest.raises(SliceAuditError):
        audit_gcode_3mf(corrupt)


def _build_dome_and_overhang_gcode(*, top_one_wall_type: str = "all top") -> str:
    lines = [
        "; CONFIG_BLOCK_START",
        "; printer_model = Bambu Lab P2S",
        "; nozzle_diameter = 0.4",
        "; filament_type = PETG",
        "; filament_ids = GFG03",
        "; elefant_foot_compensation = 0.15",
        "; close_fan_the_first_x_layers = 3",
        "; sparse_infill_density = 15%",
        "; only_one_wall_top = " + ("0" if top_one_wall_type == "not apply" else "1"),
        f"; top_one_wall_type = {top_one_wall_type}",
        "; CONFIG_BLOCK_END",
        ";===== P2S start gcode =====",
        "M620 M",
        "M620 S0A",
        "T0",
        "M621 S0A",
        "M140 S70",
        "M106 S0",
        "; CHANGE_LAYER",
        "; Z_HEIGHT: 0.2",
        "; start printing object, unique label id: 101",
        "; FEATURE: Outer wall",
        "G0 X95.0 Y.85",
        "G1 X145.0 Y.85 E1.2",
        "G1 X145.0 Y20.85 E1.8",
        "G1 X95.0 Y20.85 E3.0",
        "; stop printing object, unique label id: 101",
        "; CHANGE_LAYER",
        "; Z_HEIGHT: 0.4",
        "; start printing object, unique label id: 101",
        "; FEATURE: Outer wall",
        "G0 X95.0 Y.48",
        "G1 X145.0 Y.48 E1.2",
        "G1 X145.0 Y21.22 E1.8",
        "G1 X95.0 Y21.22 E3.0",
        "; stop printing object, unique label id: 101",
    ]
    # Simulate 5 symmetric dome crown step-in layers along Y (0.60 mm inward on both sides each layer)
    y0, y1 = 2.0, 19.0
    for idx in range(5):
        y0 += 0.60
        y1 -= 0.60
        lines.extend(
            [
                "; CHANGE_LAYER",
                f"; Z_HEIGHT: {14.0 + idx * 0.2:.2f}",
                "M106 P0 S112",
                "; start printing object, unique label id: 101",
                "; FEATURE: Outer wall",
                f"G0 X95.0 Y{y0:.2f}",
                f"G1 X145.0 Y{y0:.2f} E1.2",
                f"G1 X145.0 Y{y1:.2f} E1.6",
                f"G1 X95.0 Y{y1:.2f} E2.8",
            ]
        )
        if idx == 3:
            lines.extend(
                [
                    "; FEATURE: Floating vertical shell",
                    "G0 X50.0 Y10.5",
                    "G1 X145.0 Y10.5 E2.9",
                ]
            )
        if idx == 4:
            lines.append("; FEATURE: Top surface")
            for k in range(90):
                xk = 96.0 + k * 0.4
                lines.append(f"G0 X{xk:.2f} Y{y0 + 0.3:.2f}")
                lines.append(f"G1 X{xk + 0.3:.2f} Y{y0 + 1.4:.2f} E0.04")
        lines.append("; stop printing object, unique label id: 101")
    return "\n".join(lines) + "\n"


def test_toolpath_detectors_leading_zero_and_upload_gate(make_config, tmp_path, monkeypatch):
    import hashlib
    import io
    import json
    import zipfile
    from types import SimpleNamespace

    from fastapi.testclient import TestClient

    from bambu_print_gateway import engine
    from bambu_print_gateway.app import GatewayRuntime, create_app
    from bambu_print_gateway.tools import p2s_client, p2s_slice

    from .conftest import ALICE_TOKEN

    def pack(path: Path, gcode: str) -> Path:
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("Metadata/plate_1.json", json.dumps({"bed_type": "textured_plate"}))
            zf.writestr(
                "Metadata/slice_info.config",
                '<config><plate><metadata key="index" value="1"/><metadata key="outside" value="false"/>'
                '<filament id="1" type="PETG" used_g="5" total_load_time="26"/></plate></config>',
            )
            zf.writestr("Metadata/plate_1.gcode", gcode)
        return path

    risky = pack(tmp_path / "axle_risky.gcode.3mf", _build_dome_and_overhang_gcode(top_one_wall_type="all top"))
    report = audit_gcode_3mf(risky)
    assert report["xy_bounds_mm"]["y_min"] == 0.48
    assert report["pass"] is False
    assert len(report["quality_failures"]) == 3
    for ov in (
        "elefant_foot_compensation=0",
        "close_fan_the_first_x_layers=1",
        "only_one_wall_top=0",
        "top_one_wall_type=not apply",
        "sparse_infill_density=25%",
    ):
        assert ov in report["suggested_overrides"]
    assert any("前排料线" in w for w in report["warnings"])

    local = p2s_slice.audit_gcode_3mf(risky)
    assert local["pass"] is False and len(local["quality_failures"]) == 3
    assert p2s_slice.audit_gcode_3mf(risky, allow_quality_warnings=True)["pass"] is True

    # When top_one_wall_type = not apply, curved_top_one_wall must NOT trigger
    fixed_top = pack(
        tmp_path / "axle_multiwall.gcode.3mf",
        _build_dome_and_overhang_gcode(top_one_wall_type="not apply"),
    )
    rep_fixed = audit_gcode_3mf(fixed_top)
    assert "only_one_wall_top=0" not in rep_fixed["suggested_overrides"]

    # Verify HTTP /v1/projects/upload & chunked upload & p2s_client Mode B gate + override
    runtime = GatewayRuntime.from_config(make_config(cf_enabled=False))
    entries = []
    monkeypatch.setattr(engine, "list_storage_entries", lambda *a, **kw: entries)
    monkeypatch.setattr(
        engine,
        "upload_and_verify_model",
        lambda lan, p, name, **kw: (
            entries.append({"name": name, "path": "/userdata/" + name, "size": p.stat().st_size}) or {}
        ),
    )
    app_client = TestClient(
        create_app(runtime), headers={"Authorization": f"Bearer {ALICE_TOKEN}"}
    )

    blocked = app_client.post(
        "/v1/projects/upload", files={"file": ("axle.gcode.3mf", risky.read_bytes())}
    )
    assert blocked.status_code == 422
    b_json = blocked.json()
    assert b_json["code"] == "SLICE_AUDIT_FAILED"
    assert "--allow-quality-warnings" in b_json["hint"]
    assert "only_one_wall_top=0" in b_json["detail"]["suggested_overrides"]
    assert "--set" in b_json["detail"]["recommended_slice_args"]

    # Chunked upload respects allow_quality_warnings on init
    blob = risky.read_bytes()
    init_ok = app_client.post(
        "/v1/uploads/init",
        json={
            "filename": "axle.gcode.3mf",
            "total_bytes": len(blob),
            "sha256": hashlib.sha256(blob).hexdigest(),
            "allow_quality_warnings": True,
        },
    ).json()
    uid = init_ok["upload_id"]
    assert app_client.put(f"/v1/uploads/{uid}/chunks/0", content=blob).is_success
    assert app_client.post(f"/v1/uploads/{uid}/complete").status_code == 200

    # CLI p2s_client surfaces detail.recommended_slice_args on block and succeeds with --allow-quality-warnings
    class _Conn:
        def request(self, method, path, body=None, headers=None):
            self.resp = app_client.request(method, path, headers=headers, content=body)

        def getresponse(self):
            buf = io.BytesIO(self.resp.content)
            return SimpleNamespace(
                status=self.resp.status_code,
                getheaders=self.resp.headers.items,
                read=buf.read,
            )

        def close(self):
            pass

    cfg = p2s_client.ClientConfig("https://gateway.example.com", token=ALICE_TOKEN)
    monkeypatch.setattr(p2s_client, "load_client_config", lambda *a, **kw: cfg)
    monkeypatch.setattr(p2s_client.GatewayClient, "_open_connection", lambda *a, **kw: _Conn())

    err_buf = io.StringIO()
    monkeypatch.setattr("sys.stderr", err_buf)
    assert p2s_client.main(["--route", "wan", "upload", str(risky)]) == 1
    err_payload = json.loads(err_buf.getvalue())
    assert err_payload["code"] == "SLICE_AUDIT_FAILED"
    assert "only_one_wall_top=0" in err_payload["detail"]["recommended_slice_args"]

    out_buf = io.StringIO()
    monkeypatch.setattr("sys.stdout", out_buf)
    assert p2s_client.main(["--route", "wan", "upload", str(risky), "--allow-quality-warnings"]) == 0
    assert json.loads(out_buf.getvalue())["audit"]["pass"] is True


def test_avoidable_by_layer_multicolor_swaps_blocked_while_by_object_and_inlays_pass(
    make_config, tmp_path, monkeypatch
):
    import json
    import zipfile

    from fastapi.testclient import TestClient

    from bambu_print_gateway import engine
    from bambu_print_gateway.app import GatewayRuntime, create_app
    from bambu_print_gateway.tools import p2s_slice

    from .conftest import ALICE_TOKEN

    def pack_multicolor(path: Path, gcode: str) -> Path:
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("Metadata/plate_1.json", json.dumps({"bed_type": "textured_plate"}))
            zf.writestr(
                "Metadata/slice_info.config",
                '<config><plate><metadata key="index" value="1"/><metadata key="outside" value="false"/>'
                '<filament id="1" type="PETG" used_g="15" total_load_time="26"/>'
                '<filament id="2" type="PETG" used_g="5" total_load_time="26"/></plate></config>',
            )
            zf.writestr("Metadata/plate_1.gcode", gcode)
        return path

    header_by_layer = [
        "; CONFIG_BLOCK_START",
        "; printer_model = Bambu Lab P2S",
        "; nozzle_diameter = 0.4",
        "; filament_type = PETG;PETG",
        "; print_sequence = by layer",
        "; only_one_wall_top = 0",
        "; top_one_wall_type = not apply",
        "; CONFIG_BLOCK_END",
        ";===== P2S start gcode =====",
        "M620 M",
        "M620 S0A",
        "T0",
        "M621 S0A",
        "M140 S70",
    ]

    # 1) Independent single-color objects (110=T0, 120=T1) sliced by layer across 4 layers -> BLOCKED
    by_layer_lines = list(header_by_layer)
    cur_t = 0
    for layer in range(4):
        by_layer_lines.extend(["; CHANGE_LAYER", f"; Z_HEIGHT: {0.2 * (layer + 1):.1f}"])
        objs = ((110, 0, 20.0), (120, 1, 160.0)) if layer % 2 == 0 else ((120, 1, 160.0), (110, 0, 20.0))
        for oid, tool, x0 in objs:
            if tool != cur_t:
                by_layer_lines.extend([f"M620 S{tool}A", f"T{tool}", f"M621 S{tool}A"])
                cur_t = tool
            by_layer_lines.extend(
                [
                    f"; start printing object, unique label id: {oid}",
                    "; FEATURE: Outer wall",
                    f"G0 X{x0:.1f} Y20.0",
                    f"G1 X{x0 + 20.0:.1f} Y20.0 E0.8",
                    f"; stop printing object, unique label id: {oid}",
                ]
            )
    by_layer_lines.append("T65535")
    bad_combo = pack_multicolor(tmp_path / "combo_bylayer.gcode.3mf", "\n".join(by_layer_lines) + "\n")

    rep_bad = audit_gcode_3mf(bad_combo)
    assert rep_bad["pass"] is False
    assert len(rep_bad["quality_failures"]) == 1
    assert "无意义换色冲刷" in rep_bad["quality_failures"][0]
    assert rep_bad["process_profile"]["toolpath_avoidable_swap_layers"] == 4
    assert rep_bad["process_profile"]["toolpath_filament_swaps"] == 4
    assert rep_bad["suggested_overrides"] == ["print_sequence=by object", "enable_prime_tower=0"]
    assert "--set 'print_sequence=by object'" in rep_bad["recommended_slice_args"]

    local_bad = p2s_slice.audit_gcode_3mf(bad_combo)
    assert local_bad["pass"] is False and len(local_bad["quality_failures"]) == 1
    assert p2s_slice.audit_gcode_3mf(bad_combo, allow_quality_warnings=True)["pass"] is True

    # 2) Same 2 independent single-color objects sliced 'by object' (1 swap total) -> PASS
    by_obj_lines = [
        ln.replace("by layer", "by object") for ln in header_by_layer
    ]
    for layer in range(3):
        by_obj_lines.extend(
            [
                "; CHANGE_LAYER",
                f"; Z_HEIGHT: {0.2 * (layer + 1):.1f}",
                "; start printing object, unique label id: 110",
                "; FEATURE: Outer wall",
                "G0 X20.0 Y20.0",
                "G1 X40.0 Y20.0 E0.8",
                "; stop printing object, unique label id: 110",
            ]
        )
    by_obj_lines.extend(["M620 S1A", "T1", "M621 S1A"])
    for layer in range(3):
        by_obj_lines.extend(
            [
                "; CHANGE_LAYER",
                f"; Z_HEIGHT: {0.2 * (layer + 1):.1f}",
                "; start printing object, unique label id: 120",
                "; FEATURE: Outer wall",
                "G0 X180.0 Y20.0",
                "G1 X200.0 Y20.0 E0.8",
                "; stop printing object, unique label id: 120",
            ]
        )
    by_obj_lines.append("T65535")
    good_byobj = pack_multicolor(tmp_path / "good_byobj.gcode.3mf", "\n".join(by_obj_lines) + "\n")
    rep_byobj = audit_gcode_3mf(good_byobj)
    assert rep_byobj["pass"] is True and rep_byobj["warnings"] == []
    assert p2s_slice.audit_gcode_3mf(good_byobj)["pass"] is True

    # 3) True single-object multi-color inlay (object 110 uses both T0 and T1 on each layer) -> PASS
    inlay_lines = list(header_by_layer)
    for layer in range(3):
        inlay_lines.extend(
            [
                "; CHANGE_LAYER",
                f"; Z_HEIGHT: {0.2 * (layer + 1):.1f}",
                "M620 S0A",
                "T0",
                "M621 S0A",
                "; start printing object, unique label id: 110",
                "; FEATURE: Outer wall",
                "G0 X40.0 Y40.0",
                "G1 X80.0 Y40.0 E1.2",
                "; stop printing object, unique label id: 110",
                "M620 S1A",
                "T1",
                "M621 S1A",
                "; start printing object, unique label id: 110",
                "; FEATURE: Inner wall",
                "G0 X50.0 Y50.0",
                "G1 X60.0 Y50.0 E0.4",
                "; stop printing object, unique label id: 110",
            ]
        )
    good_inlay = pack_multicolor(tmp_path / "good_inlay.gcode.3mf", "\n".join(inlay_lines) + "\n")
    rep_inlay = audit_gcode_3mf(good_inlay)
    assert rep_inlay["pass"] is True and rep_inlay["warnings"] == []

    # 4) Single-color object using dedicated support-interface filament (T1 only on Support interface) -> PASS
    sup_lines = list(header_by_layer)
    for layer in range(3):
        sup_lines.extend(
            [
                "; CHANGE_LAYER",
                f"; Z_HEIGHT: {0.2 * (layer + 1):.1f}",
                "M620 S0A",
                "T0",
                "M621 S0A",
                "; start printing object, unique label id: 110",
                "; FEATURE: Outer wall",
                "G0 X40.0 Y40.0",
                "G1 X80.0 Y40.0 E1.2",
                "M620 S1A",
                "T1",
                "M621 S1A",
                "; FEATURE: Support interface",
                "G0 X45.0 Y45.0",
                "G1 X55.0 Y45.0 E0.4",
                "; stop printing object, unique label id: 110",
            ]
        )
    good_sup = pack_multicolor(tmp_path / "good_sup.gcode.3mf", "\n".join(sup_lines) + "\n")
    rep_sup = audit_gcode_3mf(good_sup)
    assert rep_sup["pass"] is True and rep_sup["warnings"] == []

    # 5) Gateway HTTP upload endpoint returns 422 on avoidable by-layer swaps
    runtime = GatewayRuntime.from_config(make_config(cf_enabled=False))
    monkeypatch.setattr(engine, "list_storage_entries", lambda *a, **kw: [])
    monkeypatch.setattr(engine, "upload_and_verify_model", lambda *a, **kw: {})
    app_client = TestClient(
        create_app(runtime), headers={"Authorization": f"Bearer {ALICE_TOKEN}"}
    )
    resp = app_client.post(
        "/v1/projects/upload", files={"file": ("combo.gcode.3mf", bad_combo.read_bytes())}
    )
    assert resp.status_code == 422
    assert "print_sequence=by object" in resp.json()["detail"]["suggested_overrides"]


def test_overhang_corner_cooling_gate_blocks_starved_sharp_lugs_and_passes_prespun_slow_lugs(
    tmp_path: Path,
):
    import json
    import zipfile

    from bambu_print_gateway.tools import p2s_slice

    def build_hinge_lug_gcode(*, pre_spin: bool, lug_speed_mms: float) -> str:
        lines = [
            "; CONFIG_BLOCK_START",
            "; printer_model = Bambu Lab P2S",
            "; nozzle_diameter = 0.4",
            "; filament_type = PETG",
            "; filament_ids = GFG03",
            "; filament_flow_ratio = 0.97",
            "; only_one_wall_top = 0",
            "; top_one_wall_type = not apply",
            f"; pre_start_fan_time = {2 if pre_spin else 0}",
            "; overhang_1_4_speed = 50",
            f"; overhang_2_4_speed = {int(lug_speed_mms)}",
            "; overhang_3_4_speed = 20",
            "; overhang_4_4_speed = 10",
            f"; seam_placement_away_from_overhangs = {1 if pre_spin else 0}",
            "; CONFIG_BLOCK_END",
            ";===== P2S start gcode =====",
            "M620 M",
            "M620 S0A",
            "T0",
            "M621 S0A",
            "M140 S55",
        ]
        f_wall = int(80.0 * 60)
        f_lug = int(lug_speed_mms * 60)
        for layer in range(1, 22):
            lines.extend(
                [
                    "; CHANGE_LAYER",
                    f"; Z_HEIGHT: {layer * 0.2:.2f}",
                    "M106 P0 S89",
                    "; start printing object, unique label id: 110",
                    "; FEATURE: Outer wall",
                    "G0 X30.0 Y30.0 F30000",
                    f"G1 F{f_wall}",
                    "G1 X210.0 Y30.0 E6.0",
                ]
            )
            if pre_spin:
                # Spin up to 60% (S153) 2.25 s (180 mm @ 80 mm/s) before reaching the 4 mm overhanging lug
                lines.extend(
                    [
                        "M106 P0 S153",
                        "G1 X210.0 Y110.0 E3.0",
                        "G1 X110.0 Y110.0 E3.5",
                    ]
                )
            else:
                lines.extend(
                    [
                        "G1 X210.0 Y110.0 E3.0",
                        "G1 X110.5 Y110.0 E3.5",
                        "M106 P0 S153",
                        "G1 X110.0 Y110.0 E0.02",
                    ]
                )
            # Protruding 4 mm wide 45-deg overhanging hinge ear with sharp 90-deg exit corner
            lines.extend(
                [
                    f"G1 X110.0 Y113.0 E0.10 F{f_wall}",
                    f"G1 X105.0 Y113.0 E0.18 F{f_lug}",
                    f"G1 X105.0 Y110.0 E0.10 F{f_wall}",
                    "M106 P0 S89",
                    "G1 X30.0 Y110.0 E2.5",
                    "G1 X30.0 Y30.0 E2.6",
                    "; stop printing object, unique label id: 110",
                ]
            )
        return "\n".join(lines) + "\n"

    def pack(path: Path, gcode: str) -> Path:
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("Metadata/plate_1.json", json.dumps({"bed_type": "supertack_plate"}))
            zf.writestr(
                "Metadata/slice_info.config",
                '<config><plate><metadata key="index" value="1"/><metadata key="outside" value="false"/>'
                '<filament id="1" type="PETG" used_g="40" total_load_time="26"/></plate></config>',
            )
            zf.writestr("Metadata/plate_1.gcode", gcode)
        return path

    bad_lug = pack(
        tmp_path / "starved_fast_lug.gcode.3mf",
        build_hinge_lug_gcode(pre_spin=False, lug_speed_mms=35.0),
    )
    rep_bad = audit_gcode_3mf(bad_lug)
    assert rep_bad["pass"] is False
    assert any("单侧卷边撕裂" in msg for msg in rep_bad["quality_failures"])
    assert "pre_start_fan_time=2" in rep_bad["suggested_overrides"]
    assert "overhang_2_4_speed=25" in rep_bad["suggested_overrides"]
    assert "seam_placement_away_from_overhangs=1" in rep_bad["suggested_overrides"]
    assert "--set-filament pre_start_fan_time=2" in rep_bad["recommended_slice_args"]
    assert "--set overhang_2_4_speed=25" in rep_bad["recommended_slice_args"]
    assert p2s_slice.audit_gcode_3mf(bad_lug)["pass"] is False

    good_lug = pack(
        tmp_path / "prespun_slow_lug.gcode.3mf",
        build_hinge_lug_gcode(pre_spin=True, lug_speed_mms=22.0),
    )
    rep_good = audit_gcode_3mf(good_lug)
    assert rep_good["pass"] is True
    assert rep_good["quality_failures"] == []
    assert p2s_slice.audit_gcode_3mf(good_lug)["pass"] is True
