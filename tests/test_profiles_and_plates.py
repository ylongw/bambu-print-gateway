# SPDX-License-Identifier: AGPL-3.0-or-later
"""Calibration, plate registration, and upload/start safety through the public API."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from fastapi.testclient import TestClient

from bambu_print_gateway import engine, slice_audit
from bambu_print_gateway.app import GatewayRuntime, create_app
from bambu_print_gateway.config import (
    AuthConfig,
    GatewayConfigError,
    load_gateway_config,
    parse_config_dict,
)
from bambu_print_gateway.recorder.exporter import render_case_markdown
from bambu_print_gateway.state import GatewayStateStore
from bambu_print_gateway.tools import p2s_slice

from .conftest import ALICE_TOKEN

PLATE = "/v1/printer/plate"
RESOLVE = "/v1/profiles/resolve"
OVERRIDES = "/v1/profiles/overrides"
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def runtime(make_config, custom_profiles_file):
    return GatewayRuntime.from_config(
        make_config(cf_enabled=False, profiles_file=custom_profiles_file)
    )


@pytest.fixture
def client(runtime):
    return TestClient(create_app(runtime), headers={"Authorization": f"Bearer {ALICE_TOKEN}"})


def sliced(
    bed="supertack_plate",
    temp=55,
    z="0.03",
    *,
    extra="",
    config="",
    curr="",
    fid="GFG03",
    overlap="25%",
):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        if bed:
            archive.writestr("Metadata/plate_1.json", json.dumps({"bed_type": bed}))
        archive.writestr(
            "Metadata/slice_info.config",
            """
            <config><plate><metadata key="index" value="1"/>
            <filament id="1" type="PETG" used_g="1" total_load_time="26"/></plate></config>""",
        )
        archive.writestr(
            "Metadata/plate_1.gcode",
            f"""
; CONFIG_BLOCK_START
; printer_model = Bambu Lab P2S
; filament_ids = {fid}
; filament_type = PETG
; nozzle_diameter = 0.4
; textured_plate_temp = 70
; supertack_plate_temp = 55
; curr_bed_type = {curr}
; initial_layer_flow_ratio = 1.04
; only_one_wall_first_layer = 1
; top_surface_pattern = monotonic
; infill_wall_overlap = {overlap}
{config}
M140 S125
G29.1 Z-0.1
; CONFIG_BLOCK_END
;===== P2S start gcode =====
  M620 M
  M620 S0A
  T0
  M621 S0A
  M140 S{temp}
  M190 S{temp} ; M140 S115
  G29.1 Z0
  G29.1 Z{z}
{extra}
M140 S0
""",
        )
    return stream.getvalue()


def test_registry_and_tolerances(client):
    data = client.get("/v1/profiles").json()
    assert data["version"] and data["profile_revision"] and not data["has_overrides"]
    assert set(data["plates"]) == {"cold", "pei", "custom_cold_a", "custom_cold_b"}
    assert data["active_plate"]["plate_id"] == "pei"
    assert data["plate_groups"]["cold"]["bed_temp_presets"]["summer"] == {"PETG": 45, "PLA": 35}
    assert data["scenarios"]["fine"]["status"] == "experimental"
    assert data["filaments"]["pla-matte"]["status"] == "official_baseline"
    assert "flow-calibration" in data["filaments"]["petg-matte"]["evidence"]
    tables = client.get("/v1/profiles/tolerances").json()["tolerances"]
    assert tables == client.get("/v1/profiles/tolerances?filament=GFG03").json()["tolerances"]
    assert tables["petg-matte"]["vertical_hole_shrink_mm"] == [0.12, 0.15]
    assert tables["petg-matte"]["magnet_12x3_press_fit_mm"]["diameter"] == 12.2
    assert client.get("/v1/profiles/tolerances?filament=pla").json()["tolerances"] == {}


def test_matte_structural(client):
    result = client.get(RESOLVE, params={"filament": "GFG03", "plate": "pei"}).json()
    assert result["calibration_status"] == "calibrated"
    assert result["plate"]["source"] == "explicit"
    assert result["scenario"]["applied"] and result["recommended_print_flags"]["flow_cali"]
    assert (result["bed_type"], result["bed_temp_c"]) == ("Textured PEI Plate", 70)
    f = result["filament_overrides"]
    assert f["textured_plate_temp"] == f["textured_plate_temp_initial_layer"] == ["70"]
    assert f["nozzle_temperature"] == f["nozzle_temperature_initial_layer"] == ["245"] * 3
    assert f["filament_flow_ratio"] == ["0.97"] * 3
    assert f["filament_retraction_length"] == ["0.4"] * 3
    assert f["filament_wipe_distance"] == ["0.5"] * 3
    assert f["additional_cooling_fan_speed"] == ["0"]
    assert f["pre_start_fan_time"] == ["2"]
    assert [f[k] for k in ("fan_min_speed", "fan_max_speed", "overhang_fan_speed")] == [
        ["35"],
        ["45"],
        ["60"],
    ]
    p = result["process_overrides"]
    assert (p["wall_generator"], p["wall_loops"]) == ("arachne", "3")
    assert (p["outer_wall_speed"], p["inner_wall_speed"]) == (["80"] * 3, ["100"] * 3)
    assert (p["top_surface_pattern"], p["infill_wall_overlap"]) == ("monotonic", "25%")
    assert (p["only_one_wall_top"], p["top_one_wall_type"]) == ("0", "not apply")
    assert p["seam_placement_away_from_overhangs"] == "1"
    assert [
        p[k]
        for k in (
            "overhang_1_4_speed",
            "overhang_2_4_speed",
            "overhang_3_4_speed",
            "overhang_4_4_speed",
        )
    ] == [["50"] * 3, ["25"] * 3, ["20"] * 3, ["10"] * 3]


@pytest.mark.parametrize(
    "scenario,process,outer,inner",
    [
        ("structural", "0.20mm Standard", "80", "100"),
        ("dense_mesh", "0.16mm Standard", "60", "65"),
        ("fine", "0.12mm High Quality", "55", "70"),
    ],
)
def test_cold_scenarios(client, scenario, process, outer, inner):
    r = client.get(
        RESOLVE, params={"filament": "petg_matte", "plate": "cold", "scenario": scenario}
    ).json()
    assert r["calibration_status"] == "calibrated"
    assert r["provisional_fields"] == []
    assert "first-layer-flow" in r["evidence"] and any("Supertack Plate" in n for n in r["notes"])
    assert r["process_preset"] == process + " @BBL P2S"
    assert r["bed_type"] == "Supertack Plate" and r["bed_temp_c"] == 55
    assert r["filament_overrides"]["overhang_fan_threshold"] == [
        "50%" if scenario == "dense_mesh" else "25%"
    ]
    p = r["process_overrides"]
    assert p["wall_generator"] == "arachne" and p["only_one_wall_first_layer"] == "1"
    assert p["initial_layer_speed"] == ["30"] * 3 and p["initial_layer_flow_ratio"] == "1.04"
    assert (p["outer_wall_speed"], p["inner_wall_speed"]) == ([outer] * 3, [inner] * 3)
    assert p["outer_wall_line_width"] == ("0.46" if scenario == "fine" else "0.42")
    assert p["top_surface_speed"] == ["100"] * 3
    assert p["internal_solid_infill_speed"] == ["120"] * 3
    assert p["infill_wall_overlap"] == "25%"
    assert (p["only_one_wall_top"], p["top_one_wall_type"]) == ("0", "not apply")
    assert p["seam_placement_away_from_overhangs"] == "1"
    assert p["overhang_2_4_speed"] == ["25"] * 3
    assert r["filament_overrides"]["close_fan_the_first_x_layers"] == ["1"]
    assert r["filament_overrides"]["pre_start_fan_time"] == ["2"]


def test_scenario_speed_and_top_wall_overrides(client):
    process = {
        "top_surface_speed": ["1", "80", "500"],
        "internal_solid_infill_speed": ["120"] * 3,
        "overhang_1_4_speed": ["0", "50", "50"],
        "overhang_2_4_speed": ["25"] * 3,
        "only_one_wall_top": "0",
        "seam_placement_away_from_overhangs": "1",
        "infill_wall_overlap": "35%",
    }

    def put(values):
        return client.put(
            OVERRIDES, json={"scenarios": {"structural": {"process_overrides": values}}}
        )

    assert put(process).status_code == 200
    resolved = client.get(RESOLVE, params={"scenario": "fine"}).json()["process_overrides"]
    assert all(resolved[key] == value for key, value in process.items())
    assert resolved["top_one_wall_type"] == "not apply"
    assert put({"only_one_wall_top": "1"}).status_code == 200
    resolved_one = client.get(RESOLVE, params={"scenario": "fine"}).json()["process_overrides"]
    assert (resolved_one["only_one_wall_top"], resolved_one["top_one_wall_type"]) == (
        "1",
        "all top",
    )
    assert put({"top_one_wall_type": "not apply"}).status_code == 200
    resolved_zero = client.get(RESOLVE, params={"scenario": "fine"}).json()["process_overrides"]
    assert (resolved_zero["only_one_wall_top"], resolved_zero["top_one_wall_type"]) == (
        "0",
        "not apply",
    )
    assert put({"only_one_wall_top": "0", "top_one_wall_type": "all top"}).status_code == 422
    assert put({"top_one_wall_type": "none"}).status_code == 422
    for key in ("top_surface_speed", "internal_solid_infill_speed", "overhang_2_4_speed"):
        for bad in (["0"] * 3, ["501"] * 3, ["10.5"] * 3, ["80"], [80] * 3):
            assert put({key: bad}).status_code == 422
    for bad in ("2", 1, True, ["1"], None):
        assert put({"only_one_wall_top": bad}).status_code == 422
        assert put({"seam_placement_away_from_overhangs": bad}).status_code == 422


@pytest.mark.parametrize("filament", ["pla-basic", "gfa01", "petg", "petg_hf"])
@pytest.mark.parametrize("plate", ["pei", "cold", "custom_cold_a"])
def test_baselines_preserve_official_cooling_and_process(client, filament, plate):
    pla = filament in ("pla-basic", "gfa01")
    cold = plate != "pei"
    bed = "supertack_plate_temp" if cold else "textured_plate_temp"
    temp = ("45" if cold else "55") if pla else ("55" if cold else "70")
    for mode, process in (("structural", "0.20"), ("dense_mesh", "0.16"), ("fine", "0.12")):
        r = client.get(
            RESOLVE, params={"filament": filament, "plate": plate, "scenario": mode}
        ).json()
        assert r["calibration_status"] == "official_baseline"
        assert not r["scenario"]["applied"] and r["scenario"]["reason"]
        assert r["process_preset"].startswith(process)
        assert "outer_wall_speed" not in r["process_overrides"]
        assert r["process_overrides"]["brim_type"] == "no_brim"
        assert r["process_overrides"]["seam_placement_away_from_overhangs"] == "1"
        expected = {bed: [temp], bed + "_initial_layer": [temp]}
        if not pla:
            expected.update(additional_cooling_fan_speed=["0"], pre_start_fan_time=["2"])
        assert r["filament_overrides"] == expected


def test_plate_auto_persistence_meta_and_marker_sync(client, runtime, monkeypatch):
    calls = []

    def timeout(**kwargs):
        calls.append(kwargs["argv"])
        raise engine.GatewayError("timeout", code="ACK_TIMEOUT")

    monkeypatch.setattr(runtime.engine, "run_cli_command", timeout)
    assert client.get(PLATE).json()["plate_id"] == "pei"
    assert client.put(PLATE, json={"plate_id": "glass"}).status_code == 422
    assert client.put(PLATE, json={"plate_id": "cold"}).json()["plate_group"] == "cold"
    r = client.put(
        PLATE, json={"plate_id": "custom_cold_a", "note": "冬季", "sync_marker_detector": True}
    ).json()
    assert calls == [["xcam", "buildplate_marker_detector", "disable"]]
    assert r["marker_detector_sync"]["attempted"] and not r["marker_detector_sync"]["ok"]
    assert "ACK_TIMEOUT" in r["marker_detector_sync"]["detail"]
    assert r["updated_by"] == "alice" and r["updated_at"] and r["note"] == "冬季"
    assert "禁水" in r["care_notes"][0]
    assert (
        GatewayStateStore(runtime.state.state_dir).get_active_plate("p2s")["plate_id"]
        == "custom_cold_a"
    )
    assert "set_plate" in runtime.state.audit_path.read_text()
    assert client.get("/v1/meta").json()["printers"]["p2s"]["active_plate"] == {
        "plate_id": "custom_cold_a",
        "bed_type": "Supertack Plate",
        "plate_group": "cold",
    }
    r = client.get(RESOLVE).json()
    assert r["plate"]["source"] == "active_plate" and r["bed_temp_c"] == 55
    assert r["plate"]["plate_id"] == "custom_cold_a"
    client.put(PLATE, json={"plate_id": "pei"})
    assert client.get(RESOLVE).json()["bed_temp_c"] == 70 and len(calls) == 1


def test_configured_default_separate_printers(make_config):
    config = make_config()
    other = replace(config.printers["p2s"], name="second", default_plate="cold")
    runtime = GatewayRuntime.from_config(
        replace(config, printers={**config.printers, "second": other})
    )
    assert runtime.engine.get_active_plate("second")["plate_id"] == "cold"
    assert runtime.engine.get_active_plate("second")["plate_group"] == "cold"
    assert runtime.engine.get_active_plate(None)["plate_id"] == "pei"


def test_bundled_config_and_relative_profiles_file(tmp_path):
    raw = yaml.safe_load((ROOT / "config.example.yaml").read_text())
    raw["server"]["state_dir"] = str(tmp_path / "state")
    config = parse_config_dict(raw)
    assert config.server.profiles_file is None
    assert set(config.profiles["plates"]) == {"cold", "pei"}
    assert GatewayRuntime.from_config(config).engine.get_active_plate(None)["plate_id"] == "cold"

    raw["printers"]["p2s"]["default_plate"] = "vendor_cold_plate_a"
    with pytest.raises(GatewayConfigError, match="default_plate"):
        parse_config_dict(raw)
    raw["server"]["profiles_file"] = "profiles.yaml"
    config_path = tmp_path / "config.yaml"
    config_path.write_text(yaml.safe_dump(raw))
    with pytest.raises(GatewayConfigError, match="profiles_file"):
        load_gateway_config(config_path)
    path = tmp_path / "profiles.yaml"
    path.write_text((ROOT / "profiles.example.yaml").read_text())
    config = load_gateway_config(config_path)
    assert config.server.profiles_file == path.resolve()
    config = replace(config, auth=AuthConfig(mode="none"))
    client = TestClient(create_app(GatewayRuntime.from_config(config)))
    assert client.get(PLATE).json()["plate_id"] == "vendor_cold_plate_a"
    assert client.get(RESOLVE).json()["plate"]["max_bed_temp_c"] == 80
    assert client.get(RESOLVE + "?bed_temp=81").status_code == 422
    assert client.get(RESOLVE + "?plate=cold&bed_temp=81").status_code == 422
    assert client.get(RESOLVE + "?filament=pla").json()["bed_temp_c"] == 45
    assert client.put(PLATE, json={"plate_id": "custom_cold_b"}).is_success
    assert client.get(RESOLVE).json()["plate"]["plate_id"] == "custom_cold_b"
    assert client.put(PLATE, json={"plate_id": "vendor_cold_plate_a"}).is_success
    assert client.put(PLATE, json={"plate_id": "unknown"}).status_code == 422
    for content in (sliced(temp=81), sliced(z="-0.01"), sliced("cool_plate")):
        result = client.post(
            "/v1/projects/inspect",
            files={"file": ("test.gcode.3mf", content)},
            data={"allow_plate_mismatch": True},
        )
        assert result.status_code == 422 and result.json()["code"] == "SLICE_AUDIT_FAILED"
    assert client.get(PLATE).json()["plate_id"] == "vendor_cold_plate_a"


def test_deployment_runtime_precedence_and_legacy_evidence(tmp_path):
    raw = yaml.safe_load((ROOT / "config.example.yaml").read_text())
    raw["server"].update(state_dir=str(tmp_path / "state"), profiles_file="profiles.yaml")
    raw["auth"]["mode"] = "none"
    raw["profiles"] = {
        "plates": {"custom_pei": {"plate_group": "pei", "care_notes": ["test"]}},
        "plate_groups": {"cold": {"bed_temps_by_family": {"PETG": 53, "PLA": 42}}},
    }
    raw["printers"]["p2s"]["default_plate"] = "custom_pei"
    path = tmp_path / "profiles.yaml"
    deployment = {
        "plate_groups": {"cold": {"bed_temps_by_family": {"PETG": 50}, "max_bed_temp_c": 75}},
        "filaments": {
            "sample": {
                "family": "PETG",
                "filament_id": "GFG00",
                "aliases": ["sample-petg"],
                "base_preset": "Bambu PETG Basic @BBL P2S 0.4 nozzle",
                "status": "calibrated",
                "evidence": ["flow-test"],
                "filament_overrides": {"filament_flow_ratio": ["0.98"] * 3},
            }
        },
        "scenarios": {
            "structural": {
                "calibrated_for_filaments": ["petg-matte", "sample"],
                "process_overrides": {"outer_wall_speed": ["77"] * 3},
            }
        },
        "tolerances": {"petg-matte": {"vertical_hole_shrink_mm": [0.10, 0.14]}},
    }
    path.write_text(yaml.safe_dump(deployment))
    config = parse_config_dict(raw, config_dir=tmp_path)
    client = TestClient(create_app(GatewayRuntime.from_config(config)))
    assert client.get(PLATE).json()["plate_id"] == "custom_pei"
    assert client.put(PLATE, json={"plate_id": "cold"}).is_success
    assert client.get(PLATE).json()["max_bed_temp_c"] == 75
    assert client.get(RESOLVE + "?filament=pla").json()["bed_temp_c"] == 42
    query = RESOLVE + "?filament=sample-petg"
    original = client.get(query).json()
    assert original["bed_temp_c"] == 50 and original["filament_key"] == "sample"
    assert original["process_overrides"]["outer_wall_speed"] == ["77"] * 3
    assert original["filament_overrides"]["filament_flow_ratio"] == ["0.98"] * 3
    assert "flow-test" in original["evidence"]
    assert client.get("/v1/profiles").json()["tolerances"]["petg-matte"][
        "vertical_hole_shrink_mm"
    ] == [0.1, 0.14]
    legacy = "#" + "12345"
    patch = {
        "filaments": {"sample": {"evidence": [legacy, "new-test"]}},
        "plate_groups": {"cold": {"bed_temps_by_family": {"PETG": 47}}},
    }
    assert client.put(OVERRIDES, json=patch).is_success
    assert (
        client.put(
            OVERRIDES, json={"plate_groups": {"cold": {"bed_temps_by_family": {"PLA": 76}}}}
        ).status_code
        == 422
    )
    assert (
        client.put(OVERRIDES, json={"plates": {"cold": {"plate_group": "pei"}}}).status_code == 422
    )
    updated = client.get(query).json()
    assert updated["bed_temp_c"] == 47 and legacy in updated["evidence"]
    assert updated["profile_revision"] != original["profile_revision"]
    assert client.delete(OVERRIDES).is_success
    assert client.get(query).json() == original
    assert yaml.safe_load(path.read_text()) == deployment


@pytest.mark.parametrize(
    "patch",
    [
        {"plates": {"auto": {"plate_group": "cold"}}},
        {"plates": {"bad": {"plate_group": "other"}}},
        {"plates": {"cold": {"plate_group": "pei"}}},
        {"plates": {"custom": {"plate_group": "cold", "max_bed_temp_c": 101}}},
        {"plates": {"custom": {"plate_group": "cold", "care_notes": "text"}}},
        {"plate_groups": {"cold": {"max_bed_temp_c": 101}}},
        {"plate_groups": {"cold": {"max_bed_temp_c": 50}}},
        {"plate_groups": {"cold": {"bed_temp_presets": {"summer": {"PETG": 101}}}}},
        {"plate_groups": {"cold": {"bed_type": "Cool Plate"}}},
        {"plate_groups": {"cold": {"process_overrides": {"z_offset": "-1"}}}},
        {"filaments": {"petg-matte": {"evidence": [""]}}},
        {"filaments": {"petg-matte": {"filament_overrides": {"nozzle_temperature": ["310"] * 3}}}},
        {"filaments": {"petg-matte": {"aliases": ["pla"]}}},
        {"scenarios": {"structural": {"calibrated_for_filaments": ["pla-basic"]}}},
        {"scenarios": {"fine": {"process_overrides": {"machine_start_gcode": "G1"}}}},
        {"tolerances": {"petg-matte": {"vertical_hole_shrink_mm": [2, 1]}}},
        {"tolerances": {"petg-matte": {"magnet_12x3_press_fit_mm": {"unknown": 1}}}},
        {"unknown": {}},
    ],
)
def test_invalid_deployment_profiles(make_config, tmp_path, patch):
    path = tmp_path / "invalid.yaml"
    path.write_text(yaml.safe_dump(patch))
    with pytest.raises(GatewayConfigError, match="标定配置"):
        make_config(profiles_file=path)


def test_override_merge_hot_reload_and_reset(client, runtime):
    orig = client.get(RESOLVE + "?plate=cold").json()
    delta = {
        "process_overrides": {"initial_layer_flow_ratio": "1.06"},
        "provisional_fields": ["initial_layer_flow_ratio"],
    }
    assert client.put(OVERRIDES, json={"plate_groups": {"cold": delta}}).json()["has_overrides"]
    assert client.put(
        OVERRIDES, json={"plate_groups": {"cold": {"bed_temps_by_family": {"PLA": 40}}}}
    ).is_success
    new = client.get(RESOLVE + "?plate=cold").json()
    assert new["profile_revision"] != orig["profile_revision"]
    assert new["provisional_fields"] == ["initial_layer_flow_ratio"]
    assert new["calibration_status"] == "calibrated_with_provisional" and new["bed_temp_c"] == 55
    assert new["process_overrides"]["initial_layer_flow_ratio"] == "1.06"
    assert client.get(RESOLVE + "?plate=cold&filament=pla").json()["bed_temp_c"] == 40
    path = runtime.state.state_dir / "profiles.override.yaml"
    previous = path.read_bytes()
    for bad in [
        {"plate_groups": {"cold": {"bed_temps_by_family": {"PETG": 101}}}},
        {"plate_groups": {"cold": {"bed_temps_by_family": {"PLA": True}}}},
        {"plate_groups": {"cold": {"process_overrides": {"initial_layer_flow_ratio": "nan"}}}},
        {"plate_groups": {"cold": {"max_bed_temp_c": 110}}},
        {"filaments": {"pla-basic": {"filament_overrides": {"filament_flow_ratio": ["0.97"] * 3}}}},
        {"scenarios": {"fine": {"process_overrides": {"machine_start_gcode": "invalid"}}}},
    ]:
        assert client.put(OVERRIDES, json=bad).status_code == 422
        assert path.read_bytes() == previous
    path.write_text("plate_groups:\n  cold:\n    bed_temps_by_family: {PETG: 48}\n")
    assert client.get(RESOLVE + "?plate=cold").json()["bed_temp_c"] == 48
    assert client.delete(OVERRIDES).json()["profile_revision"] == orig["profile_revision"]
    assert not path.exists()
    assert client.get(RESOLVE + "?plate=cold&bed_temp=101").status_code == 422
    r = client.get(RESOLVE + "?plate=cold&bed_temp=50&process=0.16").json()
    assert r["filament_overrides"]["supertack_plate_temp"] == ["50"]
    assert r["process_preset"].startswith("0.16")


@pytest.mark.parametrize("solid", ["bottom_shell_layers = 6", "sparse_infill_density = 100%"])
def test_quality_risks_mode_b_gate_and_override(tmp_path, solid):
    path = tmp_path / "quality.gcode.3mf"
    config = f"""; {solid}
; elefant_foot_compensation = 0.15
; close_fan_the_first_x_layers = nil, 1; 2
; top_surface_speed = bad; 150, 80
; internal_solid_infill_speed = 120
; only_one_wall_top = 1
; top_shell_layers = 5
; wall_infill_order = inner/outer/infill
; wall_sequence = inner/outer
; outer_wall_line_width = 0.42
; inner_wall_line_width = 0.45
; overhang_2_4_speed = 45
; overhang_3_4_speed = 30
; overhang_4_4_speed = 15
; slow_down_layer_time = 8
; fan_cooling_layer_time = 30"""
    path.write_bytes(sliced(config=config, overlap="30%", fid="GFG00; GFG03"))
    report = slice_audit.audit_gcode_3mf(path)
    assert not report["pass"] and len(report["quality_failures"]) == 2
    assert report["failures"] == report["quality_failures"]
    for line in config.splitlines():
        key, value = line[2:].split(" = ")
        assert report["process_profile"][key] == value
    assert len(report["warnings"]) == 3
    for term in ("Gyroid", "elefant_foot_compensation=0", "80–100 mm/s"):
        assert any(term in warning for warning in report["warnings"])
    assert "infill_wall_overlap=25%" in report["suggested_overrides"]
    assert '--set infill_wall_overlap=25%' in report["recommended_slice_args"]
    assert '--set-filament close_fan_the_first_x_layers=1' in report["recommended_slice_args"]

    allowed = slice_audit.audit_gcode_3mf(path, allow_quality_warnings=True)
    assert allowed["pass"] and not allowed["failures"] and not allowed["quality_failures"]
    assert len(allowed["warnings"]) == 3 and allowed["suggested_overrides"]


@pytest.mark.parametrize(
    "overlap,config,fid",
    [
        ("29.9%", "; bottom_shell_layers = 6", "GFG03"),
        ("35%", "; bottom_shell_layers = 5\n; sparse_infill_density = 99%", "GFG03"),
        ("35%", "; top_surface_speed = 200", "GFG00"),
        ("nil", "; top_surface_speed = NaN;inf;broken;149.9", "GFG03"),
        ("25%", "; elefant_foot_compensation = 0.15\n; close_fan_the_first_x_layers = 1", "GFG03"),
    ],
)
def test_quality_risks_skip_safe_or_unknown_settings(tmp_path, overlap, config, fid):
    path = tmp_path / "quality.gcode.3mf"
    path.write_bytes(sliced(config=config, overlap=overlap, fid=fid))
    report = slice_audit.audit_gcode_3mf(path)
    assert report["pass"] and not report["warnings"]


def test_real_bed_and_petg_warnings(client, tmp_path, capsys):
    client.put(PLATE, json={"plate_id": "custom_cold_b"})
    blob = sliced(extra="  M142 P1 R30 S40", config="; filament_flow_ratio = 0.95")
    r = client.post("/v1/projects/inspect", files={"file": ("test.gcode.3mf", blob)}).json()[
        "audit"
    ]
    assert not r["pass"] and len(r["quality_failures"]) == 1 and r["textured_plate_temp"] == "70"
    assert r["suggested_overrides"] == [
        "additional_cooling_fan_speed=0",
        "filament_flow_ratio=0.97",
    ]
    r_ok = client.post(
        "/v1/projects/inspect",
        files={"file": ("test.gcode.3mf", blob)},
        data={"allow_quality_warnings": "true"},
    ).json()["audit"]
    assert r_ok["pass"] and not r_ok["quality_failures"]
    assert r["plate_group"] == "cold" and r["bed_type_raw"] == "supertack_plate"
    assert r["bed_type"] == "Supertack Plate" and r["bed_temperature_c"] == 55
    assert r["z_offset_mm"] == 0.03 and r["process_profile"]["infill_wall_overlap"] == "25%"
    assert len(r["warnings"]) == 2
    assert "侧吹辅助风" in r["warnings"][0] and "标定流量" in r["warnings"][1]
    store = SimpleNamespace(get_run=lambda *a, **kw: {"recording": {"slice_audit": r}})
    case = render_case_markdown(store, "test")
    assert "Supertack Plate" in case and "热床=55" in case and "热床温=70" not in case
    path = tmp_path / "test.gcode.3mf"
    path.write_bytes(blob)
    local = p2s_slice.audit_gcode_3mf(path)
    assert not local["pass"] and len(local["quality_failures"]) == 1
    assert p2s_slice.audit_gcode_3mf(path, allow_quality_warnings=True)["pass"]
    p2s_slice.print_report(local)
    printed = capsys.readouterr().out
    assert "bed_type=Supertack Plate (bed 55°C, Z+0.03)" in printed
    assert "SUGGESTED RE-SLICE ARGS:" in printed
    path.write_bytes(
        sliced(
            bed="",
            curr="Supertack Plate",
            temp=0,
            extra=("M106 P2 S127 ; turn on 50% filter fan\n;=== P2S end gcode ===\nM106 P2 S255"),
        )
    )
    fallback = slice_audit.audit_gcode_3mf(path)
    assert fallback["bed_temperature_c"] == 55 and not fallback["warnings"]
    assert p2s_slice.audit_gcode_3mf(path)["plates"][0]["bed_temperature_c"] == 55


@pytest.mark.parametrize(
    "active,bed",
    [
        ("custom_cold_a", "textured_plate"),
        ("custom_cold_a", "Smooth PEI Plate"),
        ("custom_cold_a", "High Temp Plate"),
        ("custom_cold_a", "Engineering Plate"),
        ("custom_cold_a", ""),
        ("pei", "supertack_plate"),
    ],
)
def test_mismatch_both_directions(client, active, bed, monkeypatch):
    monkeypatch.setattr(engine, "list_storage_entries", lambda *a, **kw: pytest.fail("unsafe upload"))
    client.put(PLATE, json={"plate_id": active})
    files = {"file": ("part.gcode.3mf", sliced(bed, 70 if active != "pei" else 55))}
    for action in ("inspect", "upload"):
        r = client.post("/v1/projects/" + action, files=files)
        assert r.status_code == 422 and r.json()["code"] == "SLICE_AUDIT_FAILED"
        assert "PLATE_MISMATCH" in r.json()["error"]
    r = client.post("/v1/projects/inspect", files=files, data={"allow_plate_mismatch": "true"})
    assert r.json()["audit"]["pass"]


@pytest.mark.parametrize("bed,group", [("", "unknown"), ("Smooth PEI Plate", "other")])
def test_legacy_plate_metadata_on_pei_and_local_cold_audit(client, tmp_path, bed, group):
    blob = sliced(bed)
    files = {"file": ("part.gcode.3mf", blob)}
    audit = client.post("/v1/projects/inspect", files=files).json()["audit"]
    assert audit["pass"] and audit["plate_group"] == group
    path = tmp_path / "part.gcode.3mf"
    path.write_bytes(blob)
    result = p2s_slice.audit_gcode_3mf(path, active_plate={"plate_group": "cold"})
    assert not result["pass"] and any("PLATE_MISMATCH" in f for f in result["failures"])


def test_cold_safety_with_legacy_audit_fields():
    active = {"plate_group": "cold", "max_bed_temp_c": 120}
    assert "PLATE_MISMATCH" in p2s_slice.plate_failures({}, active)[0]
    failures = p2s_slice.plate_failures(
        {"bed_temperature_c": 101, "z_offset_mm": -0.01, "bed_type": "Cool Plate"},
        active,
        allow_plate_mismatch=True,
    )
    assert len(failures) == 3
    assert "COLD_PLATE_TEMP_EXCEEDED" in failures[0]
    assert "COLD_PLATE_NEGATIVE_Z" in failures[1]
    assert "Cool Plate" in failures[2]


@pytest.mark.parametrize("extra", [" M190 S100.1\nM140 S55", " G29.1 Z-0.02\nG29.1 Z0.03"])
def test_cold_hard_limits_even_with_mismatch_allowed(client, extra):
    client.put(PLATE, json={"plate_id": "custom_cold_a"})
    for bed in ("supertack_plate", "textured_plate", "hot_plate", ""):
        r = client.post(
            "/v1/projects/inspect",
            data={"allow_plate_mismatch": "true"},
            files={"file": ("part.gcode.3mf", sliced(bed, extra=extra))},
        )
        assert r.status_code == 422
        assert "COLD_PLATE_" in r.json()["error"]


@pytest.mark.parametrize("bed", ["textured_plate", "eng_plate", ""])
def test_chunked_and_start_recheck_after_swap(client, runtime, monkeypatch, bed):
    entries = []

    def upload(lan, path, name, **kwargs):
        entries.append(
            {"name": name, "path": "/userdata/model/history/" + name, "size": path.stat().st_size}
        )
        return {}

    monkeypatch.setattr(engine, "list_storage_entries", lambda *a, **kw: entries)
    monkeypatch.setattr(engine, "upload_and_verify_model", upload)
    monkeypatch.setattr(
        runtime.engine, "_dispatch_raw", lambda *a: {"print": {"gcode_state": "IDLE"}}
    )
    monkeypatch.setattr(
        runtime.engine, "_dispatch_project_file_mqtt", lambda *a, **kw: {"ok": True}
    )
    blob = sliced(bed, 70, "0.01")
    for allow in (False, True):
        client.put(PLATE, json={"plate_id": "pei"})
        init = client.post(
            "/v1/uploads/init",
            json={
                "filename": "test.gcode.3mf",
                "total_bytes": len(blob),
                "sha256": hashlib.sha256(blob).hexdigest(),
                "allow_plate_mismatch": allow,
            },
        ).json()
        prefix = "/v1/uploads/" + init["upload_id"]
        assert client.put(prefix + "/chunks/0", content=blob).is_success
        client.put(PLATE, json={"plate_id": "custom_cold_a"})
        result = client.post(prefix + "/complete")
        assert result.status_code == (200 if allow else 422)
    assert len(entries) == 1
    body = {"remote_file": entries[0]["name"], "skip_material_check": True}
    assert client.post("/v1/jobs/start", json=body).status_code == 422
    assert client.post("/v1/jobs/start", json={**body, "allow_plate_mismatch": True}).is_success
    client.put(PLATE, json={"plate_id": "pei"})
    result = client.post(
        "/v1/projects/upload", files={"file": ("hot.gcode.3mf", sliced("textured_plate", 105))}
    )
    client.put(PLATE, json={"plate_id": "custom_cold_b"})
    result = client.post(
        "/v1/jobs/start",
        json={
            "remote_file": result.json()["remote_name"],
            "allow_plate_mismatch": True,
            "skip_material_check": True,
        },
    )
    assert result.status_code == 422 and "COLD_PLATE_TEMP_EXCEEDED" in result.json()["error"]


def test_rendered_slicer_and_guide(make_config):
    config = replace(make_config(), auth=AuthConfig(mode="none"))
    client = TestClient(create_app(GatewayRuntime.from_config(config)))
    for name in ("p2s.py", "p2s_slice.py"):
        response = client.get("/" + name)
        assert 'EMBEDDED_GATEWAY_URL = "https://p2s.example.com"' in response.text
        assert 'EMBEDDED_LAN_IP = "127.0.0.1"' in response.text
        assert hashlib.sha256(response.content).hexdigest() == response.headers["x-tool-sha256"]
        compile(response.text, name, "exec")
    for path in ("/guide", "/skill"):
        assert "--filament petg-matte --plate auto --scenario structural" in client.get(path).text


def test_remote_legacy_job_on_cold_plate_is_scanned(client, runtime, monkeypatch):
    name = "old.gcode.3mf"
    client.put(PLATE, json={"plate_id": "custom_cold_b"})
    blob = sliced("textured_plate", 70, "-0.02")
    stream = io.BytesIO(blob)
    monkeypatch.setattr(
        runtime.engine, "_dispatch_raw", lambda *a: {"print": {"gcode_state": "IDLE"}}
    )
    monkeypatch.setattr(
        engine,
        "list_storage_entries",
        lambda *a, **kw: [
            {"name": name, "path": "/userdata/model/history/" + name, "size": len(blob)}
        ],
    )
    monkeypatch.setattr(engine, "open_storage_download_stream", lambda *a, **kw: ({}, stream))
    monkeypatch.setattr(
        runtime.engine,
        "_dispatch_project_file_mqtt",
        lambda *a, **kw: pytest.fail("unsafe dispatch"),
    )
    response = client.post(
        "/v1/jobs/start", json={"remote_file": name, "allow_plate_mismatch": True}
    )
    assert response.status_code == 422 and "NEGATIVE_Z" in response.json()["error"]
    assert stream.closed and not list(runtime.state.tmp_root.iterdir())


def test_marker_sync_through_cli_bridge(client, monkeypatch):
    def dispatch(config, args):
        assert args.module == "buildplate_marker_detector" and args.action == "enable"
        assert args.execute and args.command == "xcam"
        return {"result": "success"}

    monkeypatch.setattr(engine.bambu_cli, "dispatch", dispatch)
    r = client.put(PLATE, json={"plate_id": "pei", "sync_marker_detector": True})
    assert r.json()["marker_detector_sync"]["ok"] is True


def test_cold_rejects_legacy_cool_and_limits_json(client, monkeypatch):
    client.put(PLATE, json={"plate_id": "custom_cold_a"})
    r = client.post(
        "/v1/projects/inspect",
        data={"allow_plate_mismatch": True},
        files={"file": ("plate.gcode.3mf", sliced("cool_plate", 0))},
    )
    assert r.status_code == 422 and "Cool Plate" in r.json()["error"]
    monkeypatch.setattr(slice_audit, "MAX_XML_MEMBER_BYTES", 512)
    r = client.post("/v1/projects/inspect", files={"file": ("big.gcode.3mf", sliced("x" * 600))})
    assert r.status_code == 422 and "plate_1.json" in r.json()["error"]
