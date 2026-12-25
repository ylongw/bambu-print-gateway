# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise the standalone clients through their public entry points."""

from __future__ import annotations

import json
import os
import plistlib
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from bambu_print_gateway.app import GatewayRuntime, create_app
from bambu_print_gateway.tools import p2s_client as cli
from bambu_print_gateway.tools import p2s_slice as tool

from .conftest import ALICE_TOKEN
from .test_profiles_and_plates import sliced


@pytest.fixture
def gateway(make_config, custom_profiles_file, monkeypatch, tmp_path):
    for name in os.environ:
        if name.startswith(("P2S_", "BAMBU_")):
            monkeypatch.delenv(name)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(tool, "DEFAULT_PROFILE_CACHE", str(tmp_path / "profiles_cache.json"))
    monkeypatch.setenv("P2S_GATEWAY_URL", "https://gateway.example.com")
    config = make_config(
        cf_enabled=False, profiles_file=custom_profiles_file, default_plate="custom_cold_a"
    )
    client = TestClient(
        create_app(GatewayRuntime.from_config(config)),
        headers={"Authorization": f"Bearer {ALICE_TOKEN}"},
    )

    def fetch(config, query):
        return client.get("/v1/profiles/resolve", params=query).raise_for_status().json()

    monkeypatch.setattr(tool, "fetch_profile", fetch)
    return client


def test_main_merges_presets_and_writes_audit(gateway, tmp_path, monkeypatch, capsys):
    root = tmp_path / "BBL"
    monkeypatch.setenv("BAMBU_PRESET_ROOT", str(root))
    machine = dict.fromkeys(
        tool.REQUIRED_MACHINE_TEMPLATES, "; P2S start gcode\nM620 M\n" + "x" * 60
    )
    tool.write_json(root / "machine" / (tool.DEFAULT_MACHINE + ".json"), machine)
    tool.write_json(
        root / "process" / (tool.PROCESS_ALIASES["0.16"] + ".json"), {"wall_loops": "2"}
    )
    tool.write_json(
        root / "filament/base.json", {"filament_type": ["PETG"], "fan_max_speed": ["10"]}
    )
    tool.write_json(
        root / "filament" / (tool.FILAMENT_ALIASES["petg-matte"] + ".json"), {"inherits": "base"}
    )
    model = tmp_path / "part.stl"
    model.touch()

    def run(inputs, **kwargs):
        kwargs["out_3mf"].write_bytes(sliced())

    monkeypatch.setattr(tool, "run_bambu_studio", run)
    args = [
        str(model),
        "--out-dir",
        str(tmp_path),
        "--filament",
        "GFG03",
        "--process",
        "0.16",
        "--walls",
        "4",
        "--infill",
        "30%",
        "--set",
        "wall_loops=5",
        "--set",
        "infill_wall_overlap=35%",
        "--set-filament",
        "filament_flow_ratio=0.99",
        "--set-filament",
        'fan_max_speed=["50"]',
    ]
    assert tool.main(args) == 0
    output = capsys.readouterr().out
    assert "profile_resolution=" in output and "bed 55°C, Z+0.03" in output
    machine, process, filament = [
        json.loads((tmp_path / "profiles" / f"{name}.json").read_text())
        for name in ("machine", "process", "filament")
    ]
    assert machine["curr_bed_type"] == process["curr_bed_type"] == "Supertack Plate"
    assert process["wall_loops"] == "5" and process["outer_wall_speed"] == ["80"] * 3
    assert process["only_one_wall_top"] == "0" and process["top_one_wall_type"] == "not apply"
    assert process["infill_wall_overlap"] == "35%"
    assert process["brim_type"] == "no_brim" and process["brim_width"] == "0"
    assert (
        process["sparse_infill_density"] == "30%" and process["initial_layer_flow_ratio"] == "1.04"
    )
    assert filament["filament_flow_ratio"] == ["0.99"] * 3
    assert filament["fan_max_speed"] == ["50"] and filament["nozzle_temperature"] == ["245"] * 3
    assert filament["supertack_plate_temp"] == ["55"]
    report = json.loads((tmp_path / "slice_audit.json").read_text())
    r = report["profile_resolution"]
    assert r["source"] == "gateway" and r["profile_revision"]
    assert r["plate_id"] == "custom_cold_a" and r["plate_group"] == "cold"
    assert r["provisional_fields"] == [] and r["scenario"]["applied"]
    with pytest.raises(tool.AuditError, match="80"):
        tool.main(args + ["--set-filament", "supertack_plate_temp_initial_layer=81"])
    monkeypatch.setattr(
        tool, "run_bambu_studio", lambda *a, **kw: kw["out_3mf"].write_bytes(sliced(temp=81))
    )
    assert tool.main(args) == 1
    assert "COLD_PLATE_TEMP_EXCEEDED" in (tmp_path / "slice_audit.json").read_text()


def test_cache_scoped_to_query_and_explicit_offline(gateway, tmp_path, monkeypatch, capsys):
    cache = tmp_path / "cache.json"
    parser = tool.build_parser()
    args = ["--filament", "petg_matte", "--profile-cache", str(cache), "--scenario", "dense_mesh"]

    def resolve(*extra):
        return tool.resolve_slice_settings(parser.parse_args([*args, *extra]))

    result = resolve()
    assert result["process_name"].startswith("0.16") and cache.is_file()
    assert result["filament_overrides"][0]["overhang_fan_threshold"] == ["50%"]
    assert result["filament_overrides"][0]["close_fan_the_first_x_layers"] == ["1"]
    assert result["process_overrides"]["top_surface_speed"] == ["100"] * 3
    assert result["process_overrides"]["internal_solid_infill_speed"] == ["120"] * 3
    assert resolve("--bed-temp", "52")["filament_overrides"][0]["supertack_plate_temp"] == ["52"]

    def offline(*a):
        raise TimeoutError

    monkeypatch.setattr(tool, "fetch_profile", offline)
    result = resolve()
    assert (
        result["profile_resolution"]["source"] == "cache" and "WARNING" in capsys.readouterr().err
    )
    for change in (
        ["--printer", "other"],
        ["--plate", "pei"],
        ["--bed-temp", "45"],
        ["--gateway-url", "https://different.example.com"],
    ):
        with pytest.raises(tool.AuditError, match="无匹配缓存"):
            resolve(*change)

    def forbidden(*a):
        pytest.fail("offline mode attempted gateway lookup")

    monkeypatch.setattr(tool, "fetch_profile", forbidden)
    raw = resolve("--no-gateway-profiles", "--plate", "cold")
    assert raw["profile_resolution"]["source"] == "local"
    assert raw["process_overrides"] == {} and raw["filament_overrides"] == [{}]
    assert raw["bed_type"] == "Supertack Plate"
    with pytest.raises(tool.AuditError, match="100"):
        resolve("--no-gateway-profiles", "--plate", "cold", "--bed-temp", "101")
    with pytest.raises(tool.AuditError, match="100"):
        resolve("--no-gateway-profiles", "--bed", "Supertack Plate", "--bed-temp", "101")
    with pytest.raises(tool.AuditError, match="板型 ID"):
        resolve("--no-gateway-profiles", "--plate", "custom_cold_a")
    with pytest.raises(tool.AuditError, match="Cool Plate"):
        resolve("--bed", "Cool Plate")


def test_mixed_materials_preserve_independent_overrides(gateway):
    args = tool.build_parser().parse_args(["--filament", "petg-matte,pla-matte", "--plate", "pei"])
    r = tool.resolve_slice_settings(args)
    assert "outer_wall_speed" not in r["process_overrides"]
    petg, pla = r["filament_overrides"]
    assert petg["textured_plate_temp"] == ["70"] and petg["filament_flow_ratio"] == ["0.97"] * 3
    assert pla == {"textured_plate_temp": ["55"], "textured_plate_temp_initial_layer": ["55"]}


def test_custom_plate_gateway_cache_and_bed_conflicts(gateway, monkeypatch):
    parser = tool.build_parser()
    args = parser.parse_args(["--plate", "custom_cold_b", "--bed", "Supertack Plate"])
    result = tool.resolve_slice_settings(args)
    assert result["profile_resolution"]["plate_id"] == "custom_cold_b"
    assert result["profile_resolution"]["max_bed_temp_c"] == 65
    assert result["bed_type"] == "Supertack Plate"
    with pytest.raises(tool.AuditError, match="不匹配"):
        tool.resolve_slice_settings(
            parser.parse_args(["--plate", "custom_cold_b", "--bed", "Textured PEI Plate"])
        )

    def offline(*args):
        raise TimeoutError

    monkeypatch.setattr(tool, "fetch_profile", offline)
    cached = tool.resolve_slice_settings(args)["profile_resolution"]
    assert cached["source"] == "cache"
    assert cached["plate_id"] == "custom_cold_b" and cached["plate_group"] == "cold"
    assert cached["max_bed_temp_c"] == 65


def test_client_accepts_arbitrary_nonempty_plate_id():
    parser = cli.build_parser()
    assert parser.parse_args(["plate", "set", "future_plate"]).plate_id == "future_plate"
    with pytest.raises(SystemExit):
        parser.parse_args(["plate", "set", "   "])


def test_audit_only_honors_configured_and_offline_cold_limits(gateway, tmp_path, capsys):
    path = tmp_path / "cold.gcode.3mf"
    args = ["--audit-only", str(path)]
    path.write_bytes(sliced(temp=66))
    assert tool.main([*args, "--plate", "custom_cold_b"]) == 1
    assert "COLD_PLATE_TEMP_EXCEEDED" in capsys.readouterr().out
    path.write_bytes(sliced(bed="", z="-0.01"))
    assert tool.main([*args, "--no-gateway-profiles", "--bed", "Supertack Plate"]) == 1
    assert "COLD_PLATE_NEGATIVE_Z" in capsys.readouterr().out


def test_legacy_generic_and_custom_bed(gateway):
    args = tool.build_parser().parse_args(["--filament", "generic-petg-hf"])
    result = tool.resolve_slice_settings(args)
    assert result["filament_names"] == [tool.FILAMENT_ALIASES["generic-petg-hf"]]
    assert result["filament_overrides"] == [
        {"supertack_plate_temp": ["55"], "supertack_plate_temp_initial_layer": ["55"]}
    ]
    args = tool.build_parser().parse_args(
        ["--no-gateway-profiles", "--bed", "Smooth PEI Plate", "--bed-temp", "65"]
    )
    result = tool.resolve_slice_settings(args)
    assert result["bed_type"] == "Smooth PEI Plate"
    assert result["filament_overrides"][0]["hot_plate_temp"] == ["65"]


def test_gateway_config_and_http_lan_fallback(monkeypatch, tmp_path):
    for name in os.environ:
        if name.startswith("P2S_"):
            monkeypatch.delenv(name)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    path = tmp_path / ".config/bambu-print-gateway/config.json"
    tool.write_json(
        path,
        {
            "url": "http://gateway.example.com",
            "lan_ip": "127.0.0.1",
            "default_printer": "other",
            "cf_access_client_id": "test-id",
            "cf_access_client_secret": "fixture",
        },
    )
    path.chmod(0o600)
    config = tool.gateway_config(tool.build_parser().parse_args([]))
    assert config["printer"] == "other"
    calls = []

    class Connection:
        status = 200

        def __init__(self, *a, **kw):
            self.sock = None

        def request(self, method, path, headers):
            calls.append(headers)
            assert method == "GET" and path.startswith("/v1/profiles/resolve?")
            if self.sock:
                raise TimeoutError

        def getresponse(self):
            return self

        def getheader(self, name, default=None):
            return default

        def read(self, size):
            return b'{"ok": true}'

        def close(self):
            pass

    monkeypatch.setattr(tool.http.client, "HTTPConnection", Connection)
    monkeypatch.setattr(tool.socket, "create_connection", lambda *a: object())
    assert tool.fetch_profile(config, {"filament": "pla"}) == {"ok": True}
    assert "CF-Access-Client-Secret" not in calls[0] and "CF-Access-Client-Secret" in calls[1]
    Connection.status = 422
    with pytest.raises(tool.AuditError, match="422"):
        tool.fetch_profile(config, {})


@pytest.mark.parametrize(
    "argv,key",
    [
        (["plate"], "care_notes"),
        (["plate", "get"], "plate_group"),
        (["plate", "set", "custom_cold_b", "--note", "换板"], "updated_by"),
        (["profiles", "list"], "scenarios"),
        (["profiles", "resolve", "--filament", "pla"], "bed_temp_c"),
        (["profiles", "tolerances", "--filament", "gfg03"], "tolerances"),
    ],
)
def test_client_commands(gateway, monkeypatch, capsys, argv, key):
    def request(self, method, path, *, json_body=None, query=None, **kwargs):
        params = {k: v for k, v in (query or {}).items() if v is not None}
        return (
            gateway.request(method, path, params=params, json=json_body).raise_for_status().json()
        )

    monkeypatch.setattr(cli.GatewayClient, "request_json", request)
    monkeypatch.setattr(
        cli,
        "load_client_config",
        lambda *a, **kw: cli.ClientConfig(url="https://gateway.example.com"),
    )
    assert cli.main(argv) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] and key in result


def test_client_mismatch_flags(gateway, tmp_path, monkeypatch, capsys):
    file = tmp_path / "part.gcode.3mf"
    file.write_bytes(sliced())
    calls = []

    def multipart(self, path, file, fields, **kw):
        calls.append((path, fields))
        return {"remote_name": file.name}

    def request(self, method, path, *, json_body=None, **kw):
        calls.append((path, json_body))
        return {"upload_id": "test", "chunk_size": 65536, "remote_name": file.name}

    monkeypatch.setattr(cli.GatewayClient, "_multipart_upload", multipart)
    monkeypatch.setattr(cli.GatewayClient, "request_json", request)
    monkeypatch.setattr(cli.GatewayClient, "resolve_route", lambda *a: "wan")
    monkeypatch.setattr(
        cli,
        "load_client_config",
        lambda *a, **kw: cli.ClientConfig(url="https://gateway.example.com"),
    )
    for command in ("inspect", "upload", "print"):
        assert cli.main([command, str(file), "--allow-plate-mismatch"]) == 0
    assert cli.main(["upload", str(file), "--allow-plate-mismatch", "--chunked"]) == 0
    for path, params in calls:
        if path.startswith("/v1/projects/"):
            assert params["allow_plate_mismatch"] == "true"
        if path in ("/v1/uploads/init", "/v1/jobs/start"):
            assert params["allow_plate_mismatch"] is True


def test_ensure_macos_no_state_restoration_fast_path_and_write(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(tool, "_macos_state_restoration_checked", False)
    monkeypatch.setattr(tool.sys, "platform", "linux")
    calls = []
    monkeypatch.setattr(
        tool.subprocess,
        "run",
        lambda cmd, **kw: calls.append(cmd) or SimpleNamespace(returncode=0),
    )
    tool.ensure_macos_no_state_restoration()
    assert not calls

    # macOS with missing plist triggers two `defaults write` calls, then caches
    monkeypatch.setattr(tool.sys, "platform", "darwin")
    monkeypatch.setattr(tool.shutil, "which", lambda name: "/usr/bin/defaults")
    tool.ensure_macos_no_state_restoration()
    assert calls == [
        [
            "/usr/bin/defaults",
            "write",
            tool.BAMBU_MACOS_BUNDLE_ID,
            "ApplePersistenceIgnoreState",
            "-bool",
            "true",
        ],
        [
            "/usr/bin/defaults",
            "write",
            tool.BAMBU_MACOS_BUNDLE_ID,
            "NSQuitAlwaysKeepsWindows",
            "-bool",
            "false",
        ],
    ]
    calls.clear()
    tool.ensure_macos_no_state_restoration()
    assert not calls

    # Fast-path when plist already disables AppKit state restoration
    monkeypatch.setattr(tool, "_macos_state_restoration_checked", False)
    plist_path = tmp_path / "Library/Preferences" / f"{tool.BAMBU_MACOS_BUNDLE_ID}.plist"
    plist_path.parent.mkdir(parents=True)
    plist_path.write_bytes(
        plistlib.dumps({"ApplePersistenceIgnoreState": True, "NSQuitAlwaysKeepsWindows": False})
    )
    tool.ensure_macos_no_state_restoration()
    assert not calls and tool._macos_state_restoration_checked


def test_validate_slicer_inputs_and_filament_set_guard(tmp_path, capsys):
    # Plain non-Bambu 3MF and valid Bambu 3MF pass
    plain = tmp_path / "plain.3mf"
    with zipfile.ZipFile(plain, "w") as zf:
        zf.writestr("3D/3dmodel.model", "<model/>")
    good = tmp_path / "good.3mf"
    with zipfile.ZipFile(good, "w") as zf:
        zf.writestr("Metadata/model_settings.config", "<config/>")
        zf.writestr("Metadata/project_settings.config", '{"wall_loops": "2"}')
    tool.validate_slicer_inputs([plain, good])

    # Bambu 3MF missing Metadata/project_settings.config is blocked pre-flight
    missing = tmp_path / "missing.3mf"
    with zipfile.ZipFile(missing, "w") as zf:
        zf.writestr("Metadata/model_settings.config", "<config/>")
    with pytest.raises(tool.AuditError, match="Metadata/project_settings.config"):
        tool.validate_slicer_inputs([missing])

    # Invalid JSON / non-object project_settings.config / bad zip are blocked
    bad_json = tmp_path / "bad_json.3mf"
    with zipfile.ZipFile(bad_json, "w") as zf:
        zf.writestr("Metadata/model_settings.config", "<config/>")
        zf.writestr("Metadata/project_settings.config", "{not-json")
    with pytest.raises(tool.AuditError, match="JSON 解析失败"):
        tool.validate_slicer_inputs([bad_json])

    non_dict = tmp_path / "non_dict.3mf"
    with zipfile.ZipFile(non_dict, "w") as zf:
        zf.writestr("Metadata/model_settings.config", "<config/>")
        zf.writestr("Metadata/project_settings.config", "[]")
    with pytest.raises(tool.AuditError, match="JSON 对象"):
        tool.validate_slicer_inputs([non_dict])

    corrupt = tmp_path / "corrupt.3mf"
    corrupt.write_bytes(b"not a zip")
    with pytest.raises(tool.AuditError, match="ZIP"):
        tool.validate_slicer_inputs([corrupt])

    # Filament-scoped keys in --set are rejected before slicing
    stl = tmp_path / "part.stl"
    stl.touch()
    for bad_opt in ('filament_colour=["#FFFFFF"]', "filament_flow_ratio=0.97"):
        with pytest.raises(SystemExit) as exc_info:
            tool.main(
                [
                    str(stl),
                    "--out-dir",
                    str(tmp_path / "out"),
                    "--no-gateway-profiles",
                    "--set",
                    bad_opt,
                ]
            )
        assert exc_info.value.code == 2
        assert "--set-filament" in capsys.readouterr().err


def test_run_bambu_studio_crash_hints(tmp_path, monkeypatch):
    stl = tmp_path / "part.stl"
    stl.touch()
    dummy = tmp_path / "cfg.json"
    dummy.write_text("{}")
    monkeypatch.setattr(tool, "ensure_macos_no_state_restoration", lambda: None)
    monkeypatch.setattr(tool, "find_bambu_studio_bin", lambda: Path("/usr/bin/true"))
    monkeypatch.setattr(tool.sys, "platform", "darwin")

    monkeypatch.setattr(
        tool.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=-6, stdout="", stderr=""),
    )
    with pytest.raises(RuntimeError, match="WindowServer/LaunchServices"):
        tool.run_bambu_studio(
            [stl],
            machine_json=dummy,
            process_json=dummy,
            filament_jsons=[dummy],
            out_3mf=tmp_path / "out.gcode.3mf",
            slice_plate=True,
            arrange=1,
            orient=0,
            skip_modified_gcodes=False,
        )

    monkeypatch.setattr(
        tool.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=-11, stdout="", stderr=""),
    )
    with pytest.raises(RuntimeError, match="project_settings.config"):
        tool.run_bambu_studio(
            [stl],
            machine_json=dummy,
            process_json=dummy,
            filament_jsons=[dummy],
            out_3mf=tmp_path / "out.gcode.3mf",
            slice_plate=True,
            arrange=1,
            orient=0,
            skip_modified_gcodes=False,
        )
