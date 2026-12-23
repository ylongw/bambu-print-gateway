# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run both single-file CLIs against the in-process gateway with disposable script paths."""

from __future__ import annotations

import hashlib
import http.client
import io
import json
import os
import shlex
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from bambu_print_gateway.agent_assets import TOOLS_DIR
from bambu_print_gateway.app import GatewayRuntime, create_app
from bambu_print_gateway.tools import p2s_client as cli
from bambu_print_gateway.tools import p2s_slice as slicer

from .conftest import ALICE_TOKEN
from .test_profiles_and_plates import sliced

URL = "http://gateway.example.com"
MANIFEST = "/v1/tools/manifest.json"
CLIENT = "/v1/tools/p2s_client.py"
SLICER = "/v1/tools/p2s_slice.py"


@pytest.fixture
def gateway(make_config, tmp_path, monkeypatch):
    for name in os.environ:
        if name.startswith("P2S_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("P2S_GATEWAY_CONFIG", str(tmp_path / "config.json"))
    monkeypatch.setenv("P2S_GATEWAY_TOKEN", ALICE_TOKEN)
    monkeypatch.setattr(slicer, "DEFAULT_PROFILE_CACHE", str(tmp_path / "profiles.json"))
    for module, name in ((cli, "my p2s.py"), (slicer, "my slicer.py")):
        path = tmp_path / name
        path.write_bytes(b"# old script\n")
        path.chmod(0o750)
        monkeypatch.setattr(module, "__file__", str(path))
        monkeypatch.setattr(module, "_update_notified", False)

    config = make_config(cf_enabled=False, default_plate="cold")
    server = TestClient(create_app(GatewayRuntime.from_config(config)))
    calls = []

    class Connection:
        def __init__(self, host, port, timeout):
            assert host == "gateway.example.com"

        def request(self, method, path, headers, body=None):
            assert method == "GET"
            assert headers["Authorization"] == f"Bearer {ALICE_TOKEN}"
            calls.append(path)
            self.response = server.get(path, headers=headers)

        def getresponse(self):
            return SimpleNamespace(
                status=self.response.status_code,
                getheaders=self.response.headers.items,
                getheader=self.response.headers.get,
                read=io.BytesIO(self.response.content).read,
            )

        def close(self):
            pass

    monkeypatch.setattr(http.client, "HTTPConnection", Connection)
    return server, calls


@pytest.mark.parametrize(
    "module,endpoint,command",
    [(cli, CLIENT, "self-update --in-place"), (slicer, SLICER, "--self-update")],
)
def test_update_notice_only_once_on_stderr(gateway, module, endpoint, command, tmp_path, capsys):
    server, _ = gateway
    script = Path(module.__file__).resolve()
    original = script.read_bytes()
    local = hashlib.sha256(original).hexdigest()[:16]
    remote = server.get(endpoint, headers={"Authorization": f"Bearer {ALICE_TOKEN}"})
    latest = hashlib.sha256(remote.content).hexdigest()[:16]
    model = tmp_path / "part.gcode.3mf"
    model.write_bytes(sliced())
    for attempt in range(2):
        if module is cli:
            assert cli.main(["--url", URL, "meta"]) == 0
        else:
            assert (
                slicer.main(
                    ["--gateway-url", URL, "--audit-only", str(model), "--plate", "cold", "--json"]
                )
                == 0
            )
        out, err = capsys.readouterr()
        assert json.loads(out)["ok" if module is cli else "pass"]
        assert script.read_bytes() == original
        if attempt == 0:
            assert len(err.splitlines()) == 1
            assert local in err and latest in err
            assert f"python3 {shlex.quote(str(script))} {command}" in err
        else:
            assert not err


@pytest.mark.parametrize("module", [cli, slicer])
def test_notice_ignores_missing_unreadable_and_matching_files(gateway, module, monkeypatch, capsys):
    script = Path(module.__file__)
    remote = hashlib.sha256(script.read_bytes()).hexdigest()[:16]
    module._check_for_update("")
    module._check_for_update(remote)
    script.write_bytes(b"# changed after first read")
    module._check_for_update(remote)
    monkeypatch.setattr(module, "__file__", str(script.with_suffix(".missing")))
    module._check_for_update(remote)
    assert capsys.readouterr() == ("", "")


def test_streaming_download_checks_client_fingerprint(gateway, tmp_path, capsys):
    client = cli.GatewayClient(cli.ClientConfig(url=URL, token=ALICE_TOKEN), route_mode="wan")
    result = client.download_to_file(CLIENT, tmp_path / "download.py")
    out, err = capsys.readouterr()
    assert not out and "self-update --in-place" in err
    assert Path(result["path"]).read_bytes() == (TOOLS_DIR / "p2s_client.py").read_bytes()


def test_slicer_update_reuses_lan_fallback_and_auth(gateway, monkeypatch, capsys):
    server, calls = gateway
    monkeypatch.setenv("P2S_GATEWAY_URL", URL)
    monkeypatch.setenv("P2S_GATEWAY_LAN_IP", "127.0.0.1")
    monkeypatch.setenv("P2S_CF_ACCESS_CLIENT_ID", "test-id")
    monkeypatch.setenv("P2S_CF_ACCESS_CLIENT_SECRET", "fixture")
    monkeypatch.setattr(slicer.socket, "create_connection", lambda *args: object())
    get = server.get

    def lan_offline(path, headers):
        if len(calls) % 2:
            assert "CF-Access-Client-Id" not in headers
            assert "CF-Access-Client-Secret" not in headers
            raise TimeoutError
        assert headers["CF-Access-Client-Id"] == "test-id"
        assert headers["CF-Access-Client-Secret"] == "fixture"
        return get(path, headers=headers)

    monkeypatch.setattr(server, "get", lan_offline)
    assert slicer.main(["--self-update"]) == 0
    assert calls == [MANIFEST, MANIFEST, SLICER, SLICER]
    out, err = capsys.readouterr()
    assert json.loads(out)["ok"] and not err


@pytest.mark.parametrize("mode", ["client", "both", "slicer"])
def test_explicit_atomic_update(gateway, mode, monkeypatch, capsys, tmp_path):
    _, calls = gateway
    client = Path(cli.__file__).resolve()
    target = Path(slicer.__file__).resolve()
    alias = tmp_path / "tool-link.py"
    alias.symlink_to(target if mode == "slicer" else client)
    monkeypatch.setattr(slicer if mode == "slicer" else cli, "__file__", str(alias))
    replaced = []
    replace = os.replace

    def track_replace(src, dest):
        assert Path(src).parent == dest.parent
        assert dest.read_bytes() == b"# old script\n"
        replaced.append(dest)
        replace(src, dest)

    monkeypatch.setattr(os, "replace", track_replace)
    if mode == "slicer":
        assert slicer.main(["--self-update", "--gateway-url", URL]) == 0
        assert calls == [MANIFEST, SLICER]
        assert replaced == [target]
    else:
        args = ["--url", URL, "self-update", "--in-place"]
        if mode == "both":
            args.extend(["--slicer", str(target)])
        assert cli.main(args) == 0
        assert calls == ([MANIFEST, CLIENT, SLICER] if mode == "both" else [MANIFEST, CLIENT])
        assert replaced == ([client, target] if mode == "both" else [client])
    out, err = capsys.readouterr()
    result = json.loads(out)
    assert result["ok"] and not err
    assert alias.is_symlink()
    for item in result.get("updated", [result]):
        dest = Path(item["file"])
        assert dest in replaced
        expected = (
            TOOLS_DIR / ("p2s_client.py" if dest == client else "p2s_slice.py")
        ).read_bytes()
        assert dest.read_bytes() == expected
        assert item["sha256"] == hashlib.sha256(expected).hexdigest()
        assert stat.S_IMODE(dest.stat().st_mode) == (0o755 if mode == "slicer" else 0o750)
    assert not list(tmp_path.glob(".upd-*"))


@pytest.mark.parametrize("mode", ["client", "both", "slicer"])
@pytest.mark.parametrize("fault", ["manifest", "header", "missing_header", "truncated"])
def test_bad_digest_never_replaces_either_script(
    gateway, monkeypatch, mode, fault, capsys, tmp_path
):
    server, _ = gateway
    get = server.get
    endpoint = CLIENT if mode == "client" else SLICER

    def corrupt(path, **kwargs):
        response = get(path, **kwargs)
        if path == MANIFEST and fault == "manifest":
            manifest = response.json()
            manifest["tools"][Path(endpoint).name]["sha256"] = "0" * 64
            return SimpleNamespace(
                status_code=200, headers=response.headers, content=json.dumps(manifest).encode()
            )
        if path == endpoint and fault == "header":
            response.headers["X-Tool-SHA256"] = "0" * 64
        if path == endpoint and fault == "missing_header":
            del response.headers["X-Tool-SHA256"]
        if path == endpoint and fault == "truncated":
            return SimpleNamespace(
                status_code=200, headers=response.headers, content=response.content[:-1]
            )
        return response

    monkeypatch.setattr(server, "get", corrupt)
    if mode == "slicer":
        with pytest.raises(slicer.AuditError, match="SHA-256"):
            slicer.main(["--self-update", "--gateway-url", URL])
        assert capsys.readouterr() == ("", "")
    else:
        args = ["--url", URL, "self-update", "--in-place"]
        if mode == "both":
            args.extend(["--slicer", slicer.__file__])
        assert cli.main(args) == 1
        out, err = capsys.readouterr()
        assert not out and "SHA-256" in json.loads(err)["error"]
    assert (
        Path(cli.__file__).read_bytes() == Path(slicer.__file__).read_bytes() == b"# old script\n"
    )
    assert not list(tmp_path.glob(".upd-*"))


@pytest.mark.parametrize("module", [cli, slicer])
def test_replace_failure_cleans_up_temp_file(gateway, module, tmp_path, monkeypatch, capsys):
    def fail_replace(src, dest):
        assert Path(src).is_file() and Path(src).parent == dest.parent
        raise PermissionError("read-only")

    monkeypatch.setattr(os, "replace", fail_replace)
    if module is cli:
        assert cli.main(["--url", URL, "self-update", "--in-place"]) == 1
        assert "read-only" in json.loads(capsys.readouterr().err)["error"]
    else:
        with pytest.raises(slicer.AuditError, match="read-only"):
            slicer.main(["--self-update", "--gateway-url", URL])
    assert Path(module.__file__).read_bytes() == b"# old script\n"
    assert not list(tmp_path.glob(".upd-*"))


@pytest.mark.parametrize("use_default", [True, False])
def test_directory_update_and_invalid_options(gateway, tmp_path, capsys, monkeypatch, use_default):
    server, calls = gateway
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    dest = tmp_path / ".local/share/p2s-gateway" if use_default else tmp_path / "tools"
    args = ["--url", URL, "self-update"]
    with pytest.raises(SystemExit):
        cli.main([*args, "--slicer", slicer.__file__])
    with pytest.raises(SystemExit):
        cli.main([*args, "--in-place", "--dir", str(dest)])
    assert not calls
    capsys.readouterr()

    get = server.get

    def legacy_get(path, **kwargs):
        response = get(path, **kwargs)
        if path in (CLIENT, SLICER):
            del response.headers["X-Tool-SHA256"]
        return response

    monkeypatch.setattr(server, "get", legacy_get)
    assert cli.main(args if use_default else [*args, "--dir", str(dest)]) == 0
    out, err = capsys.readouterr()
    assert json.loads(out)["ok"] and not err
    assert {file.name for file in dest.iterdir()} == {
        "p2s_client.py",
        "p2s_slice.py",
        "AGENT_GUIDE.md",
        "SKILL.md",
    }
    assert Path(cli.__file__).read_bytes() == b"# old script\n"
