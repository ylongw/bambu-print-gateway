# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for Agent-native documentation, capabilities introspection, and SHA-256 tool hosting."""

from __future__ import annotations

import hashlib
from dataclasses import replace

from fastapi.testclient import TestClient

from bambu_print_gateway import agent_assets
from bambu_print_gateway.app import GatewayRuntime, create_app
from bambu_print_gateway.config import AuthConfig

from .conftest import (
    ALICE_TOKEN,
    TEST_PRINTER_CODE,
    TEST_PRINTER_HOST,
    TEST_PRINTER_SERIAL,
)


def test_agent_guides_capabilities_and_tools_manifest(runtime_pair):
    runtime, _, _ = runtime_pair
    client = TestClient(create_app(runtime, ingress="lan"))
    headers = {"Authorization": f"Bearer {ALICE_TOKEN}"}

    # Unauthenticated access rejected
    denied = client.get("/v1/agent/guide.md")
    assert denied.status_code == 401
    assert client.get("/v1/tools/manifest.json").status_code == 401

    guide = client.get("/v1/agent/guide.md", headers=headers)
    assert guide.status_code == 200
    assert "alice" in guide.text
    assert "p2s_client.py" in guide.text
    assert "p2s_slice.py" in guide.text
    assert "self-update --in-place" in guide.text
    assert "p2s_slice.py --self-update" in guide.text
    assert "ams-drying stop" in guide.text
    assert TEST_PRINTER_CODE not in guide.text
    assert TEST_PRINTER_SERIAL not in guide.text
    assert TEST_PRINTER_HOST not in guide.text

    skill = client.get("/v1/agent/skill.md", headers=headers)
    assert skill.status_code == 200
    assert "name: bambu-print-gateway" in skill.text
    assert "ams-drying stop" in skill.text
    for doc in (guide.text, skill.text):
        assert "feedback submit --latest" in doc and "--photo" in doc
        assert "feedback list --open" in doc and "feedback resolve" in doc
        assert "PUT /v1/profiles/overrides" in doc and "--profile-revision" in doc
        assert "print_sequence=by object" in doc

    caps = client.get("/v1/agent/capabilities.json", headers=headers)
    assert caps.status_code == 200
    body = caps.json()
    assert "speed" in body["upstream_cli_commands"]
    assert "ams-drying" in body["upstream_cli_commands"]
    assert "upload" not in body["upstream_cli_commands"]
    assert not any(k.startswith("upgrade.") for k in body["upstream_mqtt_commands"])

    manifest = client.get("/v1/tools/manifest.json", headers=headers)
    assert manifest.status_code == 200
    tools = manifest.json()["tools"]
    assert "p2s_client.py" in tools
    assert "p2s_slice.py" in tools

    for name, meta in tools.items():
        dl = client.get(meta["url"], headers=headers)
        assert dl.status_code == 200
        actual_sha = hashlib.sha256(dl.content).hexdigest()
        assert actual_sha == meta["sha256"]
        assert dl.headers["x-tool-sha256"] == actual_sha
        header = "X-Gateway-Client-Sha256" if name == "p2s_client.py" else "X-Gateway-Slicer-Sha256"
        for response in (denied, guide, manifest, dl):
            assert response.headers[header] == actual_sha[:16]
        assert TEST_PRINTER_CODE not in dl.text

    # Path traversal / unknown tool rejected
    assert client.get("/v1/tools/unknown.py", headers=headers).status_code == 404
    assert client.get("/v1/tools/..%2Fconfig.py", headers=headers).status_code in (400, 404)


def test_rendered_fingerprints_follow_file_and_config_changes(make_config, monkeypatch, tmp_path):
    config = replace(make_config(cf_enabled=False), auth=AuthConfig(mode="none"))
    client = TestClient(create_app(GatewayRuntime.from_config(config), ingress="wan"))
    names = {"p2s_client.py": "X-Gateway-Client-Sha256", "p2s_slice.py": "X-Gateway-Slicer-Sha256"}
    for name in names:
        (tmp_path / name).write_bytes((agent_assets.TOOLS_DIR / name).read_bytes())
    monkeypatch.setattr(agent_assets, "TOOLS_DIR", tmp_path)
    reads = []
    original = agent_assets.get_tool_content

    def tracked(name, config):
        reads.append(name)
        return original(name, config)

    monkeypatch.setattr(agent_assets, "get_tool_content", tracked)
    headers = client.get("/healthz").headers
    assert client.get("/missing").status_code == 404
    assert sorted(reads) == sorted(names)
    for name, header in names.items():
        raw = client.get("/v1/tools/" + name).raise_for_status().content
        assert config.server.public_url.encode() in raw
        assert config.server.lan_hint_ip.encode() in raw
        assert hashlib.sha256(raw).hexdigest()[:16] == headers[header]
        assert agent_assets.get_tool_sha256(name, config) == hashlib.sha256(raw).hexdigest()

    script = tmp_path / "p2s_slice.py"
    script.write_bytes(script.read_bytes() + b"\n# revised\n")
    changed = client.get("/p2s_slice.py")
    assert changed.headers[names[script.name]] != headers[names[script.name]]
    assert changed.headers[names[script.name]] == hashlib.sha256(changed.content).hexdigest()[:16]
    assert client.get("/healthz").headers[names[script.name]] == changed.headers[names[script.name]]
    assert reads.count(script.name) == 2

    other = replace(config, server=replace(config.server, lan_hint_port=8443))
    for name in names:
        for cfg in (other, replace(config, auth=AuthConfig(mode="token")), config):
            text, expected = original(name, cfg)
            assert agent_assets.get_tool_sha256(name, cfg) == expected
            assert expected == hashlib.sha256(text.encode()).hexdigest()
