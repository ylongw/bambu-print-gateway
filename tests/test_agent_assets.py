# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for Agent-native documentation, capabilities introspection, and SHA-256 tool hosting."""

from __future__ import annotations

import hashlib

from fastapi.testclient import TestClient

from bambu_print_gateway.app import create_app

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
    assert client.get("/v1/agent/guide.md").status_code == 401
    assert client.get("/v1/tools/manifest.json").status_code == 401

    guide = client.get("/v1/agent/guide.md", headers=headers)
    assert guide.status_code == 200
    assert "alice" in guide.text
    assert "p2s_client.py" in guide.text
    assert "p2s_slice.py" in guide.text
    assert "ams-drying stop" in guide.text
    assert TEST_PRINTER_CODE not in guide.text
    assert TEST_PRINTER_SERIAL not in guide.text
    assert TEST_PRINTER_HOST not in guide.text

    skill = client.get("/v1/agent/skill.md", headers=headers)
    assert skill.status_code == 200
    assert "name: bambu-print-gateway" in skill.text
    assert "ams-drying stop" in skill.text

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
        assert TEST_PRINTER_CODE not in dl.text

    # Path traversal / unknown tool rejected
    assert client.get("/v1/tools/unknown.py", headers=headers).status_code == 404
    assert client.get("/v1/tools/..%2Fconfig.py", headers=headers).status_code in (400, 404)
