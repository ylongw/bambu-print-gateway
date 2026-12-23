# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for p2s_client.py automatic LAN/WAN routing, CF secret isolation, and self-update."""

from __future__ import annotations

import asyncio
import hashlib
import http.client
import json
import socket
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from bambu_print_gateway.tools.p2s_client import ClientConfig, GatewayClient


@contextmanager
def _paired_connections(port, accept):
    """Use the same HTTP protocol handlers when the test host forbids listening sockets."""
    from unittest.mock import patch

    original = http.client.HTTPConnection.connect

    def connect(connection):
        if (connection.host, connection.port) != ("127.0.0.1", port):
            return original(connection)
        connection.sock, peer = socket.socketpair()
        connection.sock.settimeout(connection.timeout)
        accept(peer)

    with patch.object(http.client.HTTPConnection, "connect", connect):
        yield


@contextmanager
def _mock_server(handler_cls, fallback_port):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler_cls, bind_and_activate=False) as server:
        try:
            server.server_bind()
        except PermissionError:

            def accept(peer):
                server.process_request(peer, ("127.0.0.1", fallback_port))

            with _paired_connections(fallback_port, accept):
                yield fallback_port
            return
        server.server_activate()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            thread.join(timeout=2.0)


def test_auto_route_prefers_lan_and_never_sends_cf_secrets():
    lan_headers_seen: list[dict[str, str]] = []
    wan_hits: list[str] = []

    class LanHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/healthz":
                payload = {"ok": True, "service": "bambu-print-gateway", "ingress": "lan"}
            else:
                lan_headers_seen.append({k.lower(): v for k, v in self.headers.items()})
                payload = {"ok": True, "ingress": "lan", "user": "alice"}
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *args):
            return

    class WanHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            wan_hits.append(self.path)
            raw = json.dumps({"ok": True, "ingress": "wan"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *args):
            return

    with _mock_server(LanHandler, 8001) as lan_port, _mock_server(WanHandler, 8002) as wan_port:
        cfg = ClientConfig(
            url=f"http://127.0.0.1:{wan_port}",
            token="alice-secret-token",
            lan_ip="127.0.0.1",
            lan_port=lan_port,
            cf_access_client_id="cf-id-123",
            cf_access_client_secret="cf-secret-xyz",
        )
        client = GatewayClient(cfg, route_mode="auto", lan_route_checker=lambda _ip: True)
        res = client.request_json("GET", "/v1/meta")
        assert res["route"] == "lan"
        assert res["ingress"] == "lan"
        assert wan_hits == []
        assert len(lan_headers_seen) == 1
        assert lan_headers_seen[0]["authorization"] == "Bearer alice-secret-token"
        assert "cf-access-client-id" not in lan_headers_seen[0]
        assert "cf-access-client-secret" not in lan_headers_seen[0]


def test_auto_route_falls_back_to_wan_with_cf_secrets():
    wan_headers_seen: list[dict[str, str]] = []

    class FakeStrangerLan(BaseHTTPRequestHandler):
        def do_GET(self):
            # Simulates an unrelated device on a coffee shop private network.
            raw = b'{"ok":true,"service":"something-else"}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *args):
            return

    class WanHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            wan_headers_seen.append({k.lower(): v for k, v in self.headers.items()})
            raw = json.dumps({"ok": True, "ingress": "wan", "user": "bob"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *args):
            return

    with (
        _mock_server(FakeStrangerLan, 8001) as stranger_port,
        _mock_server(WanHandler, 8002) as wan_port,
    ):
        cfg = ClientConfig(
            url=f"http://127.0.0.1:{wan_port}",
            token="bob-secret-token",
            lan_ip="127.0.0.1",
            lan_port=stranger_port,
            cf_access_client_id="cf-id-999",
            cf_access_client_secret="cf-secret-abc",
        )
        # Even if local subnet matches, /healthz identity fails -> falls back cleanly to WAN.
        client = GatewayClient(cfg, route_mode="auto", lan_route_checker=lambda _ip: True)
        res = client.request_json("GET", "/v1/meta")
        assert res["route"] == "wan"
        assert res["ingress"] == "wan"
        assert wan_headers_seen[0]["cf-access-client-id"] == "cf-id-999"
        assert wan_headers_seen[0]["cf-access-client-secret"] == "cf-secret-abc"
        assert wan_headers_seen[0]["authorization"] == "Bearer bob-secret-token"


def test_self_update_verifies_sha256_and_writes_tools(tmp_path: Path):
    sample_script = b"#!/usr/bin/env python3\nprint('hello gateway')\n"
    sample_sha = hashlib.sha256(sample_script).hexdigest()

    class ToolServer(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/v1/tools/manifest.json":
                payload = {
                    "ok": True,
                    "gateway_version": "0.1.0",
                    "tools": {
                        "p2s_client.py": {
                            "filename": "p2s_client.py",
                            "url": "/v1/tools/p2s_client.py",
                            "sha256": sample_sha,
                        }
                    },
                }
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if self.path == "/v1/tools/p2s_client.py":
                self.send_response(200)
                self.send_header("X-Tool-SHA256", sample_sha)
                self.send_header("Content-Length", str(len(sample_script)))
                self.end_headers()
                self.wfile.write(sample_script)
                return
            if self.path in ("/v1/agent/guide.md", "/v1/agent/skill.md"):
                raw = b"# Doc\n"
                self.send_response(200)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, *args):
            return

    with _mock_server(ToolServer, 8001) as port:
        cfg = ClientConfig(url=f"http://127.0.0.1:{port}", token="tok")
        client = GatewayClient(cfg, route_mode="wan")
        res = client.self_update(tmp_path / "tools_out")
        assert res["ok"] is True
        downloaded = (tmp_path / "tools_out" / "p2s_client.py").read_bytes()
        assert downloaded == sample_script
        assert (tmp_path / "tools_out" / "AGENT_GUIDE.md").is_file()
        assert (tmp_path / "tools_out" / "SKILL.md").is_file()


def test_client_config_init_and_permission_enforcement(tmp_path: Path):
    import os

    import pytest

    from bambu_print_gateway.tools.p2s_client import (
        ClientError,
        init_client_config,
        load_client_config,
    )

    cfg_path = tmp_path / "client_config.json"
    res = init_client_config(cfg_path)
    assert res["status"] == "created"
    loaded = load_client_config(cfg_path)
    assert loaded.url == "https://p2s.example.com"

    # Overly broad permissions (0644) must be refused
    os.chmod(cfg_path, 0o644)
    with pytest.raises(ClientError, match="chmod 600"):
        load_client_config(cfg_path)


@contextmanager
def _asgi_server(app):
    import time

    import uvicorn

    with socket.socket() as sock:
        try:
            sock.bind(("127.0.0.1", 0))
        except PermissionError:
            listeners = []
            port = 8001
        else:
            listeners = [sock]
            port = sock.getsockname()[1]
        config = uvicorn.Config(app, log_level="error", access_log=False)
        server = uvicorn.Server(config)
        loop = asyncio.new_event_loop()

        def run():
            try:
                loop.run_until_complete(server.serve(sockets=listeners))
            finally:
                loop.close()

        def protocol():
            return config.http_protocol_class(
                config=config, server_state=server.server_state, app_state=server.lifespan.state
            )

        def accept(peer):
            task = loop.connect_accepted_socket(protocol, peer)
            asyncio.run_coroutine_threadsafe(task, loop).result(timeout=5)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 5.0
            while not server.started and time.monotonic() < deadline:
                time.sleep(0.05)
            assert server.started
            if listeners:
                yield port
            else:
                with _paired_connections(port, accept):
                    yield port
        finally:
            server.should_exit = True
            thread.join(timeout=5.0)


def test_client_direct_and_chunked_upload_against_real_asgi(
    runtime_pair, tmp_path: Path, monkeypatch
):
    from bambu_print_gateway import engine as engine_mod
    from bambu_print_gateway.app import create_app

    from .conftest import ALICE_TOKEN, make_sliced_3mf

    runtime, _, _ = runtime_pair
    pkg = make_sliced_3mf(tmp_path / "client_pkg.gcode.3mf")
    monkeypatch.setattr(
        engine_mod, "list_storage_entries", lambda _c, *, storage, kind="model", timeout=15.0: []
    )
    monkeypatch.setattr(
        engine_mod,
        "upload_and_verify_model",
        lambda _c, _src, name, *, storage, timeout=60.0, max_bytes=200 * 1024 * 1024: {
            "transport": "TCP6000",
            "storage": storage,
            "wire_storage": "udisk" if storage == "external" else "emmc",
            "remote_path": f"{'/media/usb0' if storage == 'external' else '/userdata/model/history'}/{name}",
            "bytes": pkg.stat().st_size,
        },
    )

    with _asgi_server(create_app(runtime, ingress="lan")) as port:
        cfg = ClientConfig(
            url=f"http://127.0.0.1:{port}",
            token=ALICE_TOKEN,
            lan_ip="127.0.0.1",
            lan_port=port,
        )
        client = GatewayClient(cfg, route_mode="auto", lan_route_checker=lambda _ip: True)

        # Direct multipart upload over LAN (explicit external USB)
        up1 = client.upload_file(
            pkg, printer="p2s", name="direct_test.gcode.3mf", storage="external"
        )
        assert up1["route"] == "lan"
        assert up1["storage"] == "external"
        assert up1["remote_name"].startswith("gw-alice-")

        # Forced chunked upload end-to-end (explicit external USB)
        up2 = client.upload_file(
            pkg,
            printer="p2s",
            name="chunked_test.gcode.3mf",
            storage="external",
            force_chunked=True,
        )
        assert up2["route"] == "lan"
        assert up2["storage"] == "external"
        assert up2["remote_name"].startswith("gw-alice-")
