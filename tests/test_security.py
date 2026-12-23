# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for LAN/WAN dual-ingress authentication and Cloudflare Access JWT verification."""

from __future__ import annotations

import json

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from bambu_print_gateway.app import GatewayRuntime, create_app
from bambu_print_gateway.security import CloudflareAccessVerifier

from .conftest import ALICE_TOKEN, BOB_TOKEN, TEST_CF_AUD, sign_cf_jwt


def test_lan_allows_bearer_without_cf_access(runtime_pair):
    runtime, _, _ = runtime_pair
    lan_client = TestClient(create_app(runtime, ingress="lan"))

    # Healthcheck requires no auth and exposes ingress=lan
    h = lan_client.get("/healthz")
    assert h.status_code == 200
    assert h.json()["ingress"] == "lan"

    # Unauthenticated docs endpoints are disabled
    assert lan_client.get("/docs").status_code == 404
    assert lan_client.get("/openapi.json").status_code == 404

    # Missing or invalid bearer rejected
    assert lan_client.get("/v1/meta").status_code == 401
    assert lan_client.get("/v1/meta", headers={"Authorization": "Bearer wrong"}).status_code == 401

    # Valid bearer accepted on LAN without CF JWT
    r_alice = lan_client.get("/v1/meta", headers={"Authorization": f"Bearer {ALICE_TOKEN}"})
    assert r_alice.status_code == 200
    assert r_alice.json()["user"] == "alice"
    assert r_alice.json()["ingress"] == "lan"

    r_bob = lan_client.get("/v1/meta", headers={"Authorization": f"Bearer {BOB_TOKEN}"})
    assert r_bob.status_code == 200
    assert r_bob.json()["user"] == "bob"

    # Authenticated OpenAPI schema is served
    schema = lan_client.get(
        "/v1/agent/openapi.json", headers={"Authorization": f"Bearer {ALICE_TOKEN}"}
    )
    assert schema.status_code == 200
    assert "/v1/jobs/start" in schema.json()["paths"]


def test_wan_enforces_cloudflare_access_jwt_plus_bearer(runtime_pair):
    runtime, private_key, fetch_calls = runtime_pair
    wan_client = TestClient(create_app(runtime, ingress="wan"))

    auth_only = {"Authorization": f"Bearer {ALICE_TOKEN}"}

    # 1. Missing CF JWT -> 403
    assert wan_client.get("/v1/meta", headers=auth_only).status_code == 403

    # 2. Wrong audience -> 403
    bad_aud = sign_cf_jwt(private_key, aud="wrong-audience-tag")
    assert (
        wan_client.get(
            "/v1/meta", headers={**auth_only, "Cf-Access-Jwt-Assertion": bad_aud}
        ).status_code
        == 403
    )

    # 3. Expired token -> 403
    expired = sign_cf_jwt(private_key, exp_offset=-60)
    assert (
        wan_client.get(
            "/v1/meta", headers={**auth_only, "Cf-Access-Jwt-Assertion": expired}
        ).status_code
        == 403
    )

    # 4. Signed with attacker private key -> 403
    attacker_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    forged = sign_cf_jwt(attacker_key)
    assert (
        wan_client.get(
            "/v1/meta", headers={**auth_only, "Cf-Access-Jwt-Assertion": forged}
        ).status_code
        == 403
    )

    # 5. Valid CF JWT + invalid Bearer -> 401
    good_jwt = sign_cf_jwt(private_key)
    assert (
        wan_client.get(
            "/v1/meta",
            headers={"Authorization": "Bearer bad", "Cf-Access-Jwt-Assertion": good_jwt},
        ).status_code
        == 401
    )

    # 6. Valid CF JWT + valid Bearer -> 200 (JWKS cached)
    ok = wan_client.get("/v1/meta", headers={**auth_only, "Cf-Access-Jwt-Assertion": good_jwt})
    assert ok.status_code == 200
    assert ok.json()["ingress"] == "wan"
    assert ok.json()["user"] == "alice"
    assert len(fetch_calls) == 1


def test_wan_jwks_refreshes_on_key_rotation(make_config, rsa_keypair):
    key1, jwks1 = rsa_keypair
    key2 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk2 = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key2.public_key()))
    jwk2["kid"] = "rotated-kid-2"
    jwk2["alg"] = "RS256"

    state = {"calls": 0, "now": 100.0}

    def rotating_fetcher(_url: str):
        state["calls"] += 1
        return jwks1 if state["calls"] == 1 else {"keys": [jwk2]}

    cfg = make_config(cf_enabled=True)
    verifier = CloudflareAccessVerifier(
        cfg.cloudflare_access,
        jwks_fetcher=rotating_fetcher,
        clock=lambda: state["now"],
    )
    runtime = GatewayRuntime.from_config(cfg, cf_verifier=verifier)
    wan_client = TestClient(create_app(runtime, ingress="wan"))

    headers = {"Authorization": f"Bearer {ALICE_TOKEN}"}
    r1 = wan_client.get(
        "/v1/meta", headers={**headers, "Cf-Access-Jwt-Assertion": sign_cf_jwt(key1, aud=TEST_CF_AUD)}
    )
    assert r1.status_code == 200

    # Advance clock past 30s refresh throttle and present rotated key2
    state["now"] += 45.0
    r2 = wan_client.get(
        "/v1/meta",
        headers={
            **headers,
            "Cf-Access-Jwt-Assertion": sign_cf_jwt(key2, kid="rotated-kid-2", aud=TEST_CF_AUD),
        },
    )
    assert r2.status_code == 200
    assert state["calls"] == 2


def test_auth_mode_none_allows_zero_config_single_file(tmp_path):
    from bambu_print_gateway.config import parse_config_dict

    cfg = parse_config_dict(
        {
            "server": {
                "public_url": "https://p2s.example.com",
                "lan_hint_ip": "127.0.0.1",
                "lan_hint_port": 443,
                "state_dir": str(tmp_path / "open_state"),
                "default_printer": "p2s",
            },
            "auth": {"mode": "none"},
            "printers": {
                "p2s": {
                    "host": "10.0.0.10",
                    "serial": "01P00A000000001",
                    "access_code": "87654321",
                    "model": "p2s",
                }
            },
        }
    )
    runtime = GatewayRuntime.from_config(cfg)
    client = TestClient(create_app(runtime, ingress="wan"))

    # Root path directly renders Agent guide without any token
    root = client.get("/")
    assert root.status_code == 200
    assert "curl -fsSL https://p2s.example.com/p2s.py -o p2s.py" in root.text

    # No redundant /install.sh
    assert client.get("/install.sh").status_code == 404

    # /p2s.py dynamically embeds non-secret gateway URL & LAN hint so zero config.json is needed
    script = client.get("/p2s.py")
    assert script.status_code == 200
    assert 'EMBEDDED_GATEWAY_URL = "https://p2s.example.com"' in script.text
    assert 'EMBEDDED_LAN_IP = "127.0.0.1"' in script.text
    assert "87654321" not in script.text

    # /p2s_slice.py short link works
    slicer = client.get("/p2s_slice.py")
    assert slicer.status_code == 200
    assert "audit_gcode_3mf" in slicer.text

    # /v1/meta works without Authorization and picks up optional X-Caller
    m = client.get("/v1/meta", headers={"X-Caller": "GF-Mac-mini"})
    assert m.status_code == 200
    assert m.json()["auth_mode"] == "none"
    assert m.json()["user"] == "GF-Mac-mini"

