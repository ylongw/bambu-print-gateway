# SPDX-License-Identifier: AGPL-3.0-or-later
"""Shared fixtures for offline unit tests (all real printer networking mocked)."""

from __future__ import annotations

import json
import time
import zipfile
from pathlib import Path
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from bambu_print_gateway.app import GatewayRuntime
from bambu_print_gateway.config import GatewayConfig, parse_config_dict
from bambu_print_gateway.security import CloudflareAccessVerifier, hash_token

ALICE_TOKEN = "test-alice-token-0123456789abcdef"
BOB_TOKEN = "test-bob-token-fedcba9876543210"
TEST_PRINTER_HOST = "10.0.0.10"
TEST_PRINTER_SERIAL = "01P00A000000001"
TEST_PRINTER_CODE = "87654321"
TEST_CF_DOMAIN = "demo-team.cloudflareaccess.com"
TEST_CF_AUD = "a1b2c3d4e5f60718293a4b5c6d7e8f90"


@pytest.fixture
def rsa_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_dict = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk_dict["kid"] = "test-kid-1"
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "RS256"
    return private_key, {"keys": [jwk_dict]}


def sign_cf_jwt(
    private_key,
    *,
    kid: str = "test-kid-1",
    aud: str = TEST_CF_AUD,
    iss: str = f"https://{TEST_CF_DOMAIN}",
    exp_offset: int = 300,
    alg: str = "RS256",
) -> str:
    now = int(time.time())
    payload = {
        "aud": [aud],
        "iss": iss,
        "sub": "svc-token-subject",
        "common_name": "p2s-client-service",
        "iat": now - 10,
        "exp": now + exp_offset,
    }
    return jwt.encode(payload, private_key, algorithm=alg, headers={"kid": kid})


def make_sliced_3mf(
    path: Path,
    *,
    plate: int = 1,
    printer_model: str = "Bambu Lab P2S",
    nozzle_diameter: str = "0.4",
    filament_type: str = "PETG",
    total_load_time: str = "26.00",
    include_p2s_tokens: bool = True,
    include_brim: bool = False,
    outside: str = "false",
    max_x: float = 120.0,
) -> Path:
    lines = [
        f"; printer_model = {printer_model}",
        f"; nozzle_diameter = {nozzle_diameter}",
        f"; filament_type = {filament_type}",
        "; filament_ids = GFG00",
        "; nozzle_temperature = 255",
        "; textured_plate_temp = 70",
        "; brim_type = " + ("outer_only" if include_brim else "no_brim"),
        "; brim_width = " + ("5" if include_brim else "0"),
        "; total layer number: 42",
        "; model printing time: 18m 10s; total estimated time: 24m 05s",
        "; EXECUTABLE_BLOCK_START",
    ]
    if include_p2s_tokens:
        lines.extend(
            [
                ";===== P2S start gcode =====",
                "M620 M",
                "M620 S0A",
                "T0",
                "M621 S0A",
            ]
        )
    if include_brim:
        lines.extend(["; FEATURE: Brim", "G1 X10.0 Y10.0 E0.5"])
    lines.extend(
        [
            "; FEATURE: Outer wall",
            "G1 X10.0 Y10.0 E1.0",
            f"G1 X{max_x:.1f} Y100.0 E2.5",
        ]
    )
    gcode_body = "\n".join(lines) + "\n"
    slice_info = f"""<?xml version="1.0" encoding="UTF-8"?>
<config>
  <plate>
    <metadata key="index" value="{plate}"/>
    <metadata key="prediction" value="1445"/>
    <metadata key="outside" value="{outside}"/>
    <metadata key="support_used" value="false"/>
    <filament id="1" type="{filament_type}" used_m="3.2" used_g="9.8" total_load_time="{total_load_time}"/>
  </plate>
</config>
"""
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"Metadata/plate_{plate}.gcode", gcode_body)
        zf.writestr("Metadata/slice_info.config", slice_info)
    return path


@pytest.fixture
def custom_profiles_file(tmp_path: Path) -> Path:
    path = tmp_path / "profiles.yaml"
    path.write_text(
        """plates:
  custom_cold_a:
    label: Cold A
    plate_group: cold
    care_notes: ["禁水，冷却后取件"]
    max_bed_temp_c: 80
  custom_cold_b:
    label: Cold B
    plate_group: cold
    max_bed_temp_c: 65
"""
    )
    return path


@pytest.fixture
def make_config(tmp_path: Path):
    def _build(
        *, cf_enabled: bool = True, chunk_mib: int = 1,
        profiles_file: Path | None = None, default_plate: str = "pei",
    ) -> GatewayConfig:
        raw: dict[str, Any] = {
            "server": {
                "public_url": "https://p2s.example.com",
                "lan_hint_ip": "127.0.0.1",
                "lan_hint_port": 443,
                "lan_listen": "127.0.0.1:18090",
                "wan_listen": "127.0.0.1:18091",
                "state_dir": str(tmp_path / "state"),
                "max_upload_mib": 200,
                "chunk_size_mib": chunk_mib,
                "upload_session_ttl_seconds": 600,
                "default_printer": "p2s",
                "profiles_file": str(profiles_file) if profiles_file else None,
            },
            "cloudflare_access": {
                "enabled": cf_enabled,
                "team_domain": TEST_CF_DOMAIN if cf_enabled else "",
                "aud": TEST_CF_AUD if cf_enabled else "",
                "jwks_cache_seconds": 3600,
            },
            "users": {
                "alice": {"token_sha256": hash_token(ALICE_TOKEN)},
                "bob": {"token_sha256": hash_token(BOB_TOKEN)},
            },
            "policy": {
                "protect_other_owner_active_job": True,
                "require_bed_cleared_on_finish": True,
            },
            "printers": {
                "p2s": {
                    "host": TEST_PRINTER_HOST,
                    "serial": TEST_PRINTER_SERIAL,
                    "access_code": TEST_PRINTER_CODE,
                    "model": "p2s",
                    "bed_size_mm": 256.0,
                    "enforce_p2s_templates": True,
                    "forbid_brim_by_default": True,
                    "default_storage": "internal",
                    "default_plate": default_plate,
                }
            },
        }
        return parse_config_dict(raw)

    return _build


@pytest.fixture
def runtime_pair(make_config, rsa_keypair):
    private_key, jwks = rsa_keypair
    config = make_config(cf_enabled=True)
    fetch_calls = []

    def fake_fetcher(url: str) -> dict[str, Any]:
        fetch_calls.append(url)
        return jwks

    verifier = CloudflareAccessVerifier(config.cloudflare_access, jwks_fetcher=fake_fetcher)
    runtime = GatewayRuntime.from_config(config, cf_verifier=verifier)
    return runtime, private_key, fetch_calls
