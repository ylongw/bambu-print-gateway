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
