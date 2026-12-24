# SPDX-License-Identifier: AGPL-3.0-or-later
"""Quality feedback lifecycle through the authenticated HTTP and single-file CLI interfaces."""

from __future__ import annotations

import io
import json
import re
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from bambu_print_gateway.app import GatewayRuntime, create_app
from bambu_print_gateway.feedback import MAX_PHOTO_BYTES, generate_diagnostic_hints
from bambu_print_gateway.tools import p2s_client

from .conftest import (
    ALICE_TOKEN,
    BOB_TOKEN,
    TEST_PRINTER_CODE,
    TEST_PRINTER_HOST,
    TEST_PRINTER_SERIAL,
)

API = "/v1/feedback"
RUN = "rec_20250101_120000_abcdef"
OLDER = "rec_20250101_100000_abcdef"
JPEG = b"\xff\xd8\xff\xe0sample"
PNG = b"\x89PNG\r\n\x1a\nsample"
WEBP = b"RIFF\x04\x00\x00\x00WEBP"


def _manifest(run_id=RUN):
    return {
        "run_id": run_id,
        "printer": "p2s",
        "status": "finished",
        "started_at": "2025-01-01T12:00:00",
        "task_name_clean": "sample",
        "slice_audit": {
            "warnings": ["切片提示", "切片提示"],
            "filament_types": ["PETG"],
            "filament_ids": "GFG00;GFG03",
            "process_profile": {
                "sparse_infill_density": "100%",
                "infill_wall_overlap": "30%",
                "elefant_foot_compensation": "0.15",
                "close_fan_the_first_x_layers": "1;2",
                "top_surface_speed": "100,150",
                "emitted_aux_fan": True,
            },
        },
        "stats": {"active_ams_humidity_max": 20},
        "frames": [],
    }


@pytest.fixture
def runtime(make_config):
    return GatewayRuntime.from_config(make_config(cf_enabled=False))


@pytest.fixture
def client(runtime):
    runtime.engine.recording_store.create_run(_manifest(), created_epoch=2)
    return TestClient(
        create_app(runtime),
        headers={
            "Authorization": f"Bearer {ALICE_TOKEN}",
            "X-Caller": "remote-client",
        },
    )


def _submit(client, verdict="minor", **fields):
    response = client.post(API, json={"verdict": verdict, **fields})
    return response.raise_for_status().json()["feedback"]


def test_diagnostic_hints_are_deterministic_and_defect_specific():
    manifest = _manifest()
    original = json.dumps(manifest)
    tags = ["overhang_curl", "under_extrusion", "top_pinhole"]
    hints = generate_diagnostic_hints(manifest, "major", tags)
    assert len(hints) == 6 and hints[0] == "切片提示"
    for term in ("Gyroid", "倒角", "80–100", "AMS", "侧吹"):
        assert any(term in hint for hint in hints)
    assert generate_diagnostic_hints(manifest, "major", tags[::-1]) == hints
    assert generate_diagnostic_hints(manifest, "pass", []) == ["切片提示"]
    assert generate_diagnostic_hints(manifest, "minor", ["other"]) == ["切片提示"]
    assert json.dumps(manifest) == original
    audit = manifest["slice_audit"]
    audit["warnings"] = hints
    assert generate_diagnostic_hints(manifest, "major", tags) == hints
    audit["warnings"] = []
    audit["process_profile"].update(top_surface_speed="90", only_one_wall_top="1")
    assert "only_one_wall_top=0" in generate_diagnostic_hints(manifest, "minor", ["top_pinhole"])[0]
    audit["filament_ids"] = "GFG00"
    assert generate_diagnostic_hints(manifest, "minor", ["top_pinhole", "adhesion"]) == []
    assert generate_diagnostic_hints({}, "minor", tags) == []


def test_feedback_requires_auth_and_matching_run(runtime):
    client = TestClient(create_app(runtime))
    assert client.get(API).status_code == 401
    assert client.post(API, json={"verdict": "pass"}).status_code == 401
    client.headers["Authorization"] = f"Bearer {ALICE_TOKEN}"
    for run in (None, "latest", RUN):
        response = client.post(API, json={"run_id": run, "verdict": "fail"})
        assert response.status_code == 404 and response.json()["code"] == "RECORDING_NOT_FOUND"
    manifest = _manifest()
    manifest["printer"] = "other-printer"
    runtime.engine.recording_store.create_run(manifest, created_epoch=3)
    for run in ("latest", RUN):
        response = client.post(API, json={"printer": "p2s", "run_id": run, "verdict": "fail"})
        assert response.status_code == 404


def test_feedback_latest_filters_and_reopen(client, runtime):
    store = runtime.engine.recording_store
    store.create_run(_manifest(OLDER), created_epoch=1)
    revision = client.get("/v1/profiles").json()["profile_revision"]
    passed = _submit(client, "pass", run_id=OLDER)
    assert passed["triage_status"] == "resolved" and not store.get_run(OLDER)["recording"]["pinned"]
    assert passed["source_host"] == "remote-client"
    item = _submit(
        client,
        "major",
        defects=[" Hull_Line ", "hull_line", "custom-1"],
        source_host="mobile",
        note="局部凸棱",
        z_mm="0.4–1.2",
        region="外壁",
    )
    assert re.fullmatch(r"fb_\d{8}_\d{6}_[0-9a-f]{6}", item["feedback_id"])
    assert item["run_id"] == RUN and item["task_name_clean"] == "sample"
    assert item["triage_status"] == "open" and item["submitted_by"] == "alice"
    assert item["source_host"] == "mobile" and item["defects"] == ["hull_line", "custom-1"]
    url = f"{API}/{item['feedback_id']}"
    detail = client.get(url).json()
    assert detail["feedback"] == item and detail["recording"]["pinned"]
    for key in ("stats", "frames", "slice_audit"):
        assert detail["recording"][key] == _manifest()[key]
    _submit(client, "fail", run_id="latest")
    result = client.get(API, params={"printer": "p2s", "limit": 1}).json()
    assert result["counts"]["total"] == 3 and result["counts"]["open"] == 2
    assert len(result["feedback"]) == 1 and result["feedback"][0]["verdict"] == "fail"
    params = {"triage_status": "open", "run_id": RUN, "verdict": "major"}
    assert client.get(API, params=params).json()["feedback"] == [item]
    analysis = {"triage_status": "analyzed", "triage_note": "复核", "root_cause": "重叠过大"}
    assert client.patch(url, json=analysis).json()["feedback"]["root_cause"] == "重叠过大"
    for status in ("resolved", "analyzed", "dismissed", "open"):
        res = client.patch(
            url, json={"triage_status": status}, headers={"Authorization": f"Bearer {BOB_TOKEN}"}
        ).json()["feedback"]
        assert res["triage_note"] == "复核"
        if status in ("resolved", "dismissed"):
            assert res["resolved_by"] == "bob" and res["resolved_at"]
        else:
            assert res["resolved_by"] is None and res["resolved_at"] is None
    assert client.get("/v1/profiles").json()["profile_revision"] == revision
    restarted = GatewayRuntime.from_config(runtime.config)
    assert restarted.engine.feedback_store.get(item["feedback_id"]) == res


def test_invalid_feedback_inputs_and_redaction(client, runtime):
    for bad in (
        {"defects": ["bad tag"]},
        {"defects": ["../test"]},
        {"defects": ["x" * 41]},
        {"defects": ["a"] * 17},
        {"defects": ["-bad"]},
        {"verdict": "unknown"},
        {"note": "x" * 2001},
        {"region": "x" * 121},
        {"z_mm": "x" * 41},
        {"source_host": "x" * 81},
        {"submitted_by": TEST_PRINTER_SERIAL},
    ):
        response = client.post(API, json={"verdict": "minor", **bad})
        assert response.status_code == 422 and TEST_PRINTER_SERIAL not in response.text
    for params in ({"triage_status": "bad"}, {"verdict": "bad"}, {"limit": 0}, {"limit": 201}):
        assert client.get(API, params=params).status_code == 422
    assert not runtime.engine.recording_store.get_run(RUN)["recording"]["pinned"]
    secrets = [TEST_PRINTER_SERIAL, TEST_PRINTER_CODE, TEST_PRINTER_HOST]
    item = _submit(client, note=" ".join(secrets))
    url = f"{API}/{item['feedback_id']}"
    for patch in (
        {},
        {"verdict": "pass"},
        {"triage_status": "invalid"},
        {"triage_note": "x" * 2001},
        {"root_cause": "x" * 1001},
        {"case_ref": "x" * 121},
        {"applied_profile_revision": "x" * 65},
    ):
        assert client.patch(url, json=patch).status_code == 422
    client.patch(url, json={"triage_note": " ".join(secrets)})
    client.post(url + "/photos", files={"file": (TEST_PRINTER_SERIAL + ".png", PNG)})
    for secret in secrets:
        assert secret not in client.get(url).text
        assert secret not in runtime.state.audit_path.read_text()
        assert secret not in runtime.engine.recording_store.render_case_markdown(RUN)


def test_photos_case_bundle_and_audit(client, runtime):
    item = _submit(client, defects=["top_pinhole"], region="窄筋", z_mm="3", note="针孔 <img>")
    feedback_id = item["feedback_id"]
    url = f"{API}/{feedback_id}"
    _submit(client, "pass")
    for i, (data, suffix, media) in enumerate(
        [(JPEG, "jpg", "image/jpeg"), (PNG, "png", "image/png"), (WEBP, "webp", "image/webp")], 1
    ):
        response = client.post(
            url + "/photos",
            files={"file": ("wrong.txt", data)},
            data={"label": r"..\../side view.png"},
        )
        photo = response.raise_for_status().json()["photo"]
        assert photo["filename"] == f"0{i}_side_view.{suffix}"
        assert photo["media_type"] == media and photo["bytes"] == len(data) and photo["uploaded_at"]
        image = client.get(url + "/photos/" + photo["filename"])
        assert image.content == data and image.headers["content-type"] == media
        assert image.headers["cache-control"] == "private, max-age=300"
    patch = {
        "triage_status": "resolved",
        "triage_note": "已复测",
        "root_cause": "速度过高",
        "case_ref": "sample-case",
        "applied_profile_revision": "rev-test",
    }
    updated = client.patch(url, json=patch).raise_for_status().json()["feedback"]
    rec = f"/v1/recordings/{RUN}"
    case = client.get(rec + "/case-markdown").text
    for term in (
        "## 实物质量反馈（端侧/人工上报）",
        feedback_id,
        "minor",
        "top_pinhole",
        "窄筋",
        "Z (mm) 3",
        "remote-client",
        "alice",
        "针孔 &lt;img&gt;",
        "80–100",
        *patch.values(),
    ):
        assert term in case
    for endpoint in (url, rec):
        response = client.get(endpoint + "/bundle.zip")
        assert int(response.headers["content-length"]) == len(response.content)
        with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
            assert archive.read("CASE.md").decode() == case
            items = json.loads(archive.read("feedback.json"))
            assert len(items) == 2 and items[0] == updated
            for meta, data in zip(updated["photos"], (JPEG, PNG, WEBP), strict=True):
                path = f"images/feedback/{feedback_id}/{meta['filename']}"
                assert path in case and archive.read(path) == data
    directory = runtime.engine.recording_store.run_dir(RUN) / "feedback" / feedback_id
    assert directory.is_dir()
    assert client.delete(url).json()["deleted"] and not directory.exists()
    assert client.get(url).status_code == client.delete(url).status_code == 404
    assert len(client.get(API).json()["feedback"]) == 1
    audit = runtime.state.audit_path.read_text()
    for action in ("feedback_submit", "feedback_photo", "feedback_update", "feedback_delete"):
        assert action in audit
    assert "针孔" not in audit and "side_view" not in audit


def test_photo_limits_and_path_safety(client, runtime, tmp_path):
    feedback_id = _submit(client)["feedback_id"]
    url = f"{API}/{feedback_id}/photos"

    def upload(data):
        return client.post(url, files={"file": ("sample.jpg", data, "image/jpeg")})

    for data in (b"", b"not a photo", b"RIFF1234BAD!"):
        invalid = upload(data)
        assert invalid.status_code == 422 and invalid.json()["code"] == "INVALID_PHOTO"
    too_large = upload(JPEG.ljust(MAX_PHOTO_BYTES + 1, b"x"))
    assert too_large.status_code == 413 and too_large.json()["code"] == "FILE_TOO_LARGE"
    assert upload(JPEG.ljust(MAX_PHOTO_BYTES, b"x")).status_code == 200
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(upload, [PNG] * 8))
    assert sorted(r.status_code for r in results) == [200] * 7 + [400]
    assert next(r for r in results if r.status_code == 400).json()["code"] == "TOO_MANY_PHOTOS"
    photos = runtime.engine.feedback_store.get(feedback_id)["photos"]
    assert [p["filename"][:2] for p in photos] == [f"{n:02}" for n in range(1, 9)]
    for filename in ("..%2Fmanifest.json", "..%5Cmanifest.json", "manifest.json", "09_sample.png"):
        assert client.get(f"{url}/{filename}").status_code in (400, 404)
    photo = runtime.engine.feedback_store.photo_path(
        runtime.engine.feedback_store.get(feedback_id), photos[0]["filename"]
    )
    photo.unlink()
    outside = tmp_path / "outside"
    outside.write_bytes(b"private")
    photo.symlink_to(outside)
    assert client.get(f"{url}/{photo.name}").status_code == 404
    assert client.get(f"{API}/{feedback_id}/bundle.zip").status_code == 404


def test_photo_write_and_delete_errors_can_be_retried(client, runtime, monkeypatch):
    item = _submit(client)
    url = f"{API}/{item['feedback_id']}"

    def fail(*args, **kwargs):
        raise OSError("storage failure")

    files = {"file": ("rib.jpg", JPEG)}
    with monkeypatch.context() as patch:
        patch.setattr(Path, "replace", fail)
        response = client.post(url + "/photos", files=files)
        assert response.status_code == 500 and response.json()["code"] == "PHOTO_STORAGE_ERROR"
    assert not client.get(url).json()["feedback"]["photos"]
    photo = client.post(url + "/photos", files=files).json()["photo"]
    assert photo["filename"] == "01_rib.jpg"
    directory = runtime.engine.recording_store.run_dir(RUN) / "feedback" / item["feedback_id"]
    assert [path.name for path in directory.iterdir()] == ["01_rib.jpg"]
    with monkeypatch.context() as patch:
        patch.setattr("bambu_print_gateway.feedback.shutil.rmtree", fail)
        assert client.delete(url).status_code == 500
    assert client.get(url + "/photos/01_rib.jpg").content == JPEG
    assert client.delete(url).status_code == 200 and not directory.exists()


def test_recording_delete_and_retention_cascade(client, runtime):
    store = runtime.engine.recording_store
    item = _submit(client, "fail")
    url = f"{API}/{item['feedback_id']}"
    client.post(url + "/photos", files={"file": ("photo.jpg", JPEG)}).raise_for_status()
    rec = f"/v1/recordings/{RUN}"
    response = client.delete(rec)
    assert response.status_code == 409 and response.json()["code"] == "RECORDING_HAS_OPEN_FEEDBACK"
    client.patch(url, json={"triage_status": "analyzed"})
    store.update_metadata(RUN, pinned=False)
    assert store.prune_old_runs("p2s", max_normal=0, max_total_bytes=1) == []
    assert client.delete(rec).status_code == 409
    assert client.delete(rec, params={"force": True}).json()["deleted"]
    assert client.get(url).status_code == 404 and not store.run_dir(RUN).exists()
    store.create_run(_manifest(OLDER), created_epoch=3)
    passed = _submit(client, "pass")
    assert store.prune_old_runs("p2s", max_normal=0) == [OLDER]
    assert client.get(f"{API}/{passed['feedback_id']}").status_code == 404


def test_feedback_cli_end_to_end(client, tmp_path, monkeypatch, capsys):
    class Connection:
        def request(self, method, path, body=None, headers=None):
            self.response = client.request(method, path, headers=headers, content=body)

        def getresponse(self):
            stream = io.BytesIO(self.response.content)
            return SimpleNamespace(
                status=self.response.status_code,
                getheaders=self.response.headers.items,
                read=stream.read,
            )

        def close(self):
            pass

    config = p2s_client.ClientConfig(
        "https://gateway.example.com", token=ALICE_TOKEN, caller="workshop"
    )
    monkeypatch.setattr(p2s_client, "load_client_config", lambda *a, **kw: config)
    monkeypatch.setattr(p2s_client.GatewayClient, "_open_connection", lambda *a, **kw: Connection())

    def invoke(*args, success=True):
        rc = p2s_client.main(["--route", "wan", "feedback", *args])
        result = capsys.readouterr()
        assert rc == (0 if success else 1), result.err
        return json.loads(result.out if success else result.err)

    photo = tmp_path / "detail.jpg"
    photo.write_bytes(JPEG)
    item = invoke(
        "submit",
        "--latest",
        "--verdict",
        "minor",
        "--defects",
        "top_pinhole, seam",
        "--region",
        "rib",
        "--z-mm",
        "4",
        "--note",
        "check",
        "--photo",
        str(photo),
        "--photo",
        str(photo),
    )["feedback"]
    fid = item["feedback_id"]
    assert item["source_host"] == "workshop" and item["run_id"] == RUN
    assert item["defects"] == ["top_pinhole", "seam"] and len(item["photos"]) == 2
    assert invoke("show", fid)["feedback"] == item
    assert invoke("list", "--open", "--limit", "1", "--run", RUN)["feedback"] == [item]
    analyzed = invoke("triage", fid, "--status", "analyzed", "--note", "retest")["feedback"]
    assert analyzed["triage_status"] == "analyzed" and analyzed["triage_note"] == "retest"
    assert invoke("list", "--open")["feedback"] == []
    resolved = invoke(
        "resolve",
        fid,
        "--root-cause",
        "speed",
        "--profile-revision",
        "rev-a",
        "--case-ref",
        "sample",
    )["feedback"]
    assert (
        resolved["triage_status"] == "resolved" and resolved["applied_profile_revision"] == "rev-a"
    )
    assert resolved["case_ref"] == "sample" and resolved["root_cause"] == "speed"
    assert invoke("list", "--status", "resolved", "--verdict", "minor")["feedback"] == [resolved]
    dest = tmp_path / "exports"
    result = invoke("export", fid, "-o", str(dest))
    case = Path(result["dir"])
    assert (case / "images" / "feedback" / fid / "01_detail.jpg").read_bytes() == JPEG
    assert json.loads((case / "feedback.json").read_text()) == [resolved]
    invoke("export", fid, "-o", str(dest), success=False)
    assert invoke("export", fid, "-o", str(dest), "--force")["dir"] == str(case)
    archive = tmp_path / "case.zip"
    invoke("export", fid, "--out", str(archive), "--zip")
    with zipfile.ZipFile(archive) as bundle:
        assert bundle.read("CASE.md") == (case / "CASE.md").read_bytes()
    assert invoke("delete", fid)["deleted"]
    passed = invoke("submit", "--run", RUN, "--verdict", "pass", "--source-host", "mobile")
    assert passed["feedback"]["source_host"] == "mobile"
    assert len(invoke("list")["feedback"]) == 1


@pytest.mark.parametrize("member", ["../outside", r"..\outside", "/outside", "images/detail.jpg"])
def test_export_rejects_unsafe_paths(tmp_path, member):
    work = tmp_path / "work"
    work.mkdir()
    archive = work / "bundle.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("CASE.md", "new")
        bundle.writestr(member, "blocked")
    dest = tmp_path / "export"
    dest.mkdir()
    (dest / "CASE.md").write_text("existing")
    (dest / "images").symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(p2s_client.ClientError):
        p2s_client._extract_case(archive, dest, force=True)
    assert (dest / "CASE.md").read_text() == "existing"
    assert not (tmp_path / "outside").exists() and not (tmp_path / "detail.jpg").exists()
