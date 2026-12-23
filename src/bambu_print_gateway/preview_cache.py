# SPDX-License-Identifier: AGPL-3.0-or-later
"""Disk-backed plate metadata & PNG preview cache for sliced .gcode.3mf files."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import threading
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

from .state import now_cst_iso

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
MAX_PREVIEW_PNG_BYTES = 4 * 1024 * 1024
MAX_SLICE_INFO_BYTES = 4 * 1024 * 1024
DEFAULT_MAX_CACHE_BYTES = 128 * 1024 * 1024

_PLATE_PNG_RE = re.compile(r"^Metadata/plate_(\d+)\.png$")


def parse_slice_info_xml(xml_bytes: bytes) -> list[dict[str, Any]]:
    """Extract per-plate metadata (index, objects, time, weight, filaments) from slice_info.config."""
    if not xml_bytes or len(xml_bytes) > MAX_SLICE_INFO_BYTES:
        return []
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return []

    plates: list[dict[str, Any]] = []
    for pos, node in enumerate(root.findall(".//plate"), start=1):
        meta = {
            m.attrib["key"]: m.attrib.get("value", "")
            for m in node.findall("metadata")
            if "key" in m.attrib
        }
        try:
            index = int(meta.get("index", str(pos)))
        except ValueError:
            index = pos
        if not 1 <= index <= 99:
            continue

        try:
            prediction_sec = max(0, int(round(float(meta.get("prediction", "0") or 0))))
        except ValueError:
            prediction_sec = 0
        try:
            weight_g = round(max(0.0, float(meta.get("weight", "0") or 0)), 1)
        except ValueError:
            weight_g = 0.0

        objects: list[str] = []
        for obj in node.findall("object"):
            if str(obj.attrib.get("skipped", "false")).lower() == "true":
                continue
            name = str(obj.attrib.get("name", "")).strip()
            if name and name not in objects:
                objects.append(name)

        if not objects:
            label = f"第 {index} 盘"
        elif len(objects) == 1:
            label = objects[0]
        else:
            label = f"{objects[0]} 等 {len(objects)} 件"

        filaments: list[dict[str, Any]] = []
        for fil in node.findall("filament"):
            ftype = str(fil.attrib.get("type", "")).strip()
            color = str(fil.attrib.get("color", "")).strip()
            try:
                used_g = round(max(0.0, float(fil.attrib.get("used_g", "0") or 0)), 1)
            except ValueError:
                used_g = 0.0
            if ftype or color or used_g > 0:
                filaments.append({"type": ftype, "color": color, "used_g": used_g})

        nozzle = str(meta.get("nozzle_diameters", "")).strip()
        support_used = str(meta.get("support_used", "false")).lower() == "true"

        plates.append(
            {
                "index": index,
                "name": label,
                "objects": objects[:6],
                "prediction_sec": prediction_sec,
                "weight_g": weight_g,
                "nozzle_diameter": nozzle,
                "support_used": support_used,
                "filaments": filaments[:8],
            }
        )

    plates.sort(key=lambda item: item["index"])
    return plates


def is_valid_png(data: bytes | None) -> bool:
    return bool(data and len(data) <= MAX_PREVIEW_PNG_BYTES and data.startswith(PNG_MAGIC))


class PreviewCache:
    """Thread-safe bounded disk cache for per-file plate metadata and PNG thumbnails."""

    def __init__(self, root_dir: Path, *, max_bytes: int = DEFAULT_MAX_CACHE_BYTES):
        self.root_dir = Path(root_dir)
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self.max_bytes = max(4 * 1024 * 1024, int(max_bytes))
        self._lock = threading.Lock()

    def _entry_dir(
        self, printer_name: str, remote_file: str, storage: str | None = None
    ) -> Path:
        key = (
            f"{printer_name}\0{storage}\0{remote_file}"
            if storage
            else f"{printer_name}\0{remote_file}"
        )
        digest = hashlib.sha256(key.encode()).hexdigest()[:32]
        return self.root_dir / digest

    def _candidate_dirs(
        self, printer_name: str, remote_file: str, storage: str | None = None
    ) -> list[Path]:
        if storage:
            return [
                self._entry_dir(printer_name, remote_file, storage),
                self._entry_dir(printer_name, remote_file, None),
            ]
        return [
            self._entry_dir(printer_name, remote_file, None),
            self._entry_dir(printer_name, remote_file, "external"),
            self._entry_dir(printer_name, remote_file, "internal"),
        ]

    def _fingerprint_matches(
        self,
        meta: dict[str, Any],
        *,
        size: int | None = None,
        mtime: int | None = None,
    ) -> bool:
        if size is not None and meta.get("size") is not None and int(meta["size"]) != int(size):
            return False
        if mtime is not None and meta.get("mtime") is not None and int(meta["mtime"]) != int(mtime):
            return False
        return True

    def get_meta(
        self,
        printer_name: str,
        remote_file: str,
        *,
        storage: str | None = None,
        size: int | None = None,
        mtime: int | None = None,
    ) -> dict[str, Any] | None:
        with self._lock:
            for entry_dir in self._candidate_dirs(printer_name, remote_file, storage):
                meta_path = entry_dir / "meta.json"
                if not meta_path.is_file():
                    continue
                try:
                    data = json.loads(meta_path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if not isinstance(data, dict):
                    continue
                if storage and data.get("storage") and data.get("storage") != storage:
                    continue
                if not self._fingerprint_matches(data, size=size, mtime=mtime):
                    continue
                try:
                    os.utime(entry_dir, None)
                except OSError:
                    pass
                return data
        return None

    def save_meta(
        self,
        printer_name: str,
        remote_file: str,
        *,
        storage: str,
        plates: list[dict[str, Any]],
        size: int | None = None,
        mtime: int | None = None,
        source: str = "tcp6000",
    ) -> dict[str, Any]:
        entry_dir = self._entry_dir(printer_name, remote_file, storage)
        record = {
            "printer": printer_name,
            "remote_file": remote_file,
            "storage": storage,
            "size": size,
            "mtime": mtime,
            "plate_count": len(plates),
            "plates": plates,
            "source": source,
            "cached_at": now_cst_iso(),
        }
        with self._lock:
            entry_dir.mkdir(parents=True, exist_ok=True)
            meta_path = entry_dir / "meta.json"
            tmp_path = entry_dir / "meta.json.tmp"
            tmp_path.write_text(json.dumps(record, ensure_ascii=False), encoding="utf-8")
            tmp_path.replace(meta_path)
            self._prune_unlocked()
        return record

    def get_plate_png(
        self,
        printer_name: str,
        remote_file: str,
        plate: int,
        *,
        storage: str | None = None,
        size: int | None = None,
        mtime: int | None = None,
    ) -> bytes | None:
        with self._lock:
            for entry_dir in self._candidate_dirs(printer_name, remote_file, storage):
                png_path = entry_dir / f"plate_{plate}.png"
                meta_path = entry_dir / "meta.json"
                if not png_path.is_file():
                    continue
                if meta_path.is_file():
                    try:
                        meta = json.loads(meta_path.read_text(encoding="utf-8"))
                        if isinstance(meta, dict):
                            if storage and meta.get("storage") and meta.get("storage") != storage:
                                continue
                            if (size is not None or mtime is not None) and not self._fingerprint_matches(
                                meta, size=size, mtime=mtime
                            ):
                                continue
                    except (OSError, ValueError):
                        pass
                try:
                    data = png_path.read_bytes()
                    os.utime(entry_dir, None)
                except OSError:
                    continue
                if is_valid_png(data):
                    return data
        return None

    def save_plate_png(
        self,
        printer_name: str,
        remote_file: str,
        plate: int,
        png_bytes: bytes,
        *,
        storage: str | None = None,
        prune: bool = True,
    ) -> bool:
        if not is_valid_png(png_bytes):
            return False
        entry_dir = self._entry_dir(printer_name, remote_file, storage)
        with self._lock:
            entry_dir.mkdir(parents=True, exist_ok=True)
            png_path = entry_dir / f"plate_{plate}.png"
            tmp_path = entry_dir / f"plate_{plate}.png.tmp"
            tmp_path.write_bytes(png_bytes)
            tmp_path.replace(png_path)
            if prune:
                self._prune_unlocked()
        return True

    def populate_from_3mf(
        self,
        printer_name: str,
        remote_file: str,
        file_path: Path,
        *,
        storage: str,
        size: int | None = None,
        mtime: int | None = None,
    ) -> dict[str, Any] | None:
        """Stream-extract slice_info.config and Metadata/plate_*.png one plate at a time (bounded RAM)."""
        if not file_path.is_file():
            return None
        plates: list[dict[str, Any]] = []
        saved_plates: list[int] = []
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                names = zf.namelist()
                if "Metadata/slice_info.config" in names:
                    info = zf.getinfo("Metadata/slice_info.config")
                    if info.file_size <= MAX_SLICE_INFO_BYTES:
                        with zf.open(info, "r") as stream:
                            raw_xml = stream.read(MAX_SLICE_INFO_BYTES + 1)
                        if len(raw_xml) <= MAX_SLICE_INFO_BYTES:
                            plates = parse_slice_info_xml(raw_xml)
                for member in names:
                    m = _PLATE_PNG_RE.match(member)
                    if not m:
                        continue
                    plate_idx = int(m.group(1))
                    if not 1 <= plate_idx <= 99:
                        continue
                    info = zf.getinfo(member)
                    if info.file_size > MAX_PREVIEW_PNG_BYTES:
                        continue
                    with zf.open(info, "r") as stream:
                        raw_png = stream.read(MAX_PREVIEW_PNG_BYTES + 1)
                    if self.save_plate_png(
                        printer_name, remote_file, plate_idx, raw_png, storage=storage, prune=False
                    ):
                        saved_plates.append(plate_idx)
        except (OSError, zipfile.BadZipFile):
            return None

        if not plates and saved_plates:
            plates = [
                {
                    "index": idx,
                    "name": f"第 {idx} 盘",
                    "objects": [],
                    "prediction_sec": 0,
                    "weight_g": 0.0,
                    "nozzle_diameter": "",
                    "support_used": False,
                    "filaments": [],
                }
                for idx in sorted(set(saved_plates))
            ]

        return self.save_meta(
            printer_name,
            remote_file,
            storage=storage,
            plates=plates,
            size=size if size is not None else file_path.stat().st_size,
            mtime=mtime,
            source="upload",
        )

    def invalidate(
        self, printer_name: str, remote_file: str, *, storage: str | None = None
    ) -> None:
        with self._lock:
            if storage:
                shutil.rmtree(self._entry_dir(printer_name, remote_file, storage), ignore_errors=True)
            else:
                for d in self._candidate_dirs(printer_name, remote_file, None):
                    shutil.rmtree(d, ignore_errors=True)

    def _prune_unlocked(self) -> None:
        entries: list[tuple[float, int, Path]] = []
        total = 0
        for child in self.root_dir.iterdir():
            if not child.is_dir():
                continue
            dir_bytes = 0
            newest_mtime = child.stat().st_mtime
            for item in child.iterdir():
                if item.is_file():
                    try:
                        st = item.stat()
                        dir_bytes += st.st_size
                        newest_mtime = max(newest_mtime, st.st_mtime)
                    except OSError:
                        pass
            total += dir_bytes
            entries.append((newest_mtime, dir_bytes, child))
        if total <= self.max_bytes:
            return
        entries.sort(key=lambda item: item[0])
        for _, size, path in entries:
            if total <= self.max_bytes:
                break
            shutil.rmtree(path, ignore_errors=True)
            total -= size
