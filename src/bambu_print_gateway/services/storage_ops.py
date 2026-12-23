# SPDX-License-Identifier: AGPL-3.0-or-later
"""Printer file listing, metadata, plate preview, deletion, and streaming download ops."""

from __future__ import annotations

import re
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import quote

from bambu_lan_cli.tunnel import TunnelError

from ..error_semantics import explain_transport_exception
from ..preview_cache import is_valid_png, parse_slice_info_xml
from ..state import PrinterBusyError
from ..tunnel_storage import (
    is_safe_model_basename,
    supports_tcp6000_storage,
)


def _eng() -> Any:
    return sys.modules["bambu_print_gateway.engine"]


class StorageEngineMixin:
    """File listing, metadata, preview cache, delete, and download operations for GatewayEngine."""

    def list_files(
        self,
        *,
        printer_name: str | None,
        storage: str | None = None,
        kind: str = "model",
        path: str = "/",
    ) -> dict[str, Any]:
        printer = self.get_printer(printer_name)
        target_storage = self._resolve_storage(printer, storage)
        if kind not in ("model", "timelapse", "video"):
            raise _eng().GatewayError("kind 必须为 model、timelapse 或 video", status_code=400)
        if supports_tcp6000_storage(printer.lan.model):
            try:
                entries = _eng().list_storage_entries(
                    printer.lan, storage=target_storage, kind=kind, timeout=30.0
                )
            except (TunnelError, OSError) as exc:
                msg, hint, status_code, code = explain_transport_exception(
                    exc, printer.lan, action="读取打印机文件列表"
                )
                raise _eng().GatewayError(msg, status_code=status_code, code=code, hint=hint) from None
            return {
                "printer": printer.name,
                "storage": target_storage,
                "data": {
                    "transport": "TCP6000",
                    "entries": _eng()._redact_obj(entries, printer),
                },
            }

        argv = ["ls", "--kind", kind]
        if target_storage == "internal":
            argv.append("--internal")
        else:
            argv.append(path)
        return {
            "printer": printer.name,
            "storage": target_storage,
            "data": self._dispatch_internal(printer, argv, timeout=30.0),
        }

    def delete_file(
        self,
        *,
        printer_name: str | None,
        remote_file: str,
        user: str,
        ingress: str,
        storage: str | None = None,
        kind: str = "model",
    ) -> dict[str, Any]:
        printer = self.get_printer(printer_name)
        target_storage = self._resolve_storage(printer, storage)
        if kind not in ("model", "timelapse", "video"):
            raise _eng().GatewayError("kind 必须为 model、timelapse 或 video", status_code=400)
        target = str(remote_file or "").strip()
        if not target or ".." in target.split("/") or any(ord(c) < 32 or ord(c) == 127 for c in target):
            raise _eng().GatewayError("文件名或路径无效", status_code=400, code="INVALID_FILENAME")

        try:
            with self.locks.acquire(printer.name, user, f"delete:{target}"):
                if supports_tcp6000_storage(printer.lan.model):
                    result = _eng().delete_storage_entry(
                        printer.lan, target, storage=target_storage, kind=kind, timeout=15.0
                    )
                else:
                    argv = ["delete", target, "--kind", kind]
                    if target_storage == "internal":
                        argv.append("--internal")
                    result = self._dispatch_internal(printer, argv, execute=True, timeout=20.0)
        except PrinterBusyError as exc:
            raise _eng().GatewayError(
                str(exc), status_code=409, code="PRINTER_LOCKED", hint="等待当前写操作完成后重试"
            ) from None
        except (TunnelError, OSError) as exc:
            msg, hint, status_code, code = explain_transport_exception(
                exc, printer.lan, action="删除机内文件"
            )
            raise _eng().GatewayError(msg, status_code=status_code, code=code, hint=hint) from None

        self.previews.invalidate(printer.name, Path(target).name, storage=target_storage)
        self.state.delete_upload(printer.name, Path(target).name, storage=target_storage)
        self.state.append_audit(
            ingress=ingress,
            user=user,
            printer=printer.name,
            action="delete_file",
            ok=True,
            detail={"target": target, "storage": target_storage, "kind": kind},
        )
        return {
            "printer": printer.name,
            "storage": target_storage,
            "result": _eng()._redact_obj(result, printer),
        }

    def download_file(
        self,
        *,
        printer_name: str | None,
        remote_file: str | None = None,
        latest: bool = False,
        storage: str | None = None,
        kind: str = "timelapse",
        user: str = "client",
        ingress: str = "lan",
    ) -> tuple[dict[str, Any], Iterator[bytes], str, dict[str, str]]:
        """Open a zero-buffer streaming download from printer internal or external storage."""
        printer = self.get_printer(printer_name)
        if kind not in ("model", "timelapse", "video"):
            raise _eng().GatewayError("kind 必须为 model、timelapse 或 video", status_code=400)
        if not supports_tcp6000_storage(printer.lan.model):
            raise _eng().GatewayError(
                "当前机型暂不支持经网关流式下载机内媒体文件",
                status_code=501,
                code="DOWNLOAD_UNSUPPORTED",
            )

        target = str(remote_file or "").strip() or None
        if target is not None:
            if ".." in target.split("/") or any(ord(c) < 32 or ord(c) == 127 for c in target):
                raise _eng().GatewayError("文件名或路径无效", status_code=400, code="INVALID_FILENAME")
        elif not latest:
            raise _eng().GatewayError(
                "必须提供 remote_file 或传 latest=true",
                status_code=400,
                code="MISSING_REMOTE_FILE",
            )

        raw_storage = str(storage or "").strip().lower()
        if raw_storage and raw_storage != "auto":
            candidate_storages = [self._resolve_storage(printer, raw_storage)]
        elif kind in ("timelapse", "video"):
            candidate_storages = ["internal", "external"]
        else:
            other = "internal" if printer.default_storage == "external" else "external"
            candidate_storages = [printer.default_storage, other]

        # When latest=True across multiple storages, pick the storage holding the truly newest file.
        if latest and target is None and len(candidate_storages) > 1:
            best_storage: str | None = None
            best_mtime = -1
            best_path: str | None = None
            for cand_st in candidate_storages:
                try:
                    entries = _eng().list_storage_entries(
                        printer.lan, storage=cand_st, kind=kind, timeout=15.0
                    )
                except (TunnelError, OSError):
                    continue
                for e in entries:
                    if (
                        isinstance(e, dict)
                        and isinstance(e.get("path"), str)
                        and type(e.get("size")) is int
                        and e["size"] > 0
                    ):
                        mt = int(e.get("time") or 0) if str(e.get("time") or "").isdigit() else 0
                        if mt > best_mtime:
                            best_mtime = mt
                            best_storage = cand_st
                            best_path = str(e["path"])
            if best_storage is not None and best_path is not None:
                candidate_storages = [best_storage]
                target = best_path

        last_not_found: str | None = None
        last_exc: Exception | None = None
        meta: dict[str, Any] | None = None
        stream: Iterator[bytes] | None = None

        for cand_st in candidate_storages:
            try:
                meta, stream = _eng().open_storage_download_stream(
                    printer.lan,
                    storage=cand_st,
                    kind=kind,
                    target=target,
                    latest=latest and target is None,
                    timeout=30.0,
                    total_timeout=600.0,
                )
                break
            except TunnelError as exc:
                msg = str(exc)
                if "未找到" in msg or "result=17" in msg:
                    last_not_found = msg
                    continue
                if "下载被设备拒绝" in msg:
                    raise _eng().GatewayError(
                        msg,
                        status_code=403,
                        code="DOWNLOAD_REFUSED_BY_PRINTER",
                        hint="P2S 固件允许读取延时/录像及外置 U 盘文件，但通常会拒绝直接下载内置 eMMC 切片模型",
                    ) from None
                if "大小超出上限" in msg:
                    raise _eng().GatewayError(msg, status_code=413, code="FILE_TOO_LARGE") from None
                last_exc = exc
                break
            except OSError as exc:
                last_exc = exc
                break

        if meta is None or stream is None:
            if last_exc is not None:
                msg, hint, status_code, code = explain_transport_exception(
                    last_exc, printer.lan, action="下载机内文件"
                )
                raise _eng().GatewayError(msg, status_code=status_code, code=code, hint=hint) from None
            raise _eng().GatewayError(
                last_not_found or f"未找到可下载的 {kind} 文件",
                status_code=404,
                code="REMOTE_FILE_NOT_FOUND",
                hint=f"请先执行 files --kind {kind} --storage internal（或 external）核查可用文件",
            )

        clean_meta = _eng()._redact_obj(meta, printer)
        filename = str(clean_meta["name"])
        lower = filename.lower()
        if lower.endswith(".mp4"):
            media_type = "video/mp4"
        elif lower.endswith(".avi"):
            media_type = "video/x-msvideo"
        elif lower.endswith(".mkv"):
            media_type = "video/x-matroska"
        elif lower.endswith(".3mf"):
            media_type = "application/vnd.ms-package.3dmanufacturing-3dmodel+xml"
        else:
            media_type = "application/octet-stream"

        ascii_fallback = re.sub(r"[^A-Za-z0-9._-]+", "_", filename).strip("._") or "download.bin"
        encoded_name = quote(filename, safe="")
        headers: dict[str, str] = {
            "Content-Length": str(clean_meta["size"]),
            "Content-Disposition": (
                f'attachment; filename="{ascii_fallback}"; filename*=UTF-8\'\'{encoded_name}'
            ),
            "X-Gateway-Ingress": ingress,
            "X-Storage": str(clean_meta["storage"]),
            "X-Kind": str(clean_meta["kind"]),
            "X-Filename": encoded_name,
            "X-Remote-Path": quote(str(clean_meta["path"]), safe="/"),
            "Cache-Control": "no-store",
        }
        if clean_meta.get("model_name"):
            headers["X-Model-Name"] = quote(str(clean_meta["model_name"]), safe="")
        if clean_meta.get("duration_ms") is not None:
            headers["X-Duration-Ms"] = str(clean_meta["duration_ms"])

        return clean_meta, stream, media_type, headers

    def get_file_meta(
        self,
        *,
        printer_name: str | None,
        remote_file: str,
        storage: str | None = None,
        size: int | None = None,
        mtime: int | None = None,
        refresh: bool = False,
    ) -> dict[str, Any]:
        printer = self.get_printer(printer_name)
        target_storage = self._resolve_storage(printer, storage)
        if not is_safe_model_basename(remote_file):
            raise _eng().GatewayError(
                "文件名必须为安全的 .gcode.3mf 基名", status_code=400, code="INVALID_FILENAME"
            )
        if not refresh:
            cached = self.previews.get_meta(
                printer.name, remote_file, storage=target_storage, size=size, mtime=mtime
            )
            if cached is not None:
                return {**cached, "cache_hit": True}

        if not supports_tcp6000_storage(printer.lan.model):
            raise _eng().GatewayError(
                "当前机型暂不支持按需读取机内切片元数据",
                status_code=501,
                code="META_UNSUPPORTED",
            )

        try:
            file_meta, members = _eng().fetch_model_archive_members(
                printer.lan,
                remote_file,
                ["Metadata/slice_info.config", "Metadata/plate_1.png"],
                storage=target_storage,
                timeout=15.0,
            )
        except (TunnelError, OSError) as exc:
            if isinstance(exc, TunnelError) and "未找到唯一匹配文件" in str(exc):
                raise _eng().GatewayError(
                    f"未在 {target_storage} 存储中找到文件：{remote_file}",
                    status_code=404,
                    code="REMOTE_FILE_NOT_FOUND",
                    hint="请先刷新 U 盘文件列表确认文件名",
                ) from None
            msg, hint, status_code, code = explain_transport_exception(
                exc, printer.lan, action="读取切片元数据"
            )
            raise _eng().GatewayError(msg, status_code=status_code, code=code, hint=hint) from None

        xml_bytes = members.get("Metadata/slice_info.config")
        png_bytes = members.get("Metadata/plate_1.png")
        plates = parse_slice_info_xml(xml_bytes) if xml_bytes else []
        if is_valid_png(png_bytes):
            assert png_bytes is not None
            self.previews.save_plate_png(
                printer.name, remote_file, 1, png_bytes, storage=target_storage
            )
            if not plates:
                plates = [
                    {
                        "index": 1,
                        "name": "第 1 盘",
                        "objects": [],
                        "prediction_sec": 0,
                        "weight_g": 0.0,
                        "nozzle_diameter": "",
                        "support_used": False,
                        "filaments": [],
                    }
                ]

        record = self.previews.save_meta(
            printer.name,
            remote_file,
            storage=target_storage,
            plates=plates,
            size=file_meta.get("size"),
            mtime=file_meta.get("mtime"),
            source="tcp6000",
        )
        return {**record, "cache_hit": False}

    def get_file_preview(
        self,
        *,
        printer_name: str | None,
        remote_file: str,
        plate: int = 1,
        storage: str | None = None,
        size: int | None = None,
        mtime: int | None = None,
        refresh: bool = False,
    ) -> tuple[bytes, bool]:
        printer = self.get_printer(printer_name)
        target_storage = self._resolve_storage(printer, storage)
        if not is_safe_model_basename(remote_file):
            raise _eng().GatewayError(
                "文件名必须为安全的 .gcode.3mf 基名", status_code=400, code="INVALID_FILENAME"
            )
        if not 1 <= plate <= 99:
            raise _eng().GatewayError("plate 必须在 1..99 之间", status_code=400, code="INVALID_PLATE")

        if not refresh:
            cached_png = self.previews.get_plate_png(
                printer.name, remote_file, plate, storage=target_storage, size=size, mtime=mtime
            )
            if cached_png is not None:
                return cached_png, True

        if not supports_tcp6000_storage(printer.lan.model):
            raise _eng().GatewayError(
                "当前机型暂不支持机内切片预览图提取",
                status_code=404,
                code="PREVIEW_NOT_FOUND",
            )

        member = f"Metadata/plate_{plate}.png"
        need_meta = (
            self.previews.get_meta(
                printer.name, remote_file, storage=target_storage, size=size, mtime=mtime
            )
            is None
        )
        req_members = [member, "Metadata/slice_info.config"] if need_meta else [member]
        try:
            file_meta, members = _eng().fetch_model_archive_members(
                printer.lan,
                remote_file,
                req_members,
                storage=target_storage,
                timeout=15.0,
            )
        except (TunnelError, OSError) as exc:
            if isinstance(exc, TunnelError) and "未找到唯一匹配文件" in str(exc):
                raise _eng().GatewayError(
                    f"未在 {target_storage} 存储中找到文件：{remote_file}",
                    status_code=404,
                    code="REMOTE_FILE_NOT_FOUND",
                    hint="请先刷新 U 盘文件列表确认文件名",
                ) from None
            msg, hint, status_code, code = explain_transport_exception(
                exc, printer.lan, action="提取盘号预览图"
            )
            raise _eng().GatewayError(msg, status_code=status_code, code=code, hint=hint) from None

        if need_meta:
            xml_bytes = members.get("Metadata/slice_info.config")
            plates = parse_slice_info_xml(xml_bytes) if xml_bytes else []
            if plates:
                self.previews.save_meta(
                    printer.name,
                    remote_file,
                    storage=target_storage,
                    plates=plates,
                    size=file_meta.get("size"),
                    mtime=file_meta.get("mtime"),
                    source="tcp6000",
                )

        png_bytes = members.get(member)
        if not is_valid_png(png_bytes):
            raise _eng().GatewayError(
                f"未找到第 {plate} 盘预览图：{remote_file}",
                status_code=404,
                code="PREVIEW_NOT_FOUND",
            )
        assert png_bytes is not None
        self.previews.save_plate_png(
            printer.name, remote_file, plate, png_bytes, storage=target_storage
        )
        return png_bytes, False

