# SPDX-License-Identifier: AGPL-3.0-or-later
"""P2S/H2/X2 LAN TCP 6000 storage client supporting both external USB (udisk) and internal eMMC.

Protocol reference: ClusterM/open-bamboo-networking (AGPL-3.0), research/06.04-port-6000.md,
research/09.06-commands.md, and live P2S 01.03.00.00 verification:
- REQUEST_MEDIA_ABILITY (cmdtype 7) advertises storage/upload_storage (e.g. ["emmc", "udisk"]).
- FILE_UPLOAD (cmdtype 5) uses wire storage "udisk" for external USB and "emmc" for internal eMMC.
- LIST_INFO (cmdtype 1, type="model") uses wire storage "" for external USB (/media/usb0/...)
  and "emmc" for internal eMMC (/userdata/model/...).
- P2S 01.03.00.00 may populate byte 3 of server CTRL_RX frame magic with non-zero bytes
  (e.g. 0x0b02013f, 0x2202013f) while low 24 bits remain 0x02013f.
"""

from __future__ import annotations

import hashlib
import json
import socket
import ssl
import struct
import time
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from bambu_lan_cli.config import Config as PrinterLanConfig
from bambu_lan_cli.tunnel import TunnelError

VALID_STORAGES = ("external", "internal")
VALID_KINDS = ("model", "timelapse", "video")
MAX_DOWNLOAD_BYTES = 1024 * 1024 * 1024  # 1 GiB safety cap

_INTERNAL_MODEL_PREFIXES = ("/userdata/model/",)
_INTERNAL_MEDIA_PREFIXES = ("/userdata/media/", "/userdata/model/")
_EXTERNAL_PREFIXES = ("/media/usb0/", "/media/", "/sdcard/")
_PROTECTED_PREFIXES = ("/userdata/model/bbl/",)


def supports_tcp6000_storage(model: str) -> bool:
    """Return True for Bambu P2/H2/X2 printers whose LAN file storage uses TCP 6000."""
    norm = (model or "").lower().replace("_", "").replace("-", "").replace(" ", "")
    return norm.startswith(("p2", "h2", "x2", "n7"))


def validate_storage(storage: str) -> str:
    val = str(storage or "").strip().lower()
    if val not in VALID_STORAGES:
        raise ValueError("storage 必须为 external 或 internal")
    return val


def is_safe_model_basename(name: str) -> bool:
    """Allow safe single-segment .gcode.3mf basenames (including UTF-8 names already on USB)."""
    if not isinstance(name, str) or not name or len(name) > 200:
        return False
    if not name.lower().endswith(".gcode.3mf"):
        return False
    if "/" in name or "\\" in name or ".." in name or Path(name).name != name:
        return False
    return not any(ord(ch) < 32 or ord(ch) == 127 for ch in name)


def _list_wire_storage(storage: str, kind: str) -> str:
    if storage == "external":
        # Live P2S 01.03.00.00 & OBN 09.06: "" lists /media/usb0/...; "udisk" returns internal!
        return ""
    return "emmc" if kind == "model" else "internal"


def _upload_wire_storage(storage: str) -> str:
    return "udisk" if storage == "external" else "emmc"


def _allowed_prefixes(storage: str, kind: str) -> tuple[str, ...]:
    if storage == "external":
        return _EXTERNAL_PREFIXES
    return _INTERNAL_MODEL_PREFIXES if kind == "model" else _INTERNAL_MEDIA_PREFIXES


def _validate_remote_path(path: Any, *, storage: str, kind: str) -> str:
    if not isinstance(path, str) or not path.startswith("/"):
        raise TunnelError("LIST_INFO 返回了无效文件路径")
    if ".." in path.split("/") or any(ord(ch) < 32 or ord(ch) == 127 for ch in path):
        raise TunnelError("LIST_INFO 返回了不安全文件路径")
    prefixes = _allowed_prefixes(storage, kind)
    if not path.startswith(prefixes):
        raise TunnelError(f"LIST_INFO 返回了与目标存储 {storage} 不匹配的路径")
    return path


class P2STunnelClient:
    """TLS TCP 6000 storage client for Bambu P2S/H2/X2 printers."""

    PORT = 6000
    LOGIN_TX = 0x0101013F
    CTRL_TX = 0x0102013F
    LOGIN_RX_MASK = 0x0001013F
    CTRL_RX_MASK = 0x0002013F
    MARKER_MASK = 0x0000013F
    MAX_FRAME = 8 * 1024 * 1024

    def __init__(
        self,
        config: PrinterLanConfig,
        *,
        timeout: float = 15.0,
        total_timeout: float = 180.0,
        host: str | None = None,
        port: int = 6000,
    ):
        self.config = config
        self.host = host or config.host
        self.port = port
        self.timeout = timeout
        self.deadline = time.monotonic() + total_timeout
        self.sock: ssl.SSLSocket | None = None
        self.frame_sequence = 0
        self.command_sequence = 0

    def _remaining(self) -> float:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TunnelError("TCP 6000 操作超过总时限")
        return min(self.timeout, remaining)

    def __enter__(self) -> P2STunnelClient:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        raw = socket.create_connection((self.host, self.port), self._remaining())
        try:
            self.sock = context.wrap_socket(raw, server_hostname=self.config.serial)
            try:
                code = self.config.access_code.encode("ascii")
            except UnicodeError:
                raise TunnelError("凭证失败") from None
            if len(code) != 8:
                raise TunnelError("凭证失败")

            self._send(self.LOGIN_TX, b"bblp\0\0\0\0" + code)
            magic, payload = self._receive()
            if (magic & 0x00FFFFFF) != self.LOGIN_RX_MASK:
                raise TunnelError(f"TCP 6000 login 响应帧类型无效：0x{magic:08x}")
            if len(payload) != 4:
                raise TunnelError(f"TCP 6000 login 响应长度无效：{len(payload)}")
            login_result = struct.unpack("<I", payload)[0]
            if login_result != 0:
                raise TunnelError(f"TCP 6000 login 失败，result={login_result}")

            self._send_json(
                {
                    "sequence": 0,
                    "mtype": 12291,
                    "req": {
                        "t_av": 1,
                        "mtype": 12289,
                        "peer_t": 3,
                        "pid": uuid.uuid4().hex[:8],
                        "ver": "",
                    },
                }
            )
            response = self._json_receive()
            if response.get("mtype") != 12291 or response.get("result") != 0:
                result = response.get("result")
                result_str = str(result) if type(result) is int else "missing/invalid"
                raise TunnelError(f"TCP 6000 setup 失败，result={result_str}")
            return self
        except BaseException:
            raw.close()
            self.close()
            raise

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            finally:
                self.sock = None

    def __exit__(self, *args: Any) -> None:
        self.close()

    def _send(self, magic: int, payload: bytes) -> None:
        assert self.sock is not None
        self.sock.settimeout(self._remaining())
        header = struct.pack("<IIII", len(payload), magic, self.frame_sequence, 0)
        self.frame_sequence += 1
        self.sock.sendall(header)
        if payload:
            self.sock.sendall(payload)

    def _send_json(self, message: dict[str, Any], binary: bytes = b"") -> None:
        payload = json.dumps(message, separators=(",", ":")).encode("utf-8")
        if binary:
            payload += b"\n\n" + binary
        self._send(self.CTRL_TX, payload)

    def _read_exact(self, count: int) -> bytes:
        assert self.sock is not None
        data = bytearray()
        while len(data) < count:
            self.sock.settimeout(self._remaining())
            part = self.sock.recv(count - len(data))
            if not part:
                raise TunnelError("TCP 6000 连接已关闭")
            data.extend(part)
        return bytes(data)

    def _receive(self) -> tuple[int, bytes]:
        size, magic, _, _ = struct.unpack("<IIII", self._read_exact(16))
        if size > self.MAX_FRAME:
            raise TunnelError("TCP 6000 响应帧超出上限")
        low24 = magic & 0x00FFFFFF
        if low24 not in (self.LOGIN_RX_MASK, self.CTRL_RX_MASK, self.MARKER_MASK):
            raise TunnelError(f"TCP 6000 响应帧类型无效：0x{magic:08x}")
        return magic, self._read_exact(size)

    def _packet_receive(self) -> tuple[dict[str, Any], bytes]:
        for _ in range(64):
            magic, payload = self._receive()
            low24 = magic & 0x00FFFFFF
            if low24 == self.MARKER_MASK:
                continue
            if low24 != self.CTRL_RX_MASK:
                raise TunnelError(f"TCP 6000 非预期响应类型：0x{magic:08x}")
            text, _, binary = payload.partition(b"\n\n")
            try:
                message = json.loads(text)
            except (ValueError, UnicodeError):
                raise TunnelError("TCP 6000 JSON 响应无效") from None
            if not isinstance(message, dict):
                raise TunnelError("TCP 6000 JSON 响应无效")
            return message, binary
        raise TunnelError("TCP 6000 非预期响应过多")

    def _json_receive(self) -> dict[str, Any]:
        message, binary = self._packet_receive()
        if binary:
            raise TunnelError("TCP 6000 非预期二进制数据")
        return message

    def read_archive_member(
        self,
        remote_path: str,
        member: str,
        *,
        max_bytes: int = 4 * 1024 * 1024,
    ) -> bytes | None:
        """Read a single safe member (e.g. Metadata/plate_1.png) inside a remote 3MF via cmdtype 2."""
        if (
            not isinstance(member, str)
            or not member
            or member.startswith("/")
            or "\\" in member
            or ".." in member.split("/")
            or "#" in member
            or any(ord(c) < 32 or ord(c) == 127 for c in member)
        ):
            raise TunnelError("归档成员路径无效")
        self.command_sequence += 1
        sequence = self.command_sequence
        self._send_json(
            {
                "mtype": 12289,
                "cmdtype": 2,
                "sequence": sequence,
                "req": {"paths": [f"{remote_path}#{member}"]},
            }
        )
        buf = bytearray()
        for _ in range(10000):
            reply, binary = self._packet_receive()
            if reply.get("cmdtype") != 2 or reply.get("sequence") != sequence:
                continue
            res = reply.get("result")
            if type(res) is not int:
                raise TunnelError("TCP 6000 成员读取响应缺少结果码")
            if res in (2, 14):
                # 14: member absent in archive; 2: firmware refused read (e.g. internal history).
                return None
            if res not in (0, 1):
                raise TunnelError(f"TCP 6000 成员读取失败，result={res}")
            if binary:
                if len(buf) + len(binary) > max_bytes:
                    raise TunnelError("归档成员体积超出安全上限")
                buf.extend(binary)
            if res == 0:
                return bytes(buf)
        raise TunnelError("TCP 6000 归档成员分块超限")

    def _reply(self, command: int, sequence: int) -> dict[str, Any]:
        for _ in range(128):
            response = self._json_receive()
            if response.get("cmdtype") == command and response.get("sequence") == sequence:
                if type(response.get("result")) is not int:
                    raise TunnelError("TCP 6000 响应缺少结果码")
                return response
        raise TunnelError("TCP 6000 未收到匹配的命令响应")

    def _request(self, command: int, request: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if command not in (1, 3, 5, 7):
            raise TunnelError("不允许的 TCP 6000 命令")
        self.command_sequence += 1
        sequence = self.command_sequence
        self._send_json(
            {"mtype": 12289, "cmdtype": command, "sequence": sequence, "req": request}
        )
        return sequence, self._reply(command, sequence)

    def media_ability(self) -> dict[str, Any]:
        _, response = self._request(
            7, {"api_version": 3, "peer": "studio", "peer_t": 3}
        )
        if response["result"] != 0:
            raise TunnelError(f"REQUEST_MEDIA_ABILITY 失败，result={response['result']}")
        reply = response.get("reply")
        if not isinstance(reply, dict):
            raise TunnelError("REQUEST_MEDIA_ABILITY 响应结构无效")
        return reply

    def list_entries(self, *, storage: str, kind: str = "model") -> list[dict[str, Any]]:
        storage = validate_storage(storage)
        if kind not in VALID_KINDS:
            raise TunnelError("不支持的列表类型")
        wire_storage = _list_wire_storage(storage, kind)
        sequence, response = self._request(
            1,
            {
                "type": kind,
                "api_version": 2,
                "notify": "DETAIL",
                "storage": wire_storage,
            },
        )
        entries: list[dict[str, Any]] = []
        for _ in range(128):
            res = response["result"]
            if res == 17 and storage == "external":
                raise TunnelError(
                    "外置存储（U 盘/udisk）未挂载或不可用（result=17）；"
                    "请检查打印机 U 盘，或显式传 --storage internal 使用内置存储"
                )
            if res not in (0, 1):
                raise TunnelError(f"LIST_INFO 失败，storage={storage}, result={res}")
            files = (response.get("reply") or {}).get("file_lists")
            if not isinstance(files, list) or any(not isinstance(f, dict) for f in files):
                raise TunnelError("LIST_INFO 响应结构无效")
            entries.extend(files)
            if res == 0:
                return entries
            response = self._reply(1, sequence)
        raise TunnelError("LIST_INFO 响应数量超过上限")

    def upload_raw(
        self,
        source: Path,
        remote_name: str,
        *,
        storage: str,
        max_bytes: int = 200 * 1024 * 1024,
    ) -> dict[str, Any]:
        storage = validate_storage(storage)
        if not is_safe_model_basename(remote_name):
            raise TunnelError("上传文件名无效")
        if not source.is_file():
            raise TunnelError("上传源文件不存在")
        file_size = source.stat().st_size
        if not 0 < file_size <= max_bytes:
            raise TunnelError(f"上传文件大小须在 1 字节到 {max_bytes // (1024 * 1024)} MiB 之间")

        ability = self.media_ability()
        wire_storage = _upload_wire_storage(storage)
        supported = ability.get("upload_storage", ability.get("storage", []))
        if wire_storage not in supported:
            if storage == "external":
                raise TunnelError(
                    "打印机未报告外置存储（udisk）上传能力；"
                    "请检查 U 盘连接，或显式传 --storage internal 使用内置存储"
                )
            raise TunnelError(f"打印机未报告 {wire_storage} 上传能力")

        before = self.list_entries(storage=storage, kind="model")
        if any(
            item.get("name") == remote_name
            or str(item.get("path", "")).rsplit("/", 1)[-1] == remote_name
            for item in before
        ):
            raise TunnelError("远程同名文件已存在，拒绝覆盖")

        sequence, response = self._request(
            5,
            {
                "type": "model",
                "storage": wire_storage,
                "path": remote_name,
                "total": file_size,
            },
        )
        if response["result"] == 17 and storage == "external":
            raise TunnelError(
                "外置存储（U 盘/udisk）未挂载或不可用（result=17）；"
                "请检查打印机 U 盘，或显式传 --storage internal 使用内置存储"
            )
        if response["result"] != 1:
            raise TunnelError(
                f"FILE_UPLOAD 初始化失败或文件已存在，storage={wire_storage}, result={response['result']}"
            )

        parameters = response.get("reply") or {}
        kb = parameters.get("chunk_size")
        offset = parameters.get("offset")
        if type(kb) is not int or not 1 <= kb <= 4096 or offset != 0:
            raise TunnelError("FILE_UPLOAD 分块参数无效；不支持续传")

        chunk_size = kb * 1024
        md5_hasher = hashlib.md5()
        fragments = 0
        pos = 0
        with source.open("rb") as in_stream:
            while pos < file_size:
                chunk = in_stream.read(min(chunk_size, file_size - pos))
                if not chunk:
                    raise TunnelError("上传源文件读取提前结束")
                md5_hasher.update(chunk)
                req: dict[str, Any] = {"offset": pos, "size": len(chunk)}
                pos += len(chunk)
                if pos == file_size:
                    req["file_md5"] = md5_hasher.hexdigest()
                # P2S requires all fragments sent back-to-back in one pipeline (no per-chunk wait).
                self._send_json(
                    {
                        "mtype": 12289,
                        "cmdtype": 5,
                        "sequence": sequence,
                        "frag_id": fragments,
                        "req": req,
                    },
                    chunk,
                )
                fragments += 1
        digest = md5_hasher.hexdigest()

        for _ in range(128):
            response = self._reply(5, sequence)
            if response["result"] != 1:
                break
        if response["result"] != 0:
            raise TunnelError(
                f"FILE_UPLOAD 完成失败，storage={wire_storage}, result={response['result']}"
            )
        return {
            "bytes": file_size,
            "md5": digest,
            "chunk_bytes": chunk_size,
            "fragments": fragments,
            "wire_storage": wire_storage,
            "media_ability": ability,
        }

    def delete_raw(self, remote_path: str) -> None:
        if remote_path.startswith(_PROTECTED_PREFIXES):
            raise TunnelError("拒绝删除打印机出厂内置示例模型")
        _, response = self._request(3, {"paths": [remote_path]})
        if response["result"] != 0:
            raise TunnelError(f"FILE_DEL 被设备拒绝，result={response['result']}")

    def start_download_raw(
        self,
        remote_path: str,
        *,
        expected_size: int | None = None,
        max_bytes: int = MAX_DOWNLOAD_BYTES,
    ) -> tuple[bytes, bool, Iterator[bytes]]:
        """Start TCP 6000 cmdtype 4 download and pre-read the first chunk.

        Pre-reading the first packet ensures firmware refusal (result != 0/1) is surfaced
        before HTTP response headers are committed.
        """
        if type(expected_size) is int and expected_size > max_bytes:
            raise TunnelError(f"下载文件大小超出上限（{max_bytes // (1024 * 1024)} MiB）")

        self.command_sequence += 1
        sequence = self.command_sequence
        self._send_json(
            {
                "mtype": 12289,
                "cmdtype": 4,
                "sequence": sequence,
                "req": {"path": remote_path, "offset": 0},
            }
        )

        digest = hashlib.md5()
        received = 0

        def _read_next_packet() -> tuple[bytes, bool]:
            nonlocal received
            for _ in range(128):
                reply, binary = self._packet_receive()
                if reply.get("cmdtype") != 4 or reply.get("sequence") != sequence:
                    continue
                res = reply.get("result")
                if type(res) is not int or res not in (0, 1):
                    raise TunnelError(
                        f"下载被设备拒绝（result={res}）；该固件可能禁止读取此存储路径"
                    )
                info = reply.get("reply") or {}
                if info.get("offset", received) != received or (
                    "size" in info and info["size"] != len(binary)
                ):
                    raise TunnelError("下载分块偏移或长度不匹配")
                received += len(binary)
                if received > max_bytes:
                    raise TunnelError("下载体积超过安全上限")
                if binary:
                    digest.update(binary)
                if res == 0:
                    if "total" in info and info["total"] != received:
                        raise TunnelError("下载总长度不匹配")
                    checksum = info.get("file_md5")
                    if not isinstance(checksum, str) or digest.hexdigest() != checksum.lower():
                        raise TunnelError("下载 MD5 校验失败或缺失")
                    if type(expected_size) is int and expected_size != received:
                        raise TunnelError("下载大小与列表不一致")
                    return binary, True
                return binary, False
            raise TunnelError("TCP 6000 下载等待数据包超限")

        first_chunk, finished = _read_next_packet()

        def _rest_chunks() -> Iterator[bytes]:
            if finished:
                return
            for _ in range(100000):
                chunk, done = _read_next_packet()
                if chunk:
                    yield chunk
                if done:
                    return
            raise TunnelError("下载分块数量超限")

        return first_chunk, finished, _rest_chunks()


def verify_model_entry(
    entries: list[dict[str, Any]],
    name: str,
    *,
    storage: str,
    expected_size: int | None = None,
) -> dict[str, Any]:
    """Locate a unique verified model entry under the expected storage prefix."""
    storage = validate_storage(storage)
    matches = [
        entry
        for entry in entries
        if entry.get("name") == name
        or str(entry.get("path", "")).rsplit("/", 1)[-1] == name
    ]
    if len(matches) != 1:
        raise TunnelError(f"在 {storage} 存储中未找到唯一匹配文件：{name}")
    entry = matches[0]
    path = _validate_remote_path(entry.get("path"), storage=storage, kind="model")
    if path.rsplit("/", 1)[-1] != name:
        raise TunnelError("LIST_INFO 路径文件名不匹配")
    size = entry.get("size")
    if type(size) is not int or size <= 0:
        raise TunnelError("LIST_INFO 文件大小无效")
    if expected_size is not None and size != expected_size:
        raise TunnelError(
            f"LIST_INFO 文件大小与本地不匹配：expected={expected_size}, actual={size}"
        )
    return {
        "name": name,
        "size": size,
        "path": path,
        "url": "file://" + path,
        "storage": storage,
    }


def list_storage_entries(
    config: PrinterLanConfig,
    *,
    storage: str,
    kind: str = "model",
    timeout: float = 15.0,
) -> list[dict[str, Any]]:
    """Read-only TCP 6000 file listing with retry on transient connection/framing errors."""
    storage = validate_storage(storage)
    last_exc: Exception | None = None
    for attempt in range(3):
        try:
            with P2STunnelClient(config, timeout=timeout) as client:
                return client.list_entries(storage=storage, kind=kind)
        except (TunnelError, OSError) as exc:
            last_exc = exc
            # Do not retry deterministic storage-unmounted errors (result=17).
            if isinstance(exc, TunnelError) and "result=17" in str(exc):
                raise
            if attempt == 2:
                raise
            time.sleep(0.5)
    assert last_exc is not None
    raise last_exc


def upload_and_verify_model(
    config: PrinterLanConfig,
    source: Path,
    remote_name: str,
    *,
    storage: str,
    timeout: float = 60.0,
    max_bytes: int = 200 * 1024 * 1024,
) -> dict[str, Any]:
    """Upload a sliced model over TCP 6000 and verify it on a fresh TLS session."""
    storage = validate_storage(storage)
    with P2STunnelClient(config, timeout=timeout, total_timeout=max(180.0, timeout * 3)) as client:
        raw_res = client.upload_raw(source, remote_name, storage=storage, max_bytes=max_bytes)

    failures: list[str] = []
    verified: dict[str, Any] | None = None
    for attempt in range(2):
        try:
            entries = list_storage_entries(config, storage=storage, kind="model", timeout=15.0)
            verified = verify_model_entry(
                entries,
                remote_name,
                storage=storage,
                expected_size=raw_res["bytes"],
            )
            break
        except (TunnelError, OSError) as exc:
            failures.append(f"第 {attempt + 1} 次：{exc}")
            time.sleep(0.5)

    if verified is None:
        raise TunnelError(
            f"上传到 {storage} 已收到完成应答，但独立复核失败；"
            + "；".join(failures)
            + f"；请用 files --storage {storage} 核查，勿盲目重传"
        )

    return {
        "transport": "TCP6000",
        "storage": storage,
        "wire_storage": raw_res["wire_storage"],
        "remote_path": verified["path"],
        "bytes": raw_res["bytes"],
        "md5": raw_res["md5"],
        "verified_fresh_connection": True,
        "verification_attempts": attempt + 1,
        "verification_warnings": failures,
    }


def delete_storage_entry(
    config: PrinterLanConfig,
    target: str,
    *,
    storage: str,
    kind: str = "model",
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Delete a file over TCP 6000 and confirm disappearance on a fresh listing."""
    storage = validate_storage(storage)
    entries = list_storage_entries(config, storage=storage, kind=kind, timeout=timeout)
    matches = [
        entry
        for entry in entries
        if entry.get("path") == target
        or entry.get("name") == target
        or str(entry.get("path", "")).rsplit("/", 1)[-1] == target
    ]
    if len(matches) != 1:
        raise TunnelError(f"在 {storage} 存储的 {kind} 列表中未找到唯一匹配文件：{target}")
    entry = matches[0]
    full_path = _validate_remote_path(entry.get("path"), storage=storage, kind=kind)
    if full_path.startswith(_PROTECTED_PREFIXES):
        raise TunnelError("拒绝删除打印机出厂内置示例模型")

    with P2STunnelClient(config, timeout=timeout) as client:
        client.delete_raw(full_path)

    remaining = list_storage_entries(config, storage=storage, kind=kind, timeout=timeout)
    if any(item.get("path") == full_path for item in remaining):
        raise TunnelError("FILE_DEL 应答成功，但文件仍在列表中；未重试")
    return {
        "transport": "TCP6000",
        "storage": storage,
        "kind": kind,
        "remote_path": full_path,
        "deleted": True,
        "verified_by_listing": True,
    }


def fetch_model_archive_members(
    config: PrinterLanConfig,
    remote_name: str,
    members: list[str],
    *,
    storage: str = "external",
    timeout: float = 15.0,
    max_bytes: int = 4 * 1024 * 1024,
) -> tuple[dict[str, Any], dict[str, bytes | None]]:
    """Resolve a remote .gcode.3mf and fetch requested ZIP members in one TCP 6000 session."""
    storage = validate_storage(storage)
    if not is_safe_model_basename(remote_name):
        raise TunnelError("文件名必须为安全的 .gcode.3mf 基名")
    last_exc: Exception | None = None
    for attempt in range(2):
        try:
            with P2STunnelClient(config, timeout=timeout) as client:
                entries = client.list_entries(storage=storage, kind="model")
                verified = verify_model_entry(entries, remote_name, storage=storage)
                raw_entry = next(
                    (
                        e
                        for e in entries
                        if e.get("path") == verified["path"]
                    ),
                    {},
                )
                meta = {
                    **verified,
                    "mtime": raw_entry.get("time") if type(raw_entry.get("time")) is int else None,
                }
                fetched: dict[str, bytes | None] = {}
                for member in members:
                    fetched[member] = client.read_archive_member(
                        verified["path"], member, max_bytes=max_bytes
                    )
                return meta, fetched
        except (TunnelError, OSError) as exc:
            last_exc = exc
            # Do not retry deterministic missing file / unmounted storage errors.
            if isinstance(exc, TunnelError) and (
                "未找到唯一匹配文件" in str(exc) or "result=17" in str(exc)
            ):
                raise
            if attempt == 1:
                raise
            time.sleep(0.3)
    assert last_exc is not None
    raise last_exc


def resolve_storage_entry(
    entries: list[dict[str, Any]],
    *,
    storage: str,
    kind: str,
    target: str | None = None,
    latest: bool = False,
) -> dict[str, Any]:
    """Resolve and path-validate a single entry by name/path or newest mtime."""
    storage = validate_storage(storage)
    if kind not in VALID_KINDS:
        raise TunnelError("不支持的文件类型")

    if latest and not target:
        valid_entries = [
            e
            for e in entries
            if isinstance(e, dict)
            and isinstance(e.get("path"), str)
            and type(e.get("size")) is int
            and e["size"] > 0
        ]
        if not valid_entries:
            raise TunnelError(f"在 {storage} 存储的 {kind} 列表中未找到可下载文件")
        valid_entries.sort(
            key=lambda e: (
                int(e.get("time") or 0) if str(e.get("time") or "").isdigit() else 0,
                str(e.get("name") or e.get("path") or ""),
            ),
            reverse=True,
        )
        entry = valid_entries[0]
    else:
        if not target:
            raise TunnelError("必须指定要下载的文件名/路径，或传 latest=true")
        matches = [
            e
            for e in entries
            if e.get("path") == target
            or e.get("name") == target
            or str(e.get("path", "")).rsplit("/", 1)[-1] == target
        ]
        if len(matches) != 1:
            raise TunnelError(f"在 {storage} 存储的 {kind} 列表中未找到唯一匹配文件：{target}")
        entry = matches[0]

    full_path = _validate_remote_path(entry.get("path"), storage=storage, kind=kind)
    size = entry.get("size")
    if type(size) is not int or size <= 0:
        raise TunnelError("LIST_INFO 文件大小无效")
    name = str(entry.get("name") or "").strip() or full_path.rsplit("/", 1)[-1]
    if "/" in name or "\\" in name or ".." in name:
        name = full_path.rsplit("/", 1)[-1]
    return {
        "name": name,
        "path": full_path,
        "size": size,
        "storage": storage,
        "kind": kind,
        "mtime": entry.get("time") if type(entry.get("time")) is int else None,
        "model_name": str(entry.get("model_name") or "").strip() or None,
        "duration_ms": entry.get("duration_ms") if type(entry.get("duration_ms")) is int else None,
    }


class DownloadStream:
    """Explicitly closable TCP 6000 download stream with completion/error tracking."""

    def __init__(
        self,
        *,
        client: P2STunnelClient | None,
        first_chunk: bytes,
        finished: bool,
        rest_iter: Iterator[bytes],
    ):
        self._client = client
        self._first_chunk = first_chunk
        self._finished = finished
        self._rest_iter = rest_iter
        self._closed = False
        self.completed = False
        self.bytes_sent = 0
        self.error: str | None = None
        if finished and self._client is not None:
            self._client.close()
            self._client = None

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._client is not None:
            try:
                self._client.close()
            finally:
                self._client = None

    def __iter__(self) -> Iterator[bytes]:
        try:
            if self._first_chunk:
                self.bytes_sent += len(self._first_chunk)
                yield self._first_chunk
            if not self._finished:
                for chunk in self._rest_iter:
                    if chunk:
                        self.bytes_sent += len(chunk)
                        yield chunk
            self.completed = True
        except Exception as exc:
            self.error = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            self.close()


def open_storage_download_stream(
    config: PrinterLanConfig,
    *,
    storage: str,
    kind: str = "timelapse",
    target: str | None = None,
    latest: bool = False,
    timeout: float = 30.0,
    total_timeout: float = 600.0,
    max_bytes: int = MAX_DOWNLOAD_BYTES,
) -> tuple[dict[str, Any], DownloadStream]:
    """Open a verified TCP 6000 cmdtype 4 streaming download with deterministic socket ownership."""
    storage = validate_storage(storage)
    client = P2STunnelClient(config, timeout=timeout, total_timeout=total_timeout)
    try:
        client.__enter__()
        entries = client.list_entries(storage=storage, kind=kind)
        meta = resolve_storage_entry(
            entries,
            storage=storage,
            kind=kind,
            target=target,
            latest=latest,
        )
        first_chunk, finished, rest_iter = client.start_download_raw(
            meta["path"],
            expected_size=meta["size"],
            max_bytes=max_bytes,
        )
    except BaseException:
        client.close()
        raise

    stream = DownloadStream(
        client=client,
        first_chunk=first_chunk,
        finished=finished,
        rest_iter=rest_iter,
    )
    return meta, stream
