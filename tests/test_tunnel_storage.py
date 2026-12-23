# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit tests for P2S/H2/X2 TCP 6000 external (udisk) and internal (emmc) storage client."""

from __future__ import annotations

import hashlib
import json
import socket
import struct
import threading
from pathlib import Path
from typing import Any

import pytest
from bambu_lan_cli.config import Config as PrinterLanConfig
from bambu_lan_cli.tunnel import TunnelError

from bambu_print_gateway import tunnel_storage as ts

from .conftest import TEST_PRINTER_CODE, TEST_PRINTER_HOST, TEST_PRINTER_SERIAL


def _lan_cfg() -> PrinterLanConfig:
    return PrinterLanConfig(
        host=TEST_PRINTER_HOST,
        serial=TEST_PRINTER_SERIAL,
        access_code=TEST_PRINTER_CODE,
        model="p2s",
    )


def _pack_frame(magic: int, payload: bytes, seq: int = 0) -> bytes:
    return struct.pack("<IIII", len(payload), magic, seq, 0) + payload


def _read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        part = sock.recv(n - len(buf))
        if not part:
            raise EOFError("closed")
        buf.extend(part)
    return bytes(buf)


class _MockP2S6000Server:
    """In-memory TCP 6000 protocol simulator (plain socket with stubbed TLS wrap)."""

    def __init__(
        self,
        *,
        external_files: list[dict[str, Any]] | None = None,
        internal_files: list[dict[str, Any]] | None = None,
        upload_storage: list[str] | None = None,
        usb_mounted: bool = True,
        list_magic: int = 0x0002013F,
    ):
        self.external_files = list(external_files or [])
        self.internal_files = list(internal_files or [])
        self.upload_storage = list(
            upload_storage if upload_storage is not None else ["emmc", "udisk"]
        )
        self.usb_mounted = usb_mounted
        self.list_magic = list_magic
        self.seen_requests: list[dict[str, Any]] = []
        self.uploaded_blobs: dict[str, bytes] = {}
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._workers = []
        try:
            self._server.bind(("127.0.0.1", 0))
        except PermissionError:
            self._server.close()
            self._server = None
            return
        self.port = self._server.getsockname()[1]
        self._server.listen(8)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        self._server.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self._server.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, conn: socket.socket) -> None:
        conn.settimeout(5.0)
        seq_out = 0
        upload_state: dict[str, Any] | None = None
        try:
            # 1. Login frame
            sz, mg, _, _ = struct.unpack("<IIII", _read_exact(conn, 16))
            assert mg == 0x0101013F
            login_body = _read_exact(conn, sz)
            assert login_body == b"bblp\0\0\0\0" + TEST_PRINTER_CODE.encode("ascii")
            conn.sendall(_pack_frame(0x0001013F, struct.pack("<I", 0), seq_out))
            seq_out += 1

            # 2. Setup + RPC loop
            while True:
                sz, mg, _, _ = struct.unpack("<IIII", _read_exact(conn, 16))
                body = _read_exact(conn, sz)
                text, sep, binary = body.partition(b"\n\n")
                msg = json.loads(text)
                if msg.get("mtype") == 12291:
                    reply = {"mtype": 12291, "result": 0, "sequence": msg.get("sequence", 0)}
                    conn.sendall(_pack_frame(0x0002013F, json.dumps(reply).encode(), seq_out))
                    seq_out += 1
                    continue

                cmd = msg.get("cmdtype")
                seq = msg.get("sequence")
                req = msg.get("req") or {}
                if cmd != 5 or "frag_id" not in msg:
                    self.seen_requests.append({"cmdtype": cmd, "req": req})

                if cmd == 7:
                    reply = {
                        "cmdtype": 7,
                        "mtype": 12289,
                        "result": 0,
                        "sequence": seq,
                        "reply": {
                            "api_version": 3,
                            "storage": list(self.upload_storage),
                            "upload_storage": list(self.upload_storage),
                        },
                    }
                    conn.sendall(_pack_frame(0x0002013F, json.dumps(reply).encode(), seq_out))
                    seq_out += 1
                elif cmd == 1:
                    st = req.get("storage", "")
                    if st in ("", "external"):
                        if not self.usb_mounted:
                            reply = {"cmdtype": 1, "mtype": 12289, "result": 17, "sequence": seq}
                        else:
                            reply = {
                                "cmdtype": 1,
                                "mtype": 12289,
                                "result": 0,
                                "sequence": seq,
                                "reply": {"file_lists": list(self.external_files)},
                            }
                    else:
                        reply = {
                            "cmdtype": 1,
                            "mtype": 12289,
                            "result": 0,
                            "sequence": seq,
                            "reply": {"file_lists": list(self.internal_files)},
                        }
                    conn.sendall(_pack_frame(self.list_magic, json.dumps(reply).encode(), seq_out))
                    seq_out += 1
                elif cmd == 5 and "frag_id" not in msg:
                    st = req.get("storage")
                    if st == "udisk" and not self.usb_mounted:
                        reply = {"cmdtype": 5, "mtype": 12289, "result": 17, "sequence": seq}
                        conn.sendall(_pack_frame(0x0002013F, json.dumps(reply).encode(), seq_out))
                        seq_out += 1
                        continue
                    upload_state = {
                        "storage": st,
                        "path": req["path"],
                        "total": req["total"],
                        "buf": bytearray(),
                        "seq": seq,
                    }
                    reply = {
                        "cmdtype": 5,
                        "mtype": 12289,
                        "result": 1,
                        "sequence": seq,
                        "reply": {"chunk_size": 1, "offset": 0},
                    }
                    conn.sendall(_pack_frame(0x0002013F, json.dumps(reply).encode(), seq_out))
                    seq_out += 1
                elif cmd == 5 and "frag_id" in msg:
                    assert upload_state is not None
                    upload_state["buf"].extend(binary)
                    if "file_md5" in req:
                        raw = bytes(upload_state["buf"])
                        assert len(raw) == upload_state["total"]
                        assert hashlib.md5(raw).hexdigest() == req["file_md5"]
                        name = upload_state["path"]
                        if upload_state["storage"] == "udisk":
                            full = f"/media/usb0/{name}"
                            self.external_files.append({"name": name, "path": full, "size": len(raw)})
                        else:
                            full = f"/userdata/model/history/{name}"
                            self.internal_files.append({"name": name, "path": full, "size": len(raw)})
                        self.uploaded_blobs[full] = raw
                        reply = {"cmdtype": 5, "mtype": 12289, "result": 0, "sequence": seq}
                        conn.sendall(_pack_frame(0x0002013F, json.dumps(reply).encode(), seq_out))
                        seq_out += 1
                        upload_state = None
                elif cmd == 3:
                    del_paths = set(req.get("paths") or [])
                    self.external_files = [
                        e for e in self.external_files if e.get("path") not in del_paths
                    ]
                    self.internal_files = [
                        e for e in self.internal_files if e.get("path") not in del_paths
                    ]
                    reply = {"cmdtype": 3, "mtype": 12289, "result": 0, "sequence": seq}
                    conn.sendall(_pack_frame(0x0002013F, json.dumps(reply).encode(), seq_out))
                    seq_out += 1
        except (EOFError, OSError):
            pass
        finally:
            conn.close()

    def close(self) -> None:
        if self._server is None:
            for worker in self._workers:
                worker.join(timeout=2.0)
            return
        self._stop.set()
        self._server.close()
        self._thread.join(timeout=2.0)


def _patch_plain_tcp(monkeypatch, server: _MockP2S6000Server) -> None:
    orig_connect = socket.create_connection

    def fake_connect(_addr, timeout=None):
        if server._server is not None:
            return orig_connect(("127.0.0.1", server.port), timeout=timeout)
        # Run the same framed protocol over a connected pair on hosts that forbid bind().
        client, peer = socket.socketpair()
        client.settimeout(timeout)
        worker = threading.Thread(target=server._handle_conn, args=(peer,), daemon=True)
        server._workers.append(worker)
        worker.start()
        return client

    monkeypatch.setattr(ts.socket, "create_connection", fake_connect)
    monkeypatch.setattr(ts.ssl.SSLContext, "wrap_socket", lambda self, sock, **_kw: sock)


def test_list_accepts_dirty_top_byte_ctrl_magic(monkeypatch):
    srv = _MockP2S6000Server(
        internal_files=[{"name": "a.gcode.3mf", "path": "/userdata/model/history/a.gcode.3mf", "size": 123}],
        list_magic=0x0B02013F,  # Real P2S 01.03.00.00 dirty top byte observed live
    )
    try:
        _patch_plain_tcp(monkeypatch, srv)
        items = ts.list_storage_entries(_lan_cfg(), storage="internal", kind="model")
        assert len(items) == 1
        assert items[0]["path"] == "/userdata/model/history/a.gcode.3mf"
    finally:
        srv.close()


def test_upload_and_delete_external_udisk(monkeypatch, tmp_path: Path):
    srv = _MockP2S6000Server(
        external_files=[{"name": "示例料盘.gcode.3mf", "path": "/media/usb0/示例料盘.gcode.3mf", "size": 999}],
    )
    try:
        _patch_plain_tcp(monkeypatch, srv)
        sample = tmp_path / "part.gcode.3mf"
        sample.write_bytes(b"PK\x03\x04" + b"x" * 2500)

        res = ts.upload_and_verify_model(
            _lan_cfg(), sample, "gw-test-part.gcode.3mf", storage="external"
        )
        assert res["transport"] == "TCP6000"
        assert res["storage"] == "external"
        assert res["wire_storage"] == "udisk"
        assert res["remote_path"] == "/media/usb0/gw-test-part.gcode.3mf"
        assert res["verified_fresh_connection"] is True
        assert "/media/usb0/gw-test-part.gcode.3mf" in srv.uploaded_blobs
        # Internal eMMC must remain completely untouched
        assert srv.internal_files == []

        # Verify LIST_INFO used "" for external (not "udisk")
        list_reqs = [r["req"] for r in srv.seen_requests if r["cmdtype"] == 1]
        assert list_reqs and all(r["storage"] == "" for r in list_reqs)

        # Delete from external USB and confirm verified removal
        del_res = ts.delete_storage_entry(_lan_cfg(), "gw-test-part.gcode.3mf", storage="external")
        assert del_res["deleted"] is True
        assert del_res["verified_by_listing"] is True
        remaining = ts.list_storage_entries(_lan_cfg(), storage="external")
        assert [e["name"] for e in remaining] == ["示例料盘.gcode.3mf"]
    finally:
        srv.close()


def test_external_usb_unmounted_returns_clear_error(monkeypatch):
    srv = _MockP2S6000Server(usb_mounted=False)
    try:
        _patch_plain_tcp(monkeypatch, srv)
        with pytest.raises(TunnelError, match="result=17"):
            ts.list_storage_entries(_lan_cfg(), storage="external")
    finally:
        srv.close()


def test_refuses_deleting_factory_builtin_models(monkeypatch):
    srv = _MockP2S6000Server(
        internal_files=[{"name": "3DBenchy.gcode.3mf", "path": "/userdata/model/bbl/3DBenchy.gcode.3mf", "size": 1000}],
    )
    try:
        _patch_plain_tcp(monkeypatch, srv)
        with pytest.raises(TunnelError, match="内置示例模型"):
            ts.delete_storage_entry(_lan_cfg(), "3DBenchy.gcode.3mf", storage="internal")
    finally:
        srv.close()
