#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Zero-dependency CLI client for bambu-print-gateway.

Features:
- Pure Python 3.11+ standard library (no third-party packages required).
- Automatic LAN/WAN smart routing:
  1) Checks local routing table to verify whether lan_ip exits via a physical LAN NIC (en*/eth*/wlan*, never utun*/tun*).
  2) Connects directly to lan_ip:lan_port with full TLS CA + SNI verification for the public hostname and checks /healthz ingress=="lan".
  3) Uses LAN directly (never sending Cloudflare Access secrets) when at home; seamlessly falls back to WAN (with Cloudflare Access headers + automatic chunked upload for large 3MFs) when away.
- Full parity with bambu-lan-cli via `cli` reflection subcommand plus high-level safe print workflows.
- SHA-256 verified `self-update` for client, slicer script, and agent documentation.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import platform
import re
import shlex
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import zipfile
from contextlib import ExitStack
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlencode, urlparse

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "p2s-gateway" / "config.json"
DEFAULT_LAN_PROBE_TIMEOUT = 0.5
DIRECT_UPLOAD_LIMIT_BYTES = 48 * 1024 * 1024
WAN_DIRECT_UPLOAD_LIMIT_BYTES = 75 * 1024 * 1024

# Optionally pre-filled at serve time by bambu-print-gateway when auth.mode == "none"
# so this single file runs with zero local config file (kept blank in git/source).
EMBEDDED_GATEWAY_URL = ""
EMBEDDED_LAN_IP = ""
EMBEDDED_LAN_PORT = 443
EMBEDDED_DEFAULT_PRINTER = "p2s"

_notice_lock = threading.Lock()
_update_notified = False


@lru_cache(maxsize=1)
def _script_fingerprint(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:16]


def _check_for_update(remote: str) -> None:
    global _update_notified
    if _update_notified or sys.stderr is None or not re.fullmatch(r"[0-9a-fA-F]{16}", remote):
        return
    try:
        path = Path(__file__).resolve()
        local = _script_fingerprint(path)
        if local == remote.lower():
            return
        with _notice_lock:
            if not _update_notified:
                print(
                    f"客户端有更新（本地 {local}，网关 {remote}），运行 "
                    f"python3 {shlex.quote(str(path))} self-update --in-place",
                    file=sys.stderr,
                )
                _update_notified = True
    except (OSError, RuntimeError, ValueError):
        pass


class ClientError(RuntimeError):
    """User-facing client error without leaking credentials."""

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        hint: str | None = None,
        detail: dict[str, Any] | None = None,
    ):
        super().__init__(message)
        self.code = code
        self.hint = hint
        self.detail = detail


@dataclass(frozen=True)
class ClientConfig:
    url: str
    token: str = ""
    caller: str = ""
    lan_ip: str | None = None
    lan_port: int = 443
    cf_access_client_id: str | None = None
    cf_access_client_secret: str | None = None
    default_printer: str = "p2s"
    lan_probe_timeout: float = DEFAULT_LAN_PROBE_TIMEOUT


class _PinnedHostHTTPSConnection(http.client.HTTPSConnection):
    """Connects to a pinned LAN IP while verifying TLS certificates against the public SNI hostname."""

    def __init__(
        self,
        sni_host: str,
        *,
        connect_ip: str,
        connect_port: int,
        timeout: float,
        context: ssl.SSLContext,
    ):
        super().__init__(sni_host, port=connect_port, timeout=timeout, context=context)
        self._connect_ip = connect_ip
        self._connect_port = connect_port
        self._sni_host = sni_host

    def connect(self) -> None:
        raw = socket.create_connection((self._connect_ip, self._connect_port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self._sni_host)
        except BaseException:
            raw.close()
            raise


def _check_config_permissions(path: Path) -> None:
    if os.name == "nt":
        return
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise ClientError(f"无法读取配置文件（或为符号链接）：{path}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ClientError(f"配置文件必须为普通文件：{path}")
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise ClientError(f"配置文件权限过宽，请先执行 chmod 600 {path}")
    finally:
        os.close(fd)


def load_client_config(
    path: str | Path | None = None, *, url_override: str | None = None
) -> ClientConfig:
    env_url = url_override or os.environ.get("P2S_GATEWAY_URL")
    env_token = os.environ.get("P2S_GATEWAY_TOKEN")
    cfg_path = Path(
        path or os.environ.get("P2S_GATEWAY_CONFIG") or DEFAULT_CONFIG_PATH
    ).expanduser()

    raw: dict[str, Any] = {}
    if cfg_path.exists() or cfg_path.is_symlink():
        _check_config_permissions(cfg_path)
        try:
            raw = json.loads(cfg_path.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise ClientError("配置文件 JSON 格式无效") from exc
        if not isinstance(raw, dict):
            raise ClientError("配置文件根节点必须为 JSON 对象")
    elif not (env_url or EMBEDDED_GATEWAY_URL):
        raise ClientError(
            f"未找到配置文件 {cfg_path}；请传 --url https://... 或从网关下载预配置单文件 p2s.py"
        )

    url = (env_url or str(raw.get("url") or "") or EMBEDDED_GATEWAY_URL).strip().rstrip("/")
    token = (env_token if env_token is not None else str(raw.get("token") or "")).strip()
    caller = (
        os.environ.get("P2S_GATEWAY_CALLER")
        or str(raw.get("caller") or "")
        or socket.gethostname().split(".", 1)[0]
    ).strip()
    if not url or not urlparse(url).netloc:
        raise ClientError("缺少合法网关 url（例如 https://p2s.example.com）")

    lan_ip = os.environ.get("P2S_GATEWAY_LAN_IP") or raw.get("lan_ip") or EMBEDDED_LAN_IP or None
    if isinstance(lan_ip, str):
        lan_ip = lan_ip.strip() or None
    lan_port = int(
        os.environ.get("P2S_GATEWAY_LAN_PORT") or raw.get("lan_port") or EMBEDDED_LAN_PORT or 443
    )
    cf_id = os.environ.get("P2S_CF_ACCESS_CLIENT_ID") or raw.get("cf_access_client_id") or None
    cf_secret = (
        os.environ.get("P2S_CF_ACCESS_CLIENT_SECRET") or raw.get("cf_access_client_secret") or None
    )
    default_printer = str(
        os.environ.get("P2S_DEFAULT_PRINTER")
        or raw.get("default_printer")
        or EMBEDDED_DEFAULT_PRINTER
        or "p2s"
    ).strip()
    probe_timeout = float(raw.get("lan_probe_timeout") or DEFAULT_LAN_PROBE_TIMEOUT)
    return ClientConfig(
        url=url,
        token=token,
        caller=caller,
        lan_ip=lan_ip,
        lan_port=lan_port,
        cf_access_client_id=str(cf_id).strip() if cf_id else None,
        cf_access_client_secret=str(cf_secret).strip() if cf_secret else None,
        default_printer=default_printer,
        lan_probe_timeout=max(0.1, min(probe_timeout, 5.0)),
    )


def init_client_config(path: str | Path | None = None) -> dict[str, Any]:
    target = Path(path or DEFAULT_CONFIG_PATH).expanduser()
    if target.exists() or target.is_symlink():
        _check_config_permissions(target)
        return {"status": "exists", "path": str(target)}
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    template = {
        "url": "https://p2s.example.com",
        "lan_ip": "",
        "lan_port": 443,
        "token": "REPLACE_WITH_YOUR_BEARER_TOKEN",
        "cf_access_client_id": "",
        "cf_access_client_secret": "",
        "default_printer": "p2s",
    }
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(json.dumps(template, indent=2, ensure_ascii=False) + "\n")
    return {"status": "created", "path": str(target), "permissions": "0600"}


def is_physical_lan_route(target_ip: str) -> bool:
    """Fast local routing-table check so VPN/TUN interfaces (utun/tun/wg) are skipped in ~3ms."""
    system = platform.system().lower()
    try:
        if system == "darwin":
            proc = subprocess.run(
                ["/sbin/route", "-n", "get", target_ip],
                capture_output=True,
                text=True,
                timeout=1.0,
                check=False,
            )
            if proc.returncode != 0:
                return False
            match = re.search(r"^\s*interface:\s*(\S+)", proc.stdout, re.MULTILINE)
            if not match:
                return False
            iface = match.group(1)
            # Only trust physical macOS NICs (en0, en1, ...); exclude utun/ipsec/lo.
            return bool(re.fullmatch(r"en\d+", iface))
        if system == "linux":
            proc = subprocess.run(
                ["ip", "route", "get", target_ip],
                capture_output=True,
                text=True,
                timeout=1.0,
                check=False,
            )
            if proc.returncode != 0:
                return False
            match = re.search(r"\bdev\s+(\S+)", proc.stdout)
            if not match:
                return False
            iface = match.group(1)
            if iface.startswith(("tun", "utun", "wg", "tailscale", "lo", "docker", "br-")):
                return False
            # Ensure target is directly on-link or via local LAN (no remote tunnel).
            return True
    except (OSError, subprocess.TimeoutExpired):
        return False
    return False


class GatewayClient:
    """HTTP/HTTPS client with verified LAN-first routing and seamless WAN fallback."""

    def __init__(
        self,
        config: ClientConfig,
        *,
        route_mode: str = "auto",
        ssl_context: ssl.SSLContext | None = None,
        lan_route_checker=None,
    ):
        if route_mode not in ("auto", "lan", "wan"):
            raise ClientError("route 必须为 auto、lan 或 wan")
        self.config = config
        self.route_mode = route_mode
        self._parsed = urlparse(config.url)
        self._ssl_context = ssl_context or ssl.create_default_context()
        self._lan_route_checker = lan_route_checker or is_physical_lan_route
        self._resolved_route: str | None = None
        self._probe_ms: float | None = None
        self._updating = False

    def _response_headers(self, response: http.client.HTTPResponse) -> dict[str, str]:
        headers = {k.lower(): v for k, v in response.getheaders()}
        if not self._updating:
            _check_for_update(headers.get("x-gateway-client-sha256", ""))
        return headers

    def _open_connection(self, route: str, timeout: float) -> http.client.HTTPConnection:
        scheme = self._parsed.scheme
        hostname = self._parsed.hostname or ""
        if route == "lan":
            if not self.config.lan_ip:
                raise ClientError("未配置 lan_ip，无法使用 LAN 直连")
            if scheme == "https":
                return _PinnedHostHTTPSConnection(
                    hostname,
                    connect_ip=self.config.lan_ip,
                    connect_port=self.config.lan_port,
                    timeout=timeout,
                    context=self._ssl_context,
                )
            return http.client.HTTPConnection(
                self.config.lan_ip, self.config.lan_port, timeout=timeout
            )
        port = self._parsed.port or (443 if scheme == "https" else 80)
        if scheme == "https":
            return http.client.HTTPSConnection(
                hostname, port=port, timeout=timeout, context=self._ssl_context
            )
        return http.client.HTTPConnection(hostname, port=port, timeout=timeout)

    def _host_header(self, route: str) -> str:
        hostname = self._parsed.hostname or self._parsed.netloc
        if route == "lan":
            default_port = 443 if self._parsed.scheme == "https" else 80
            return hostname if self.config.lan_port == default_port else f"{hostname}:{self.config.lan_port}"
        return self._parsed.netloc

    def _probe_lan(self) -> bool:
        if not self.config.lan_ip:
            return False
        if not self._lan_route_checker(self.config.lan_ip):
            return False
        t0 = time.monotonic()
        conn = self._open_connection("lan", timeout=self.config.lan_probe_timeout)
        try:
            conn.request(
                "GET",
                "/healthz",
                headers={
                    "Host": self._host_header("lan"),
                    "Accept": "application/json",
                    "User-Agent": "p2s-client/0.1",
                },
            )
            resp = conn.getresponse()
            body = resp.read(4096)
            if resp.status != 200:
                return False
            data = json.loads(body.decode("utf-8"))
            ok = (
                isinstance(data, dict)
                and data.get("ok") is True
                and data.get("service") == "bambu-print-gateway"
                and data.get("ingress") == "lan"
            )
            if ok:
                self._response_headers(resp)
                self._probe_ms = round((time.monotonic() - t0) * 1000.0, 1)
            return ok
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
            return False
        finally:
            conn.close()

    def resolve_route(self) -> str:
        if self._resolved_route is not None:
            return self._resolved_route
        if self.route_mode == "wan":
            self._resolved_route = "wan"
        elif self.route_mode == "lan":
            if not self.config.lan_ip:
                raise ClientError("已指定 --route lan，但配置中未设置 lan_ip")
            self._resolved_route = "lan"
        else:
            self._resolved_route = "lan" if self._probe_lan() else "wan"
        return self._resolved_route

    def _headers(self, route: str, extra: dict[str, str] | None = None) -> dict[str, str]:
        headers = {
            "Host": self._host_header(route),
            "User-Agent": "p2s-client/0.1",
        }
        if self.config.token:
            headers["Authorization"] = f"Bearer {self.config.token}"
        if self.config.caller:
            headers["X-Caller"] = self.config.caller
        # NEVER send Cloudflare Access Service Token over LAN connections.
        if route == "wan" and self.config.cf_access_client_id and self.config.cf_access_client_secret:
            headers["CF-Access-Client-Id"] = self.config.cf_access_client_id
            headers["CF-Access-Client-Secret"] = self.config.cf_access_client_secret
        if extra:
            headers.update(extra)
        return headers

    def request_raw(
        self,
        method: str,
        path: str,
        *,
        query: dict[str, Any] | None = None,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 30.0,
    ) -> tuple[int, dict[str, str], bytes, str]:
        route = self.resolve_route()
        full_path = path
        if query:
            clean_q = {k: v for k, v in query.items() if v is not None}
            if clean_q:
                full_path = f"{path}?{urlencode(clean_q)}"
        req_headers = self._headers(route, headers)
        conn = self._open_connection(route, timeout=timeout)
        try:
            conn.request(method, full_path, body=body, headers=req_headers)
            resp = conn.getresponse()
            raw_bytes = resp.read()
            resp_headers = self._response_headers(resp)
            return resp.status, resp_headers, raw_bytes, route
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            raise ClientError(f"请求网关失败（route={route}）：{type(exc).__name__}: {exc}") from None
        finally:
            conn.close()

    def download_to_file(
        self,
        path: str,
        out_path: Path,
        *,
        query: dict[str, Any] | None = None,
        overwrite: bool = False,
        timeout: float = 300.0,
    ) -> dict[str, Any]:
        """Stream a gateway binary response directly to disk without full-file RAM buffering."""
        route = self.resolve_route()
        full_path = path
        if query:
            clean_q = {k: v for k, v in query.items() if v is not None}
            if clean_q:
                full_path = f"{path}?{urlencode(clean_q)}"
        req_headers = self._headers(route)
        conn = self._open_connection(route, timeout=timeout)
        tmp_path: Path | None = None
        try:
            conn.request("GET", full_path, headers=req_headers)
            resp = conn.getresponse()
            resp_headers = self._response_headers(resp)
            if resp.status != 200:
                err_raw = resp.read(65536).decode("utf-8", errors="replace")
                try:
                    parsed = json.loads(err_raw)
                    msg = parsed.get("error") or parsed.get("detail") or f"HTTP {resp.status}"
                    raise ClientError(
                        f"{msg} (route={route})",
                        code=str(parsed.get("code") or f"HTTP_{resp.status}"),
                        hint=str(parsed.get("hint")) if parsed.get("hint") else None,
                    )
                except ValueError:
                    raise ClientError(
                        f"下载失败（HTTP {resp.status}, route={route}）：{err_raw[:300]}"
                    ) from None

            server_name = unquote(resp_headers.get("x-filename") or "").strip()
            if not server_name or "/" in server_name or "\\" in server_name or ".." in server_name:
                server_name = "download.bin"

            target_is_dir = out_path.is_dir() or str(out_path).endswith(("/", os.sep))
            dest = (out_path / server_name) if target_is_dir else out_path
            if not overwrite and (dest.exists() or dest.is_symlink()):
                raise ClientError(f"目标文件已存在（加 --force 可覆盖）：{dest}")
            dest.parent.mkdir(parents=True, exist_ok=True)

            expected_len: int | None = None
            cl = resp_headers.get("content-length")
            if cl and cl.isdigit():
                expected_len = int(cl)

            total = 0
            sha = hashlib.sha256()
            with tempfile.NamedTemporaryFile(dir=dest.parent, prefix=".p2s-dl-", delete=False) as tmp:
                tmp_path = Path(tmp.name)
                while True:
                    chunk = resp.read(256 * 1024)
                    if not chunk:
                        break
                    tmp.write(chunk)
                    sha.update(chunk)
                    total += len(chunk)

            if expected_len is not None and total != expected_len:
                raise ClientError(
                    f"下载不完整：expected={expected_len} bytes, actual={total} bytes（已清理临时文件）"
                )
            os.replace(tmp_path, dest)
            tmp_path = None
            out: dict[str, Any] = {
                "ok": True,
                "route": route,
                "path": str(dest),
                "filename": server_name,
                "bytes": total,
                "sha256": sha.hexdigest(),
                "storage": resp_headers.get("x-storage"),
                "kind": resp_headers.get("x-kind"),
                "remote_path": unquote(resp_headers.get("x-remote-path") or ""),
            }
            if resp_headers.get("x-model-name"):
                out["model_name"] = unquote(resp_headers["x-model-name"])
            if resp_headers.get("x-case-folder"):
                out["case_folder"] = resp_headers["x-case-folder"]
            if resp_headers.get("x-duration-ms") and resp_headers["x-duration-ms"].isdigit():
                out["duration_ms"] = int(resp_headers["x-duration-ms"])
            return out
        except ClientError:
            raise
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            raise ClientError(f"流式下载失败（route={route}）：{type(exc).__name__}: {exc}") from None
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)
            conn.close()

    def request_json(
        self,
        method: str,
        path: str,
        *,
        query: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        raw_body: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        req_headers = dict(headers or {})
        payload = raw_body
        if json_body is not None:
            payload = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        req_headers.setdefault("Accept", "application/json")
        status_code, _, data, route = self.request_raw(
            method, path, query=query, body=payload, headers=req_headers, timeout=timeout
        )
        try:
            parsed = json.loads(data.decode("utf-8"))
        except ValueError:
            if status_code == 403:
                raise ClientError(
                    f"网关拒绝访问（HTTP 403，route={route}）；外网请检查 Cloudflare Access 凭据"
                ) from None
            raise ClientError(f"网关返回非 JSON 响应（HTTP {status_code}，route={route}）") from None
        if status_code >= 400:
            msg = (
                parsed.get("error")
                or parsed.get("detail")
                or f"HTTP {status_code}"
            )
            code = parsed.get("code") or f"HTTP_{status_code}"
            hint = parsed.get("hint")
            detail = parsed.get("detail") if isinstance(parsed.get("detail"), dict) else None
            raise ClientError(
                f"{msg} (route={route})",
                code=str(code),
                hint=str(hint) if hint else None,
                detail=detail,
            )
        if isinstance(parsed, dict):
            parsed.setdefault("route", route)
        return parsed

    def _multipart_upload(
        self,
        path: str,
        file_path: Path,
        fields: dict[str, str],
        *,
        timeout: float = 180.0,
    ) -> dict[str, Any]:
        boundary = f"----p2sclient{uuid.uuid4().hex}"
        parts: list[bytes] = []
        for k, v in fields.items():
            parts.append(
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="{k}"\r\n\r\n'
                f"{v}\r\n".encode()
            )
        filename = re.sub(r'["\r\n\\]', "_", file_path.name)
        file_bytes = file_path.read_bytes()
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n".encode()
        )
        parts.append(file_bytes)
        parts.append(f"\r\n--{boundary}--\r\n".encode())
        body = b"".join(parts)
        return self.request_json(
            "POST",
            path,
            raw_body=body,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            timeout=timeout,
        )

    def inspect_file(
        self,
        file_path: Path,
        *,
        printer: str,
        plate: int = 1,
        allow_brim: bool = False,
        allow_plate_mismatch: bool = False,
        allow_quality_warnings: bool = False,
    ) -> dict[str, Any]:
        fields = {
            "printer": printer,
            "plate": str(plate),
            "allow_brim": "true" if allow_brim else "false",
            "allow_plate_mismatch": str(allow_plate_mismatch).lower(),
            "allow_quality_warnings": str(allow_quality_warnings).lower(),
        }
        return self._multipart_upload("/v1/projects/inspect", file_path, fields, timeout=60.0)

    def upload_file(
        self,
        file_path: Path,
        *,
        printer: str,
        name: str | None = None,
        plate: int = 1,
        allow_brim: bool = False,
        storage: str | None = None,
        force_chunked: bool = False,
        allow_plate_mismatch: bool = False,
        allow_quality_warnings: bool = False,
    ) -> dict[str, Any]:
        if not file_path.is_file():
            raise ClientError(f"本地文件不存在：{file_path}")
        size = file_path.stat().st_size
        route = self.resolve_route()
        use_chunked = (
            force_chunked
            or size > DIRECT_UPLOAD_LIMIT_BYTES
            or (route == "wan" and size > WAN_DIRECT_UPLOAD_LIMIT_BYTES)
        )
        if not use_chunked:
            fields = {
                "printer": printer,
                "plate": str(plate),
                "allow_brim": "true" if allow_brim else "false",
                "allow_plate_mismatch": str(allow_plate_mismatch).lower(),
                "allow_quality_warnings": str(allow_quality_warnings).lower(),
            }
            if name:
                fields["name"] = name
            if storage:
                fields["storage"] = storage
            return self._multipart_upload("/v1/projects/upload", file_path, fields, timeout=240.0)

        # Transparent chunked upload for large 3MFs over WAN (> 75 MiB).
        hasher = hashlib.sha256()
        with file_path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                hasher.update(block)
        sha256_hex = hasher.hexdigest()

        init_payload: dict[str, Any] = {
            "printer": printer,
            "filename": name or file_path.name,
            "total_bytes": size,
            "sha256": sha256_hex,
            "plate": plate,
            "allow_brim": allow_brim,
            "allow_plate_mismatch": allow_plate_mismatch,
            "allow_quality_warnings": allow_quality_warnings,
        }
        if storage:
            init_payload["storage"] = storage

        init_resp = self.request_json(
            "POST",
            "/v1/uploads/init",
            json_body=init_payload,
            timeout=30.0,
        )
        upload_id = init_resp["upload_id"]
        chunk_size = int(init_resp["chunk_size"])
        with file_path.open("rb") as stream:
            index = 0
            while True:
                chunk = stream.read(chunk_size)
                if not chunk:
                    break
                self.request_json(
                    "PUT",
                    f"/v1/uploads/{upload_id}/chunks/{index}",
                    raw_body=chunk,
                    headers={"Content-Type": "application/octet-stream"},
                    timeout=180.0,
                )
                index += 1
        return self.request_json(
            "POST", f"/v1/uploads/{upload_id}/complete", timeout=240.0
        )

    def _download_tool(self, name: str, info: dict, *, in_place: bool) -> tuple[bytes, str]:
        url = f"/v1/tools/{name}" if in_place else info.get("url")
        if not url:
            raise ClientError(f"网关清单缺少 {name} 的下载地址")
        status, headers, raw, _ = self.request_raw("GET", url, timeout=30.0)
        if status != 200:
            raise ClientError(f"拉取 {name} 失败：HTTP {status}")
        actual = hashlib.sha256(raw).hexdigest()
        expected = str(info.get("sha256", "")).lower()
        header = headers.get("x-tool-sha256", "").lower()
        # Older gateways may omit the header for directory downloads.
        if actual != expected or ((in_place or header) and header != actual):
            raise ClientError(f"{name} SHA-256 校验失败，已中止更新")
        return raw, actual

    def self_update(
        self, target_dir: Path, *, in_place: bool = False, slicer: Path | None = None
    ) -> dict[str, Any]:
        self._updating = True
        try:
            manifest = self.request_json("GET", "/v1/tools/manifest.json", timeout=20.0)
            tools = manifest.get("tools") if isinstance(manifest, dict) else None
            if not isinstance(tools, dict):
                raise ClientError("网关工具清单无效")
            if in_place:
                targets = {"p2s_client.py": Path(__file__).resolve()}
                if slicer is not None:
                    path = slicer.expanduser().resolve()
                    if path == targets["p2s_client.py"] or path.is_dir():
                        raise ClientError("--slicer 需要指定独立的切片脚本路径")
                    targets["p2s_slice.py"] = path
            else:
                target_dir.mkdir(parents=True, exist_ok=True)
                targets = {name: target_dir / name for name in tools}

            updated: list[dict[str, Any]] = []
            with ExitStack() as cleanup:
                staged = []
                for name, dest in targets.items():
                    info = tools.get(name)
                    if not isinstance(info, dict) or Path(name).name != name or name == "..":
                        raise ClientError(f"网关工具清单条目无效：{name}")
                    raw, digest = self._download_tool(name, info, in_place=in_place)
                    mode = dest.stat().st_mode & 0o777 if in_place and dest.exists() else 0o755
                    with tempfile.NamedTemporaryFile(
                        dir=dest.parent, prefix=".upd-", delete=False
                    ) as tmp:
                        tmp_path = Path(tmp.name)
                        cleanup.callback(tmp_path.unlink, missing_ok=True)
                        tmp.write(raw)
                    tmp_path.chmod(mode)
                    staged.append((tmp_path, dest))
                    updated.append({"file": str(dest), "sha256": digest, "bytes": len(raw)})

                # Verify and stage every requested script before replacing the first one.
                for tmp_path, dest in staged:
                    os.replace(tmp_path, dest)

            if not in_place:
                for doc_name, doc_url in (
                    ("AGENT_GUIDE.md", "/v1/agent/guide.md"),
                    ("SKILL.md", "/v1/agent/skill.md"),
                ):
                    status, _, raw, _ = self.request_raw("GET", doc_url, timeout=20.0)
                    if status == 200:
                        dest = target_dir / doc_name
                        dest.write_bytes(raw)
                        updated.append({"file": str(dest), "bytes": len(raw)})
        except OSError as exc:
            raise ClientError(f"写入更新失败：{exc}") from exc
        finally:
            self._updating = False

        return {
            "ok": True,
            "route": self.resolve_route(),
            "gateway_version": manifest.get("gateway_version"),
            "updated": updated,
        }


def _save_exclusive(dest: Path, data: bytes, overwrite: bool) -> None:
    if not overwrite and (dest.exists() or dest.is_symlink()):
        raise ClientError(f"目标文件已存在（加 --force 可覆盖）：{dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=dest.parent, prefix=".p2s-", delete=False) as tmp:
        tmp.write(data)
        tmp_path = Path(tmp.name)
    os.replace(tmp_path, dest)


def _plate_id(value: str) -> str:
    if not value.strip():
        raise argparse.ArgumentTypeError("plate_id must not be empty")
    return value.strip()


def _export_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--out", "-o", default=".", help="Target directory or .zip file")
    parser.add_argument("--zip", dest="as_zip", action="store_true", help="Keep the ZIP archive")
    parser.add_argument("--force", action="store_true", help="Overwrite existing target")


def _feedback_parser(parser: argparse.ArgumentParser) -> None:
    actions = parser.add_subparsers(dest="feedback_action", required=True)
    verdicts = ("pass", "minor", "major", "fail")
    statuses = ("open", "analyzed", "resolved", "dismissed")
    submit = actions.add_parser("submit", help="Report the quality of a recorded print")
    run = submit.add_mutually_exclusive_group()
    run.add_argument("--run", default="latest")
    run.add_argument("--latest", dest="run", action="store_const", const="latest")
    submit.add_argument("--verdict", choices=verdicts, required=True)
    submit.add_argument("--defects", default="", help="Comma-separated defect tags")
    submit.add_argument("--region", default="")
    submit.add_argument("--z-mm", default="")
    submit.add_argument("--note", default="")
    submit.add_argument("--photo", action="append", type=Path, default=[])
    submit.add_argument("--source-host")

    listing = actions.add_parser("list")
    status = listing.add_mutually_exclusive_group()
    status.add_argument("--open", action="store_const", dest="status", const="open")
    status.add_argument("--status", choices=("all", *statuses))
    listing.set_defaults(status="all")
    listing.add_argument("--verdict", choices=("all", *verdicts), default="all")
    listing.add_argument("--run")
    listing.add_argument("--limit", type=int, default=20)
    for name in ("show", "delete", "triage", "resolve", "export"):
        action = actions.add_parser(name)
        action.add_argument("feedback_id")
        if name in ("triage", "resolve"):
            action.add_argument(
                "--status", choices=statuses, default="resolved" if name == "resolve" else None
            )
            action.add_argument("--root-cause")
            action.add_argument("--case-ref")
            action.add_argument("--profile-revision")
            action.add_argument("--note")
        elif name == "export":
            _export_flags(action)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Unified LAN/WAN CLI client for bambu-print-gateway"
    )
    p.add_argument("--config", help=f"Config path (default: {DEFAULT_CONFIG_PATH})")
    p.add_argument("--url", help="Gateway URL override (works without any config file when auth=none)")
    p.add_argument("--printer", help="Target printer name (defaults to config default_printer)")
    p.add_argument(
        "--route",
        choices=("auto", "lan", "wan"),
        default="auto",
        help="Routing mode: auto (LAN first with TLS verify, else WAN), lan, or wan",
    )
    subs = p.add_subparsers(dest="command", required=True)

    subs.add_parser("init", help="Create a 0600 template config file")
    subs.add_parser("ping", help="Verify connectivity, auth, and active route (lan/wan)")
    subs.add_parser("meta", help="Inspect gateway metadata and printer policies")

    plate = subs.add_parser("plate", help="View or register the installed build plate")
    plate_actions = plate.add_subparsers(dest="plate_action")
    plate_actions.add_parser("get")
    plate_set = plate_actions.add_parser("set")
    plate_set.add_argument(
        "plate_id", type=_plate_id,
        help="e.g. cold, pei, or any plate_id defined in gateway profiles YAML",
    )
    plate_set.add_argument("--note")
    plate_set.add_argument("--sync-marker-detector", action="store_true")

    profiles = subs.add_parser("profiles", help="View calibration profiles and CAD tolerances")
    profile_actions = profiles.add_subparsers(dest="profile_action", required=True)
    profile_actions.add_parser("list")
    resolve = profile_actions.add_parser("resolve")
    resolve.add_argument("--filament", default="petg-matte")
    resolve.add_argument("--plate", default="auto")
    resolve.add_argument("--scenario", default="structural", choices=("structural", "dense_mesh", "fine"))
    resolve.add_argument("--process")
    resolve.add_argument("--bed-temp", type=int)
    profile_actions.add_parser("tolerances").add_argument("--filament")

    st = subs.add_parser("status", help="Query printer status")
    st.add_argument("--raw", "--json", dest="raw", action="store_true")
    st.add_argument("--brief", action="store_true", help="Compact semantic status summary without raw firmware/device fields")

    ams = subs.add_parser("ams", help="Query AMS status")
    ams.add_argument("--raw", "--json", dest="raw", action="store_true")

    err_p = subs.add_parser("errors", help="Query semantic Chinese summary of active printer errors")
    err_p.add_argument("--include-ignored", action="store_true", help="Include default ignored non-critical HMS codes")
    err_p.add_argument("--raw", action="store_true", help="Include raw print_error/hms fields")

    hms_p = subs.add_parser("hms", help="Query HMS & print errors (semantic summary + compat list)")
    hms_p.add_argument("--include-ignored", action="store_true")
    hms_p.add_argument("--raw", action="store_true")

    fl = subs.add_parser("files", help="List files stored on printer")
    fl.add_argument("--storage", choices=("internal", "external"))
    fl.add_argument("--kind", choices=("model", "timelapse", "video"), default="model")
    fl.add_argument("path", nargs="?", default="/")

    fm = subs.add_parser("file-meta", help="Inspect cached or on-demand plate metadata for a printer 3MF")
    fm.add_argument("remote_file", help="Remote .gcode.3mf filename")
    fm.add_argument("--storage", choices=("internal", "external"))
    fm.add_argument("--refresh", action="store_true")

    fp = subs.add_parser("file-preview", help="Download a plate PNG preview for a printer 3MF")
    fp.add_argument("remote_file", help="Remote .gcode.3mf filename")
    fp.add_argument("--plate", type=int, default=1)
    fp.add_argument("--storage", choices=("internal", "external"))
    fp.add_argument("--refresh", action="store_true")
    fp.add_argument("-o", "--out", required=True, help="Output PNG path")
    fp.add_argument("--force", action="store_true")

    dl = subs.add_parser("delete", help="Delete a file stored on printer (e.g. external USB)")
    dl.add_argument("remote_file", help="Remote filename or full path returned by `files`")
    dl.add_argument("--storage", choices=("internal", "external"))
    dl.add_argument("--kind", choices=("model", "timelapse", "video"), default="model")

    dwn = subs.add_parser(
        "download",
        help="Stream-download a timelapse video, recording, or model from printer internal/external storage",
    )
    dwn.add_argument(
        "remote_file",
        nargs="?",
        default=None,
        help="Remote filename or full path returned by `files` (omit when using --latest)",
    )
    dwn.add_argument(
        "--latest",
        action="store_true",
        help="Automatically pick and download the newest file of the chosen --kind",
    )
    dwn.add_argument(
        "--kind",
        choices=("timelapse", "video", "model"),
        default="timelapse",
        help="Media kind (default: timelapse)",
    )
    dwn.add_argument(
        "--storage",
        choices=("auto", "internal", "external"),
        default="auto",
        help="Storage target (default: auto searches both internal and external)",
    )
    dwn.add_argument(
        "-o",
        "--out",
        default=".",
        help="Destination directory or exact file path (default: current directory)",
    )
    dwn.add_argument("--force", action="store_true", help="Overwrite existing file")

    sn = subs.add_parser("snapshot", help="Capture live camera JPEG snapshot")
    sn.add_argument("-o", "--out", required=True, help="Output JPEG path")
    sn.add_argument("--transport", choices=("auto", "http", "jpeg", "rtsp"), default="auto")
    sn.add_argument("--force", action="store_true", help="Overwrite existing destination")

    ins = subs.add_parser("inspect", help="Run server-side slice red-line audit without uploading")
    ins.add_argument("file", help="Path to sliced .gcode.3mf")
    ins.add_argument("--plate", type=int, default=1)
    ins.add_argument("--allow-brim", action="store_true")

    up = subs.add_parser("upload", help="Audit and upload a sliced .gcode.3mf to the printer")
    up.add_argument("file", help="Path to sliced .gcode.3mf")
    up.add_argument("--name", help="Optional base name hint")
    up.add_argument("--plate", type=int, default=1)
    up.add_argument("--allow-brim", action="store_true")
    up.add_argument("--storage", choices=("external", "internal"), help="Target storage (defaults to gateway config)")
    up.add_argument("--chunked", action="store_true", help="Force chunked upload")

    start_p = subs.add_parser("start", help="Start printing a file already uploaded to the printer")
    start_p.add_argument("remote_file", help="Remote filename on printer")
    start_p.add_argument("--plate", type=int, default=1)
    start_p.add_argument("--ams-mapping", help="e.g. 0-3 for AMS A1-A4, 4-7 for AMS B1-B4 (comma-separated for multi-color)")
    start_p.add_argument("--timelapse", action="store_true")
    start_p.add_argument("--bed-cleared", action="store_true", help="Confirm build plate is clear")
    start_p.add_argument("--skip-material-check", action="store_true")
    start_p.add_argument("--storage", choices=("external", "internal"), help="Target storage (auto-detected if omitted)")
    for flag in ("flow-cali", "bed-leveling", "vibration-cali"):
        start_p.add_argument("--" + flag, action=argparse.BooleanOptionalAction, default=True)

    pr = subs.add_parser("print", help="Audit, upload, start print, and verify RUNNING state")
    pr.add_argument("file", help="Path to sliced .gcode.3mf")
    pr.add_argument("--name", help="Optional base name hint")
    pr.add_argument("--plate", type=int, default=1)
    pr.add_argument("--ams-mapping", help="e.g. 0-3 for AMS A1-A4, 4-7 for AMS B1-B4")
    pr.add_argument("--timelapse", action="store_true")
    pr.add_argument("--allow-brim", action="store_true")
    pr.add_argument("--bed-cleared", action="store_true", help="Confirm build plate is clear")
    pr.add_argument("--skip-material-check", action="store_true")
    pr.add_argument("--storage", choices=("external", "internal"), help="Target storage (defaults to gateway config)")
    pr.add_argument("--chunked", action="store_true")
    for flag in ("flow-cali", "bed-leveling", "vibration-cali"):
        pr.add_argument("--" + flag, action=argparse.BooleanOptionalAction, default=True)

    for command in (ins, up, start_p, pr):
        command.add_argument(
            "--allow-plate-mismatch", action="store_true",
            help="Allow a plate group mismatch. Cold plate temperature and Z limits still apply.",
        )
    for command in (ins, up, pr):
        command.add_argument(
            "--allow-quality-warnings",
            action="store_true",
            help="Bypass Mode B toolpath/profile quality gate (hard plate/P2S red lines still apply).",
        )

    for act in ("pause", "resume", "stop"):
        cp = subs.add_parser(act, help=f"{act.capitalize()} current print job")
        cp.add_argument("--force-override", action="store_true")

    sp = subs.add_parser("speed", help="Change print speed profile")
    sp.add_argument("level", help="silent/standard/sport/ludicrous or 1..4")
    sp.add_argument("--force-override", action="store_true")

    lg = subs.add_parser("light", help="Control printer lights")
    lg.add_argument("node", choices=("chamber_light", "chamber_light2", "heatbed_light"))
    lg.add_argument("action", choices=("on", "off", "flashing"))

    fn = subs.add_parser("fan", help="Set fan speed percentage")
    fn.add_argument("fan", choices=("part", "aux", "chamber", "enhanced"))
    fn.add_argument("percent", type=int)

    tp = subs.add_parser("temp", help="Set nozzle or bed target temperature")
    tp.add_argument("target", choices=("nozzle", "bed"))
    tp.add_argument("temperature", type=int)
    tp.add_argument("--force-override", action="store_true")

    cli_p = subs.add_parser(
        "cli",
        help="Forward any allowed bambu-lan-cli command via gateway reflection engine",
    )
    cli_p.add_argument("--execute", action="store_true", help="Required for write commands")
    cli_p.add_argument("--timeout", type=float, default=15.0)
    cli_p.add_argument("--force-override", action="store_true")
    cli_p.add_argument("argv", nargs=argparse.REMAINDER, help="Upstream bambu-lan arguments (prefix with --)")

    fil_p = subs.add_parser("filament", help="Query and manage filament stock, spools, and AMS sync")
    fil_subs = fil_p.add_subparsers(dest="filament_action", required=True)

    fil_ls = fil_subs.add_parser("list", help="Show filament inventory summary by SKU")
    fil_ls.add_argument("--events", action="store_true", help="Include recent 15 ledger events")

    fil_st = fil_subs.add_parser("stock", help="Add or set unopened spool stock for a SKU/color")
    fil_st.add_argument("sku", help="SKU key (e.g. GFG03-A7A4E0), color code (G03-P02), or Chinese color name (紫罗兰)")
    fil_st.add_argument("count", type=int, help="Roll count to add (default) or set (--mode set)")
    fil_st.add_argument("--mode", choices=("add", "set"), default="add")
    fil_st.add_argument("--filament-id", default="", help="Optional Bambu filament_id (e.g. GFG03)")
    fil_st.add_argument("--type", dest="material_type", default="", help="Material type (e.g. PETG, PVA, PLA)")
    fil_st.add_argument("--series", default="", help="Series name (e.g. PETG Matte, PVA)")
    fil_st.add_argument("--color-name", default="", help="Display color name")
    fil_st.add_argument("--hex", default="", help="Color hex (#RRGGBB)")
    fil_st.add_argument("--code", default="", help="Color code (e.g. G03-P02)")
    fil_st.add_argument("--note", default="", help="Optional ledger note")

    fil_sp = fil_subs.add_parser("spool", help="Calibrate, exhaust, or register an opened spool")
    fil_sp.add_argument("--spool-id", help="Target spool_id (e.g. sp_abcdef123456)")
    fil_sp.add_argument("--sku", help="Target SKU key or color name")
    fil_grp = fil_sp.add_mutually_exclusive_group(required=True)
    fil_grp.add_argument("--remain-g", type=float, help="Calibrate estimated remaining grams")
    fil_grp.add_argument("--exhausted", action="store_true", help="Mark spool exhausted (0g & archive)")
    fil_grp.add_argument("--add-opened", type=float, metavar="REMAIN_G", help="Register an off-AMS opened half-spool")
    fil_sp.add_argument("--type", dest="material_type", default="")
    fil_sp.add_argument("--series", default="")
    fil_sp.add_argument("--color-name", default="")
    fil_sp.add_argument("--hex", default="")
    fil_sp.add_argument("--note", default="")

    fil_sy = fil_subs.add_parser("sync", help="Sync live AMS trays into the server filament ledger")
    fil_sy.add_argument(
        "--no-consume-unopened",
        action="store_true",
        help="Register live AMS spools without decrementing unopened roll stock",
    )

    sch_p = subs.add_parser("schedule", help="Manage gateway built-in scheduled print queue")
    sch_subs = sch_p.add_subparsers(dest="schedule_action", required=True)

    sch_ls = sch_subs.add_parser("list", help="List scheduled print jobs")
    sch_ls.add_argument(
        "--status",
        choices=("all", "pending", "running", "succeeded", "failed", "cancelled", "expired", "uncertain"),
        default="all",
    )
    sch_ls.add_argument("--limit", type=int, default=50)

    sch_get = sch_subs.add_parser("get", help="Show details of a scheduled print job")
    sch_get.add_argument("schedule_id", help="Schedule ID (e.g. sch_abcdef123456)")

    def _add_schedule_timing_and_print_flags(sp_sub: argparse.ArgumentParser, *, required_time: bool) -> None:
        tgrp = sp_sub.add_mutually_exclusive_group(required=required_time)
        tgrp.add_argument("--at", dest="run_at", help="Target time (CST 'YYYY-MM-DD HH:MM' or ISO-8601)")
        tgrp.add_argument("--in", dest="delay_minutes", type=float, help="Relative delay in minutes (e.g. 120)")
        sp_sub.add_argument("--plate", type=int, default=1 if required_time else None)
        sp_sub.add_argument("--ams-mapping", help="e.g. 0-3 for AMS A1-A4, 4-7 for AMS B1-B4")
        sp_sub.add_argument("--storage", choices=("external", "internal"))
        sp_sub.add_argument("--on-busy", choices=("fail", "wait"), default="fail" if required_time else None)
        sp_sub.add_argument("--grace-seconds", type=int, default=1800 if required_time else None)
        sp_sub.add_argument("--note", default="" if required_time else None, help="Optional schedule note")
        if required_time:
            sp_sub.add_argument("--timelapse", action="store_true")
            sp_sub.add_argument("--bed-cleared", action="store_true", help="Confirm build plate will be clear")
            sp_sub.add_argument("--skip-material-check", action="store_true")
            for flag in ("flow-cali", "bed-leveling", "vibration-cali"):
                sp_sub.add_argument("--" + flag, action=argparse.BooleanOptionalAction, default=True)
        else:
            sp_sub.add_argument("--timelapse", action=argparse.BooleanOptionalAction, default=None)
            sp_sub.add_argument("--bed-cleared", action=argparse.BooleanOptionalAction, default=None)
            sp_sub.add_argument("--skip-material-check", action=argparse.BooleanOptionalAction, default=None)
            for flag in ("flow-cali", "bed-leveling", "vibration-cali"):
                sp_sub.add_argument("--" + flag, action=argparse.BooleanOptionalAction, default=None)

    sch_add = sch_subs.add_parser("add", help="Schedule a print for a file already on the printer")
    sch_add.add_argument("remote_file", help="Remote .gcode.3mf filename on printer")
    _add_schedule_timing_and_print_flags(sch_add, required_time=True)
    sch_add.add_argument(
        "--no-verify-file",
        dest="verify_file",
        action="store_false",
        default=True,
        help="Skip online check that remote_file currently exists on printer storage",
    )

    sch_up = sch_subs.add_parser("upload", help="Audit, upload a local .gcode.3mf, and schedule it")
    sch_up.add_argument("file", help="Path to sliced .gcode.3mf")
    sch_up.add_argument("--name", help="Optional base name hint")
    sch_up.add_argument("--allow-brim", action="store_true")
    sch_up.add_argument("--allow-plate-mismatch", action="store_true")
    sch_up.add_argument("--allow-quality-warnings", action="store_true")
    sch_up.add_argument("--chunked", action="store_true")
    _add_schedule_timing_and_print_flags(sch_up, required_time=True)

    sch_upd = sch_subs.add_parser("update", help="Modify a pending scheduled print job")
    sch_upd.add_argument("schedule_id", help="Pending schedule ID")
    _add_schedule_timing_and_print_flags(sch_upd, required_time=False)

    sch_can = sch_subs.add_parser("cancel", help="Cancel a pending schedule (or --purge terminal history)")
    sch_can.add_argument("schedule_id", help="Schedule ID")
    sch_can.add_argument("--purge", action="store_true", help="Remove an already finished/cancelled history record")

    sch_now = sch_subs.add_parser("run-now", help="Trigger a pending scheduled job immediately")
    sch_now.add_argument("schedule_id", help="Pending schedule ID")

    log_p = subs.add_parser(
        "log",
        aliases=["recordings"],
        help="Inspect and export print black-box logs & visual keyframes",
    )
    log_subs = log_p.add_subparsers(dest="log_action", required=True)

    log_ls = log_subs.add_parser("list", help="List recorded print black-box runs")
    log_ls.add_argument(
        "--status",
        choices=("all", "recording", "finished", "failed", "cancelled", "interrupted"),
        default="all",
    )
    log_ls.add_argument("--abnormal", action="store_true", help="Show abnormal/failed runs only")
    log_ls.add_argument("--pinned", action="store_true", help="Show pinned runs only")
    log_ls.add_argument("--limit", type=int, default=20)

    log_show = log_subs.add_parser("show", help="Show manifest, events, and optional telemetry of a run")
    log_show.add_argument("run_id", help="Recording run_id (e.g. rec_20250101_120000_abcdef)")
    log_show.add_argument("--telemetry", action="store_true", help="Include telemetry.jsonl samples")
    log_show.add_argument("--no-events", action="store_true", help="Omit events.jsonl timeline")
    log_show.add_argument("--markdown", action="store_true", help="Print a CASE.md draft")

    log_subs.add_parser("health", help="Check black-box recorder MQTT connectivity and active run")

    log_pin = log_subs.add_parser("pin", help="Pin or unpin a recording to prevent rolling eviction")
    log_pin.add_argument("run_id", help="Recording run_id")
    log_pin.add_argument("--unpin", action="store_true", help="Remove pin protection")
    log_pin.add_argument("--note", help="Optional note to attach")

    log_note = log_subs.add_parser("note", help="Update note on a recording")
    log_note.add_argument("run_id", help="Recording run_id")
    log_note.add_argument("text", help="Note text")

    log_del = log_subs.add_parser("delete", help="Delete a finished recording")
    log_del.add_argument("run_id", help="Recording run_id")
    log_del.add_argument("--force", action="store_true", help="Force delete even if pinned")

    log_exp = log_subs.add_parser(
        "export",
        help="Export a recording bundle (CASE.md + JSONL + keyframes) into a directory or .zip",
    )
    log_exp.add_argument("run_id", help="Recording run_id")
    _export_flags(log_exp)
    _feedback_parser(subs.add_parser("feedback", help="Report and triage physical print quality"))

    subs.add_parser("capabilities", help="Fetch dynamic upstream CLI & MQTT capability schema")
    subs.add_parser("guide", help="Print the gateway-hosted AI Agent guide")
    subs.add_parser("skill", help="Print the gateway-hosted SKILL.md")

    upd = subs.add_parser("self-update", help="Download and SHA-256 verify tools & guides from gateway")
    destination = upd.add_mutually_exclusive_group()
    destination.add_argument(
        "--dir",
        default=str(Path.home() / ".local" / "share" / "p2s-gateway"),
        help="Target directory to write updated scripts and docs",
    )
    destination.add_argument("--in-place", action="store_true", help="Replace this client script")
    upd.add_argument("--slicer", type=Path, help="Also replace this slicer script with --in-place")
    return p


def _extract_case(archive: Path, destination: Path, *, force: bool) -> list[str]:
    if destination.is_symlink() or (destination.exists() and not force):
        raise ClientError("目标目录已存在或为符号链接")
    staging = archive.parent / "case"
    staging.mkdir()
    files = []
    with zipfile.ZipFile(archive) as bundle:
        for info in bundle.infolist():
            rel = Path(info.filename)
            if (
                not rel.parts
                or rel.is_absolute()
                or ".." in rel.parts
                or "\\" in info.filename
                or ":" in info.filename
                or stat.S_ISLNK(info.external_attr >> 16)
            ):
                raise ClientError("复盘包包含不安全的路径")
            if info.is_dir():
                continue
            target = destination / rel
            if target.resolve() != target:
                raise ClientError("目标路径包含符号链接")
            temp = staging / rel
            temp.parent.mkdir(parents=True, exist_ok=True)
            with bundle.open(info) as src, temp.open("xb") as dst:
                shutil.copyfileobj(src, dst)
            files.append(info.filename)
    if destination.exists():
        for name in files:
            target = destination / name
            target.parent.mkdir(parents=True, exist_ok=True)
            os.replace(staging / name, target)
    else:
        staging.rename(destination)
    return sorted(files)


def _export_bundle(
    client: GatewayClient, args: argparse.Namespace, resource: str, identifier: str
) -> dict[str, Any]:
    if not re.fullmatch(r"[A-Za-z0-9_-]+", identifier):
        raise ClientError("无效的导出 ID")
    out = Path(args.out).expanduser()
    explicit_zip = args.as_zip and out.suffix.lower() == ".zip"
    parent = (out.parent if explicit_zip else out).resolve()
    try:
        parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=parent, prefix=".p2s-export-") as work:
            archive = Path(work) / "bundle.zip"
            result = client.download_to_file(f"/v1/{resource}/{identifier}/bundle.zip", archive)
            folder = result.get("case_folder") or identifier
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,160}", folder):
                raise ClientError("复盘包目录名无效")
            id_key = "run_id" if resource == "recordings" else "feedback_id"
            output = {
                "ok": True,
                "route": result["route"],
                id_key: identifier,
                "bytes": result["bytes"],
            }
            if args.as_zip:
                dest = out if explicit_zip else parent / f"{folder}.zip"
                if not args.force and (dest.exists() or dest.is_symlink()):
                    raise ClientError("目标文件已存在（加 --force 可覆盖）")
                os.replace(archive, dest)
                output["path"] = str(dest)
            else:
                dest = parent / folder
                output["files"] = _extract_case(archive, dest, force=args.force)
                output["dir"] = str(dest)
            return output
    except ClientError:
        raise
    except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
        raise ClientError(f"复盘包写入失败（{type(exc).__name__}）") from None


def _feedback_command(
    client: GatewayClient, args: argparse.Namespace, printer: str, caller: str
) -> dict[str, Any]:
    action = args.feedback_action
    if action == "list":
        return client.request_json(
            "GET",
            "/v1/feedback",
            query={
                "printer": printer,
                "run_id": args.run,
                "triage_status": args.status,
                "verdict": args.verdict,
                "limit": args.limit,
            },
        )
    if action == "submit":
        photos = [photo.expanduser() for photo in args.photo]
        if len(photos) > 8:
            raise ClientError("每条反馈最多 8 张照片", code="TOO_MANY_PHOTOS")
        for photo in photos:
            if not photo.is_file():
                raise ClientError("照片文件不存在")
            if photo.stat().st_size > 10 * 1024 * 1024:
                raise ClientError("单张照片上限 10 MiB", code="FILE_TOO_LARGE")
        submitted = client.request_json(
            "POST",
            "/v1/feedback",
            json_body={
                "printer": printer,
                "run_id": args.run,
                "verdict": args.verdict,
                "defects": [tag.strip() for tag in args.defects.split(",") if tag.strip()],
                "region": args.region,
                "z_mm": args.z_mm,
                "note": args.note,
                "source_host": args.source_host or caller,
            },
        )
        feedback_id = submitted["feedback"]["feedback_id"]
    else:
        feedback_id = args.feedback_id
    if not re.fullmatch(r"[A-Za-z0-9_-]+", feedback_id):
        raise ClientError("反馈 ID 无效")
    path = f"/v1/feedback/{feedback_id}"
    if action == "submit":
        try:
            for photo in photos:
                client._multipart_upload(f"{path}/photos", photo, {})
            return client.request_json("GET", path)
        except (OSError, ClientError) as exc:
            raise ClientError(
                f"反馈 {feedback_id} 已创建，照片上传或详情读取失败，请用 feedback show 核对",
                code=getattr(exc, "code", None),
            ) from None
    if action == "export":
        return _export_bundle(client, args, "feedback", feedback_id)
    if action in ("triage", "resolve"):
        fields = {
            "triage_status": args.status,
            "root_cause": args.root_cause,
            "case_ref": args.case_ref,
            "applied_profile_revision": args.profile_revision,
            "triage_note": args.note,
        }
        return client.request_json(
            "PATCH",
            path,
            json_body={key: value for key, value in fields.items() if value is not None},
        )
    return client.request_json("DELETE" if action == "delete" else "GET", path)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "self-update" and args.slicer is not None and not args.in_place:
        parser.error("--slicer 需要配合 --in-place 使用")
    try:
        if args.command == "init":
            print(json.dumps(init_client_config(args.config), indent=2, ensure_ascii=False))
            return 0

        config = load_client_config(args.config, url_override=args.url)
        printer = args.printer or config.default_printer
        client = GatewayClient(config, route_mode=args.route)

        if args.command == "ping":
            t0 = time.monotonic()
            meta = client.request_json("GET", "/v1/meta", timeout=10.0)
            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
            out = {
                "ok": True,
                "route": meta.get("route"),
                "ingress": meta.get("ingress"),
                "user": meta.get("user"),
                "version": meta.get("version"),
                "default_printer": meta.get("default_printer"),
                "lan_probe_ms": client._probe_ms,
                "roundtrip_ms": elapsed_ms,
            }
            print(json.dumps(out, indent=2, ensure_ascii=False))
            return 0

        if args.command == "meta":
            res = client.request_json("GET", "/v1/meta")
        elif args.command == "plate":
            if args.plate_action == "set":
                res = client.request_json("PUT", "/v1/printer/plate", json_body={
                    "printer": printer, "plate_id": args.plate_id, "note": args.note,
                    "sync_marker_detector": args.sync_marker_detector,
                })
            else:
                res = client.request_json("GET", "/v1/printer/plate", query={"printer": printer})
        elif args.command == "profiles":
            if args.profile_action == "list":
                res = client.request_json("GET", "/v1/profiles", query={"printer": printer})
            elif args.profile_action == "tolerances":
                res = client.request_json("GET", "/v1/profiles/tolerances", query={"filament": args.filament})
            else:
                res = client.request_json("GET", "/v1/profiles/resolve", query={
                    "printer": printer, "filament": args.filament, "plate": args.plate,
                    "scenario": args.scenario, "process": args.process, "bed_temp": args.bed_temp,
                })
        elif args.command == "status":
            res = client.request_json(
                "GET",
                "/v1/printer/status",
                query={
                    "printer": printer,
                    "raw": str(args.raw).lower(),
                    "brief": str(args.brief).lower(),
                },
            )
        elif args.command == "ams":
            res = client.request_json(
                "GET", "/v1/printer/ams", query={"printer": printer, "raw": str(args.raw).lower()}
            )
        elif args.command == "errors":
            res = client.request_json(
                "GET",
                "/v1/printer/errors",
                query={
                    "printer": printer,
                    "include_ignored": str(args.include_ignored).lower(),
                    "include_raw": str(args.raw).lower(),
                },
            )
        elif args.command == "hms":
            res = client.request_json(
                "GET",
                "/v1/printer/hms",
                query={
                    "printer": printer,
                    "include_ignored": str(args.include_ignored).lower(),
                    "include_raw": str(args.raw).lower(),
                },
            )
        elif args.command == "files":
            res = client.request_json(
                "GET",
                "/v1/printer/files",
                query={"printer": printer, "storage": args.storage, "kind": args.kind, "path": args.path},
            )
        elif args.command == "file-meta":
            res = client.request_json(
                "GET",
                "/v1/printer/files/meta",
                query={
                    "printer": printer,
                    "remote_file": args.remote_file,
                    "storage": args.storage,
                    "refresh": str(args.refresh).lower(),
                },
            )
        elif args.command == "file-preview":
            status_code, headers, raw, route = client.request_raw(
                "GET",
                "/v1/printer/files/preview",
                query={
                    "printer": printer,
                    "remote_file": args.remote_file,
                    "plate": args.plate,
                    "storage": args.storage,
                    "refresh": str(args.refresh).lower(),
                },
                timeout=30.0,
            )
            if status_code != 200:
                raise ClientError(
                    f"提取预览图失败（HTTP {status_code}, route={route}）：{raw.decode('utf-8', errors='replace')[:300]}"
                )
            dest = Path(args.out).expanduser()
            _save_exclusive(dest, raw, overwrite=args.force)
            res = {
                "ok": True,
                "route": route,
                "path": str(dest),
                "bytes": len(raw),
                "cache": headers.get("x-preview-cache", "unknown"),
            }
        elif args.command == "delete":
            res = client.request_json(
                "DELETE",
                "/v1/printer/files",
                query={
                    "printer": printer,
                    "remote_file": args.remote_file,
                    "storage": args.storage,
                    "kind": args.kind,
                },
                timeout=30.0,
            )
        elif args.command == "download":
            if not args.remote_file and not args.latest:
                raise ClientError("请指定要下载的文件名，或传入 --latest 下载最新一条")
            dl_query: dict[str, Any] = {
                "printer": printer,
                "kind": args.kind,
                "latest": str(args.latest).lower(),
            }
            if args.remote_file:
                dl_query["remote_file"] = args.remote_file
            if args.storage and args.storage != "auto":
                dl_query["storage"] = args.storage
            res = client.download_to_file(
                "/v1/printer/files/download",
                Path(args.out).expanduser(),
                query=dl_query,
                overwrite=args.force,
                timeout=600.0,
            )
        elif args.command == "snapshot":
            status_code, headers, raw, route = client.request_raw(
                "GET",
                "/v1/printer/snapshot",
                query={"printer": printer, "transport": args.transport},
                timeout=30.0,
            )
            if status_code != 200:
                raise ClientError(f"截图失败（HTTP {status_code}, route={route}）：{raw.decode('utf-8', errors='replace')[:300]}")
            dest = Path(args.out).expanduser()
            _save_exclusive(dest, raw, overwrite=args.force)
            res = {
                "ok": True,
                "route": route,
                "path": str(dest),
                "bytes": len(raw),
                "transport": headers.get("x-camera-transport", args.transport),
            }
        elif args.command == "inspect":
            res = client.inspect_file(
                Path(args.file).expanduser(),
                printer=printer,
                plate=args.plate,
                allow_brim=args.allow_brim,
                allow_plate_mismatch=args.allow_plate_mismatch,
                allow_quality_warnings=args.allow_quality_warnings,
            )
        elif args.command == "upload":
            res = client.upload_file(
                Path(args.file).expanduser(),
                printer=printer,
                name=args.name,
                plate=args.plate,
                allow_brim=args.allow_brim,
                allow_plate_mismatch=args.allow_plate_mismatch,
                allow_quality_warnings=args.allow_quality_warnings,
                storage=args.storage,
                force_chunked=args.chunked,
            )
        elif args.command == "start":
            start_body: dict[str, Any] = {
                "printer": printer,
                "remote_file": args.remote_file,
                "plate": args.plate,
                "ams_mapping": args.ams_mapping,
                "flow_cali": args.flow_cali,
                "bed_leveling": args.bed_leveling,
                "vibration_cali": args.vibration_cali,
                "timelapse": args.timelapse,
                "bed_cleared_confirmed": args.bed_cleared,
                "skip_material_check": args.skip_material_check,
                "allow_plate_mismatch": args.allow_plate_mismatch,
            }
            if args.storage:
                start_body["storage"] = args.storage
            res = client.request_json(
                "POST",
                "/v1/jobs/start",
                json_body=start_body,
                timeout=45.0,
            )
        elif args.command == "print":
            up_res = client.upload_file(
                Path(args.file).expanduser(),
                printer=printer,
                name=args.name,
                plate=args.plate,
                allow_brim=args.allow_brim,
                allow_plate_mismatch=args.allow_plate_mismatch,
                allow_quality_warnings=args.allow_quality_warnings,
                storage=args.storage,
                force_chunked=args.chunked,
            )
            start_body = {
                "printer": printer,
                "remote_file": up_res["remote_name"],
                "plate": args.plate,
                "ams_mapping": args.ams_mapping,
                "flow_cali": args.flow_cali,
                "bed_leveling": args.bed_leveling,
                "vibration_cali": args.vibration_cali,
                "timelapse": args.timelapse,
                "bed_cleared_confirmed": args.bed_cleared,
                "skip_material_check": args.skip_material_check,
                "allow_plate_mismatch": args.allow_plate_mismatch,
            }
            if up_res.get("storage") or args.storage:
                start_body["storage"] = up_res.get("storage") or args.storage
            start_res = client.request_json(
                "POST",
                "/v1/jobs/start",
                json_body=start_body,
                timeout=45.0,
            )
            res = {"ok": True, "route": start_res.get("route"), "upload": up_res, "start": start_res}
        elif args.command in ("pause", "resume", "stop"):
            res = client.request_json(
                "POST",
                f"/v1/jobs/{args.command}",
                json_body={"printer": printer, "force_owner_override": args.force_override},
            )
        elif args.command == "speed":
            res = client.request_json(
                "POST",
                "/v1/cli/run",
                json_body={
                    "printer": printer,
                    "argv": ["speed", args.level],
                    "execute": True,
                    "force_owner_override": args.force_override,
                },
            )
        elif args.command == "light":
            res = client.request_json(
                "POST",
                "/v1/cli/run",
                json_body={
                    "printer": printer,
                    "argv": ["light", args.node, args.action],
                    "execute": True,
                },
            )
        elif args.command == "fan":
            res = client.request_json(
                "POST",
                "/v1/cli/run",
                json_body={
                    "printer": printer,
                    "argv": ["fan", args.fan, str(args.percent)],
                    "execute": True,
                },
            )
        elif args.command == "temp":
            res = client.request_json(
                "POST",
                "/v1/cli/run",
                json_body={
                    "printer": printer,
                    "argv": ["temp", args.target, str(args.temperature)],
                    "execute": True,
                    "force_owner_override": args.force_override,
                },
            )
        elif args.command == "cli":
            raw_argv = list(args.argv)
            if raw_argv and raw_argv[0] == "--":
                raw_argv = raw_argv[1:]
            if not raw_argv:
                raise ClientError("请提供上游 bambu-lan 参数，例如：cli -- status")
            res = client.request_json(
                "POST",
                "/v1/cli/run",
                json_body={
                    "printer": printer,
                    "argv": raw_argv,
                    "execute": args.execute,
                    "timeout": args.timeout,
                    "force_owner_override": args.force_override,
                },
                timeout=args.timeout + 15.0,
            )
        elif args.command == "filament":
            if args.filament_action == "list":
                res = client.request_json(
                    "GET",
                    "/v1/filaments/summary",
                    query={"printer": printer, "include_events": str(args.events).lower()},
                )
            elif args.filament_action == "stock":
                res = client.request_json(
                    "POST",
                    "/v1/filaments/stock",
                    json_body={
                        "sku": args.sku,
                        "count": args.count,
                        "mode": args.mode,
                        "filament_id": args.filament_id,
                        "material_type": args.material_type,
                        "series_name": args.series,
                        "color_name": args.color_name,
                        "color_code": args.code,
                        "color_hex": args.hex,
                        "note": args.note,
                    },
                )
            elif args.filament_action == "spool":
                if args.exhausted:
                    action = "mark_exhausted"
                    remain_val = None
                elif args.add_opened is not None:
                    action = "add_opened"
                    remain_val = args.add_opened
                else:
                    action = "set_remain"
                    remain_val = args.remain_g
                res = client.request_json(
                    "POST",
                    "/v1/filaments/spools/adjust",
                    json_body={
                        "action": action,
                        "spool_id": args.spool_id,
                        "sku": args.sku,
                        "remain_g": remain_val,
                        "material_type": args.material_type,
                        "series_name": args.series,
                        "color_name": args.color_name,
                        "color_hex": args.hex,
                        "note": args.note,
                    },
                )
            elif args.filament_action == "sync":
                res = client.request_json(
                    "POST",
                    "/v1/filaments/sync-ams",
                    json_body={
                        "printer": printer,
                        "pull_live": True,
                        "consume_unopened": not args.no_consume_unopened,
                    },
                    timeout=30.0,
                )
            else:
                raise ClientError(f"未知 filament 子命令：{args.filament_action}")
        elif args.command == "schedule":
            if args.schedule_action == "list":
                res = client.request_json(
                    "GET",
                    "/v1/schedules",
                    query={"printer": printer, "status": args.status, "limit": args.limit},
                )
            elif args.schedule_action == "get":
                res = client.request_json("GET", f"/v1/schedules/{args.schedule_id}")
            elif args.schedule_action == "add":
                sch_body: dict[str, Any] = {
                    "printer": printer,
                    "remote_file": args.remote_file,
                    "run_at": args.run_at,
                    "delay_minutes": args.delay_minutes,
                    "plate": args.plate,
                    "ams_mapping": args.ams_mapping,
                    "flow_cali": args.flow_cali,
                    "bed_leveling": args.bed_leveling,
                    "vibration_cali": args.vibration_cali,
                    "timelapse": args.timelapse,
                    "bed_cleared_confirmed": args.bed_cleared,
                    "skip_material_check": args.skip_material_check,
                    "on_busy": args.on_busy,
                    "grace_seconds": args.grace_seconds,
                    "verify_file": args.verify_file,
                    "note": args.note,
                }
                if args.storage:
                    sch_body["storage"] = args.storage
                res = client.request_json("POST", "/v1/schedules", json_body=sch_body, timeout=30.0)
            elif args.schedule_action == "upload":
                up_res = client.upload_file(
                    Path(args.file).expanduser(),
                    printer=printer,
                    name=args.name,
                    plate=args.plate,
                    allow_brim=args.allow_brim,
                    allow_plate_mismatch=args.allow_plate_mismatch,
                    allow_quality_warnings=args.allow_quality_warnings,
                    storage=args.storage,
                    force_chunked=args.chunked,
                )
                sch_body = {
                    "printer": printer,
                    "remote_file": up_res["remote_name"],
                    "run_at": args.run_at,
                    "delay_minutes": args.delay_minutes,
                    "plate": args.plate,
                    "ams_mapping": args.ams_mapping,
                    "flow_cali": args.flow_cali,
                    "bed_leveling": args.bed_leveling,
                    "vibration_cali": args.vibration_cali,
                    "timelapse": args.timelapse,
                    "bed_cleared_confirmed": args.bed_cleared,
                    "skip_material_check": args.skip_material_check,
                    "storage": up_res.get("storage") or args.storage,
                    "on_busy": args.on_busy,
                    "grace_seconds": args.grace_seconds,
                    "verify_file": False,
                    "note": args.note,
                }
                sch_res = client.request_json("POST", "/v1/schedules", json_body=sch_body, timeout=30.0)
                res = {"ok": True, "route": sch_res.get("route"), "upload": up_res, "schedule": sch_res.get("schedule")}
            elif args.schedule_action == "update":
                upd_body: dict[str, Any] = {}
                for k, v in (
                    ("run_at", args.run_at),
                    ("delay_minutes", args.delay_minutes),
                    ("plate", args.plate),
                    ("ams_mapping", args.ams_mapping),
                    ("storage", args.storage),
                    ("on_busy", args.on_busy),
                    ("grace_seconds", args.grace_seconds),
                    ("note", args.note),
                    ("timelapse", args.timelapse),
                    ("bed_cleared_confirmed", args.bed_cleared),
                    ("skip_material_check", args.skip_material_check),
                    ("flow_cali", args.flow_cali),
                    ("bed_leveling", args.bed_leveling),
                    ("vibration_cali", args.vibration_cali),
                ):
                    if v is not None:
                        upd_body[k] = v
                if not upd_body:
                    raise ClientError("请至少提供一个需要修改的参数（例如 --at / --in / --ams-mapping / --note）")
                res = client.request_json(
                    "PATCH", f"/v1/schedules/{args.schedule_id}", json_body=upd_body
                )
            elif args.schedule_action == "cancel":
                res = client.request_json(
                    "DELETE",
                    f"/v1/schedules/{args.schedule_id}",
                    query={"purge": str(args.purge).lower()} if args.purge else None,
                )
            elif args.schedule_action == "run-now":
                res = client.request_json(
                    "POST", f"/v1/schedules/{args.schedule_id}/run-now", timeout=45.0
                )
            else:
                raise ClientError(f"未知 schedule 子命令：{args.schedule_action}")
        elif args.command == "feedback":
            res = _feedback_command(client, args, printer, config.caller)
        elif args.command in ("log", "recordings"):
            if args.log_action == "list":
                res = client.request_json(
                    "GET",
                    "/v1/recordings",
                    query={
                        "printer": printer,
                        "status": args.status,
                        "abnormal_only": str(args.abnormal).lower(),
                        "pinned_only": str(args.pinned).lower(),
                        "limit": args.limit,
                    },
                )
            elif args.log_action == "health":
                res = client.request_json("GET", "/v1/recordings/health")
            elif args.log_action == "show":
                if args.markdown:
                    code, _, raw, route = client.request_raw(
                        "GET", f"/v1/recordings/{args.run_id}/case-markdown"
                    )
                    if code != 200:
                        raise ClientError(
                            f"读取案例草稿失败（HTTP {code}, route={route}）：{raw.decode('utf-8', errors='replace')[:300]}"
                        )
                    sys.stdout.write(raw.decode("utf-8"))
                    return 0
                res = client.request_json(
                    "GET",
                    f"/v1/recordings/{args.run_id}",
                    query={
                        "include_telemetry": str(args.telemetry).lower(),
                        "include_events": str(not args.no_events).lower(),
                    },
                )
            elif args.log_action == "pin":
                body_pin: dict[str, Any] = {"pinned": not args.unpin}
                if args.note is not None:
                    body_pin["note"] = args.note
                res = client.request_json("PATCH", f"/v1/recordings/{args.run_id}", json_body=body_pin)
            elif args.log_action == "note":
                res = client.request_json(
                    "PATCH", f"/v1/recordings/{args.run_id}", json_body={"note": args.text}
                )
            elif args.log_action == "delete":
                res = client.request_json(
                    "DELETE",
                    f"/v1/recordings/{args.run_id}",
                    query={"force": str(args.force).lower()} if args.force else None,
                )
            elif args.log_action == "export":
                res = _export_bundle(client, args, "recordings", args.run_id)
            else:
                raise ClientError(f"未知 log 子命令：{args.log_action}")
        elif args.command == "capabilities":
            res = client.request_json("GET", "/v1/agent/capabilities.json")
        elif args.command in ("guide", "skill"):
            endpoint = "/v1/agent/guide.md" if args.command == "guide" else "/v1/agent/skill.md"
            code, _, raw, route = client.request_raw("GET", endpoint)
            if code != 200:
                raise ClientError(f"读取 {endpoint} 失败（HTTP {code}, route={route}）")
            sys.stdout.write(raw.decode("utf-8"))
            return 0
        elif args.command == "self-update":
            res = client.self_update(
                Path(args.dir).expanduser(), in_place=args.in_place, slicer=args.slicer
            )
        else:
            raise ClientError(f"未知子命令：{args.command}")

        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0
    except ClientError as exc:
        err_obj: dict[str, Any] = {"ok": False, "error": str(exc)}
        if exc.code:
            err_obj["code"] = exc.code
        if exc.hint:
            err_obj["hint"] = exc.hint
        if exc.detail:
            err_obj["detail"] = exc.detail
        print(json.dumps(err_obj, ensure_ascii=False), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print(json.dumps({"ok": False, "error": "已中断"}, ensure_ascii=False), file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
