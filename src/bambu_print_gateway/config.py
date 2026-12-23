# SPDX-License-Identifier: AGPL-3.0-or-later
"""Strict YAML configuration loading and validation for bambu-print-gateway."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml
from bambu_lan_cli.config import Config as PrinterLanConfig
from bambu_lan_cli.config import validate as validate_printer_lan_config
from bambu_lan_cli.errors import CliError

from .profiles import ProfileError, deployment_profiles

_DEFAULT_BLOCKED_COMMANDS = (
    "config",
    "discover",
    "upload",
    "download",
    "camera-snapshot",
    "project-member",
    "print",
)
_DEFAULT_BLOCKED_MQTT_PREFIXES = (
    "upgrade.",
    "system.get_access_code",
)
_DEFAULT_IGNORED_HMS_CODES = ("0500_0100_0003_0007",)


class GatewayConfigError(ValueError):
    """Raised when gateway configuration is invalid."""


@dataclass(frozen=True)
class ListenAddress:
    host: str
    port: int


@dataclass(frozen=True)
class ServerConfig:
    public_url: str
    lan_hint_ip: str | None
    lan_hint_port: int
    lan_listen: ListenAddress | None
    wan_listen: ListenAddress | None
    state_dir: Path
    max_upload_bytes: int
    chunk_size_bytes: int
    upload_session_ttl_seconds: int
    default_printer: str
    profiles_file: Path | None = None


@dataclass(frozen=True)
class CloudflareAccessConfig:
    enabled: bool = False
    team_domain: str = ""
    aud: str = ""
    jwks_cache_seconds: int = 3600


@dataclass(frozen=True)
class UserConfig:
    name: str
    token_sha256: str = field(repr=False)


@dataclass(frozen=True)
class PolicyConfig:
    blocked_commands: frozenset[str]
    blocked_mqtt_prefixes: tuple[str, ...]
    protect_other_owner_active_job: bool = True
    require_bed_cleared_on_finish: bool = True
    ignored_hms_codes: tuple[str, ...] = _DEFAULT_IGNORED_HMS_CODES


@dataclass(frozen=True)
class PrinterEntry:
    name: str
    lan: PrinterLanConfig = field(repr=False)
    bed_size_mm: float = 256.0
    enforce_p2s_templates: bool = True
    forbid_brim_by_default: bool = True
    default_storage: str = "internal"
    snapshot_url: str | None = None
    default_plate: str = "pei"


@dataclass(frozen=True)
class RecorderConfig:
    enabled: bool = True
    max_normal_runs: int = 50
    max_abnormal_runs: int = 30
    max_total_mib: int = 2048
    telemetry_interval_seconds: int = 120
    milestone_percents: tuple[int, ...] = (20, 40, 60, 80)
    capture_layer1: bool = True
    capture_layer5: bool = True
    snapshot_timeout_seconds: float = 8.0
    max_error_frames_per_run: int = 10


@dataclass(frozen=True)
class AuthConfig:
    mode: str = "token"  # "token" | "none" (for network-isolated LAN/private-tunnel deployments)


@dataclass(frozen=True)
class GatewayConfig:
    server: ServerConfig
    cloudflare_access: CloudflareAccessConfig
    auth: AuthConfig
    users: dict[str, UserConfig]
    policy: PolicyConfig
    printers: dict[str, PrinterEntry]
    recorder: RecorderConfig = field(default_factory=RecorderConfig)
    profiles: dict = field(default_factory=deployment_profiles, repr=False)


def _parse_listen(raw: Any, label: str) -> ListenAddress | None:
    if raw is None or raw == "":
        return None
    if not isinstance(raw, str) or ":" not in raw:
        raise GatewayConfigError(f"{label} 必须为 host:port 格式")
    host, port_str = raw.rsplit(":", 1)
    host = host.strip()
    if not host:
        raise GatewayConfigError(f"{label} host 不能为空")
    try:
        port = int(port_str)
    except ValueError as exc:
        raise GatewayConfigError(f"{label} 端口无效") from exc
    if not 1 <= port <= 65535:
        raise GatewayConfigError(f"{label} 端口必须在 1..65535 之间")
    return ListenAddress(host=host, port=port)


def _validate_url(url: Any) -> str:
    if not isinstance(url, str) or not url.strip():
        raise GatewayConfigError("server.public_url 必须为非空 URL")
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise GatewayConfigError("server.public_url 必须包含有效 scheme 与主机名")
    return url.strip().rstrip("/")


def _validate_rfc1918(raw: Any, label: str) -> str | None:
    if raw is None or raw == "":
        return None
    try:
        addr = ipaddress.IPv4Address(str(raw))
    except ValueError as exc:
        raise GatewayConfigError(f"{label} 必须为合法私网 IPv4") from exc
    if not any(
        addr in ipaddress.ip_network(cidr)
        for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
    ):
        raise GatewayConfigError(f"{label} 必须为 RFC1918 私网或回环 IPv4")
    return str(addr)


def parse_config_dict(raw: Any, *, config_dir: Path | None = None) -> GatewayConfig:
    if not isinstance(raw, dict):
        raise GatewayConfigError("配置文件根节点必须为 YAML 映射")

    server_raw = raw.get("server")
    if not isinstance(server_raw, dict):
        raise GatewayConfigError("缺少 server 配置段")

    public_url = _validate_url(server_raw.get("public_url"))
    lan_hint_ip = _validate_rfc1918(server_raw.get("lan_hint_ip"), "server.lan_hint_ip")
    lan_hint_port = int(server_raw.get("lan_hint_port", 443))
    if not 1 <= lan_hint_port <= 65535:
        raise GatewayConfigError("server.lan_hint_port 无效")

    lan_listen = _parse_listen(server_raw.get("lan_listen", "127.0.0.1:18090"), "server.lan_listen")
    wan_listen = _parse_listen(server_raw.get("wan_listen", "127.0.0.1:18091"), "server.wan_listen")
    if lan_listen is None and wan_listen is None:
        raise GatewayConfigError("lan_listen 与 wan_listen 至少启用一个")

    state_dir = Path(str(server_raw.get("state_dir", "/var/lib/bambu-print-gateway"))).expanduser()
    max_upload_mib = int(server_raw.get("max_upload_mib", 200))
    chunk_size_mib = int(server_raw.get("chunk_size_mib", 20))
    upload_ttl = int(server_raw.get("upload_session_ttl_seconds", 1800))
    if not 1 <= max_upload_mib <= 512:
        raise GatewayConfigError("server.max_upload_mib 必须在 1..512 之间")
    if not 1 <= chunk_size_mib <= 80:
        raise GatewayConfigError("server.chunk_size_mib 必须在 1..80 之间（需低于 CF 100MiB 上限）")
    if not 60 <= upload_ttl <= 86400:
        raise GatewayConfigError("server.upload_session_ttl_seconds 必须在 60..86400 之间")

    profiles_file = None
    profiles_path = server_raw.get("profiles_file")
    if profiles_path is not None:
        if not isinstance(profiles_path, str) or not profiles_path.strip():
            raise GatewayConfigError("server.profiles_file 必须为非空路径")
        profiles_file = ((config_dir or Path.cwd()) / Path(profiles_path).expanduser()).resolve()
        if profiles_file == (state_dir / "profiles.override.yaml").resolve():
            raise GatewayConfigError("部署配置与运行时覆盖文件必须使用不同路径")
    try:
        profiles = deployment_profiles(profiles_file, raw.get("profiles"))
    except ProfileError as exc:
        raise GatewayConfigError(f"标定配置无效: {exc}") from exc

    # Printers
    printers_raw = raw.get("printers")
    if not isinstance(printers_raw, dict) or not printers_raw:
        raise GatewayConfigError("printers 必须包含至少一台打印机配置")
    printers: dict[str, PrinterEntry] = {}
    for pname, pval in printers_raw.items():
        if not isinstance(pname, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,32}", pname):
            raise GatewayConfigError(f"打印机名称无效: {pname!r}")
        if not isinstance(pval, dict):
            raise GatewayConfigError(f"打印机 {pname} 配置必须为映射")
        try:
            lan_cfg = validate_printer_lan_config(
                {
                    "host": pval.get("host"),
                    "serial": pval.get("serial"),
                    "access_code": pval.get("access_code"),
                    "model": pval.get("model", "p2s"),
                }
            )
        except CliError as exc:
            raise GatewayConfigError(f"打印机 {pname} 参数无效: {exc}") from None
        bed_size = float(pval.get("bed_size_mm", 256.0))
        if not 50.0 <= bed_size <= 1000.0:
            raise GatewayConfigError(f"打印机 {pname} bed_size_mm 超出范围")
        storage = str(pval.get("default_storage", "internal"))
        if storage not in ("internal", "external"):
            raise GatewayConfigError(f"打印机 {pname} default_storage 必须为 internal 或 external")
        raw_snap = pval.get("snapshot_url")
        snapshot_url: str | None = None
        if raw_snap is not None and str(raw_snap).strip():
            snap_str = str(raw_snap).strip()
            parsed_snap = urlparse(snap_str)
            if parsed_snap.scheme not in ("http", "https") or not parsed_snap.netloc:
                raise GatewayConfigError(f"打印机 {pname} snapshot_url 必须为合法 http/https URL")
            snapshot_url = snap_str
        default_plate = pval.get("default_plate", "pei")
        if not isinstance(default_plate, str) or default_plate not in profiles["plates"]:
            raise GatewayConfigError(f"打印机 {pname} default_plate 必须为 {sorted(profiles['plates'])} 之一")
        printers[pname] = PrinterEntry(
            name=pname,
            lan=lan_cfg,
            bed_size_mm=bed_size,
            enforce_p2s_templates=bool(pval.get("enforce_p2s_templates", lan_cfg.model.lower() == "p2s")),
            forbid_brim_by_default=bool(pval.get("forbid_brim_by_default", True)),
            default_storage=storage,
            snapshot_url=snapshot_url,
            default_plate=default_plate,
        )

    default_printer = str(server_raw.get("default_printer") or next(iter(printers)))
    if default_printer not in printers:
        raise GatewayConfigError(f"server.default_printer ({default_printer}) 不在 printers 列表中")

    server_cfg = ServerConfig(
        public_url=public_url,
        lan_hint_ip=lan_hint_ip,
        lan_hint_port=lan_hint_port,
        lan_listen=lan_listen,
        wan_listen=wan_listen,
        state_dir=state_dir,
        max_upload_bytes=max_upload_mib * 1024 * 1024,
        chunk_size_bytes=chunk_size_mib * 1024 * 1024,
        upload_session_ttl_seconds=upload_ttl,
        default_printer=default_printer,
        profiles_file=profiles_file,
    )

    # Cloudflare Access
    cf_raw = raw.get("cloudflare_access") or {}
    if not isinstance(cf_raw, dict):
        raise GatewayConfigError("cloudflare_access 必须为映射")
    cf_enabled = bool(cf_raw.get("enabled", False))
    team_domain = str(cf_raw.get("team_domain", "")).strip().lower()
    team_domain = re.sub(r"^https?://", "", team_domain).rstrip("/")
    aud = str(cf_raw.get("aud", "")).strip()
    jwks_ttl = int(cf_raw.get("jwks_cache_seconds", 3600))
    if cf_enabled:
        if not team_domain or not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", team_domain):
            raise GatewayConfigError("启用 cloudflare_access 时必须提供合法 team_domain")
        if not aud or len(aud) < 16:
            raise GatewayConfigError("启用 cloudflare_access 时必须提供合法 aud")
    if not 60 <= jwks_ttl <= 86400:
        raise GatewayConfigError("cloudflare_access.jwks_cache_seconds 必须在 60..86400 之间")
    cf_cfg = CloudflareAccessConfig(
        enabled=cf_enabled,
        team_domain=team_domain,
        aud=aud,
        jwks_cache_seconds=jwks_ttl,
    )

    # Auth mode ("token" default for public/multi-user; "none" for private LAN/tunnel-only networks)
    auth_raw = raw.get("auth") or {}
    if not isinstance(auth_raw, dict):
        raise GatewayConfigError("auth 必须为映射")
    auth_mode = str(auth_raw.get("mode", "token")).strip().lower()
    if auth_mode not in ("token", "none"):
        raise GatewayConfigError("auth.mode 必须为 token 或 none")
    auth_cfg = AuthConfig(mode=auth_mode)

    # Users (equal privilege, independent revocable SHA-256 tokens; optional when auth.mode == "none")
    users_raw = raw.get("users") or {}
    if not isinstance(users_raw, dict):
        raise GatewayConfigError("users 必须为映射")
    if auth_mode == "token" and not users_raw:
        raise GatewayConfigError("auth.mode=token 时 users 必须至少配置一个用户")
    users: dict[str, UserConfig] = {}
    seen_digests: set[str] = set()
    for uname, uval in users_raw.items():
        if not isinstance(uname, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}", uname):
            raise GatewayConfigError(f"用户名格式无效: {uname!r}")
        if not isinstance(uval, dict):
            raise GatewayConfigError(f"用户 {uname} 配置必须为映射")
        digest = str(uval.get("token_sha256", "")).strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise GatewayConfigError(f"用户 {uname} 的 token_sha256 必须为 64 位 SHA-256 十六进制摘要")
        if digest in seen_digests:
            raise GatewayConfigError("不同用户不得复用相同的 token_sha256")
        seen_digests.add(digest)
        users[uname] = UserConfig(name=uname, token_sha256=digest)

    # Policy
    pol_raw = raw.get("policy") or {}
    if not isinstance(pol_raw, dict):
        raise GatewayConfigError("policy 必须为映射")
    blocked_cmds = frozenset(
        str(c).strip()
        for c in (pol_raw.get("blocked_commands") or _DEFAULT_BLOCKED_COMMANDS)
        if str(c).strip()
    ) | frozenset(_DEFAULT_BLOCKED_COMMANDS)
    blocked_mqtt = tuple(
        dict.fromkeys(
            [
                *_DEFAULT_BLOCKED_MQTT_PREFIXES,
                *(
                    str(p).strip()
                    for p in (pol_raw.get("blocked_mqtt_prefixes") or ())
                    if str(p).strip()
                ),
            ]
        )
    )
    raw_ignored = pol_raw.get("ignored_hms_codes")
    ignored_hms = (
        tuple(str(c).strip() for c in raw_ignored if str(c).strip())
        if isinstance(raw_ignored, list)
        else _DEFAULT_IGNORED_HMS_CODES
    )
    policy_cfg = PolicyConfig(
        blocked_commands=blocked_cmds,
        blocked_mqtt_prefixes=blocked_mqtt,
        protect_other_owner_active_job=bool(pol_raw.get("protect_other_owner_active_job", True)),
        require_bed_cleared_on_finish=bool(pol_raw.get("require_bed_cleared_on_finish", True)),
        ignored_hms_codes=ignored_hms,
    )

    # Print black-box recorder (optional; enabled by default)
    rec_raw = raw.get("recorder") or {}
    if not isinstance(rec_raw, dict):
        raise GatewayConfigError("recorder 必须为映射")
    rec_enabled = bool(rec_raw.get("enabled", True))
    max_normal_runs = int(rec_raw.get("max_normal_runs", 50))
    max_abnormal_runs = int(rec_raw.get("max_abnormal_runs", 30))
    max_total_mib = int(rec_raw.get("max_total_mib", 2048))
    telemetry_interval = int(rec_raw.get("telemetry_interval_seconds", 120))
    snap_timeout = float(rec_raw.get("snapshot_timeout_seconds", 8.0))
    max_err_frames = int(rec_raw.get("max_error_frames_per_run", 10))
    if not 5 <= max_normal_runs <= 1000:
        raise GatewayConfigError("recorder.max_normal_runs 必须在 5..1000 之间")
    if not 5 <= max_abnormal_runs <= 1000:
        raise GatewayConfigError("recorder.max_abnormal_runs 必须在 5..1000 之间")
    if not 50 <= max_total_mib <= 102400:
        raise GatewayConfigError("recorder.max_total_mib 必须在 50..102400 之间")
    if not 15 <= telemetry_interval <= 1800:
        raise GatewayConfigError("recorder.telemetry_interval_seconds 必须在 15..1800 之间")
    if not 1.0 <= snap_timeout <= 30.0:
        raise GatewayConfigError("recorder.snapshot_timeout_seconds 必须在 1..30 之间")
    if not 1 <= max_err_frames <= 50:
        raise GatewayConfigError("recorder.max_error_frames_per_run 必须在 1..50 之间")
    raw_milestones = rec_raw.get("milestone_percents")
    if raw_milestones is None:
        milestones: tuple[int, ...] = (20, 40, 60, 80)
    elif isinstance(raw_milestones, list):
        parsed_ms = sorted({int(x) for x in raw_milestones if 1 <= int(x) <= 99})
        milestones = tuple(parsed_ms)
    else:
        raise GatewayConfigError("recorder.milestone_percents 必须为整数列表")
    recorder_cfg = RecorderConfig(
        enabled=rec_enabled,
        max_normal_runs=max_normal_runs,
        max_abnormal_runs=max_abnormal_runs,
        max_total_mib=max_total_mib,
        telemetry_interval_seconds=telemetry_interval,
        milestone_percents=milestones,
        capture_layer1=bool(rec_raw.get("capture_layer1", True)),
        capture_layer5=bool(rec_raw.get("capture_layer5", True)),
        snapshot_timeout_seconds=snap_timeout,
        max_error_frames_per_run=max_err_frames,
    )

    return GatewayConfig(
        server=server_cfg,
        cloudflare_access=cf_cfg,
        auth=auth_cfg,
        users=users,
        policy=policy_cfg,
        printers=printers,
        recorder=recorder_cfg,
        profiles=profiles,
    )


def load_gateway_config(path: str | Path) -> GatewayConfig:
    config_path = Path(path).expanduser()
    if not config_path.is_file():
        raise GatewayConfigError(f"未找到网关配置文件: {config_path}")
    try:
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise GatewayConfigError("网关配置文件 YAML 语法错误") from exc
    return parse_config_dict(raw, config_dir=config_path.parent)
