# SPDX-License-Identifier: AGPL-3.0-or-later
"""Agent-native documentation rendering and zero-config single-file tool distribution."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from . import __version__
from .config import GatewayConfig
from .engine import describe_cli_capabilities

TOOLS_DIR = Path(__file__).resolve().parent / "tools"

_TOOL_DESCRIPTIONS: dict[str, str] = {
    "p2s_client.py": "Zero-dependency Python 3.11+ CLI client with automatic LAN/WAN routing, chunked upload, and full printer read/write.",
    "p2s_slice.py": "Headless BambuStudio CLI slicer wrapper enforcing P2S 6-template merge, zero-Brim default, and pre-upload G-code audit.",
}
_TOOL_HASHES: dict[str, tuple[tuple, str]] = {}


def _render_client_with_defaults(raw_text: str, config: GatewayConfig | None) -> str:
    """When auth.mode == 'none', pre-fill non-secret gateway endpoint defaults so zero config file is needed."""
    if config is None or config.auth.mode != "none":
        return raw_text
    replacements = {
        'EMBEDDED_GATEWAY_URL = ""': f"EMBEDDED_GATEWAY_URL = {json.dumps(config.server.public_url)}",
        'EMBEDDED_LAN_IP = ""': f"EMBEDDED_LAN_IP = {json.dumps(config.server.lan_hint_ip or '')}",
        "EMBEDDED_LAN_PORT = 443": f"EMBEDDED_LAN_PORT = {int(config.server.lan_hint_port)}",
        'EMBEDDED_DEFAULT_PRINTER = "p2s"': f"EMBEDDED_DEFAULT_PRINTER = {json.dumps(config.server.default_printer)}",
    }
    text = raw_text
    for old, new in replacements.items():
        text = text.replace(old, new, 1)
    return text


def get_tool_content(
    tool_name: str, config: GatewayConfig | None = None
) -> tuple[str | None, str]:
    if tool_name == "p2s.py":
        tool_name = "p2s_client.py"
    if tool_name not in _TOOL_DESCRIPTIONS:
        return None, ""
    path = TOOLS_DIR / tool_name
    if not path.is_file():
        return None, ""
    text = path.read_text(encoding="utf-8")
    text = _render_client_with_defaults(text, config)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return text, digest


def get_tool_sha256(tool_name: str, config: GatewayConfig) -> str:
    """Keep only the most recent rendered digest per script for response headers."""
    if tool_name not in _TOOL_DESCRIPTIONS:
        return ""
    path = TOOLS_DIR / tool_name
    try:
        stat = path.stat()
        # ServerConfig is immutable and includes all four embedded defaults.
        key = (
            path, stat.st_mtime_ns, stat.st_ctime_ns, stat.st_size, config.auth.mode, config.server
        )
        cached = _TOOL_HASHES.get(tool_name)
        if cached and cached[0] == key:
            return cached[1]
        _, digest = get_tool_content(tool_name, config)
    except (OSError, UnicodeError):
        # Tool packaging problems must not interrupt printer control.
        return ""
    _TOOL_HASHES[tool_name] = (key, digest)
    return digest


def tools_manifest(config: GatewayConfig) -> dict[str, Any]:
    tools: dict[str, dict[str, Any]] = {}
    for name, desc in _TOOL_DESCRIPTIONS.items():
        text, digest = get_tool_content(name, config)
        if text is None:
            continue
        tools[name] = {
            "filename": name,
            "url": f"/v1/tools/{name}",
            "short_url": "/p2s.py" if name == "p2s_client.py" else "/p2s_slice.py",
            "bytes": len(text.encode("utf-8")),
            "sha256": digest,
            "description": desc,
        }
    return {
        "gateway_version": __version__,
        "auth_mode": config.auth.mode,
        "public_url": config.server.public_url,
        "lan_hint_ip": config.server.lan_hint_ip,
        "lan_hint_port": config.server.lan_hint_port,
        "tools": tools,
        "docs": {
            "guide": "/v1/agent/guide.md",
            "skill": "/v1/agent/skill.md",
            "capabilities": "/v1/agent/capabilities.json",
            "openapi": "/v1/agent/openapi.json",
        },
    }


def render_agent_guide(config: GatewayConfig, *, caller_user: str) -> str:
    caps = describe_cli_capabilities(config)
    url = config.server.public_url
    printers_rows = "\n".join(
        f"| `{name}` | `{p.lan.model}` | {p.bed_size_mm:.0f} mm | "
        f"{'强制 6 模板 + total_load_time>0' if p.enforce_p2s_templates else '常规校验'} | "
        f"{'默认禁 Brim' if p.forbid_brim_by_default else '允许 Brim'} | `{p.default_storage}` |"
        for name, p in config.printers.items()
    )
    read_cmds = sorted(
        k for k, v in caps["upstream_cli_commands"].items() if not v["write"]
    )
    write_cmds = sorted(
        k for k, v in caps["upstream_cli_commands"].items() if v["write"]
    )
    lan_hint = (
        f"直连 `{config.server.lan_hint_ip}:{config.server.lan_hint_port}`（SNI 校验证书，不经外网）"
        if config.server.lan_hint_ip
        else "默认走公网地址"
    )
    is_open = config.auth.mode == "none"
    if is_open:
        quickstart = f"""## 0. 零配置快速开始（无需 Token、无需配置文件、无需安装）

本网关运行在私有网络入口后（免鉴权），支持**两种零门槛用法**：

### 用法 A：单文件 CLI（推荐，自带在家直连内网 + 在外走隧道，零配置文件）
随手拉取单文件即可直接运行（不写系统目录、不需要 `config.json`）：
```bash
curl -fsSL {url}/p2s.py -o p2s.py
python3 p2s.py ping
python3 p2s.py status
python3 p2s.py ams
```
需要在本机用 BambuStudio 无头切片时，按需拉取切片单文件：
```bash
curl -fsSL {url}/p2s_slice.py -o p2s_slice.py
```

### 用法 B：直接 `curl` 调 REST API（连脚本都不用下）
```bash
curl -fsSL {url}/v1/printer/status
curl -fsSL {url}/v1/printer/ams
curl -fsSL {url}/v1/printer/snapshot -o /tmp/bed.jpg
curl -fsSL -X POST {url}/v1/cli/run -H 'Content-Type: application/json' \\
  -d '{{"argv":["light","chamber_light","on"],"execute":true}}'
```
完整接口 Schema：`{url}/v1/agent/openapi.json` · 动态能力清单：`{url}/v1/agent/capabilities.json`"""
    else:
        quickstart = """## 0. 认证说明

本网关启用了 Bearer Token 鉴权，请在本地 `0600` 配置文件中配置个人 Token 后通过 `p2s_client.py` 调用。"""

    return f"""# Bambu Print Gateway — AI Agent 操作手册

> 网关版本：`{__version__}` · 鉴权模式：`{config.auth.mode}` · 网关地址：`{url}` · 调用方：`{caller_user}`

本网关是局域网 Bambu Lab 打印机的唯一统一控制面。打印机访问码与序列号仅保存在服务端，多台设备与 AI Agent 统一经本网关操作并自动防并发冲突。

{quickstart}

### 脚本更新

当本地脚本和网关响应头中的短指纹不一致时，每个进程只在 stderr 提醒一次。按需运行以下命令，原地更新会核对清单与 `X-Tool-SHA256` 的完整 SHA-256，再逐文件原子替换。

```bash
python3 p2s.py self-update --in-place
python3 p2s.py self-update --in-place --slicer ./p2s_slice.py
python3 p2s_slice.py --self-update
python3 p2s.py self-update --dir ./tools  # 下载脚本和指南
```

---

## 1. 可用打印机与服务端硬红线

| 名称 | 机型 | 打印板尺寸 | 切片模板安检 | Brim 策略 | 存储目标 |
|---|---|---|---|---|---|
{printers_rows}

默认打印机：`{config.server.default_printer}`。

冷打板在检查、上传和起印复检时默认只接受 Supertack Plate，其他板型或缺失板型触发 `PLATE_MISMATCH`。`--allow-plate-mismatch` 仅放行板组不匹配，旧 Cool Plate、超温和负 Z 始终拦截。
`/v1/cli/run` 的 `temp bed`、`mqtt print.set_bed_temp` 及 `gcode`、`mqtt print.gcode_line` 中的每行 `M140` / `M190` 同样受登记板温度上限约束。冷打板禁止 `G29.1` 负 Z 偏置，违规返回 HTTP 422。

---

## 2. 内外网自动选路（`p2s.py` 内置）

- 默认 `--route auto`：
  - **在家局域网**：先查物理网卡路由，再以真实 CA 证书校验 + `/healthz` 验真，命中后{lan_hint}（返回 `"route": "lan"`，绝不绕外网）。
  - **在外网**：自动走 `{url}`（返回 `"route": "wan"`）。

---

## 3. AI Agent 标准打印作业流（严禁跳步）

1. **只读核查打印机状态与 AMS 槽位**：
   ```bash
   python3 p2s.py status --brief
   python3 p2s.py errors
   python3 p2s.py ams
   python3 p2s.py plate
   ```
   - 用 `python3 p2s.py profiles list` 核对网关配置。换板后执行 `python3 p2s.py plate set <plate_id>`，可选 `cold`、`pei` 或部署 `profiles.yaml` 中的板型 ID。加 `--sync-marker-detector` 可同步识别码检测，超时请复核机器设置。
   - `errors` 与 `status --brief` 直接返回去重后的中文语义主因、涉及槽位/耗材与建议排查动作（自动忽略无 MicroSD 卡等非关键噪音码；加 `--raw` 可看原始 HMS）。
   - 确认打印机空闲（`IDLE` / `FINISH`），若为 `RUNNING` / `PAUSE` / `PREPARE` **严禁强行发单**。
   - 核对目标 AMS 槽位耗材类型与切片一致（AMS A：`0–3` = A1–A4；AMS B：`4–7` = B1–B4；多色用逗号分隔如 `3,6`）。
   - **【AMS 烘干防打断红线】严禁在发起打印前擅自调用 `ams-drying stop` 打断正在进行的烘干任务**：
     - 当对应 AMS 2 Pro 已接独立外置电源（`ams --raw` 中 `ams[id].info` bits 12–15 = `2`）时，保持烘干运行直接发起打印（不要先停烘干）；多台 AMS 烘干需显式传 `--ams-id 0`（AMS A）或 `--ams-id 1`（AMS B）。
     - 仅在用户**当次明确指示停止烘干**，或舱内存在低软化点耗材温度冲突（如 PLA/TPU 与高温 PETG/ABS 混放）并经用户确认后，才允许调用 `ams-drying stop`。
2. **本地切片（Mac 上调用本机 `BambuStudio.app` + `p2s_slice.py`）**：
   ```bash
   python3 p2s.py profiles resolve --filament petg-matte --plate auto --scenario structural
   python3 p2s_slice.py --filament petg-matte --plate auto --scenario structural model.stl --out-dir ./out --name safe_part_v1
   ```
   - `auto` 读取网关当前登记板。PETG Matte 已标定，PLA / PETG Basic / PETG HF 使用官方基线。切片默认耗材 `petg` 指 PETG Basic。用 `p2s.py profiles list` 查看版本和待确认字段，`p2s.py profiles tolerances --filament petg-matte` 查询配合公差。
   - 冷打板使用 Supertack Plate，遵守板型温度上限（最高 100°C），禁止负 Z 偏置。核对 `slice_audit.json` 的板型、实发床温、Z 和 `profile_resolution`。离线缓存可能记录上次装机板，`--no-gateway-profiles` 使用本机预设并需手动核对板型。
   - `p2s_slice.py --plate` 选择板型，`p2s.py print --plate` 选择 3MF 内的盘号。
   - 本机工艺微调用 `--set KEY=VALUE`，耗材微调用 `--set-filament KEY=VALUE`。网关 PETG Matte 结构工况默认已关闭顶面单墙（`only_one_wall_top=0`、`top_one_wall_type="not apply"`，防卧放弧顶/窄筋顶单墙脱丝与微针孔）、开启悬垂风扇提前 2s 预转（`pre_start_fan_time=2`，防窄悬垂凸耳鼓风机迟滞缺风）、收紧悬垂分级速度至 `50/25/20/10 mm/s` 并开启 `seam_placement_away_from_overhangs=1`（防悬垂出弯锐角单侧卷边撕裂）、限制 `top_surface_speed=100`、`infill_wall_overlap=25%`、`close_fan_the_first_x_layers=1`。如需后续热更新标定参数（如夏季床温或未来新增 PLA 标定），可通过 `PUT /v1/profiles/overrides` 增量覆写 `state_dir/profiles.override.yaml`，`DELETE /v1/profiles/overrides` 会清除运行时覆盖，恢复部署配置。
   - 自动合并全部 6 个 P2S 模板、默认关闭 Brim、执行模式 B 流式刀路质量门禁（检测独立纯色多件混排引发的无意义按层换色、窄悬垂凸耳风扇迟滞叠加出弯锐角高速卷边、卧放弧顶单墙碎锯齿、拱顶长跨度 `Floating vertical shell`、贴底倒角/底弧象脚悬垂、厚底高重叠过挤及 PETG Matte 侧吹/高速顶面）并提取预览图。若触发质量门禁拦截，报告与 `HTTP 422` 会直接返回 `suggested_overrides` 与 `recommended_slice_args` 供一键重切；仅在人工确认当前刀路无碍时才显式传 `--allow-quality-warnings`。
   - **【多色独立零件合盘红线】优先按对象打印（`by object`），放不下避让间距则必须拆盘**：当多个零件各自均为独立纯色件、仅颜色不同时，只有在满足打印头避让尺寸（P2S XY 半径 `72 mm`、导杆高 `32.5 mm`）可开启 `--set 'print_sequence=by object' --set enable_prime_tower=0`（整盘仅换色 `色数 - 1` 次）时才允许合并单盘；若放不下按对象避让间距，**必须直接拆分为纯色独立分盘**，严禁退化为 `by layer` 按层逐层换色（模式 B 质量门禁会自动拦截独立纯色件按层高频换色切片；仅单个零件自身为一体多色镶嵌/嵌字结构时允许按层换色）。
3. **开打前确认热床已清空**：
   - 如打印机处于 `FINISH` 状态，网关默认要求传入 `--bed-cleared`（即 `bed_cleared_confirmed=true`）；
   - 先抓取实时画面供人或视觉确认床面已空：
     ```bash
     python3 p2s.py snapshot --out /tmp/bed.jpg
     ```
4. **仅在用户明确授权后上传并发起打印**：
   ```bash
   python3 p2s.py print ./out/safe_part_v1.gcode.3mf --plate 1 --ams-mapping 0 --bed-cleared
   ```
   - 服务端自动完成：流式切片红线安检 → TCP 6000 上传至目标存储（支持 `--storage external` 外置 U 盘 `udisk` 与 `--storage internal` 内置 eMMC，默认随上方打印机表）并独立校验 → 全局互斥锁复核空闲与耗材匹配 → 单次下发 `project_file` 并等待打印指令 ACK（绝不盲目重试）；发起后调用方应主动执行 `python3 p2s.py status --brief` 复核 `gcode_state=RUNNING`。
   - 查看、检视、下载或清理机内/U 盘文件与延时视频：
     `python3 p2s.py files [--kind model|timelapse|video] [--storage external|internal]`
     `python3 p2s.py file-meta <remote_file> [--storage external|internal]`
     `python3 p2s.py file-preview <remote_file> [--plate 1] [--storage external|internal] -o /tmp/plate.png`
     `python3 p2s.py download --latest --kind timelapse -o ~/Downloads/`
     `python3 p2s.py download <remote_file> --kind timelapse --storage internal -o ~/Downloads/`
     `python3 p2s.py delete <remote_file> [--storage external|internal]`。
5. **打印中控制与配置调整**：
   - 常用快捷命令：`pause`、`resume`、`stop`、`speed <silent|standard|sport|ludicrous>`、`light <chamber_light|chamber_light2|heatbed_light> <on|off>`、`fan <part|aux|chamber> <0-100>`、`temp <nozzle|bed> <degC>`。
6. **预约定时打印队列（SQLite 持久化，重启不丢失）**：
   - 查看队列：`python3 p2s.py schedule list [--status pending|all]`
   - 预约已上传文件：`python3 p2s.py schedule add <remote_file> --in 60 --ams-mapping 2 --bed-cleared [--on-busy fail|wait]`
   - 一步上传并预约：`python3 p2s.py schedule upload ./out/part.gcode.3mf --in 60 --ams-mapping 2 --bed-cleared`
   - 修改/取消/立即执行：`python3 p2s.py schedule update <id> --at ...`、`schedule cancel <id>`、`schedule run-now <id>`
   - 到点时严格复用 `start_job` 全部安全红线（互斥锁、热床清空检查、喷嘴/耗材校验、不打断 AMS 烘干），`PRINT_ACK_TIMEOUT` 绝不自动重试（标为 `uncertain`）。
7. **耗材库存与自动消耗账本**：
   - 查看汇总与流水：`python3 p2s.py filament list [--events]`
   - 新购入库或盘点：`python3 p2s.py filament stock <SKU或颜色名> <卷数> [--mode add|set]`
   - 校准/归档/登记半卷：`python3 p2s.py filament spool (--spool-id ID | --sku SKU) (--remain-g G | --exhausted | --add-opened G)`
   - 手动触发同步 AMS 槽位：`python3 p2s.py filament sync`
8. **打印黑匣子过程日志与关键帧（被动全来源自动记录）**：
   - 查看最近打印记录与采集健康度：`python3 p2s.py log list [--abnormal] [--limit 20]`、`python3 p2s.py log health`
   - 查看单盘详情/遥测/案例草稿：`python3 p2s.py log show <run_id> [--telemetry] [--markdown]`
   - 加星防滚动清理/写备注：`python3 p2s.py log pin <run_id> [--note "..."]`、`python3 p2s.py log note <run_id> "..."`
   - 一键导出完整复盘包（含 `CASE.md` + `manifest.json` + `telemetry.jsonl` + `events.jsonl` + `images/*.jpg`）：
     `python3 p2s.py log export <run_id> --out <目标目录>`
9. **实物质量反馈**
   - 远端取件后用 `python3 p2s.py feedback submit --latest --verdict minor --defects top_pinhole --region 窄筋 --photo detail.jpg` 上报。可重复传 `--photo`，指定历史任务用 `--run <run_id>`。
   - 维护者用 `feedback list --open`、`feedback show <id>` 和 `feedback export <id> -o ./exports` 核对照片、切片与遥测，用 `feedback triage <id> --status analyzed --note "待复测"` 记录分析。
   - 诊断仅供参考。经确认后手动 `PUT /v1/profiles/overrides`，复测通过后用 `feedback resolve <id> --root-cause "顶面速度过高" --profile-revision <版本>` 关联标定版本。

---

## 4. 完整等价 CLI 反射能力（随底层 `bambu-lan-cli` 自动同步）

通过 `POST /v1/cli/run`（或 `python3 p2s.py cli [--execute] -- <args...>`）动态暴露底层 `bambu-lan-cli` 全部放行子命令与 {caps["upstream_mqtt_catalog_count"]} 条协议命令：

- **只读命令**：{", ".join(f"`{c}`" for c in read_cmds)}
- **写命令（需 `--execute`）**：{", ".join(f"`{c}`" for c in write_cmds)}
- **网关策略硬禁**：命令 {", ".join(f"`{c}`" for c in caps["blocked_commands"])}；MQTT 前缀 {", ".join(f"`{p}`" for p in caps["blocked_mqtt_prefixes"])}（固件升级硬禁，保护 LAN 开发者模式）。

查询实时完整参数 schema：`python3 p2s.py capabilities` 或 `GET {url}/v1/agent/capabilities.json`。

---

## 5. 常见错误码处理

| HTTP / Code | 含义与处理方式 |
|---|---|
| `409 PRINTER_LOCKED` | 另一台设备正在执行写操作，等待数秒后重试（**起印命令未知结果时切勿盲目重发，先查 `status`**） |
| `409 PRINTER_NOT_IDLE` | 打印机正在打印或暂停中，停止发单并回报当前状态 |
| `409 BED_CLEAR_REQUIRED` | 上一单处于 `FINISH` 态，先拉 `snapshot` 或请用户确认已清床后携带 `--bed-cleared` |
| `422 SLICE_AUDIT_FAILED` | 检查已登记板型、床温、Z、P2S 模板、上料时间、Brim、边界及模式 B 刀路质量门禁。若含 `quality_failures`，优先按返回的 `recommended_slice_args`（或 `self-update` 拉取最新网关预设）重切；仅在明确确认刀路风险可接受时传 `--allow-quality-warnings`。`--allow-plate-mismatch` 仅放行板组不匹配，冷打板超温与负 Z 始终拦截 |
| `422 AMS_MATERIAL_MISMATCH` | 所选 AMS 槽位耗材类型与切片不符，更换槽位或在确认为第三方料核实无误时加 `--skip-material-check` |
"""


def render_agent_skill(config: GatewayConfig) -> str:
    url = config.server.public_url
    if config.auth.mode == "none":
        auth_intro = (
            f"Operate the printer ONLY via `{url}` (either direct HTTP `curl` or single-file "
            "`p2s.py` with zero config file). Do NOT connect directly to the printer or SSH into the host."
        )
        setup_block = f"""## Zero-Config Usage

Fetch single-file tools directly into your working or temp directory (no install, no config file):
```bash
curl -fsSL {url}/p2s.py -o p2s.py
curl -fsSL {url}/p2s_slice.py -o p2s_slice.py
python3 p2s.py status
```"""
    else:
        auth_intro = (
            f"Operate the printer ONLY via `{url}` using your configured Bearer token "
            "(and Cloudflare Access headers on WAN if enabled). Do NOT connect directly to the printer."
        )
        setup_block = """## Authenticated Usage

Initialize `~/.config/p2s-gateway/config.json` (`chmod 600`) with your Bearer token, then use `p2s.py`:
```bash
python3 p2s.py init
python3 p2s.py status
```"""

    return f"""---
name: bambu-print-gateway
description: Slice models for Bambu Lab P2S and operate the shared printer through Bambu Print Gateway ({url}) with automatic LAN/WAN routing, red-line slice checks, and concurrency locking.
---

# Bambu Print Gateway Skill

{auth_intro}

{setup_block}

## Mandatory Safety Rules

1. Inspect printer state before uploading or printing: `python3 p2s.py status --brief`, `errors`, `ams`.
2. Check the installed plate with `p2s.py plate` and register changes with `p2s.py plate set <plate_id>`. Choose `cold`, `pei`, or a plate ID defined in the gateway's `profiles.yaml`. Use `p2s_slice.py --filament petg-matte --plate auto --scenario structural model.stl --out-dir ./out` for the current calibration (defaults include `only_one_wall_top=0` / `top_one_wall_type="not apply"`, `pre_start_fan_time=2`, `overhang_1_4..4_4_speed=50/25/20/10`, `seam_placement_away_from_overhangs=1`, `infill_wall_overlap=25%`, `top_surface_speed=100`, `close_fan_the_first_x_layers=1`). The bundled PETG Matte profile is calibrated. PLA, PETG Basic (the default) and PETG HF use official baselines. Check `slice_audit.json` for `profile_resolution` and any cached plate. Cold plates require Supertack Plate, nonnegative Z trim and the configured bed limit (at most 100°C). Verify all 6 P2S templates, zero Brim by default, `total_load_time > 0`, and Mode B G-code quality gate compliance (if blocked with `QUALITY_RISK`, re-slice using the returned `recommended_slice_args`; pass `--allow-quality-warnings` only when explicitly authorized). **Multi-color independent parts rule**: when combining multiple single-color parts of different colors onto one plate, you MUST use `by object` (`--set 'print_sequence=by object' --set enable_prime_tower=0`, requiring P2S `72 mm` XY toolhead clearance / `32.5 mm` rod clearance); if `by object` clearance does not fit, split into separate single-color plates — never fall back to `by layer` multi-swap slicing (automatically blocked by Mode B `avoidable_by_layer_swaps`).
3. Never start a print without explicit user authorization.
4. When status is `FINISH`, inspect bed via `python3 p2s.py snapshot -o /tmp/bed.jpg` or get user confirmation before passing `--bed-cleared`.
5. After `print`, re-check `python3 p2s.py status` to verify `gcode_state=RUNNING`.
6. **Never interrupt ongoing AMS drying**: Do NOT call `ams-drying stop` before starting a print unless the user explicitly asks to stop drying (or confirms stopping for a low-softening-temp material conflict such as PLA/TPU mixed with PETG/ABS). When an AMS 2 Pro is externally powered (`ams --raw` `info` bits 12–15 == `2`), keep drying running when starting prints. Multi-AMS mapping uses `0-3` for AMS A1-A4 and `4-7` for AMS B1-B4; pass `--ams-id 0|1` when controlling drying.
7. Storage selection: P2S supports both external USB (`--storage external`, TCP 6000 `udisk`, avoids the 8-file internal eMMC eviction ring) and internal eMMC (`--storage internal`) on `files`, `download`, `upload`, `start`, `print`, and `delete`. Omit `--storage` to use the gateway default (or auto-search both internal/external for `download --kind timelapse|video`).
8. For any advanced command, check `python3 p2s.py capabilities` and call `python3 p2s.py cli [--execute] -- <args...>`.
9. Manage filament inventory via `python3 p2s.py filament {{list,stock,spool,sync}}`.
10. Manage server-persisted scheduled prints via `python3 p2s.py schedule {{list,get,add,upload,update,cancel,run-now}}` (or `POST/GET/PATCH/DELETE /v1/schedules`; never bypass bed-clear checks or auto-retry ambiguous ACK timeouts).
11. Inspect & export automatic print black-box recordings (slice parameters, chamber temp/airduct/fan telemetry, semantic HMS events, and go2rtc keyframes) via `python3 p2s.py log {{list,show,health,pin,note,export,delete}}` (or `GET /v1/recordings`).
12. Report physical quality remotely with `python3 p2s.py feedback submit --latest --verdict minor --defects top_pinhole --photo detail.jpg`. Repeat `--photo` for more views or select a run with `--run <run_id>`. Maintainers use `feedback list --open`, `feedback show <id>`, `feedback export <id>` and `feedback triage <id> --status analyzed`. Treat hints as advisory. After review, apply approved changes via `PUT /v1/profiles/overrides`, retest and record the returned revision with `feedback resolve <id> --root-cause "..." --profile-revision <revision>`.
"""
