# bambu-print-gateway

面向 **Bambu Lab 局域网开发者模式打印机（重点支持 P2S / AMS 2 Pro TCP 6000 内部传输）** 的自托管、多设备统一 HTTP 打印网关。

打印机凭据由网关保管。多台设备、Home Assistant 与 AI Agent 可通过内网反代或外网隧道共用打印机。

---

## 核心特性

1. **双入口隔离（LAN 直连不绕外网 + WAN 可选零信任双认证）**
   - **LAN 端口（`127.0.0.1:18090`）**：供局域网反代（如持有合法通配符 TLS 证书的 Caddy/Nginx）转发；支持 `auth.mode: token`（独立可吊销用户 Bearer Token）或 `auth.mode: none`（纯私网隔离部署）。
   - **WAN 端口（`127.0.0.1:18091`）**：供外网隧道（如 Cloudflare Tunnel 或私有反向隧道）转发；当 `cloudflare_access.enabled: true` 时，**在用户 Bearer Token 之外强制校验 Cloudflare Access 签名 JWT（`Cf-Access-Jwt-Assertion` 本地 JWKS 验签）**，双重防线防绕过。
2. **零依赖客户端智能选路（`p2s_client.py`）**
   - 纯 Python 3.11+ 标准库编写，无需 `pip install` 任何第三方包；
   - 默认 `--route auto`：先查物理网卡路由（避开 VPN/TUN 假连通），再以真实 CA 证书链 + SNI 校验直连内网 `/healthz` 验真；在家走 LAN（且**不发送** Cloudflare Access 密钥），在外自动切 WAN；文件 **> 48 MiB** 时无论 LAN/WAN 均自动切换流式分片上传，全程 O(1) 内存占用。
3. **打印工作流与 CLI 透传**
   - 直接依赖并封装 `bambu-lan-cli` 作为底层协议库；
   - 提供高层安全工作流（流式切片红线安检、分片上传、双存储文件管理与延时视频流式下载、互斥起印、预约定时队列、耗材库存账本、打印黑匣子过程日志与 `go2rtc` 关键帧抓拍）+ **动态 CLI 反射引擎（`POST /v1/cli/run`）**。
4. **多设备防抢占与物理安全红线**
   - 每台打印机独立非阻塞互斥锁 + SQLite 任务账本 + 脱敏且自动轮转的 JSONL 审计日志；
   - 服务端默认强制校验 P2S 6 模板起印序列（`P2S start gcode`、`M620/T/M621`、`total_load_time > 0` 防空打）、默认禁止 Brim 粘附片、`FINISH` 状态强制要求清床确认（`bed_cleared_confirmed=true`）、打印中保护他人任务防误触，并在网关层硬禁固件升级与绕过安检的裸 `print` 命令。
5. **AI Agent 原生自助分发**
   - 鉴权后可直接读取 `/v1/agent/guide.md`、`/v1/agent/skill.md`、`/v1/agent/openapi.json`、`/v1/agent/capabilities.json`；
   - 托管 `p2s_client.py` 与无头切片脚本 `p2s_slice.py`（`self-update` 在 TLS 传输后按网关 `/v1/tools/manifest.json` 校验 SHA-256 完整性，防止截断或损坏落盘）。

---

## 快速部署（Docker）

构建镜像时，优先安装 `wheels/` 中的本地 wheel。也可以通过环境变量 `BAMBU_LAN_CLI_SPEC` 指定 pip 可安装的依赖来源，例如你有权访问的 `git+https://…` 仓库地址。默认从配置的包索引解析 `bambu-lan-cli>=0.1.0`，索引中需要有该包。

1. （使用 `auth.mode: token` 时）生成每位用户的独立 Bearer Token 与哈希：
   ```bash
   python3 scripts/hash_token.py
   ```
2. 复制并私下编辑配置文件（权限 `0600`，严禁入 Git）：
   ```bash
   cp config.example.yaml config.yaml
   chmod 600 config.yaml
   ```
   填写 `server.public_url`、每台打印机的 `host`（私网 IPv4）、`serial`、带引号的 `access_code` 和 `default_plate`。将 `users` 替换为实际用户及上一步生成的摘要。使用内网反代时填写 `server.lan_hint_ip`。按需设置或删除示例 `snapshot_url`。

   容器部署时将 `lan_listen` / `wan_listen` 设为 `0.0.0.0:18090` / `0.0.0.0:18091`，由 Docker Compose 仅绑定到宿主机 `127.0.0.1:18090` / `127.0.0.1:18091`。若要自定义打印板，先按下节准备 `profiles.yaml`，并启用编排模板中对应的只读挂载。
3. 复制编排模板并启动加固容器：
   ```bash
   cp docker-compose.example.yml docker-compose.yml
   docker compose up -d --build
   ```
   - **精简镜像说明**：推荐同栈或同网段部署 `go2rtc` 并配置 `printers.<name>.snapshot_url`（使用同 Compose 网络中的服务名或容器 DNS 别名），此时保持 `INSTALL_CAMERA: "0"` 即可省略 PyAV / Pillow / FFmpeg（镜像缩减约 150 MiB）；仅在无 `go2rtc` 且需直连 RTSPS 解帧时设为 `"1"`。
   - **目录权限与临时目录**：确保容器用户（默认 `10001:10001`，可改为宿主机对应 UID:GID）可读配置文件、可写宿主机 `./data`。模板已将 `TMPDIR` 指向 `/var/lib/bambu-print-gateway/uploads/.tmp`。
4. 配置反代与隧道：
   - **内网 Caddy（已有 `*.example.com` 合法证书）**：仅放行局域网来源并反代至 `127.0.0.1:18090`；
   - **外网隧道**：将外网入口指向 `http://127.0.0.1:18091`；若通过公网 Cloudflare Tunnel 暴露，开启 `cloudflare_access.enabled: true` 并配置 Zero Trust Access Service Token 策略及 Team Domain / AUD。

---

## 打印板与标定

内置 `pei`（Textured PEI Plate）和 `cold`（Supertack Plate）。已有 `default_plate: "cold"` 可直接使用。省略 `default_plate` 时默认使用 `pei`。网关优先使用已登记的实物板 ID，首次部署或尚未登记时使用配置默认值。

| 板组 | PETG | PLA | 最高床温 |
| --- | --- | --- | --- |
| `cold` | 55°C | 45°C | 100°C |
| `pei` | 70°C | 55°C | 120°C |

换板后请重新登记实物板。冷打板默认只接受 Supertack Plate，切片检查、上传和起印复检都会拦截其他板型或板型缺失的文件（`PLATE_MISMATCH`）。`--allow-plate-mismatch` 仅放行板组不匹配，旧 Cool Plate、负 Z 偏置和超温始终拦截。

实物板可设更低温度上限。`/v1/cli/run` 的 `temp bed`、`mqtt print.set_bed_temp`、`gcode` 和 `mqtt print.gcode_line` 同样执行登记板限温。网关逐行检查 `M140` 和 `M190`，冷打板还禁止 `G29.1` 负 Z 偏置，违规返回 HTTP 422。

### 添加自定义打印板

1. 将 `profiles.example.yaml` 复制为与 `config.yaml` 同目录的 `profiles.yaml`。按实物修改 `plates` 中的 ID、`label`、`plate_group`、`care_notes` 和可选的 `max_bed_temp_c`。迁移已登记的自定义板时，沿用原 ID。
2. 在已有的 `config.yaml` 对应位置加入以下字段。相对路径从配置文件所在目录解析。

   ```yaml
   server:
     profiles_file: profiles.yaml
   printers:
     p2s:
       default_plate: vendor_cold_plate_a
   ```

3. Docker 部署时取消 `docker-compose.yml` 中 `./profiles.yaml:/config/profiles.yaml:ro` 的注释，启动或重建容器。配置好客户端后核对板型与解析结果。

   ```bash
   python3 p2s_client.py profiles list
   python3 p2s_client.py plate set vendor_cold_plate_a
   python3 p2s_client.py profiles resolve --plate auto --filament petg-matte --scenario structural
   ```

### 调整标定

网关依次合并内置配置、可选的 `config.yaml` 顶层 `profiles`、`server.profiles_file` 和 `state_dir/profiles.override.yaml`。后面的值优先，映射按键合并，列表整体替换。修改部署配置后重启网关。只允许在部署配置中定义新板型、新耗材和板组上限。

- `plate_groups.cold.bed_temps_by_family` 是生效床温。`bed_temp_presets.summer` 和 `winter` 是手动切换用的参考值。可向 `PUT /v1/profiles/overrides` 发送 `{"plate_groups":{"cold":{"bed_temps_by_family":{"PETG":48,"PLA":38}}}}` 即时调整。使用 `DELETE /v1/profiles/overrides` 清除运行时覆盖，恢复部署值。
- `filaments` 中的 PETG Matte 已标定。PETG Basic、PETG HF、PLA Basic 和 PLA Matte 使用官方基线。自定义标定耗材请填写 `status: calibrated`、`evidence` 标签列表及对应的切片预设，旧版编号字符串仍有效。
- `scenarios` 包含 `structural`（0.20 mm）、`dense_mesh`（0.16 mm）和实验性的 `fine`（0.12 mm），默认关闭顶面单墙（`only_one_wall_top: "0"` 与 `top_one_wall_type: "not apply"` 自动同步）、开启风扇提前 2s 预转（`pre_start_fan_time: ["2"]`）、收紧悬垂分级速度（`50/25/20/10 mm/s`）与悬垂避缝（`seam_placement_away_from_overhangs: "1"`），并收敛顶面速度、重叠率与首层关风层数。仅对工况明确列出的已标定 PETG 耗材应用专属参数。`tolerances` 提供实测尺寸参考，可通过 `profiles tolerances --filament petg-matte` 查询。
- 网关与 `p2s_slice.py` 默认启用**模式 B 流式刀路质量门禁**：逐行扫描 G-code 几何轨迹与工艺组合（如独立纯色多件同盘按层高频换色、窄悬垂凸耳鼓风机迟滞叠加出弯锐角高速卷边、卧放弧顶单墙碎锯齿、拱顶长跨度 `Floating vertical shell`、贴底倒角/底弧象脚悬垂、厚底高重叠及 PETG Matte 侧吹/高速顶面），命中高置信度缺陷风险时默认拦截上传（`HTTP 422 SLICE_AUDIT_FAILED`）并返回 `suggested_overrides` 与可直接粘贴重切的 `recommended_slice_args`（独立多色小件满足避让间距时改用 `print_sequence=by object`，放不下则拆分为纯色独立分盘）；人工确认需放行时可显式传 `--allow-quality-warnings`。
- 切片时 `--plate auto` 使用网关登记的实物板。网关离线时检查缓存中的板型和版本。显式使用 `--no-gateway-profiles` 时，冷打板传 `--plate cold` 或 `--bed "Supertack Plate"`，并按实物上限指定 `--bed-temp`。

## 客户端与 AI Agent 使用

### 脚本更新

响应头 `X-Gateway-Client-Sha256` 和 `X-Gateway-Slicer-Sha256` 提供脚本的 SHA-256 前 16 位。脚本发现指纹不一致时，每个进程只在 stderr 提醒一次，stdout 的 JSON 可继续解析。仅在显式运行更新命令时写入脚本，以下以客户端文件名 `p2s.py` 为例。

```bash
python3 p2s.py self-update --in-place                         # 更新当前客户端
python3 p2s.py self-update --in-place --slicer ./p2s_slice.py  # 同时更新切片脚本
python3 p2s_slice.py --self-update                            # 单独更新切片脚本
python3 p2s.py self-update --dir ./tools                      # 下载脚本和指南到指定目录
```

原地更新复用网关配置，也可用客户端的 `--url` 或切片脚本的 `--gateway-url` 指定地址。下载内容须同时匹配清单和 `X-Tool-SHA256` 中的完整 SHA-256，随后逐文件原子替换。

### 常用操作

1. 初始化客户端配置（`~/.config/p2s-gateway/config.json`，`0600`；`auth.mode: none` 免密私网部署可直接跳过）：
   ```bash
   python3 src/bambu_print_gateway/tools/p2s_client.py init
   ```
2. 状态查询、报错排查、实时截图与文件/延时视频管理：
   ```bash
   python3 p2s_client.py ping
   python3 p2s_client.py status --brief
   python3 p2s_client.py errors
   python3 p2s_client.py ams
   python3 p2s_client.py snapshot -o /tmp/bed.jpg
   python3 p2s_client.py files --kind timelapse --storage internal
   python3 p2s_client.py file-meta bracket_v1.gcode.3mf --storage external
   python3 p2s_client.py file-preview bracket_v1.gcode.3mf --plate 1 -o /tmp/plate1.png
   python3 p2s_client.py download --latest --kind timelapse -o ~/Downloads/
   ```
   - `errors`（`GET /v1/printer/errors`）与 `POST /v1/errors/explain` 自动合并去重 `print_error` + HMS 告警、过滤可忽略噪音码（可在 `policy.ignored_hms_codes` 自定义）、关联 AMS 槽位/材质/颜色上下文并给出中文排查建议。
3. 本地切片并经网关安全起印：
   ```bash
   python3 p2s_slice.py part.stl --out-dir ./out --name bracket_v1 --filament petg --process 0.20
   python3 p2s_client.py print ./out/bracket_v1.gcode.3mf --plate 1 --ams-mapping 0 --bed-cleared
   ```
4. 预约定时打印队列（服务端 SQLite 持久化，重启不丢，到点自动复用起印安全红线）：
   ```bash
   python3 p2s_client.py schedule upload ./out/bracket_v1.gcode.3mf --in 60 --ams-mapping 0 --bed-cleared
   python3 p2s_client.py schedule list --status pending
   python3 p2s_client.py schedule update sch_xxxxxxxxxxxx --in 120
   python3 p2s_client.py schedule cancel sch_xxxxxxxxxxxx
   ```
5. 耗材库存与自动消耗账本（由网关或 Home Assistant 触发 `/v1/filaments/job-event` 联动自动扣减）：
   ```bash
   python3 p2s_client.py filament list --events
   python3 p2s_client.py filament stock 哑光白 2 --mode add
   python3 p2s_client.py filament sync
   ```
6. 打印黑匣子过程日志与关键帧（被动只读 MQTT 遥测 + `go2rtc` JPEG 关键帧抓拍，非视频录制，全来源自动建档）：
   ```bash
   python3 p2s_client.py log list --limit 20
   python3 p2s_client.py log show rec_20250101_120000_abcdef --telemetry
   python3 p2s_client.py log pin rec_20250101_120000_abcdef --note "首层检查"
   python3 p2s_client.py log export rec_20250101_120000_abcdef --out ./exports
   ```
7. 实物质量反馈

   远端取件后用 `--latest` 关联所选打印机最近一盘，也可用 `--run <run_id>` 指定历史记录。评级可选 `pass`、`minor`、`major`、`fail`。每条反馈最多 8 张 JPEG、PNG 或 WebP，每张上限 10 MiB。

   ```bash
   python3 p2s_client.py feedback submit --latest --verdict minor --defects top_pinhole,infill_overlap_ridge --region 窄筋 --z-mm 4.2 --photo top.jpg --photo side.png
   python3 p2s_client.py feedback list --open
   python3 p2s_client.py feedback show fb_20250101_120000_abcdef
   python3 p2s_client.py feedback export fb_20250101_120000_abcdef -o ./exports
   python3 p2s_client.py feedback triage fb_20250101_120000_abcdef --status analyzed --note "降低顶面速度后复测"
   ```

   `pass` 自动结案，其他评级自动加星保护录像。维护者用 `CASE.md`、`feedback.json` 和 `images/feedback/` 中的实物照片核对诊断建议。参数调整由维护者确认后手动提交到 `PUT /v1/profiles/overrides`，例如 `{"scenarios":{"structural":{"process_overrides":{"top_surface_speed":["90","90","90"]}}}}`。复测通过后，将返回的 `profile_revision` 填入 `python3 p2s_client.py feedback resolve <feedback_id> --root-cause "顶面速度过高" --case-ref <案例编号> --profile-revision <版本>`。结案后可用 `log pin <run_id> --unpin` 恢复滚动清理。强制删除录像会同时删除该盘的反馈和照片。

8. 透传底层任意允许的 `bambu-lan-cli` 命令（例如设置速度、AI 检测、AMS 烘干）：
   ```bash
   python3 p2s_client.py capabilities
   python3 p2s_client.py cli --execute -- speed sport
   python3 p2s_client.py cli --execute -- ams-drying start --ams-id 0
   ```

---

## 本地开发与验证

```bash
uv venv .venv --python 3.12
uv pip install --python .venv/bin/python -e /path/to/bambu-lan-cli -e '.[dev]'
.venv/bin/pytest -q
.venv/bin/ruff check .
.venv/bin/python scripts/privacy_audit.py
```

## 发布前隐私审计

在仓库根目录运行 `.venv/bin/python scripts/privacy_audit.py`。默认检查工作区和 Git 历史中的私钥标记、个人主目录、Cloudflare 服务密钥、Bearer 凭据及非示例 YAML 中的访问码。报告显示文件、规则名和命中数。退出码 0 表示通过，1 表示发现问题，2 表示规则配置错误。

复制 `.privacy-audit.example.yaml` 为 `.privacy-audit.local.yaml`，将示例正则换成自己的域名、设备序列号和内网地址。用单引号包裹正则，`ignore_case: true` 可忽略大小写。私有规则叠加到通用规则上，也会扫描审计脚本自身。

脚本优先读取 `--config <path>`，其次读取环境变量 `PRIVACY_AUDIT_CONFIG`。两者均未设置时，依次查找仓库根目录的 `.privacy-audit.local.yaml`、`.privacy-audit.local.yml` 和 `.privacy-audit.local.json`，采用首个匹配文件。旧 JSON 顶层规则数组仍可用。私有规则文件仅供本地使用。

## 许可证

整体采用 **AGPL-3.0-or-later**（与底层 `bambu-lan-cli` 保持一致）。本项目为独立社区工具，与 Bambu Lab 无隶属关系。
