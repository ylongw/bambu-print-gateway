# SPDX-License-Identifier: AGPL-3.0-or-later
"""CASE.md markdown report generator and disk-backed bundle.zip exporter."""

from __future__ import annotations

import html
import json
import re
import tempfile
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..state import now_cst_iso
from .extractors import _AIRDUCT_MODE_ZH, _STATUS_ZH, _slugify_case_part, is_safe_frame_name

if TYPE_CHECKING:
    from .store import RecordingStore


def _markdown_text(value: str) -> str:
    text = html.escape(" ".join(value.splitlines()), quote=False)
    return re.sub(r"([\\`\[\]|*])", r"\\\1", text)


def _feedback_section(items: list[dict[str, Any]]) -> list[str]:
    lines = ["## 实物质量反馈（端侧/人工上报）", ""]
    for item in items:
        feedback_id = item["feedback_id"]
        lines.extend(
            [
                f"### `{feedback_id}` · {item['verdict']} · {item['triage_status']}",
                "",
                f"- 上报人 {_markdown_text(item['submitted_by'])} · 来源 {_markdown_text(item['source_host']) or '未填写'} · {item['created_at']}",
            ]
        )
        if item["defects"]:
            lines.append("- 缺陷 " + "、".join(item["defects"]))
        for label, key in (
            ("区域", "region"),
            ("Z (mm)", "z_mm"),
            ("实物备注", "note"),
            ("分析", "triage_note"),
            ("根因", "root_cause"),
            ("案例", "case_ref"),
            ("标定版本", "applied_profile_revision"),
        ):
            if item[key]:
                lines.append(f"- {label} {_markdown_text(item[key])}")
        for hint in item["diagnostic_hints"]:
            lines.append(f"- 诊断建议 {_markdown_text(hint)}")
        for photo in item["photos"]:
            filename = photo["filename"]
            lines.append(f"- [{filename}](images/feedback/{feedback_id}/{filename})")
        lines.append("")
    return lines


def render_case_markdown(
    store: RecordingStore, run_id: str, *, feedback: list[dict[str, Any]] | None = None
) -> str | None:
    detail = store.get_run(run_id, include_events=True, include_telemetry=False)
    if detail is None:
        return None
    m = detail["recording"]
    events = detail.get("events") or []
    stats = m.get("stats") or {}
    sa = m.get("slice_audit") or {}
    pp = sa.get("process_profile") or {}
    start_ams = m.get("start_ams") or {}
    active_tray = start_ams.get("active_tray") or {}

    started_date = str(m.get("started_at") or "")[:10] or now_cst_iso()[:10]
    task_name = m.get("task_name_clean") or m.get("task_name_raw") or run_id
    status_zh = _STATUS_ZH.get(str(m.get("status") or ""), str(m.get("status") or ""))

    dur_s = int(m.get("duration_seconds") or 0)
    dur_h, dur_rem = divmod(dur_s, 3600)
    dur_m = dur_rem // 60
    dur_str = f"{dur_h}h {dur_m}m" if dur_h else f"{dur_m}m {dur_rem % 60}s"

    nozzle_dia = sa.get("nozzle_diameter")
    model_desc = f"{sa.get('printer_model') or m.get('model') or 'P2S'} · {nozzle_dia or '0.4'} mm"

    # Filament summary
    fil_parts: list[str] = []
    if active_tray and not active_tray.get("empty"):
        fil_parts.append(
            " ".join(
                p
                for p in (
                    active_tray.get("name") or active_tray.get("type"),
                    active_tray.get("color_name") or active_tray.get("color_hex"),
                    f"({active_tray.get('filament_id')})" if active_tray.get("filament_id") else "",
                )
                if p
            )
        )
    elif sa.get("filament_types"):
        fil_parts.append("/".join(str(x) for x in sa["filament_types"]))
    if sa.get("used_g"):
        fil_parts.append(f"约 {sa['used_g']} g")
    filament_str = " · ".join(fil_parts) or "未记录"

    # AMS environment summary
    ams_bits: list[str] = []
    if start_ams.get("active_slot"):
        ams_bits.append(f"槽位 {start_ams['active_slot']}")
    for u in start_ams.get("units") or []:
        hum = u.get("humidity_percent")
        tmp = u.get("temperature_c")
        dry = u.get("drying_state")
        bit = f"{u.get('unit')}: {hum}% RH / {tmp}°C"
        if dry and dry not in ("关闭", "off", "0"):
            bit += f" (烘干:{dry})"
        ams_bits.append(bit)
    ams_str = "；".join(ams_bits) or "未记录"

    # Slice process profile summary
    slice_bits: list[str] = []
    for label, key in (
        ("层高", "layer_height"),
        ("墙生成器", "wall_generator"),
        ("墙数", "wall_loops"),
        ("喷嘴温", "nozzle_temperature"),
        ("外壁/内壁速", None),
        ("常规风", None),
        ("悬垂风", "overhang_fan_speed"),
        ("侧吹辅助风", "additional_cooling_fan_speed"),
        ("后排风", "during_print_exhaust_fan_speed"),
        ("软化点", "temperature_vitrification"),
        ("回抽", "retraction_length"),
        ("擦拭", "wipe_distance"),
        ("填充", None),
        ("填充与墙重叠", "infill_wall_overlap"),
        ("顶面速度", "top_surface_speed"),
        ("底壳层数", "bottom_shell_layers"),
        ("减少穿越", "reduce_crossing_wall"),
    ):
        if label == "外壁/内壁速":
            ow, iw = pp.get("outer_wall_speed"), pp.get("inner_wall_speed")
            if ow or iw:
                slice_bits.append(f"速度(外/内)={ow or '?'}/{iw or '?'} mm/s")
        elif label == "常规风":
            fmin, fmax = pp.get("fan_min_speed"), pp.get("fan_max_speed")
            if fmin or fmax:
                slice_bits.append(f"部件风={fmin or '?'}%–{fmax or '?'}%")
        elif label == "填充":
            pat, den = pp.get("sparse_infill_pattern"), pp.get("sparse_infill_density")
            if pat or den:
                slice_bits.append(f"填充={pat or '?'} {den or ''}".strip())
        elif key:
            value = pp.get(key)
            if key in ("retraction_length", "wipe_distance"):
                override = pp.get(f"filament_{key}")
                if override is not None and str(override).strip().lower() not in ("", "nil"):
                    value = override
            if value is not None:
                slice_bits.append(f"{label}={value}")
    if not slice_bits and sa:
        if sa.get("nozzle_temperature"):
            slice_bits.append(f"喷嘴={sa['nozzle_temperature']}°C")
        if sa.get("layers"):
            slice_bits.append(f"总层数={sa['layers']}")
        if sa.get("support_used") is not None:
            slice_bits.append(f"支撑={sa['support_used']}")
    if sa.get("bed_type"):
        slice_bits.append(f"打印板={sa['bed_type']}")
    # Older recordings only stored the textured PEI preset.
    bed_temp = sa.get("bed_temperature_c", pp.get("textured_plate_temp", sa.get("textured_plate_temp")))
    if bed_temp is not None:
        slice_bits.append(f"热床={bed_temp}°C")
    if pp.get("emitted_m145"):
        slice_bits.append(f"M145={','.join(pp['emitted_m145'])}")
    if pp.get("emitted_m142"):
        slice_bits.append(f"M142={','.join(pp['emitted_m142'][:3])}")
    if "emitted_aux_fan" in pp:
        slice_bits.append(f"含侧吹指令={'是' if pp['emitted_aux_fan'] else '否'}")
    slice_str = " / ".join(slice_bits) or "未获取到切片详细参数"

    # Telemetry extremes summary
    modes_zh = [
        _AIRDUCT_MODE_ZH.get(int(md), f"mode {md}")
        for md in (stats.get("airduct_modes_seen") or [])
    ]
    telem_bits: list[str] = []
    if stats.get("chamber_c_min") is not None or stats.get("chamber_c_max") is not None:
        telem_bits.append(
            f"舱温 {stats.get('chamber_c_min')}–{stats.get('chamber_c_max')}°C (均值 {stats.get('chamber_c_avg')}°C)"
        )
    if stats.get("active_ams_humidity_max") is not None:
        telem_bits.append(
            f"进料 AMS 湿度 {stats.get('active_ams_humidity_min')}–{stats.get('active_ams_humidity_max')}%"
        )
    if modes_zh:
        telem_bits.append("风道=" + " / ".join(modes_zh))
    if stats.get("part_fan_max_pct") is not None or stats.get("aux_fan_max_pct") is not None:
        modes_seen = stats.get("airduct_modes_seen") or []
        aux_label = "内循环风" if modes_seen == [1] else "侧吹/内循环风"
        telem_bits.append(
            f"峰值风扇(部件/{aux_label}/排风)={stats.get('part_fan_max_pct')}%/{stats.get('aux_fan_max_pct')}%/{stats.get('exhaust_fan_max_pct')}%"
        )
    if stats.get("speeds_seen"):
        telem_bits.append("速度档=" + "/".join(stats["speeds_seen"]))
    telem_summary = "；".join(telem_bits) or "暂无遥测样本"

    lines: list[str] = [
        f"# 打印黑匣子档案 · {task_name}（{status_zh}）",
        "",
        f"> 自动导出自 `bambu-print-gateway` 黑匣子 `run_id={run_id}` · 记录时间 `{m.get('started_at')}` → `{m.get('finished_at') or '进行中'}`",
        "",
        "## 1. 基础工况与元数据",
        "",
        "| 字段 | 实测值 |",
        "| --- | --- |",
        f"| **日期 / Run ID** | {started_date} · `{run_id}` |",
        f"| **机型 / 喷嘴** | {model_desc} |",
        f"| **耗材与用量** | {filament_str} |",
        f"| **进料环境（开打快照）** | {ams_str} |",
        f"| **关键切片参数** | {slice_str} |",
        f"| **全程遥测极值** | {telem_summary} |",
        f"| **最终结果** | {status_zh}（`{m.get('final_gcode_state')}` · 层 {m.get('final_layer')}/{m.get('total_layers')} · {m.get('final_progress_percent')}% · 耗时 {dur_str} · 暂停 {stats.get('pause_count', 0)} 次 · 报错 {stats.get('error_count', 0)} 次） |",
        f"| **来源 / 关联文件** | `{m.get('origin')}` ({m.get('owner')}) · `{m.get('remote_file') or m.get('task_name_raw')}` (第 {m.get('plate', 1)} 盘) |",
    ]
    if m.get("attached_mid_print"):
        lines.append("| **补录说明** | 网关启动时任务已在进行中，本档案从中途接入记录 |")
    if m.get("note"):
        lines.append(f"| **人工备注** | {m['note']} |")

    lines.extend(["", "## 2. 机内关键帧记录（自动抓拍）", ""])
    frames = m.get("frames") or []
    if not frames:
        lines.append("- 本次任务未捕获到机内关键帧（可检查 `snapshot_url` 与 `go2rtc` 连通性）。")
    else:
        for fr in frames:
            fname = fr.get("filename", "")
            note = fr.get("note") or fr.get("kind") or fname
            fans = fr.get("fans_pct") or {}
            mode_lbl = _AIRDUCT_MODE_ZH.get(fr.get("airduct_mode"), str(fr.get("airduct_mode")))
            aux_lbl = "内循环风" if fr.get("airduct_mode") == 1 else "侧吹风"
            light_lbl = "开" if fr.get("chamber_light") == "on" else str(fr.get("chamber_light") or "未知")
            lines.append(
                f"### {note}（`{fr.get('ts')}` · L{fr.get('layer')}/{fr.get('total_layers')} · {fr.get('progress_percent')}%）"
            )
            lines.append(
                f"- 舱温 `{fr.get('chamber_c')}°C` · 风道 `{mode_lbl}` · 风扇(部件/{aux_lbl}/排风) `{fans.get('part')}%/{fans.get('aux')}%/{fans.get('exhaust')}%` · 舱灯 `{light_lbl}`"
            )
            lines.append(f"- ![{note}](images/{fname})")
            lines.append("")

    if feedback is None and hasattr(store, "feedback_store"):
        feedback = store.feedback_store.for_run(run_id)
    if feedback:
        lines.extend(_feedback_section(feedback))
    else:
        lines.extend([
            "### 手机补拍实物特写（待补充）",
            "- 如有微断、破洞、拉丝或局部悬垂缺陷，请将手机近拍照片放入 `images/` 并在此补充好区/坏区对比。",
            "",
        ])
    lines.extend(["## 3. 事件时间线与遥测反查", ""])
    if not events:
        lines.append("- 无关键状态事件记录。")
    else:
        lines.append("| 时间 | 事件 | 层 / 进度 | 详情 |")
        lines.append("| --- | --- | --- | --- |")
        for ev in events:
            ts_short = str(ev.get("ts") or "")
            kind = str(ev.get("type") or "")
            layer_p = f"L{ev.get('layer', '-')}/{ev.get('progress', '-')}%"
            msg = str(ev.get("message") or "").replace("|", "\\|").replace("\n", " ")
            lines.append(f"| `{ts_short}` | `{kind}` | {layer_p} | {msg} |")

    lines.extend(
        [
            "",
            "## 4. 沉淀至总方法论的结论",
            "",
            "- `[待补充]` 根因排序（结合实物照片、上述遥测极值与 G-code 反查）：",
            "- `[待验证]` 下一轮候选参数调整：",
            "",
        ]
    )
    return "\n".join(lines)

def build_bundle_zip_file(store: RecordingStore, run_id: str) -> tuple[Path, str] | None:
    """Write a recording export ZIP onto the data volume so HTTP can stream it with O(1) RAM."""
    detail = store.get_run(run_id, include_events=False, include_telemetry=False)
    if detail is None:
        return None
    m = detail["recording"]
    feedback = store.feedback_store.for_run(run_id)
    case_md = render_case_markdown(store, run_id, feedback=feedback) or ""
    rdir = store.run_dir(run_id)
    started_date = str(m.get("started_at") or "")[:10] or now_cst_iso()[:10]
    slug = _slugify_case_part(str(m.get("task_name_clean") or m.get("task_name_raw") or "print"))
    folder = f"{started_date}_{slug}_{run_id[-6:]}"

    tmp_root = store.recordings_root / ".exports"
    tmp_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.NamedTemporaryFile(
        dir=tmp_root, prefix=f"bundle-{run_id}-", suffix=".zip", delete=False
    ) as fh:
        tmp_path = Path(fh.name)
    try:
        with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("CASE.md", case_md.encode("utf-8"))
            if feedback:
                zf.writestr("feedback.json", json.dumps(feedback, indent=2, ensure_ascii=False))
                for item in feedback:
                    for photo in item["photos"]:
                        filename = photo["filename"]
                        path = store.feedback_store.photo_path(item, filename)
                        zf.write(path, arcname=f"images/feedback/{item['feedback_id']}/{filename}")
            for fname in ("manifest.json", "events.jsonl", "telemetry.jsonl"):
                fpath = rdir / fname
                if fpath.is_file():
                    zf.write(fpath, arcname=fname)
            frames_dir = rdir / "frames"
            if frames_dir.is_dir():
                for img in sorted(frames_dir.iterdir()):
                    if img.is_file() and not img.is_symlink() and is_safe_frame_name(img.name):
                        zf.write(img, arcname=f"images/{img.name}")
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return tmp_path, folder

def build_bundle_zip(store: RecordingStore, run_id: str) -> tuple[bytes, str] | None:
    res = store.build_bundle_zip_file(run_id)
    if res is None:
        return None
    tmp_path, folder = res
    try:
        return tmp_path.read_bytes(), folder
    finally:
        tmp_path.unlink(missing_ok=True)


