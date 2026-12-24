# SPDX-License-Identifier: AGPL-3.0-or-later
"""Passive read-only MQTT observer and print black-box state machine."""

from __future__ import annotations

import json
import queue
import sys
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import paho.mqtt.client as mqtt
from bambu_lan_cli.common import merge_dict, tls_context
from bambu_lan_cli.mqtt import next_sequence

from ..config import PrinterEntry, RecorderConfig
from ..error_semantics import clean_task_name, summarize_printer_errors_from_status
from ..preview_cache import is_valid_png, parse_slice_info_xml
from ..state import now_cst_iso
from ..tunnel_storage import is_safe_model_basename, supports_tcp6000_storage
from .extractors import (
    _AIRDUCT_MODE_ZH,
    _LOG,
    _SPEED_NAMES,
    _USER_CANCEL_CODES,
    ACTIVE_GCODE_STATES,
    CST,
    TERMINAL_GCODE_STATES,
    _extract_active_slot,
    _extract_airduct,
    _extract_ams_env,
    _extract_telemetry_sample,
    _make_run_id,
    _redact_safe,
    _safe_float,
    _safe_int,
    _stage_info,
)
from .store import RecordingStore


def _pkg() -> Any:
    return sys.modules["bambu_print_gateway.recorder"]


@dataclass
class _ActiveRunContext:
    run_id: str
    printer: str
    manifest: dict[str, Any]
    created_epoch: float
    started_epoch: float
    last_telemetry_epoch: float = 0.0
    last_state: str = ""
    last_stage_en: str = ""
    last_layer: int = 0
    layer_stream_synced: bool = False
    total_layers_from_running: bool = False
    last_progress: int = 0
    last_speed: str | None = None
    last_airduct_mode: int | None = None
    last_nozzle_target: float | None = None
    last_bed_target: float | None = None
    last_active_slot: str | None = None
    last_chamber_light: str = "unknown"
    last_error_codes: tuple[str, ...] = ()
    captured_milestones: set[str] = field(default_factory=set)
    error_frame_count: int = 0
    last_error_frame_epoch: float = 0.0
    chamber_sum: float = 0.0
    chamber_samples: int = 0
    chamber_min: float | None = None
    chamber_max: float | None = None
    nozzle_max: float | None = None
    bed_max: float | None = None
    humidity_min: float | None = None
    humidity_max: float | None = None
    part_fan_max: int | None = None
    aux_fan_max: int | None = None
    exhaust_fan_max: int | None = None
    airduct_modes_seen: set[int] = field(default_factory=set)
    speeds_seen: list[str] = field(default_factory=list)


@dataclass
class _PrinterObserverState:
    connected: bool = False
    last_message_at: str | None = None
    last_connect_at: str | None = None
    reconnect_count: int = 0
    last_error: str | None = None
    boot_reconciled: bool = False
    prev_gcode_state: str | None = None
    merged_print: dict[str, Any] = field(default_factory=dict)
    active: _ActiveRunContext | None = None


class PrintRecorder:
    """In-process passive MQTT observer + black-box print recorder."""

    def __init__(
        self,
        engine: Any,
        store: RecordingStore,
        *,
        snapshot_fetcher: Callable[[str, float], bytes] | None = None,
        clock: Callable[[], float] | None = None,
        on_run_finished: list[Callable[[str, dict[str, Any]], None]] | None = None,
    ):
        self.engine = engine
        self.store = store
        self.config: RecorderConfig = engine.config.recorder
        self._fetch_jpeg = snapshot_fetcher or (lambda url, timeout: _pkg().default_fetch_jpeg(url, timeout))
        self._clock = clock or time.time
        self._on_run_finished: list[Callable[[str, dict[str, Any]], None]] = list(
            on_run_finished or []
        )

        self._lock = threading.Lock()
        self._states: dict[str, _PrinterObserverState] = {
            name: _PrinterObserverState() for name in engine.config.printers
        }
        self._stop_event = threading.Event()
        self._bg_queue: queue.Queue[tuple[str, dict[str, Any]] | None] = queue.Queue(maxsize=64)
        self._threads: list[threading.Thread] = []
        self._mqtt_clients: dict[str, mqtt.Client] = {}
        self._started = False

    def start(self) -> None:
        if not self.config.enabled or self._started:
            return
        self._started = True
        self._stop_event.clear()

        bg = threading.Thread(
            target=self._background_worker,
            name="recorder-bg-worker",
            daemon=True,
        )
        bg.start()
        self._threads.append(bg)

        for pname in self.engine.config.printers:
            t = threading.Thread(
                target=self._mqtt_observer_loop,
                args=(pname,),
                name=f"recorder-mqtt-{pname}",
                daemon=True,
            )
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        if not self._started:
            return
        self._stop_event.set()
        with self._lock:
            clients = list(self._mqtt_clients.values())
            self._mqtt_clients.clear()
        for client in clients:
            try:
                client.disconnect()
            except Exception:
                pass
        try:
            self._bg_queue.put_nowait(None)
        except queue.Full:
            pass
        for t in self._threads:
            wait_s = (
                max(5.0, min(self.config.snapshot_timeout_seconds + 2.0, 12.0))
                if t.name == "recorder-bg-worker"
                else 4.0
            )
            t.join(timeout=wait_s)
        self._threads.clear()
        self._started = False

    def health(self) -> dict[str, Any]:
        with self._lock:
            printers_health: dict[str, Any] = {}
            for pname, entry in self.engine.config.printers.items():
                st = self._states.get(pname) or _PrinterObserverState()
                active = st.active
                printers_health[pname] = {
                    "connected": st.connected,
                    "last_message_at": st.last_message_at,
                    "last_connect_at": st.last_connect_at,
                    "reconnect_count": st.reconnect_count,
                    "last_error": st.last_error,
                    "snapshot_configured": bool(entry.snapshot_url),
                    "active_run_id": active.run_id if active else None,
                    "active_task": active.manifest.get("task_name_clean") if active else None,
                    "active_frames": len(active.manifest.get("frames") or []) if active else 0,
                }
        _, counts = self.store.list_runs(limit=1)
        usage = self.store.disk_usage_bytes()
        return {
            "enabled": self.config.enabled,
            "running": self._started,
            "max_normal_runs": self.config.max_normal_runs,
            "max_abnormal_runs": self.config.max_abnormal_runs,
            "max_total_mib": self.config.max_total_mib,
            "telemetry_interval_seconds": self.config.telemetry_interval_seconds,
            "counts": counts,
            "disk_usage": usage,
            "printers": printers_health,
        }

    def active_summary(self, printer_name: str) -> dict[str, Any] | None:
        with self._lock:
            st = self._states.get(printer_name)
            if st is None or st.active is None:
                return None
            act = st.active
            return {
                "run_id": act.run_id,
                "started_at": act.manifest.get("started_at"),
                "frame_count": len(act.manifest.get("frames") or []),
                "telemetry_count": int((act.manifest.get("stats") or {}).get("telemetry_count") or 0),
                "error_count": int((act.manifest.get("stats") or {}).get("error_count") or 0),
            }

    def _enqueue_bg(self, kind: str, payload: dict[str, Any]) -> None:
        if not self._started:
            # In offline unit tests without background thread, execute synchronously for determinism.
            self._handle_bg_task(kind, payload)
            return
        try:
            self._bg_queue.put_nowait((kind, payload))
        except queue.Full:
            _LOG.warning("recorder background queue full, dropping task %s", kind)

    def _background_worker(self) -> None:
        while not self._stop_event.is_set():
            try:
                item = self._bg_queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if item is None:
                break
            kind, payload = item
            try:
                self._handle_bg_task(kind, payload)
            except Exception as exc:
                _LOG.warning("recorder bg task %s failed: %s", kind, exc)

    def _handle_bg_task(self, kind: str, payload: dict[str, Any]) -> None:
        if kind == "capture_frame":
            self._execute_capture_frame(payload)
        elif kind == "enrich_external_meta":
            self._execute_enrich_external_meta(payload)

    def _execute_capture_frame(self, payload: dict[str, Any]) -> None:
        printer_name = str(payload["printer"])
        run_id = str(payload["run_id"])
        filename = str(payload["filename"])
        entry: PrinterEntry | None = self.engine.config.printers.get(printer_name)
        if entry is None or not entry.snapshot_url:
            return
        try:
            jpeg = self._fetch_jpeg(entry.snapshot_url, self.config.snapshot_timeout_seconds)
        except Exception as exc:
            _LOG.warning(
                "recorder snapshot failed printer=%s run=%s file=%s: %s",
                printer_name,
                run_id,
                filename,
                type(exc).__name__,
            )
            return
        try:
            saved = self.store.save_frame(run_id, filename, jpeg)
            if saved is None:
                return
        except Exception as exc:
            _LOG.warning("recorder save_frame failed run=%s file=%s: %s", run_id, filename, exc)
            return

        frame_meta = {
            "filename": filename,
            "kind": payload["kind"],
            "ts": payload["ts"],
            "layer": payload.get("layer", 0),
            "total_layers": payload.get("total_layers", 0),
            "progress_percent": payload.get("progress_percent", 0),
            "chamber_c": payload.get("chamber_c"),
            "airduct_mode": payload.get("airduct_mode"),
            "chamber_light": payload.get("chamber_light", "unknown"),
            "fans_pct": payload.get("fans_pct") or {},
            "bytes": len(jpeg),
            "note": payload.get("note", ""),
        }
        with self._lock:
            st = self._states.get(printer_name)
            if st is not None and st.active is not None and st.active.run_id == run_id:
                frames = st.active.manifest.setdefault("frames", [])
                frames.append(frame_meta)
                st.active.manifest.setdefault("stats", {})["frame_count"] = len(frames)
                self.store.update_manifest(run_id, st.active.manifest)
                return
        # Run already finalized before HTTP frame completed; patch manifest on disk safely.
        detail = self.store.get_run(run_id, include_events=False, include_telemetry=False)
        if detail is not None:
            manifest = detail["recording"]
            frames = manifest.setdefault("frames", [])
            frames.append(frame_meta)
            manifest.setdefault("stats", {})["frame_count"] = len(frames)
            self.store.update_manifest(run_id, manifest)

    def _execute_enrich_external_meta(self, payload: dict[str, Any]) -> None:
        printer_name = str(payload["printer"])
        run_id = str(payload["run_id"])
        remote_file = str(payload.get("remote_file") or "")
        plate = int(payload.get("plate") or 1)
        entry: PrinterEntry | None = self.engine.config.printers.get(printer_name)
        if entry is None or not remote_file or not is_safe_model_basename(remote_file):
            return

        # 1. Try local preview cache first (zero printer I/O)
        png_bytes = self.engine.previews.get_plate_png(printer_name, remote_file, plate)
        meta_rec = self.engine.previews.get_meta(printer_name, remote_file)

        # 2. Best-effort bounded TCP 6000 read if missing on P2S/H2/X2
        if (png_bytes is None or meta_rec is None) and supports_tcp6000_storage(entry.lan.model):
            try:
                _, members = _pkg().fetch_model_archive_members(
                    entry.lan,
                    remote_file,
                    ["Metadata/slice_info.config", f"Metadata/plate_{plate}.png"],
                    storage=entry.default_storage,
                    timeout=10.0,
                )
                xml_bytes = members.get("Metadata/slice_info.config")
                if xml_bytes:
                    plates = parse_slice_info_xml(xml_bytes)
                    if plates:
                        meta_rec = {"plates": plates}
                raw_png = members.get(f"Metadata/plate_{plate}.png")
                if is_valid_png(raw_png):
                    png_bytes = raw_png
            except Exception:
                return

        if png_bytes and is_valid_png(png_bytes):
            try:
                self.store.save_frame(run_id, "plate_preview.png", png_bytes)
            except Exception:
                pass

        if meta_rec and isinstance(meta_rec.get("plates"), list):
            target_plate = None
            for p in meta_rec["plates"]:
                if isinstance(p, dict) and int(p.get("index") or 0) == plate:
                    target_plate = p
                    break
            if target_plate is None and meta_rec["plates"]:
                target_plate = meta_rec["plates"][0]
            if isinstance(target_plate, dict):
                ext_audit = _redact_safe(
                    {
                        "source": "slice_info_config",
                        "plate": plate,
                        "nozzle_diameter": target_plate.get("nozzle_diameter"),
                        "used_g": target_plate.get("weight_g"),
                        "prediction_sec": target_plate.get("prediction_sec"),
                        "support_used": target_plate.get("support_used"),
                        "filament_types": sorted(
                            {
                                str(f.get("type") or "").upper()
                                for f in (target_plate.get("filaments") or [])
                                if isinstance(f, dict) and f.get("type")
                            }
                        ),
                    },
                    entry,
                )
                with self._lock:
                    st = self._states.get(printer_name)
                    if st is not None and st.active is not None and st.active.run_id == run_id:
                        if not st.active.manifest.get("slice_audit"):
                            st.active.manifest["slice_audit"] = ext_audit
                            self.store.update_manifest(run_id, st.active.manifest)

    def _mqtt_observer_loop(self, printer_name: str) -> None:
        entry = self.engine.config.printers[printer_name]
        backoff = 2.0
        first_attempt = True
        while not self._stop_event.is_set():
            if not first_attempt:
                with self._lock:
                    self._states[printer_name].reconnect_count += 1
            first_attempt = False

            disconnected = threading.Event()
            client = mqtt.Client(
                mqtt.CallbackAPIVersion.VERSION2,
                client_id=f"bambu-gw-rec-{printer_name}-{uuid.uuid4().hex[:8]}",
                protocol=mqtt.MQTTv311,
                reconnect_on_failure=False,
            )
            client.connect_timeout = 10
            client.username_pw_set("bblp", entry.lan.access_code)
            client.tls_set_context(tls_context())

            def on_connect(cli, _userdata, _flags, reason, _props):
                if reason.is_failure:
                    with self._lock:
                        st = self._states[printer_name]
                        st.connected = False
                        st.last_error = f"MQTT 连接被拒绝（reason={reason.value}）"
                    disconnected.set()
                    return
                rc, _ = cli.subscribe(f"device/{entry.lan.serial}/report", qos=0)
                if rc != mqtt.MQTT_ERR_SUCCESS:
                    with self._lock:
                        st = self._states[printer_name]
                        st.connected = False
                        st.last_error = f"MQTT 订阅失败（rc={int(rc)}）"
                    disconnected.set()
                    return
                # Request ONE read-only full snapshot so we have complete state immediately.
                try:
                    cli.publish(
                        f"device/{entry.lan.serial}/request",
                        json.dumps(
                            {"pushing": {"command": "pushall", "sequence_id": next_sequence()}},
                            separators=(",", ":"),
                        ),
                        qos=0,
                        retain=False,
                    )
                except Exception:
                    pass
                with self._lock:
                    st = self._states[printer_name]
                    st.connected = True
                    st.last_connect_at = now_cst_iso()
                    st.last_error = None

            def on_disconnect(_cli, _userdata, _flags, reason, _props):
                with self._lock:
                    st = self._states[printer_name]
                    st.connected = False
                    if reason is not None and getattr(reason, "is_failure", False):
                        st.last_error = f"MQTT 连接断开（reason={reason.value}）"
                disconnected.set()

            def on_message(_cli, _userdata, message):
                if len(message.payload) > 2_000_000:
                    return
                try:
                    payload = json.loads(message.payload)
                except (ValueError, UnicodeError):
                    return
                if not isinstance(payload, dict):
                    return
                try:
                    self.ingest_mqtt_payload(printer_name, payload)
                except Exception as exc:
                    _LOG.warning("recorder ingest error printer=%s: %s", printer_name, exc)

            client.on_connect = on_connect
            client.on_disconnect = on_disconnect
            client.on_message = on_message

            try:
                with self._lock:
                    self._mqtt_clients[printer_name] = client
                client.connect(entry.lan.host, 8883, keepalive=30)
                backoff = 2.0
                while not self._stop_event.is_set() and not disconnected.is_set():
                    rc = client.loop(timeout=0.5)
                    if rc != mqtt.MQTT_ERR_SUCCESS:
                        break
            except Exception as exc:
                with self._lock:
                    st = self._states[printer_name]
                    st.connected = False
                    st.last_error = f"MQTT 连接异常：{type(exc).__name__}"
            finally:
                try:
                    client.disconnect()
                except Exception:
                    pass
                with self._lock:
                    self._states[printer_name].connected = False
                    if self._mqtt_clients.get(printer_name) is client:
                        self._mqtt_clients.pop(printer_name, None)

            if self._stop_event.is_set():
                break
            self._stop_event.wait(timeout=backoff)
            backoff = min(backoff * 2.0, 60.0)

    def _resolve_job_metadata(
        self, printer_name: str, raw_print: dict[str, Any]
    ) -> dict[str, Any]:
        """Match active gateway job & uploaded_files slice audit via local SQLite (zero MQTT)."""
        subtask = str(raw_print.get("subtask_name") or "").strip()
        gcode_file = str(raw_print.get("gcode_file") or "").strip()
        task_raw = subtask or Path(gcode_file).name or "unnamed_print"
        task_clean = clean_task_name(task_raw) or task_raw

        origin = "external"
        owner = "external"
        remote_file = ""
        plate = 1
        ams_mapping: str | None = None
        slice_audit: dict[str, Any] = {}

        # 1. Check active_jobs
        gw_job = self.engine.state.get_active_job(printer_name)
        if isinstance(gw_job, dict):
            rf = str(gw_job.get("remote_file") or "")
            rf_stem = rf.removesuffix(".gcode.3mf")
            if rf and (
                rf == task_raw
                or rf_stem == task_raw
                or (subtask and (rf == subtask or rf_stem == subtask))
                or (gcode_file and Path(gcode_file).name == rf)
            ):
                origin = "gateway"
                owner = str(gw_job.get("owner") or "gateway")
                remote_file = rf
                plate = int(gw_job.get("plate") or 1)
                ams_mapping = gw_job.get("ams_mapping")

        # 2. Check uploaded_files audit record
        candidates = []
        if remote_file:
            candidates.append(remote_file)
        if subtask:
            candidates.append(subtask if subtask.endswith(".gcode.3mf") else f"{subtask}.gcode.3mf")
        if gcode_file:
            gname = Path(gcode_file).name
            if gname.endswith(".3mf"):
                candidates.append(gname)

        for cand in dict.fromkeys(candidates):
            up = self.engine.state.get_upload(printer_name, cand)
            if isinstance(up, dict):
                remote_file = remote_file or str(up.get("remote_name") or cand)
                if origin == "external":
                    origin = "gateway"
                    owner = str(up.get("owner") or "gateway")
                if isinstance(up.get("audit"), dict):
                    slice_audit = dict(up["audit"])
                    if origin != "gateway":
                        plate = int(slice_audit.get("plate") or plate)
                break

        if not remote_file and candidates:
            for cand in candidates:
                if is_safe_model_basename(cand):
                    remote_file = cand
                    break

        return {
            "origin": origin,
            "owner": owner,
            "task_name_raw": task_raw,
            "task_name_clean": task_clean,
            "remote_file": remote_file,
            "plate": plate,
            "ams_mapping": ams_mapping,
            "slice_audit": slice_audit,
        }

    def ingest_mqtt_payload(self, printer_name: str, payload: dict[str, Any]) -> None:
        """Process one incoming MQTT report dict (safe for both live MQTT and unit tests)."""
        if not self.config.enabled:
            return
        entry = self.engine.config.printers.get(printer_name)
        if entry is None:
            return
        raw_chunk = payload.get("print") if isinstance(payload.get("print"), dict) else payload
        if not isinstance(raw_chunk, dict) or not raw_chunk:
            return

        now_ep = self._clock()
        ts_iso = datetime.fromtimestamp(now_ep, CST).isoformat(timespec="seconds")
        finished_callbacks: list[tuple[str, dict[str, Any]]] = []
        bg_tasks: list[tuple[str, dict[str, Any]]] = []

        with self._lock:
            st = self._states.setdefault(printer_name, _PrinterObserverState())
            st.last_message_at = ts_iso
            merge_dict(st.merged_print, raw_chunk)
            merged = st.merged_print

            gcode_state = str(merged.get("gcode_state") or "").strip().upper()
            if not gcode_state:
                return
            if gcode_state == "PREPARE":
                # A subsequent RUNNING delta may omit both counters. Never carry the
                # previous print's PREPARE values forward into that merged packet.
                merged.pop("layer_num", None)
                merged.pop("total_layer_num", None)

            # Reconcile any orphaned 'recording' row from a previous process run on first message.
            if not st.boot_reconciled:
                st.boot_reconciled = True
                self._reconcile_boot_open_run(
                    printer_name, entry, st, merged, gcode_state, now_ep, ts_iso, bg_tasks
                )

            # Determine lifecycle transitions
            if st.active is None:
                if gcode_state in ACTIVE_GCODE_STATES:
                    # Distinguish brand-new start vs attaching mid-print on initial boot
                    attached = st.prev_gcode_state is None and gcode_state != "PREPARE" and (
                        (_safe_int(merged.get("mc_percent", merged.get("percent"))) or 0) > 3
                        or gcode_state == "PAUSE"
                    )
                    self._start_new_run(
                        printer_name,
                        entry,
                        st,
                        merged,
                        attached_mid_print=attached,
                        now_ep=now_ep,
                        ts_iso=ts_iso,
                        bg_tasks=bg_tasks,
                    )
            else:
                # Check if a completely new print started while we missed the terminal state
                if gcode_state in ACTIVE_GCODE_STATES and self._is_new_job_identity(st.active, merged):
                    fin = self._finalize_active_run(
                        printer_name,
                        entry,
                        st,
                        merged,
                        terminal_status="interrupted",
                        reason_msg="检测到打印机已切换为新任务，上一条记录自动封箱",
                        now_ep=now_ep,
                        ts_iso=ts_iso,
                        bg_tasks=bg_tasks,
                        capture_final_frame=False,
                    )
                    if fin:
                        finished_callbacks.append(fin)
                    self._start_new_run(
                        printer_name,
                        entry,
                        st,
                        merged,
                        attached_mid_print=False,
                        now_ep=now_ep,
                        ts_iso=ts_iso,
                        bg_tasks=bg_tasks,
                    )
                elif gcode_state in ACTIVE_GCODE_STATES:
                    self._update_active_run(
                        printer_name, entry, st, merged, now_ep, ts_iso, bg_tasks
                    )
                elif gcode_state in TERMINAL_GCODE_STATES:
                    term_status, term_msg = self._classify_terminal_state(
                        printer_name, entry, st.active, merged, gcode_state
                    )
                    fin = self._finalize_active_run(
                        printer_name,
                        entry,
                        st,
                        merged,
                        terminal_status=term_status,
                        reason_msg=term_msg,
                        now_ep=now_ep,
                        ts_iso=ts_iso,
                        bg_tasks=bg_tasks,
                        capture_final_frame=True,
                    )
                    if fin:
                        finished_callbacks.append(fin)

            st.prev_gcode_state = gcode_state

        for kind, task_payload in bg_tasks:
            self._enqueue_bg(kind, task_payload)
        for rid, manifest_copy in finished_callbacks:
            for cb in self._on_run_finished:
                try:
                    cb(rid, manifest_copy)
                except Exception as exc:
                    _LOG.warning("on_run_finished hook error run=%s: %s", rid, exc)

    def _reconcile_boot_open_run(
        self,
        printer_name: str,
        entry: PrinterEntry,
        st: _PrinterObserverState,
        merged: dict[str, Any],
        gcode_state: str,
        now_ep: float,
        ts_iso: str,
        bg_tasks: list[tuple[str, dict[str, Any]]],
    ) -> None:
        existing = self.store.get_open_run(printer_name)
        if existing is None:
            return
        manifest, created_epoch = existing
        old_id = str(manifest["run_id"])
        meta = self._resolve_job_metadata(printer_name, merged)
        same_task = (
            meta["task_name_clean"]
            and meta["task_name_clean"] == manifest.get("task_name_clean")
            and (now_ep - created_epoch) < 86400 * 3
        )
        act = self._rebuild_context_from_manifest(manifest, created_epoch, now_ep)
        if gcode_state in ACTIVE_GCODE_STATES and same_task:
            st.active = act
            self._record_event(
                act,
                entry,
                ts_iso=ts_iso,
                event_type="recorder_resumed",
                message="网关重启后无缝续录同一打印任务",
                merged={**merged, "layer_num": act.last_layer},
            )
            self._update_active_run(printer_name, entry, st, merged, now_ep, ts_iso, bg_tasks)
            return

        # Otherwise close orphaned open run cleanly
        if gcode_state == "FINISH" and same_task:
            manifest["status"] = "finished"
            manifest["final_gcode_state"] = "FINISH"
            manifest["final_progress_percent"] = 100
        elif gcode_state == "FAILED" and same_task:
            manifest["status"] = "failed"
            manifest["abnormal"] = True
            manifest["final_gcode_state"] = "FAILED"
        else:
            manifest["status"] = "interrupted"
        if same_task and gcode_state in ("FINISH", "FAILED"):
            manifest["final_layer"], manifest["total_layers"] = self._terminal_layers(
                act, merged, finished=gcode_state == "FINISH"
            )
        manifest["finished_at"] = ts_iso
        manifest["duration_seconds"] = max(0, int(now_ep - created_epoch))
        self.store.append_event(
            old_id,
            {
                "ts": ts_iso,
                "type": "run_closed_on_boot",
                "layer": int(manifest.get("final_layer") or 0),
                "progress": int(manifest.get("final_progress_percent") or 0),
                "message": f"网关重启核对状态为 {gcode_state}，自动结束上次未封箱记录",
            },
        )
        manifest.setdefault("stats", {})["event_count"] = int(
            (manifest.get("stats") or {}).get("event_count") or 0
        ) + 1
        self.store.update_manifest(old_id, manifest)
        self.store.prune_old_runs(
            printer_name,
            max_normal=self.config.max_normal_runs,
            max_abnormal=self.config.max_abnormal_runs,
        )

    @staticmethod
    def _rebuild_context_from_manifest(
        manifest: dict[str, Any], created_epoch: float, now_ep: float
    ) -> _ActiveRunContext:
        stats = manifest.get("stats") or {}
        captured = {str(f.get("kind")) for f in (manifest.get("frames") or []) if f.get("kind")}
        if manifest.get("final_gcode_state") == "PREPARE":
            manifest["final_layer"] = 0
            manifest["total_layers"] = _safe_int((manifest.get("slice_audit") or {}).get("layers")) or 0
        act = _ActiveRunContext(
            run_id=str(manifest["run_id"]),
            printer=str(manifest["printer"]),
            manifest=manifest,
            created_epoch=created_epoch,
            started_epoch=created_epoch,
            last_telemetry_epoch=0.0,
            last_state=str(manifest.get("final_gcode_state") or ""),
            last_layer=int(manifest.get("final_layer") or 0),
            layer_stream_synced=bool(manifest.get("attached_mid_print") or manifest.get("final_layer")),
            total_layers_from_running=bool(
                manifest.get("final_gcode_state") == "RUNNING" and manifest.get("total_layers")
            ),
            last_progress=int(manifest.get("final_progress_percent") or 0),
            captured_milestones=captured,
            error_frame_count=sum(
                1 for f in (manifest.get("frames") or []) if str(f.get("kind") or "").startswith("error")
            ),
            chamber_min=stats.get("chamber_c_min"),
            chamber_max=stats.get("chamber_c_max"),
            nozzle_max=stats.get("nozzle_c_max"),
            bed_max=stats.get("bed_c_max"),
            humidity_min=stats.get("active_ams_humidity_min"),
            humidity_max=stats.get("active_ams_humidity_max"),
            part_fan_max=stats.get("part_fan_max_pct"),
            aux_fan_max=stats.get("aux_fan_max_pct"),
            exhaust_fan_max=stats.get("exhaust_fan_max_pct"),
            airduct_modes_seen=set(stats.get("airduct_modes_seen") or []),
            speeds_seen=list(stats.get("speeds_seen") or []),
        )
        if stats.get("chamber_c_avg") is not None and stats.get("telemetry_count"):
            act.chamber_samples = int(stats["telemetry_count"])
            act.chamber_sum = float(stats["chamber_c_avg"]) * act.chamber_samples
        return act

    @staticmethod
    def _is_new_job_identity(active: _ActiveRunContext, merged: dict[str, Any]) -> bool:
        subtask = str(merged.get("subtask_name") or "").strip()
        gcode_file = str(merged.get("gcode_file") or "").strip()
        cand_raw = subtask or Path(gcode_file).name
        if not cand_raw:
            return False
        cand_clean = clean_task_name(cand_raw) or cand_raw
        prev_clean = str(active.manifest.get("task_name_clean") or "")
        if not prev_clean or cand_clean == prev_clean:
            return False
        cur_layer = _safe_int(merged.get("layer_num")) or 0
        cur_prog = _safe_int(merged.get("mc_percent", merged.get("percent"))) or 0
        # Only treat as a brand new job if progress or layer reset (prevents false splits on late metadata)
        return (cur_prog + 15 < active.last_progress) or (cur_layer <= 1 and active.last_layer > 3)

    @staticmethod
    def _sync_layers(
        act: _ActiveRunContext,
        merged: dict[str, Any],
        state: str,
        progress: int,
        *,
        initial: bool = False,
    ) -> dict[str, Any]:
        """Use the same trusted counters for the manifest, events, telemetry and frames."""
        layer = _safe_int(merged.get("layer_num"))
        reported = _safe_int(merged.get("total_layer_num")) or 0
        expected = _safe_int((act.manifest.get("slice_audit") or {}).get("layers")) or 0
        total = act.manifest.get("total_layers") or expected
        if state == "RUNNING" and reported > 0:
            # A total-only correction can arrive several packets after the layer reset.
            # Don't let an out-of-range layer validate its own stale total.
            early_correction = not expected and progress <= 5 and (layer or 0) <= total
            if (
                not act.total_layers_from_running
                or not total
                or reported == expected
                or early_correction
            ):
                total = reported
        elif act.manifest.get("attached_mid_print") and not total:
            total = reported
        act.manifest["total_layers"] = total

        limit = expected or total
        if layer is None or layer < 0 or state == "PREPARE":
            layer = act.last_layer
        elif state == "RUNNING":
            if layer <= 1 or (not initial and progress > 0 and layer <= limit):
                act.layer_stream_synced = True
        if limit > 0 and layer > limit and progress <= 5:
            layer = act.last_layer
        if not act.layer_stream_synced:
            layer = 0
        elif state == "RUNNING" and reported > 0:
            act.total_layers_from_running = True
        return {**merged, "layer_num": layer, "total_layer_num": total}

    def _start_new_run(
        self,
        printer_name: str,
        entry: PrinterEntry,
        st: _PrinterObserverState,
        merged: dict[str, Any],
        *,
        attached_mid_print: bool,
        now_ep: float,
        ts_iso: str,
        bg_tasks: list[tuple[str, dict[str, Any]]],
    ) -> None:
        run_id = _make_run_id(now_ep)
        meta = self._resolve_job_metadata(printer_name, merged)
        _, _, start_ams = _extract_ams_env(merged)
        gcode_state = str(merged.get("gcode_state") or "PREPARE").upper()
        cur_prog = _safe_int(merged.get("mc_percent", merged.get("percent"))) or 0

        # If matched to gateway active_job started_at, preserve original started_at while marking recorded_from
        started_at = ts_iso
        started_epoch = now_ep
        gw_job = self.engine.state.get_active_job(printer_name)
        if (
            attached_mid_print
            and isinstance(gw_job, dict)
            and gw_job.get("started_at")
            and meta["origin"] == "gateway"
        ):
            started_at = str(gw_job["started_at"])
            try:
                started_epoch = datetime.fromisoformat(started_at).timestamp()
            except ValueError:
                started_epoch = now_ep

        manifest: dict[str, Any] = _redact_safe(
            {
                "schema_version": 1,
                "run_id": run_id,
                "printer": printer_name,
                "model": entry.lan.model,
                "status": "recording",
                "abnormal": False,
                "pinned": False,
                "note": "",
                "attached_mid_print": attached_mid_print,
                "origin": meta["origin"],
                "owner": meta["owner"],
                "task_name_raw": meta["task_name_raw"],
                "task_name_clean": meta["task_name_clean"],
                "remote_file": meta["remote_file"],
                "plate": meta["plate"],
                "ams_mapping": meta["ams_mapping"],
                "started_at": started_at,
                "recorded_from": ts_iso,
                "finished_at": None,
                "duration_seconds": max(0, int(now_ep - started_epoch)),
                "recorded_seconds": 0,
                "final_gcode_state": gcode_state,
                "final_layer": 0,
                "total_layers": 0,
                "final_progress_percent": cur_prog,
                "slice_audit": meta["slice_audit"],
                "start_ams": start_ams,
                "start_xcam": merged.get("xcam") if isinstance(merged.get("xcam"), dict) else None,
                "stats": {
                    "telemetry_count": 0,
                    "event_count": 0,
                    "frame_count": 0,
                    "pause_count": 0,
                    "error_count": 0,
                    "chamber_c_min": None,
                    "chamber_c_max": None,
                    "chamber_c_avg": None,
                    "nozzle_c_max": None,
                    "bed_c_max": None,
                    "active_ams_humidity_min": None,
                    "active_ams_humidity_max": None,
                    "airduct_modes_seen": [],
                    "part_fan_max_pct": None,
                    "aux_fan_max_pct": None,
                    "exhaust_fan_max_pct": None,
                    "speeds_seen": [],
                },
                "frames": [],
                "error_codes_seen": [],
                "error_headlines": [],
            },
            entry,
        )

        act = _ActiveRunContext(
            run_id=run_id,
            printer=printer_name,
            manifest=manifest,
            created_epoch=now_ep,
            started_epoch=started_epoch,
            last_state=gcode_state,
            layer_stream_synced=attached_mid_print or (gcode_state == "RUNNING" and cur_prog > 3),
            last_progress=cur_prog,
        )
        merged = self._sync_layers(act, merged, gcode_state, cur_prog, initial=True)
        cur_layer = manifest["final_layer"] = merged["layer_num"]
        total_layers = manifest["total_layers"]
        self.store.create_run(manifest, created_epoch=now_ep)

        # Copy cached plate preview PNG immediately if present locally (zero printer I/O)
        if meta["remote_file"]:
            cached_png = self.engine.previews.get_plate_png(
                printer_name, meta["remote_file"], meta["plate"]
            )
            if cached_png and is_valid_png(cached_png):
                try:
                    self.store.save_frame(run_id, "plate_preview.png", cached_png)
                except Exception:
                    pass
            elif not meta["slice_audit"]:
                bg_tasks.append(
                    (
                        "enrich_external_meta",
                        {
                            "printer": printer_name,
                            "run_id": run_id,
                            "remote_file": meta["remote_file"],
                            "plate": meta["plate"],
                        },
                    )
                )

        # If attached mid-print, mark already-passed milestones so we don't fire stale shots
        if attached_mid_print:
            if cur_layer >= 2:
                act.captured_milestones.add("layer1_done")
            if cur_layer >= 5:
                act.captured_milestones.add("layer5_done")
            for pct in self.config.milestone_percents:
                if cur_prog >= pct:
                    act.captured_milestones.add(f"pct_{pct}")

        st.active = act

        # Record start/attach event + initial telemetry + initial frame
        self._record_event(
            act,
            entry,
            ts_iso=ts_iso,
            event_type="run_attached" if attached_mid_print else "run_start",
            message=(
                f"中途接入打印记录：{meta['task_name_clean']}（L{cur_layer}/{total_layers}, {cur_prog}%）"
                if attached_mid_print
                else f"开始记录打印任务：{meta['task_name_clean']}（来源 {meta['origin']}）"
            ),
            merged=merged,
        )
        sample = self._record_telemetry(act, entry, merged, reason="start", ts_iso=ts_iso, now_ep=now_ep)
        self._sync_context_baseline(act, sample)

        if attached_mid_print:
            self._schedule_frame(
                act,
                entry,
                sample,
                kind="attached",
                filename=f"00_attached_L{cur_layer:03d}.jpg",
                note=f"中途接入快照（L{cur_layer}, {cur_prog}%）",
                bg_tasks=bg_tasks,
            )
            act.captured_milestones.add("attached")
        else:
            self._schedule_frame(
                act,
                entry,
                sample,
                kind="pre_start",
                filename="00_pre_start.jpg",
                note="开打前空床确认",
                bg_tasks=bg_tasks,
            )
            act.captured_milestones.add("pre_start")

        self._check_errors(act, entry, merged, sample, now_ep, ts_iso, bg_tasks)
        self.store.update_manifest(run_id, act.manifest)

    def _update_active_run(
        self,
        printer_name: str,
        entry: PrinterEntry,
        st: _PrinterObserverState,
        merged: dict[str, Any],
        now_ep: float,
        ts_iso: str,
        bg_tasks: list[tuple[str, dict[str, Any]]],
    ) -> None:
        act = st.active
        if act is None:
            return

        gcode_state = str(merged.get("gcode_state") or "").upper()
        _, stage_en, stage_zh = _stage_info(merged)
        cur_prog = _safe_int(merged.get("mc_percent", merged.get("percent"))) or 0
        previous_total = act.manifest.get("total_layers")
        merged = self._sync_layers(act, merged, gcode_state, cur_prog)
        cur_layer = merged["layer_num"]
        total_layers = merged["total_layer_num"]
        mode_cur, _ = _extract_airduct(merged)
        spd_lvl = _safe_int(merged.get("spd_lvl"))
        speed_name = _SPEED_NAMES.get(spd_lvl) if spd_lvl is not None else None
        nozzle_target = _safe_float(merged.get("nozzle_target_temper"))
        bed_target = _safe_float(merged.get("bed_target_temper"))
        _, active_slot_label, _ = _extract_active_slot(merged)

        manifest_dirty = previous_total != total_layers
        start_ams = act.manifest.get("start_ams") or {}
        first_slot = start_ams.get("active_slot")
        # Slot selection and its tray inventory can arrive in separate deltas.
        if active_slot_label and first_slot in (None, active_slot_label) and (
            first_slot is None or (first_slot != "EXT" and not start_ams.get("active_tray"))
        ):
            _, _, live_ams = _extract_ams_env(merged)
            if first_slot is None or live_ams["active_tray"]:
                live_ams = _redact_safe(live_ams, entry)
                for key in ("active_slot_num", "active_slot", "active_unit", "active_tray"):
                    start_ams[key] = live_ams[key]
                act.manifest["start_ams"] = start_ams
                manifest_dirty = True
        if cur_layer != act.last_layer or cur_prog != act.last_progress:
            act.manifest["final_layer"] = max(cur_layer, int(act.manifest.get("final_layer") or 0))
            act.manifest["final_progress_percent"] = max(
                cur_prog, int(act.manifest.get("final_progress_percent") or 0)
            )
            act.manifest["final_gcode_state"] = gcode_state
            act.manifest["duration_seconds"] = max(0, int(now_ep - act.started_epoch))
            manifest_dirty = True

        # Detect meaningful transitions for telemetry trigger & event stream
        telemetry_reason: str | None = None

        # 1. State transition (e.g. PREPARE -> RUNNING, RUNNING -> PAUSE, PAUSE -> RUNNING)
        if gcode_state != act.last_state:
            act.manifest["final_gcode_state"] = gcode_state
            telemetry_reason = "state"
            if gcode_state == "PAUSE":
                act.manifest["stats"]["pause_count"] = int(act.manifest["stats"].get("pause_count") or 0) + 1
                is_user_pause = stage_en in ("paused_user", "paused_user_gcode", "m400_pause")
                if not is_user_pause:
                    act.manifest["abnormal"] = True
                self._record_event(
                    act,
                    entry,
                    ts_iso=ts_iso,
                    event_type="paused",
                    message=f"任务暂停（{'人工/G-code 暂停' if is_user_pause else '异常保护暂停'}：{stage_zh}）",
                    merged=merged,
                    extra={"user_pause": is_user_pause, "stage_en": stage_en},
                )
            elif act.last_state == "PAUSE" and gcode_state == "RUNNING":
                self._record_event(
                    act,
                    entry,
                    ts_iso=ts_iso,
                    event_type="resumed",
                    message="任务已恢复继续打印",
                    merged=merged,
                )
            elif gcode_state == "RUNNING" and act.last_state == "PREPARE":
                self._record_event(
                    act,
                    entry,
                    ts_iso=ts_iso,
                    event_type="printing_started",
                    message=f"预热/校准结束，正式进入打印（L{cur_layer}/{total_layers}）",
                    merged=merged,
                )
            manifest_dirty = True

        # 2. Airduct mode change (e.g. M145 P1 <-> M145 P0)
        if mode_cur is not None and act.last_airduct_mode is not None and mode_cur != act.last_airduct_mode:
            telemetry_reason = telemetry_reason or "airduct"
            self._record_event(
                act,
                entry,
                ts_iso=ts_iso,
                event_type="airduct_mode_changed",
                message=f"风道切换：{_AIRDUCT_MODE_ZH.get(act.last_airduct_mode, act.last_airduct_mode)} → {_AIRDUCT_MODE_ZH.get(mode_cur, mode_cur)}",
                merged=merged,
            )
            manifest_dirty = True

        # 3. Speed profile change
        if speed_name and act.last_speed and speed_name != act.last_speed:
            telemetry_reason = telemetry_reason or "speed"
            self._record_event(
                act,
                entry,
                ts_iso=ts_iso,
                event_type="speed_changed",
                message=f"打印速度切换：{act.last_speed} → {speed_name}",
                merged=merged,
            )
            manifest_dirty = True

        # 4. Target temperature manual/layer adjustment (ignore 0/warmup noise if <= 30C)
        if (
            nozzle_target is not None
            and act.last_nozzle_target is not None
            and nozzle_target >= 150
            and act.last_nozzle_target >= 150
            and abs(nozzle_target - act.last_nozzle_target) >= 2.0
        ):
            telemetry_reason = telemetry_reason or "temp_target"
            self._record_event(
                act,
                entry,
                ts_iso=ts_iso,
                event_type="temp_target_changed",
                message=f"喷嘴目标温变更：{act.last_nozzle_target:.0f}°C → {nozzle_target:.0f}°C",
                merged=merged,
            )
            manifest_dirty = True

        if (
            bed_target is not None
            and act.last_bed_target is not None
            and bed_target >= 35
            and act.last_bed_target >= 35
            and abs(bed_target - act.last_bed_target) >= 2.0
        ):
            telemetry_reason = telemetry_reason or "temp_target"
            self._record_event(
                act,
                entry,
                ts_iso=ts_iso,
                event_type="temp_target_changed",
                message=f"热床目标温变更：{act.last_bed_target:.0f}°C → {bed_target:.0f}°C",
                merged=merged,
            )
            manifest_dirty = True

        # 5. Active AMS slot switch (multi-color / auto-refill)
        if active_slot_label and act.last_active_slot and active_slot_label != act.last_active_slot:
            telemetry_reason = telemetry_reason or "slot"
            self._record_event(
                act,
                entry,
                ts_iso=ts_iso,
                event_type="active_slot_changed",
                message=f"进料槽位切换：{act.last_active_slot} → {active_slot_label}",
                merged=merged,
            )
            manifest_dirty = True

        # 6. Milestone keyframes (Layer 1 done, Layer 5 done, 20%/40%/60%/80%)
        sample_for_frames: dict[str, Any] | None = None

        def _ensure_sample(reason_lbl: str) -> dict[str, Any]:
            nonlocal sample_for_frames
            if sample_for_frames is None:
                sample_for_frames = self._record_telemetry(
                    act, entry, merged, reason=reason_lbl, ts_iso=ts_iso, now_ep=now_ep
                )
            return sample_for_frames

        if (
            self.config.capture_layer1
            and "layer1_done" not in act.captured_milestones
            and cur_layer >= 2
            and gcode_state == "RUNNING"
        ):
            act.captured_milestones.add("layer1_done")
            s = _ensure_sample("milestone")
            self._record_event(
                act,
                entry,
                ts_iso=ts_iso,
                event_type="milestone",
                message=f"首层完成（进入第 {cur_layer} 层，舱温 {s.get('chamber_c')}°C）",
                merged=merged,
            )
            self._schedule_frame(
                act,
                entry,
                s,
                kind="layer1_done",
                filename="01_layer1_done.jpg",
                note="首层完成复核",
                bg_tasks=bg_tasks,
            )
            manifest_dirty = True

        if (
            self.config.capture_layer5
            and "layer5_done" not in act.captured_milestones
            and cur_layer >= 5
            and gcode_state == "RUNNING"
        ):
            act.captured_milestones.add("layer5_done")
            s = _ensure_sample("milestone")
            self._schedule_frame(
                act,
                entry,
                s,
                kind="layer5_done",
                filename="02_layer5_done.jpg",
                note="早期第 5 层粘附复核",
                bg_tasks=bg_tasks,
            )
            manifest_dirty = True

        for idx, pct in enumerate(self.config.milestone_percents, start=10):
            key = f"pct_{pct}"
            if key not in act.captured_milestones and cur_prog >= pct and gcode_state == "RUNNING":
                act.captured_milestones.add(key)
                s = _ensure_sample("milestone")
                self._record_event(
                    act,
                    entry,
                    ts_iso=ts_iso,
                    event_type="milestone",
                    message=f"进度达到 {pct}%（L{cur_layer}/{total_layers}，舱温 {s.get('chamber_c')}°C）",
                    merged=merged,
                )
                self._schedule_frame(
                    act,
                    entry,
                    s,
                    kind=key,
                    filename=f"{idx:02d}_pct{pct:02d}_L{cur_layer:03d}.jpg",
                    note=f"进度 {pct}% 快照",
                    bg_tasks=bg_tasks,
                )
                manifest_dirty = True

        # 7. Periodic telemetry sample or change-driven telemetry sample
        periodic_due = (now_ep - act.last_telemetry_epoch) >= self.config.telemetry_interval_seconds
        if sample_for_frames is None and (telemetry_reason is not None or periodic_due):
            sample_for_frames = self._record_telemetry(
                act,
                entry,
                merged,
                reason=telemetry_reason or "interval",
                ts_iso=ts_iso,
                now_ep=now_ep,
            )
            manifest_dirty = True

        # 8. Error / abnormal pause detection & anomaly frame capture
        err_changed = self._check_errors(
            act,
            entry,
            merged,
            sample_for_frames
            or _extract_telemetry_sample(merged, reason="error_check", ts_iso=ts_iso),
            now_ep,
            ts_iso,
            bg_tasks,
        )
        if err_changed:
            manifest_dirty = True

        # Capture pause frame on transition into abnormal pause even if HMS hasn't fired yet
        if gcode_state == "PAUSE" and act.last_state != "PAUSE":
            is_user_pause = stage_en in ("paused_user", "paused_user_gcode", "m400_pause")
            if not is_user_pause:
                self._maybe_capture_error_frame(
                    act,
                    entry,
                    sample_for_frames
                    or _extract_telemetry_sample(merged, reason="pause", ts_iso=ts_iso),
                    note=f"异常暂停：{stage_zh}",
                    now_ep=now_ep,
                    bg_tasks=bg_tasks,
                )

        # Update tracking baseline
        act.last_state = gcode_state
        act.last_stage_en = stage_en
        act.last_layer = cur_layer
        act.last_progress = cur_prog
        if speed_name:
            act.last_speed = speed_name
        if mode_cur is not None:
            act.last_airduct_mode = mode_cur
        if nozzle_target is not None:
            act.last_nozzle_target = nozzle_target
        if bed_target is not None:
            act.last_bed_target = bed_target
        if active_slot_label:
            act.last_active_slot = active_slot_label

        if manifest_dirty:
            self.store.update_manifest(act.run_id, act.manifest)

    def _classify_terminal_state(
        self,
        printer_name: str,
        entry: PrinterEntry,
        act: _ActiveRunContext,
        merged: dict[str, Any],
        gcode_state: str,
    ) -> tuple[str, str]:
        if gcode_state == "FINISH":
            return "finished", "打印正常完工"

        err_summary = summarize_printer_errors_from_status(
            {"print": merged},
            trays=self.engine._ledger_trays_for_printer(printer_name),
            ignored_codes=self.engine.config.policy.ignored_hms_codes,
        )
        codes = set(err_summary.get("codes") or [])
        gw_job = self.engine.state.get_active_job(printer_name)
        stopped_by_gateway = bool(
            isinstance(gw_job, dict) and gw_job.get("last_action") == "stop"
        )

        if gcode_state == "FAILED":
            if stopped_by_gateway or (
                not err_summary.get("has_error") and not codes
            ) or (codes and codes.issubset(_USER_CANCEL_CODES)):
                return "cancelled", "打印任务已人工取消/终止"
            headline = str(err_summary.get("headline") or "异常中止")
            return "failed", f"打印失败中止：{headline}"

        # IDLE directly from active state
        if act.last_progress >= 98:
            return "finished", "任务已完工并回到待机"
        return "cancelled", f"任务在 {act.last_progress}% 处结束并回到待机"

    @staticmethod
    def _terminal_layers(
        act: _ActiveRunContext, merged: dict[str, Any], *, finished: bool
    ) -> tuple[int, int]:
        total = act.manifest.get("total_layers") or 0
        layer = _safe_int(merged.get("layer_num")) or 0
        reported = _safe_int(merged.get("total_layer_num")) or 0
        expected = _safe_int((act.manifest.get("slice_audit") or {}).get("layers")) or 0
        if (
            finished
            and reported > 0
            and (not total or reported == expected or (not expected and reported == layer))
        ):
            total = reported
        previous = int(act.manifest.get("final_layer") or 0) if act.layer_stream_synced else 0
        if not act.layer_stream_synced and not finished:
            layer = 0
        # Discard impossible high-water marks left in pre-fix open manifests.
        valid = [
            value for value in (previous, layer) if value >= 0 and (not total or value <= total)
        ]
        return max(valid, default=0), total

    def _finalize_active_run(
        self,
        printer_name: str,
        entry: PrinterEntry,
        st: _PrinterObserverState,
        merged: dict[str, Any],
        *,
        terminal_status: str,
        reason_msg: str,
        now_ep: float,
        ts_iso: str,
        bg_tasks: list[tuple[str, dict[str, Any]]],
        capture_final_frame: bool,
    ) -> tuple[str, dict[str, Any]] | None:
        act = st.active
        if act is None:
            return None

        gcode_state = str(merged.get("gcode_state") or "").upper()
        cur_layer, total = self._terminal_layers(act, merged, finished=terminal_status == "finished")
        act.manifest["total_layers"] = total
        cur_prog = _safe_int(merged.get("mc_percent", merged.get("percent"))) or act.last_progress
        if terminal_status == "finished":
            cur_prog = 100
        if gcode_state == "FINISH":
            reason_msg += f"（L{cur_layer}/{total or cur_layer}）"
        merged = {**merged, "layer_num": cur_layer, "total_layer_num": total}

        sample = self._record_telemetry(
            act, entry, merged, reason="finish", ts_iso=ts_iso, now_ep=now_ep
        )
        self._check_errors(act, entry, merged, sample, now_ep, ts_iso, bg_tasks)

        act.manifest["status"] = terminal_status
        act.manifest["finished_at"] = ts_iso
        act.manifest["duration_seconds"] = max(0, int(now_ep - act.started_epoch))
        act.manifest["recorded_seconds"] = max(0, int(now_ep - act.created_epoch))
        act.manifest["final_gcode_state"] = gcode_state
        act.manifest["final_layer"] = cur_layer
        act.manifest["final_progress_percent"] = cur_prog
        if terminal_status in ("failed", "cancelled", "interrupted"):
            act.manifest["abnormal"] = True

        self._record_event(
            act,
            entry,
            ts_iso=ts_iso,
            event_type="run_finished",
            message=reason_msg,
            merged=merged,
            extra={"terminal_status": terminal_status},
        )

        if capture_final_frame:
            fname_map = {
                "finished": ("99_finish.jpg", "finish", "完工最终快照"),
                "failed": ("99_failed.jpg", "failed", "失败中止现场快照"),
                "cancelled": ("99_cancelled.jpg", "cancelled", "取消中止现场快照"),
            }
            fname, fkind, fnote = fname_map.get(
                terminal_status, ("99_end.jpg", "end", "结束快照")
            )
            self._schedule_frame(
                act, entry, sample, kind=fkind, filename=fname, note=fnote, bg_tasks=bg_tasks
            )

        self.store.update_manifest(act.run_id, act.manifest)
        self.store.prune_old_runs(
            printer_name,
            max_normal=self.config.max_normal_runs,
            max_abnormal=self.config.max_abnormal_runs,
            max_total_bytes=self.config.max_total_mib * 1024 * 1024,
        )
        # Clear stale active_jobs record once the matched print has reached a terminal state.
        if act.manifest.get("remote_file"):
            try:
                self.engine.state.clear_active_job(
                    printer_name, expected_remote_file=str(act.manifest["remote_file"])
                )
            except Exception:
                pass
        manifest_copy = json.loads(json.dumps(act.manifest, ensure_ascii=False))
        run_id = act.run_id
        st.active = None
        return run_id, manifest_copy

    def _record_telemetry(
        self,
        act: _ActiveRunContext,
        entry: PrinterEntry,
        merged: dict[str, Any],
        *,
        reason: str,
        ts_iso: str,
        now_ep: float,
    ) -> dict[str, Any]:
        sample = _redact_safe(
            _extract_telemetry_sample(merged, reason=reason, ts_iso=ts_iso), entry
        )
        self.store.append_telemetry(act.run_id, sample)
        act.last_telemetry_epoch = now_ep
        stats = act.manifest["stats"]
        stats["telemetry_count"] = int(stats.get("telemetry_count") or 0) + 1

        # Update running min/max/avg statistics
        ch = sample.get("chamber_c")
        if isinstance(ch, (int, float)):
            act.chamber_sum += float(ch)
            act.chamber_samples += 1
            act.chamber_min = float(ch) if act.chamber_min is None else min(act.chamber_min, float(ch))
            act.chamber_max = float(ch) if act.chamber_max is None else max(act.chamber_max, float(ch))
            stats["chamber_c_min"] = round(act.chamber_min, 1)
            stats["chamber_c_max"] = round(act.chamber_max, 1)
            stats["chamber_c_avg"] = round(act.chamber_sum / act.chamber_samples, 1)

        noz = sample.get("nozzle_c")
        if isinstance(noz, (int, float)):
            act.nozzle_max = float(noz) if act.nozzle_max is None else max(act.nozzle_max, float(noz))
            stats["nozzle_c_max"] = round(act.nozzle_max, 1)

        bed = sample.get("bed_c")
        if isinstance(bed, (int, float)):
            act.bed_max = float(bed) if act.bed_max is None else max(act.bed_max, float(bed))
            stats["bed_c_max"] = round(act.bed_max, 1)

        active_slot = sample.get("active_slot")
        ams_hum = sample.get("ams_humidity") or {}
        if isinstance(active_slot, str) and len(active_slot) >= 2 and active_slot[0] in ams_hum:
            hum_val = ams_hum[active_slot[0]]
            if isinstance(hum_val, (int, float)):
                act.humidity_min = float(hum_val) if act.humidity_min is None else min(act.humidity_min, float(hum_val))
                act.humidity_max = float(hum_val) if act.humidity_max is None else max(act.humidity_max, float(hum_val))
                stats["active_ams_humidity_min"] = round(act.humidity_min, 1)
                stats["active_ams_humidity_max"] = round(act.humidity_max, 1)

        mode_cur = sample.get("airduct_mode")
        if isinstance(mode_cur, int):
            act.airduct_modes_seen.add(mode_cur)
            stats["airduct_modes_seen"] = sorted(act.airduct_modes_seen)

        fans = sample.get("fans_pct") or {}
        for attr, stat_key, fkey in (
            ("part_fan_max", "part_fan_max_pct", "part"),
            ("aux_fan_max", "aux_fan_max_pct", "aux"),
            ("exhaust_fan_max", "exhaust_fan_max_pct", "exhaust"),
        ):
            val = fans.get(fkey)
            if isinstance(val, int):
                prev = getattr(act, attr)
                new_val = val if prev is None else max(prev, val)
                setattr(act, attr, new_val)
                stats[stat_key] = new_val

        spd = sample.get("speed")
        if isinstance(spd, str) and spd not in act.speeds_seen:
            act.speeds_seen.append(spd)
            stats["speeds_seen"] = list(act.speeds_seen)

        return sample

    @staticmethod
    def _sync_context_baseline(act: _ActiveRunContext, sample: dict[str, Any]) -> None:
        act.last_state = str(sample.get("gcode_state") or "")
        act.last_stage_en = str(sample.get("stage_en") or "")
        act.last_layer = int(sample.get("layer") or 0)
        act.last_progress = int(sample.get("progress") or 0)
        act.last_speed = sample.get("speed")
        act.last_airduct_mode = sample.get("airduct_mode")
        act.last_nozzle_target = sample.get("nozzle_target_c")
        act.last_bed_target = sample.get("bed_target_c")
        act.last_active_slot = sample.get("active_slot")
        act.last_chamber_light = str(sample.get("chamber_light") or "unknown")

    def _record_event(
        self,
        act: _ActiveRunContext,
        entry: PrinterEntry,
        *,
        ts_iso: str,
        event_type: str,
        message: str,
        merged: dict[str, Any],
        extra: dict[str, Any] | None = None,
    ) -> None:
        ev: dict[str, Any] = {
            "ts": ts_iso,
            "type": event_type,
            "gcode_state": str(merged.get("gcode_state") or "").upper(),
            "layer": _safe_int(merged.get("layer_num")) or act.last_layer,
            "progress": _safe_int(merged.get("mc_percent", merged.get("percent"))) or act.last_progress,
            "message": message,
        }
        if extra:
            ev.update(extra)
        self.store.append_event(act.run_id, _redact_safe(ev, entry))
        stats = act.manifest["stats"]
        stats["event_count"] = int(stats.get("event_count") or 0) + 1

    def _check_errors(
        self,
        act: _ActiveRunContext,
        entry: PrinterEntry,
        merged: dict[str, Any],
        sample: dict[str, Any],
        now_ep: float,
        ts_iso: str,
        bg_tasks: list[tuple[str, dict[str, Any]]],
    ) -> bool:
        # Fast in-memory check using live MQTT trays first (avoids full SQLite ledger scan per packet).
        summary = summarize_printer_errors_from_status(
            {"print": merged},
            trays=None,
            ignored_codes=self.engine.config.policy.ignored_hms_codes,
        )
        if summary.get("has_error") and not isinstance(merged.get("ams"), dict):
            summary = summarize_printer_errors_from_status(
                {"print": merged},
                trays=self.engine._ledger_trays_for_printer(act.printer),
                ignored_codes=self.engine.config.policy.ignored_hms_codes,
            )
        codes_tuple = tuple(sorted(summary.get("codes") or []))
        has_error = bool(summary.get("has_error"))
        if not has_error:
            if act.last_error_codes:
                act.last_error_codes = ()
                self._record_event(
                    act,
                    entry,
                    ts_iso=ts_iso,
                    event_type="error_cleared",
                    message="活动报错已清除",
                    merged=merged,
                )
                return True
            return False

        # Build signature (include headline if error has no code, e.g. stage-based pause)
        sig = codes_tuple or (str(summary.get("headline") or "error"),)
        if sig == act.last_error_codes:
            return False

        act.last_error_codes = sig
        act.manifest["abnormal"] = True
        stats = act.manifest["stats"]
        stats["error_count"] = int(stats.get("error_count") or 0) + 1

        seen_codes = act.manifest.setdefault("error_codes_seen", [])
        for c in codes_tuple:
            if c not in seen_codes:
                seen_codes.append(c)
        headline = str(summary.get("headline") or "打印异常")
        seen_hl = act.manifest.setdefault("error_headlines", [])
        if headline not in seen_hl:
            seen_hl.append(headline)

        self._record_event(
            act,
            entry,
            ts_iso=ts_iso,
            event_type="error_detected",
            message=f"{headline}：{summary.get('summary', '')}".strip("："),
            merged=merged,
            extra={
                "severity": summary.get("severity"),
                "category": summary.get("category"),
                "codes": list(codes_tuple),
                "suggestion": summary.get("suggestion", ""),
            },
        )
        self._maybe_capture_error_frame(
            act, entry, sample, note=f"报错瞬间：{headline}", now_ep=now_ep, bg_tasks=bg_tasks
        )
        return True

    def _maybe_capture_error_frame(
        self,
        act: _ActiveRunContext,
        entry: PrinterEntry,
        sample: dict[str, Any],
        *,
        note: str,
        now_ep: float,
        bg_tasks: list[tuple[str, dict[str, Any]]],
    ) -> None:
        if act.error_frame_count >= self.config.max_error_frames_per_run:
            return
        if act.last_error_frame_epoch and (now_ep - act.last_error_frame_epoch) < 30.0:
            return
        act.error_frame_count += 1
        act.last_error_frame_epoch = now_ep
        layer = int(sample.get("layer") or 0)
        self._schedule_frame(
            act,
            entry,
            sample,
            kind=f"error_{act.error_frame_count:02d}",
            filename=f"err_{act.error_frame_count:02d}_L{layer:03d}.jpg",
            note=note,
            bg_tasks=bg_tasks,
        )

    @staticmethod
    def _schedule_frame(
        act: _ActiveRunContext,
        entry: PrinterEntry,
        sample: dict[str, Any],
        *,
        kind: str,
        filename: str,
        note: str,
        bg_tasks: list[tuple[str, dict[str, Any]]],
    ) -> None:
        if not entry.snapshot_url:
            return
        bg_tasks.append(
            (
                "capture_frame",
                {
                    "printer": act.printer,
                    "run_id": act.run_id,
                    "kind": kind,
                    "filename": filename,
                    "ts": sample.get("ts") or now_cst_iso(),
                    "layer": sample.get("layer", 0),
                    "total_layers": sample.get("total_layers", 0),
                    "progress_percent": sample.get("progress", 0),
                    "chamber_c": sample.get("chamber_c"),
                    "airduct_mode": sample.get("airduct_mode"),
                    "chamber_light": sample.get("chamber_light", "unknown"),
                    "fans_pct": sample.get("fans_pct") or {},
                    "note": note,
                },
            )
        )
