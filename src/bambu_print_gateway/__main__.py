# SPDX-License-Identifier: AGPL-3.0-or-later
"""Dual-listener entrypoint running LAN (18090) and WAN (18091) ASGI servers in one process."""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys

import uvicorn

from .app import GatewayRuntime, create_app
from .config import GatewayConfigError, load_gateway_config
from .database import checkpoint_wal

_LOG = logging.getLogger("bambu_print_gateway")


async def _schedule_loop(runtime: GatewayRuntime, stop_event: asyncio.Event, interval: float = 5.0) -> None:
    """Single in-process background worker polling SQLite due schedules (zero MQTT when idle)."""
    while not stop_event.is_set():
        try:
            await asyncio.to_thread(runtime.engine.scheduler.tick_once)
        except Exception:
            pass
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval)
        except TimeoutError:
            continue


def _run_periodic_maintenance(runtime: GatewayRuntime) -> None:
    """Low-frequency local disk hygiene & WAL checkpointing (never touches the printer)."""
    try:
        runtime.engine.state.cleanup_expired_sessions()
    except Exception as exc:
        _LOG.warning("maintenance cleanup_expired_sessions failed: %s", exc)
    try:
        runtime.engine.recording_store.cleanup_stale_exports()
    except Exception as exc:
        _LOG.warning("maintenance cleanup_stale_exports failed: %s", exc)
    try:
        runtime.engine.schedules.prune_terminal_older_than(90)
    except Exception as exc:
        _LOG.warning("maintenance prune_terminal_older_than failed: %s", exc)
    try:
        runtime.engine.filaments.prune_events_older_than(365)
    except Exception as exc:
        _LOG.warning("maintenance prune_events_older_than failed: %s", exc)
    try:
        checkpoint_wal(runtime.engine.state.db_path, mode="PASSIVE")
    except Exception as exc:
        _LOG.warning("maintenance checkpoint_wal failed: %s", exc)


async def _maintenance_loop(
    runtime: GatewayRuntime,
    stop_event: asyncio.Event,
    *,
    initial_delay: float = 60.0,
    interval: float = 3600.0,
) -> None:
    try:
        await asyncio.wait_for(stop_event.wait(), timeout=initial_delay)
        return
    except TimeoutError:
        pass
    while not stop_event.is_set():
        await asyncio.to_thread(_run_periodic_maintenance, runtime)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval)
        except TimeoutError:
            continue


async def _serve_dual(runtime: GatewayRuntime, log_level: str) -> None:
    servers: list[uvicorn.Server] = []
    lan_addr = runtime.config.server.lan_listen
    wan_addr = runtime.config.server.wan_listen

    if lan_addr is not None:
        lan_app = create_app(runtime, ingress="lan")
        lan_cfg = uvicorn.Config(
            lan_app,
            host=lan_addr.host,
            port=lan_addr.port,
            log_level=log_level,
            access_log=False,
            proxy_headers=True,
        )
        servers.append(uvicorn.Server(lan_cfg))

    if wan_addr is not None:
        wan_app = create_app(runtime, ingress="wan")
        wan_cfg = uvicorn.Config(
            wan_app,
            host=wan_addr.host,
            port=wan_addr.port,
            log_level=log_level,
            access_log=False,
            proxy_headers=True,
        )
        servers.append(uvicorn.Server(wan_cfg))

    stop_event = asyncio.Event()
    sched_task = asyncio.create_task(_schedule_loop(runtime, stop_event))
    maint_task = asyncio.create_task(_maintenance_loop(runtime, stop_event))
    runtime.engine.recorder.start()
    try:
        await asyncio.gather(*(srv.serve() for srv in servers))
    finally:
        runtime.engine.recorder.stop()
        stop_event.set()
        for task in (sched_task, maint_task):
            task.cancel()
        for task in (sched_task, maint_task):
            try:
                await task
            except asyncio.CancelledError:
                pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run bambu-print-gateway dual LAN/WAN servers")
    parser.add_argument(
        "--config",
        default=os.environ.get("BAMBU_GATEWAY_CONFIG", "/config/config.yaml"),
        help="Path to gateway YAML config (default: $BAMBU_GATEWAY_CONFIG or /config/config.yaml)",
    )
    parser.add_argument("--log-level", default=os.environ.get("BAMBU_GATEWAY_LOG_LEVEL", "info"))
    args = parser.parse_args(argv)

    try:
        config = load_gateway_config(args.config)
    except GatewayConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    runtime = GatewayRuntime.from_config(config)
    asyncio.run(_serve_dual(runtime, args.log_level))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
