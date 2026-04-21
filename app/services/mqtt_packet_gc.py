"""Periodic GC for MQTT-ingested raw packets.

Downlink observation stores every raw packet heard on a subscribed MQTT topic
into ``raw_packets`` with ``source LIKE 'mqtt:%'``. A busy broker like nhmesh
can produce hundreds of packets per minute, so without a retention policy the
local SQLite DB would grow unbounded. This task runs on an interval and deletes
MQTT-sourced rows older than ``settings.mqtt_packet_retention_secs``.

Local RF arrivals (``source IS NULL``) are untouched — they go through the
existing user-triggered ``/api/packets/maintenance`` endpoint.
"""

from __future__ import annotations

import asyncio
import logging
import time

from app.config import settings
from app.repository.raw_packets import RawPacketRepository

logger = logging.getLogger(__name__)

_task: asyncio.Task[None] | None = None


async def _loop() -> None:
    interval = max(30, settings.mqtt_packet_gc_interval_secs)
    retention = max(60, settings.mqtt_packet_retention_secs)
    logger.info(
        "MQTT raw-packet GC: retention=%ds, sweep every %ds",
        retention,
        interval,
    )
    while True:
        try:
            await asyncio.sleep(interval)
        except asyncio.CancelledError:
            return

        cutoff = int(time.time()) - retention
        try:
            deleted = await RawPacketRepository.gc_mqtt_older_than(cutoff)
        except asyncio.CancelledError:
            return
        except Exception:
            logger.warning("MQTT raw-packet GC sweep failed", exc_info=True)
            continue
        if deleted:
            logger.info("MQTT raw-packet GC: deleted %d rows older than %ds", deleted, retention)


def start_mqtt_packet_gc() -> None:
    """Spawn the background GC task if not already running."""
    global _task
    if _task is None or _task.done():
        _task = asyncio.create_task(_loop(), name="mqtt_packet_gc")


async def stop_mqtt_packet_gc() -> None:
    """Cancel and join the background GC task."""
    global _task
    if _task is None:
        return
    if not _task.done():
        _task.cancel()
        try:
            await _task
        except asyncio.CancelledError:
            pass
    _task = None
