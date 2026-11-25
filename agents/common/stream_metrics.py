"""Measure Redis group state without confusing stream history with a queue."""
import asyncio
import logging

logger = logging.getLogger(__name__)


async def measure_group(redis, metrics, stream, group):
    pending = lag = None
    try:
        groups = await asyncio.wait_for(redis.xinfo_groups(stream), timeout=3)
        for row in groups:
            row = {(k.decode() if isinstance(k, bytes) else k): v for k, v in row.items()}
            name = row.get("name")
            if isinstance(name, bytes):
                name = name.decode()
            if name == group:
                pending, lag = row.get("pending"), row.get("lag")
                break
    except Exception as exc:
        logger.warning("Cannot measure Redis consumer group %s / %s (%s)", stream, group, type(exc).__name__)
    metrics.set_stream_measurement(stream, group, "pending", pending)
    metrics.set_stream_measurement(stream, group, "lag", lag)


async def monitor_groups(redis, metrics, streams, group, interval=10):
    while True:
        for stream in streams:
            await measure_group(redis, metrics, stream, group)
        await asyncio.sleep(interval)
