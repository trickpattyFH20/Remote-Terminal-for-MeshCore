import logging

import aiosqlite

logger = logging.getLogger(__name__)


async def migrate(conn: aiosqlite.Connection) -> None:
    """Add a ``source`` column to raw_packets so the GC task can distinguish
    MQTT-ingested rows from local RF captures.

    NULL = local RF (default behavior, indefinite retention governed by the
    existing maintenance endpoint). ``mqtt:<label>`` = ingested via the
    fanout downlink pipeline; eligible for short-window GC.

    No supporting index: the GC query runs on a 30-minute retention window
    against an already-bounded table, a full scan DELETE is cheap.
    """
    tables_cursor = await conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
    if "raw_packets" not in {row[0] for row in await tables_cursor.fetchall()}:
        await conn.commit()
        return
    col_cursor = await conn.execute("PRAGMA table_info(raw_packets)")
    columns = {row[1] for row in await col_cursor.fetchall()}
    if "source" not in columns:
        await conn.execute("ALTER TABLE raw_packets ADD COLUMN source TEXT")
    await conn.commit()
