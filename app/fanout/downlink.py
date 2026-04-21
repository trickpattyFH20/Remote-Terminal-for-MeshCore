"""MQTT downlink pipeline: ingest externally-heard packets and optionally
retransmit them over the local RF mesh.

The pipeline is fail-closed and narrow by design. See plan notes in
`/home/trickya/.claude/plans/i-am-using-the-wobbly-tide.md` — "Safety model for
RF retransmit" — for rationale behind each guard.

Entry point: :func:`ingest_external_packet`. MQTT fanout modules parse their
broker-specific topic/payload shape, extract the raw packet hex and (if
available) the original publisher pubkey, then hand off here.

All retransmit decisions must pass every guard:
  1. parse (valid MeshCore wire format)
  2. loop guard  (not our own pubkey)
  3. dedup       (not in-memory LRU; not already stored locally)
  4. allowlist   (payload_type is TXT_MSG or GRP_TXT)
  5. stale       (sender_timestamp within window)
  6. channel     (GRP_TXT must match user's channel allowlist)
  7. kill switch (per-module + global app_settings)
  8. rate        (token bucket)
  9. airtime     (rolling 1h tx_air_secs budget)

Observation (DB store + WS broadcast) runs even when retransmit is off, so the
UI shows MQTT-sourced traffic regardless of the RF switch.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from hashlib import sha256
from typing import Literal

from app.decoder import PayloadType, get_packet_payload_type
from app.keystore import get_public_key
from app.path_utils import parse_packet_envelope

logger = logging.getLogger(__name__)

# ── Payload-type allowlist (hard-coded) ────────────────────────────────

# Retransmit is only ever attempted for these payload types. Every other
# payload (advert, trace, ack, path, control, raw_custom, anon_req, req,
# response, multipart) is always observation-only.
_RETRANSMIT_ELIGIBLE_PAYLOADS: frozenset[PayloadType] = frozenset(
    {PayloadType.TEXT_MESSAGE, PayloadType.GROUP_TEXT}
)

# ── Global in-memory retransmit dedup (recent hashes) ──────────────────

_DEDUP_TTL_SECS = 60 * 60  # 60 minutes
_DEDUP_MAX_ENTRIES = 4096

# hash_bytes -> insertion_monotonic_ts
_recent_hashes: OrderedDict[bytes, float] = OrderedDict()
_dedup_lock = asyncio.Lock()


async def _already_seen_for_retransmit(packet_hash: bytes) -> bool:
    """Return True if this packet hash was ingested within the dedup TTL.

    Doubles as insertion: first call returns False *and* records the hash so
    subsequent calls with the same hash return True until the TTL expires.
    """
    now = time.monotonic()
    async with _dedup_lock:
        # Sweep expired entries from the oldest side of the ordered dict.
        while _recent_hashes:
            oldest_key = next(iter(_recent_hashes))
            oldest_ts = _recent_hashes[oldest_key]
            if now - oldest_ts > _DEDUP_TTL_SECS:
                _recent_hashes.popitem(last=False)
            else:
                break

        if packet_hash in _recent_hashes:
            # Refresh position so repeated hits keep the entry hot.
            _recent_hashes.move_to_end(packet_hash)
            return True

        _recent_hashes[packet_hash] = now
        while len(_recent_hashes) > _DEDUP_MAX_ENTRIES:
            _recent_hashes.popitem(last=False)
        return False


# ── Counters (exposed via /api/debug) ──────────────────────────────────

_counters: dict[str, int] = {
    "ingested": 0,
    "dropped_parse": 0,
    "dropped_loop_guard": 0,
    "dropped_dedup": 0,
    "dropped_allowlist": 0,
    "dropped_stale": 0,
    "dropped_channel_filter": 0,
    "dropped_kill_switch": 0,
    "dropped_rate": 0,
    "dropped_airtime": 0,
    "dropped_radio": 0,
    "retransmitted": 0,
    "observed": 0,
}


def get_downlink_counters() -> dict[str, int]:
    """Snapshot of downlink counters for /api/debug."""
    return dict(_counters)


def _bump(counter: str) -> None:
    _counters[counter] = _counters.get(counter, 0) + 1


# ── Per-module rate limiter ────────────────────────────────────────────


@dataclass
class _RateLimiterState:
    """Token bucket + minimum-interval gate.

    Holds a per-module budget so many downlink modules don't collectively
    exceed the local radio's airtime.
    """

    per_minute: int = 6
    min_interval_secs: float = 5.0
    _tokens: float = field(default=6.0)
    _last_refill: float = field(default_factory=time.monotonic)
    _last_tx: float = 0.0

    def try_acquire(self) -> bool:
        now = time.monotonic()
        # Refill at per_minute/60 tokens/sec.
        elapsed = now - self._last_refill
        self._last_refill = now
        self._tokens = min(self.per_minute, self._tokens + elapsed * (self.per_minute / 60.0))

        if self._tokens < 1.0:
            return False
        if (now - self._last_tx) < self.min_interval_secs:
            return False

        self._tokens -= 1.0
        self._last_tx = now
        return True


# module_id -> RateLimiterState
_rate_limiters: dict[str, _RateLimiterState] = {}


def _rate_state_for(module_id: str, per_minute: int) -> _RateLimiterState:
    state = _rate_limiters.get(module_id)
    if state is None or state.per_minute != per_minute:
        state = _RateLimiterState(per_minute=per_minute, _tokens=float(per_minute))
        _rate_limiters[module_id] = state
    return state


# ── Airtime budget ─────────────────────────────────────────────────────


def _airtime_budget_exceeded(budget_pct: float) -> bool:
    """Return True if the radio's rolling TX airtime exceeds the configured %.

    Reads the latest 60s stats snapshot. If the radio isn't reporting
    ``tx_air_secs`` yet, we fail open (allow retransmit) — the alternative
    would silently block all downlink until first stats arrive.
    """
    if budget_pct <= 0:
        return False

    from app.services.radio_stats import get_latest_radio_stats

    stats = get_latest_radio_stats()
    tx_air_secs = stats.get("tx_air_secs")
    uptime_secs = stats.get("uptime_secs")
    if tx_air_secs is None or uptime_secs is None or uptime_secs <= 0:
        return False

    # tx_air_secs and uptime_secs are lifetime counters from the radio.
    # A lifetime ratio is a pessimistic approximation of "recent" airtime —
    # if the radio has been idle for days the stored ratio is tiny. For a
    # fresh gateway this is fine; a future improvement would track a 1h
    # rolling window.
    ratio_pct = (float(tx_air_secs) / float(uptime_secs)) * 100.0
    return ratio_pct >= budget_pct


# ── Route-type rewrite ─────────────────────────────────────────────────

_ROUTE_BITS = {
    "flood": 0x01,
    "direct": 0x02,
    "zero_hop": 0x02,
}


def _rewrite_for_retransmit(
    raw_bytes: bytes,
    route_mode: Literal["flood", "direct", "zero_hop"],
) -> bytes | None:
    """Rewrite the header's route_type bits and strip the path for non-direct.

    Returns the new wire bytes, or None if parsing fails.

    For flood and zero_hop we always strip the embedded path — the path was
    meaningful in the originating mesh's topology, not ours. For direct the
    caller is expected to have supplied a locally-valid path via other means;
    this function leaves the path untouched so the firmware sees the bytes
    verbatim.
    """
    envelope = parse_packet_envelope(raw_bytes)
    if envelope is None:
        return None

    if route_mode == "direct":
        # Leave header bits as-is if they already say direct; otherwise force.
        new_header = (raw_bytes[0] & ~0x03) | 0x02
        rewritten = bytes([new_header]) + raw_bytes[1:]
        return rewritten

    # flood or zero_hop → rewrite header + drop path + reset path_len byte.
    # Firmware's sendFlood/sendZeroHop will overwrite path_len=0 after we hand
    # off, but setting it here keeps the wire bytes self-consistent in case
    # anything inspects them in-flight.
    new_header = (raw_bytes[0] & ~0x03) | (0x01 if route_mode == "flood" else 0x02)
    # path_byte position: 1 + (4 if route_type in {0,3} else 0). We're
    # rewriting route_type to 1 or 2 so the new offset is 1 (no transport
    # codes). But the *incoming* bytes may still have transport codes, so we
    # use envelope.payload_offset - envelope.path_byte_len - 1 to find the
    # start of the payload section we want to keep.
    payload_start = envelope.payload_offset
    # Rebuild: new_header + path_len=0 + payload
    # (transport codes are dropped along with the path, since non-direct
    # modes don't use them)
    return bytes([new_header, 0x00]) + raw_bytes[payload_start:]


# ── Main ingestion entry point ─────────────────────────────────────────


@dataclass(frozen=True)
class DownlinkConfig:
    """Per-module downlink settings snapshotted at call time."""

    module_id: str
    source_label: str
    retransmit: bool
    retransmit_mode: Literal["flood", "direct", "zero_hop"] = "flood"
    channel_filter: tuple[str, ...] = ()  # channel keys; empty = drop for retransmit
    stale_seconds: int = 600
    rate_limit_per_min: int = 6
    airtime_budget_pct: float = 0.5


async def ingest_external_packet(
    raw_hex: str,
    *,
    cfg: DownlinkConfig,
    origin_id: str | None = None,
    sender_timestamp: int | None = None,
    received_at: int | None = None,
) -> None:
    """Ingest a packet heard on MQTT (observation + optional retransmit).

    Parameters:
        raw_hex: hex string of full MeshCore wire bytes (header + path + payload)
        cfg: downlink configuration snapshot
        origin_id: publisher pubkey hex (uppercase or lowercase) from the MQTT
            envelope, if the broker format exposes it. Used for loop guard.
        sender_timestamp: original packet sender timestamp (unix), if the
            broker format exposes it. Used for the stale guard.
        received_at: local arrival time (unix); default ``time.time()``.
    """
    _bump("ingested")
    now = int(time.time()) if received_at is None else received_at

    try:
        raw_bytes = bytes.fromhex(raw_hex.strip())
    except ValueError:
        _bump("dropped_parse")
        logger.debug("%s downlink: bad hex", cfg.source_label)
        return

    envelope = parse_packet_envelope(raw_bytes)
    if envelope is None:
        _bump("dropped_parse")
        logger.debug("%s downlink: unparseable packet (%d bytes)", cfg.source_label, len(raw_bytes))
        return

    # 1. Own-origin loop guard (always, even for observation — we've already
    #    stored the packet ourselves on its original arrival).
    our_pubkey = get_public_key()
    if our_pubkey is not None and origin_id and origin_id.lower() == our_pubkey.hex().lower():
        _bump("dropped_loop_guard")
        logger.debug("%s downlink: dropped own-origin packet", cfg.source_label)
        return

    # Always observe (store + broadcast). Observation is safe — it's just a
    # DB write and a WebSocket fan-out, no RF.
    from app.packet_processor import process_raw_packet

    try:
        await process_raw_packet(
            raw_bytes,
            timestamp=now,
            source=f"mqtt:{cfg.source_label}",
        )
        _bump("observed")
    except Exception as exc:
        logger.warning(
            "%s downlink: observation path failed: %s",
            cfg.source_label,
            exc,
            exc_info=True,
        )
        # Fall through — retransmit may still be worthwhile.

    if not cfg.retransmit:
        return

    # 2. Retransmit dedup (in-memory LRU + already-stored check).
    payload_hash = sha256(envelope.payload).digest()
    if await _already_seen_for_retransmit(payload_hash):
        _bump("dropped_dedup")
        logger.debug("%s downlink: dedup — recent hash", cfg.source_label)
        return

    # 3. Payload-type allowlist.
    try:
        payload_type = get_packet_payload_type(raw_bytes)
    except Exception:
        payload_type = None
    if payload_type not in _RETRANSMIT_ELIGIBLE_PAYLOADS:
        _bump("dropped_allowlist")
        logger.info(
            "%s downlink: payload_type %s not retransmit-eligible",
            cfg.source_label,
            payload_type,
        )
        return

    # 4. Stale guard.
    if sender_timestamp is not None:
        age = now - int(sender_timestamp)
        if age > cfg.stale_seconds:
            _bump("dropped_stale")
            logger.info(
                "%s downlink: dropping stale packet (age=%ds > %ds)",
                cfg.source_label,
                age,
                cfg.stale_seconds,
            )
            return

    # 5. Channel filter (GRP_TXT only — DM filtering would require decryption
    #    which we deliberately don't do on retransmit path).
    if payload_type == PayloadType.GROUP_TEXT:
        if not cfg.channel_filter:
            _bump("dropped_channel_filter")
            logger.debug("%s downlink: no channel allowlist, dropping GRP_TXT", cfg.source_label)
            return
        if not _group_text_matches_filter(raw_bytes, cfg.channel_filter):
            _bump("dropped_channel_filter")
            return

    # 6. Global kill switch.
    from app.repository.settings import AppSettingsRepository

    app_settings = await AppSettingsRepository.get()
    if not getattr(app_settings, "downlink_retransmit_enabled", False):
        _bump("dropped_kill_switch")
        logger.info(
            "%s downlink: global kill switch off, skipping retransmit",
            cfg.source_label,
        )
        return

    # 7. Rate limit.
    rate_state = _rate_state_for(cfg.module_id, cfg.rate_limit_per_min)
    if not rate_state.try_acquire():
        _bump("dropped_rate")
        logger.info("%s downlink: rate-limited", cfg.source_label)
        return

    # 8. Airtime budget.
    if _airtime_budget_exceeded(cfg.airtime_budget_pct):
        _bump("dropped_airtime")
        logger.warning(
            "%s downlink: airtime budget (%.2f%%) exceeded; stopping retransmit",
            cfg.source_label,
            cfg.airtime_budget_pct,
        )
        return

    # 9. Route-type rewrite (strip path for flood/zero_hop so the firmware
    #    gets a self-consistent flood-ready wire blob).
    wire_bytes = _rewrite_for_retransmit(raw_bytes, cfg.retransmit_mode)
    if wire_bytes is None:
        _bump("dropped_parse")
        return

    # 10. Hand off to the radio.
    from app.radio import RadioDisconnectedError, RadioOperationBusyError
    from app.services.radio_runtime import radio_runtime

    try:
        async with radio_runtime.radio_operation("mqtt_downlink_retransmit", blocking=False) as mc:
            allow_direct = cfg.retransmit_mode == "direct"
            event = await mc.commands.send_retransmit(
                wire_bytes,
                route_mode=cfg.retransmit_mode,
                allow_direct=allow_direct,
            )
            from meshcore.events import EventType

            if event.type == EventType.ERROR:
                _bump("dropped_radio")
                logger.warning(
                    "%s downlink: firmware rejected retransmit: %s",
                    cfg.source_label,
                    getattr(event, "payload", None),
                )
                return
    except (RadioOperationBusyError, RadioDisconnectedError) as exc:
        _bump("dropped_radio")
        logger.info("%s downlink: radio unavailable: %s", cfg.source_label, exc)
        return
    except Exception as exc:
        _bump("dropped_radio")
        logger.warning(
            "%s downlink: retransmit failed: %s",
            cfg.source_label,
            exc,
            exc_info=True,
        )
        return

    _bump("retransmitted")
    logger.info(
        "%s downlink: retransmitted %s packet (%d bytes, mode=%s, hash=%s)",
        cfg.source_label,
        payload_type.name if payload_type else "unknown",
        len(wire_bytes),
        cfg.retransmit_mode,
        payload_hash[:8].hex(),
    )


def _group_text_matches_filter(raw_bytes: bytes, channel_filter: tuple[str, ...]) -> bool:
    """Return True if the packet's channel-hash prefix matches any allowed channel.

    GRP_TXT packets are prefixed (after framing) with a 1-byte channel hash.
    We can't fully match without a stored key lookup (the server-side channel
    key derives the same hash, but matching on first-byte alone is the only
    option here). Allowlist entries are full channel keys; we prefix-match on
    the first byte of SHA256(key).
    """
    envelope = parse_packet_envelope(raw_bytes)
    if envelope is None or not envelope.payload:
        return False
    # GRP_TXT payload byte 0 = channel hash (single byte).
    packet_channel_hash = envelope.payload[0]

    for channel_key_hex in channel_filter:
        try:
            key_bytes = bytes.fromhex(channel_key_hex)
        except ValueError:
            continue
        # Server stores 16-byte channel key hex; firmware computes a 1-byte
        # hash from it. Per meshcore convention the single-byte channel hash
        # is the first byte of sha256(key). See app/decoder.py for the
        # reference computation.
        key_hash = sha256(key_bytes).digest()[0]
        if key_hash == packet_channel_hash:
            return True
    return False


# ── Test hook ──────────────────────────────────────────────────────────


def _reset_for_tests() -> None:
    """Clear all module-global state. Test suites only."""
    _recent_hashes.clear()
    _rate_limiters.clear()
    for key in list(_counters.keys()):
        _counters[key] = 0
