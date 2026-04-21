"""Tests for MQTT downlink pipeline (app/fanout/downlink.py)."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.fanout import downlink
from app.fanout.downlink import DownlinkConfig, ingest_external_packet

# ── Wire packet builders ───────────────────────────────────────────────


def _header(payload_type: int, route_type: int = 0x01) -> int:
    """Build a packet header byte. Default route_type=flood."""
    return (payload_type << 2) | (route_type & 0x03)


def _pkt(
    payload_type: int,
    route_type: int = 0x01,
    path: bytes = b"",
    payload: bytes = b"\x00\x00\x00\x00",
) -> bytes:
    """Build a minimal valid MeshCore wire packet.

    path_byte encodes hash_mode=0 (1-byte hops) in the top 2 bits and hop_count
    (len(path)) in the low 6.
    """
    hop_count = len(path) & 0x3F
    path_byte = hop_count  # hash_mode 0
    return bytes([_header(payload_type, route_type), path_byte]) + path + payload


# Payload type constants (from app/decoder.py PayloadType)
_PT_TXT_MSG = 0x02
_PT_ADVERT = 0x04
_PT_GRP_TXT = 0x05


# ── Fixtures ───────────────────────────────────────────────────────────


@pytest.fixture(autouse=True)
def _reset_downlink_state():
    downlink._reset_for_tests()
    yield
    downlink._reset_for_tests()


@pytest.fixture
def mock_radio():
    """Mock radio_operation + send_retransmit."""
    mc = MagicMock()
    mc.commands.send_retransmit = AsyncMock()
    mc.commands.send_retransmit.return_value = MagicMock(type="OK", payload={})

    class _Ctx:
        async def __aenter__(self):
            return mc

        async def __aexit__(self, *a):
            return False

    rr = MagicMock()
    rr.radio_operation = MagicMock(return_value=_Ctx())
    with patch("app.services.radio_runtime.radio_runtime", rr):
        yield mc


@pytest.fixture
def mock_observation():
    """Mock process_raw_packet so tests don't touch the DB."""
    with patch("app.packet_processor.process_raw_packet", AsyncMock()) as m:
        yield m


@pytest.fixture
def mock_settings_on():
    """Simulate the global kill switch being ON."""
    with patch("app.repository.settings.AppSettingsRepository.get", AsyncMock()) as m:
        m.return_value = MagicMock(downlink_retransmit_enabled=True)
        yield m


@pytest.fixture
def mock_settings_off():
    """Simulate the global kill switch being OFF."""
    with patch("app.repository.settings.AppSettingsRepository.get", AsyncMock()) as m:
        m.return_value = MagicMock(downlink_retransmit_enabled=False)
        yield m


@pytest.fixture
def mock_keystore_no_pubkey():
    """No local pubkey known — loop guard is a no-op."""
    with patch("app.fanout.downlink.get_public_key", return_value=None):
        yield


@pytest.fixture
def mock_keystore_our_pubkey():
    """Local pubkey matches a well-known origin_id for loop-guard tests."""
    with patch(
        "app.fanout.downlink.get_public_key",
        return_value=bytes.fromhex("aa" * 32),
    ):
        yield


@pytest.fixture
def mock_radio_stats_idle():
    """Radio stats show negligible TX airtime."""
    with patch(
        "app.services.radio_stats.get_latest_radio_stats",
        return_value={"tx_air_secs": 1, "uptime_secs": 86400},
    ):
        yield


def _cfg(**overrides) -> DownlinkConfig:
    base = {
        "module_id": "test",
        "source_label": "test-source",
        "retransmit": True,
        "retransmit_mode": "flood",
        "channel_filter": (),
        "stale_seconds": 600,
        "rate_limit_per_min": 60,
        "airtime_budget_pct": 5.0,
    }
    base.update(overrides)
    return DownlinkConfig(**base)


# ── Tests ──────────────────────────────────────────────────────────────


async def test_observe_only_when_retransmit_off(
    mock_radio, mock_observation, mock_keystore_no_pubkey
):
    hexpkt = _pkt(_PT_GRP_TXT).hex()
    await ingest_external_packet(hexpkt, cfg=_cfg(retransmit=False))

    mock_observation.assert_awaited_once()
    mock_radio.commands.send_retransmit.assert_not_called()
    assert downlink.get_downlink_counters()["observed"] == 1
    assert downlink.get_downlink_counters()["retransmitted"] == 0


async def test_invalid_hex_is_dropped(mock_radio, mock_observation, mock_keystore_no_pubkey):
    await ingest_external_packet("nothex", cfg=_cfg())
    assert downlink.get_downlink_counters()["dropped_parse"] == 1
    mock_observation.assert_not_called()


async def test_loop_guard_drops_own_origin(mock_radio, mock_observation, mock_keystore_our_pubkey):
    hexpkt = _pkt(_PT_GRP_TXT).hex()
    await ingest_external_packet(hexpkt, cfg=_cfg(), origin_id="AA" * 32)

    assert downlink.get_downlink_counters()["dropped_loop_guard"] == 1
    mock_observation.assert_not_called()
    mock_radio.commands.send_retransmit.assert_not_called()


async def test_payload_allowlist_blocks_advert(
    mock_radio,
    mock_observation,
    mock_keystore_no_pubkey,
    mock_settings_on,
    mock_radio_stats_idle,
):
    hexpkt = _pkt(_PT_ADVERT).hex()
    await ingest_external_packet(hexpkt, cfg=_cfg())

    # Observation still runs
    mock_observation.assert_awaited_once()
    # But retransmit is blocked
    mock_radio.commands.send_retransmit.assert_not_called()
    assert downlink.get_downlink_counters()["dropped_allowlist"] == 1


async def test_dedup_drops_repeat(
    mock_radio,
    mock_observation,
    mock_keystore_no_pubkey,
    mock_settings_on,
    mock_radio_stats_idle,
):
    key = bytes(16).hex()  # valid zero-byte 16-byte channel key
    cfg = _cfg(channel_filter=(key,))
    # Ensure first byte of sha256(key) matches the packet's channel_hash byte.
    # Simpler: use a TXT_MSG which has no channel filter check.
    cfg = _cfg()
    payload = b"\x01\x02\x03\x04"
    hexpkt = _pkt(_PT_TXT_MSG, payload=payload).hex()

    await ingest_external_packet(hexpkt, cfg=cfg)
    await ingest_external_packet(hexpkt, cfg=cfg)

    assert mock_radio.commands.send_retransmit.await_count == 1
    assert downlink.get_downlink_counters()["retransmitted"] == 1
    assert downlink.get_downlink_counters()["dropped_dedup"] == 1


async def test_kill_switch_off_blocks_retransmit(
    mock_radio,
    mock_observation,
    mock_keystore_no_pubkey,
    mock_settings_off,
    mock_radio_stats_idle,
):
    hexpkt = _pkt(_PT_TXT_MSG).hex()
    await ingest_external_packet(hexpkt, cfg=_cfg())

    mock_observation.assert_awaited_once()
    mock_radio.commands.send_retransmit.assert_not_called()
    assert downlink.get_downlink_counters()["dropped_kill_switch"] == 1


async def test_stale_guard_drops_old_packet(
    mock_radio,
    mock_observation,
    mock_keystore_no_pubkey,
    mock_settings_on,
    mock_radio_stats_idle,
):
    hexpkt = _pkt(_PT_TXT_MSG).hex()
    await ingest_external_packet(
        hexpkt,
        cfg=_cfg(stale_seconds=60),
        sender_timestamp=100,
        received_at=100 + 1000,  # 1000s old vs 60s limit
    )

    mock_radio.commands.send_retransmit.assert_not_called()
    assert downlink.get_downlink_counters()["dropped_stale"] == 1


async def test_empty_channel_filter_drops_grp_txt_retransmit(
    mock_radio,
    mock_observation,
    mock_keystore_no_pubkey,
    mock_settings_on,
    mock_radio_stats_idle,
):
    hexpkt = _pkt(_PT_GRP_TXT).hex()
    await ingest_external_packet(hexpkt, cfg=_cfg(channel_filter=()))

    mock_observation.assert_awaited_once()  # observation always runs
    mock_radio.commands.send_retransmit.assert_not_called()
    assert downlink.get_downlink_counters()["dropped_channel_filter"] == 1


async def test_rate_limit_enforces_min_interval(
    mock_radio,
    mock_observation,
    mock_keystore_no_pubkey,
    mock_settings_on,
    mock_radio_stats_idle,
):
    # rate_limit=60/min, min_interval=5s → second call within 5s is dropped.
    cfg = _cfg(rate_limit_per_min=60)

    pkt_a = _pkt(_PT_TXT_MSG, payload=b"\xaa\xbb\xcc\xdd").hex()
    pkt_b = _pkt(_PT_TXT_MSG, payload=b"\x11\x22\x33\x44").hex()

    await ingest_external_packet(pkt_a, cfg=cfg)
    await ingest_external_packet(pkt_b, cfg=cfg)

    assert mock_radio.commands.send_retransmit.await_count == 1
    assert downlink.get_downlink_counters()["dropped_rate"] == 1


async def test_airtime_budget_exceeded_blocks_retransmit(
    mock_radio, mock_observation, mock_keystore_no_pubkey, mock_settings_on
):
    hexpkt = _pkt(_PT_TXT_MSG).hex()
    # tx_air_secs=900 over uptime_secs=100_000 → 0.9% > 0.5% budget
    with patch(
        "app.services.radio_stats.get_latest_radio_stats",
        return_value={"tx_air_secs": 900, "uptime_secs": 100_000},
    ):
        await ingest_external_packet(hexpkt, cfg=_cfg(airtime_budget_pct=0.5))

    mock_radio.commands.send_retransmit.assert_not_called()
    assert downlink.get_downlink_counters()["dropped_airtime"] == 1


async def test_route_type_rewrite_to_flood_strips_path(
    mock_radio,
    mock_observation,
    mock_keystore_no_pubkey,
    mock_settings_on,
    mock_radio_stats_idle,
):
    # Direct-routed TXT_MSG with a 3-byte path. After rewrite, the bytes handed
    # to the firmware should start with flood route_type and zero path_byte.
    path = b"\xaa\xbb\xcc"
    pkt = _pkt(_PT_TXT_MSG, route_type=0x02, path=path, payload=b"\x01\x02\x03\x04")
    await ingest_external_packet(pkt.hex(), cfg=_cfg(retransmit_mode="flood"))

    assert mock_radio.commands.send_retransmit.await_count == 1
    wire_arg = mock_radio.commands.send_retransmit.await_args.args[0]
    # First byte: route_type bits should now be flood (0x01).
    assert (wire_arg[0] & 0x03) == 0x01
    # Payload_type bits should still be TXT_MSG (0x02).
    assert ((wire_arg[0] >> 2) & 0x0F) == _PT_TXT_MSG
    # path_byte should be 0 (path stripped).
    assert wire_arg[1] == 0x00
    # The kwarg should specify flood mode.
    assert mock_radio.commands.send_retransmit.await_args.kwargs["route_mode"] == "flood"
    assert mock_radio.commands.send_retransmit.await_args.kwargs["allow_direct"] is False


async def test_successful_retransmit_increments_counter(
    mock_radio,
    mock_observation,
    mock_keystore_no_pubkey,
    mock_settings_on,
    mock_radio_stats_idle,
):
    hexpkt = _pkt(_PT_TXT_MSG).hex()
    await ingest_external_packet(hexpkt, cfg=_cfg())

    mock_radio.commands.send_retransmit.assert_awaited_once()
    counters = downlink.get_downlink_counters()
    assert counters["retransmitted"] == 1
    assert counters["ingested"] == 1
    assert counters["observed"] == 1
