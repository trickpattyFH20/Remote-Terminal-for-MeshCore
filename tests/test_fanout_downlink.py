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


# ── Regression tests for fanout feedback loop ───────────────────────────
#
# A previous bug let every MQTT-ingested raw packet re-dispatch through the
# fanout bus, causing our community MQTT modules to republish it under our
# observer's pubkey. Two layered defenses now exist:
#   (1) observation calls broadcast_event with realtime=False for MQTT-sourced
#   (2) fanout_manager.broadcast_raw / _message / _contact refuse MQTT-tagged
#       payloads as a belt-and-suspenders last-ditch check.
# These tests lock both in place.


async def test_fanout_manager_refuses_mqtt_sourced_raw():
    """broadcast_raw must drop payloads whose source starts with 'mqtt:'."""
    from app.fanout.base import FanoutModule
    from app.fanout.manager import FanoutManager

    on_raw_calls: list[dict] = []

    class _Recorder(FanoutModule):
        async def start(self) -> None: pass
        async def stop(self) -> None: pass
        async def on_raw(self, data: dict) -> None:
            on_raw_calls.append(data)
        async def on_message(self, data: dict) -> None:
            on_raw_calls.append(data)  # test on_raw isolation
        @property
        def status(self) -> str:
            return "connected"

    mgr = FanoutManager()
    recorder = _Recorder(config_id="rec", config={}, name="rec")
    mgr._modules["rec"] = (recorder, {"raw_packets": "all", "messages": "all"})

    # Control: a normal RF-sourced packet should reach the module.
    await mgr.broadcast_raw({"id": 1, "data": "deadbeef", "source": None})
    assert len(on_raw_calls) == 1

    # Regression: an MQTT-sourced packet must NOT reach the module.
    await mgr.broadcast_raw({"id": 2, "data": "deadbeef", "source": "mqtt:nhmesh"})
    assert len(on_raw_calls) == 1, (
        "fanout_manager.broadcast_raw leaked an MQTT-sourced payload to a module"
    )


async def test_fanout_manager_refuses_mqtt_sourced_message():
    """broadcast_message must drop payloads whose source starts with 'mqtt:'."""
    from app.fanout.base import FanoutModule
    from app.fanout.manager import FanoutManager

    calls: list[dict] = []

    class _Recorder(FanoutModule):
        async def start(self) -> None: pass
        async def stop(self) -> None: pass
        async def on_message(self, data: dict) -> None:
            calls.append(data)
        @property
        def status(self) -> str:
            return "connected"

    mgr = FanoutManager()
    recorder = _Recorder(config_id="rec", config={}, name="rec")
    mgr._modules["rec"] = (recorder, {"messages": "all", "raw_packets": "none"})

    # Normal message reaches module
    await mgr.broadcast_message({"type": "CHAN", "text": "hi", "source": None})
    assert len(calls) == 1

    # MQTT-tagged message is blocked
    await mgr.broadcast_message({"type": "CHAN", "text": "hi", "source": "mqtt:nhmesh"})
    assert len(calls) == 1, (
        "fanout_manager.broadcast_message leaked an MQTT-sourced payload"
    )


async def test_fanout_manager_refuses_mqtt_sourced_contact():
    """broadcast_contact must drop payloads whose source starts with 'mqtt:'."""
    from app.fanout.base import FanoutModule
    from app.fanout.manager import FanoutManager

    calls: list[dict] = []

    class _Recorder(FanoutModule):
        async def start(self) -> None: pass
        async def stop(self) -> None: pass
        async def on_contact(self, data: dict) -> None:
            calls.append(data)
        @property
        def status(self) -> str:
            return "connected"

    mgr = FanoutManager()
    recorder = _Recorder(config_id="rec", config={}, name="rec")
    mgr._modules["rec"] = (recorder, {"messages": "all", "raw_packets": "all"})

    await mgr.broadcast_contact({"public_key": "aa" * 32, "source": None})
    assert len(calls) == 1

    await mgr.broadcast_contact({"public_key": "aa" * 32, "source": "mqtt:nhmesh"})
    assert len(calls) == 1, (
        "fanout_manager.broadcast_contact leaked an MQTT-sourced payload"
    )


async def test_rf_raw_packet_broadcast_includes_our_origin_id(test_db):
    """RF-sourced raw_packet broadcasts must carry origin_id = our pubkey.

    This is the second-layer protection against our own RT fanout republishing
    a local RF packet to nhmesh and then our downlink ingesting it right back.
    Without origin_id on our RT-published envelope, the loop guard can't
    detect self-roundtrips — only the in-memory LRU dedup would. This test
    fails if a future change removes the origin_id plumbing in
    process_raw_packet.
    """
    from app.packet_processor import process_raw_packet

    captured: list[dict] = []

    def fake_broadcast(event_type: str, data: dict, *, realtime: bool = True) -> None:
        if event_type == "raw_packet":
            captured.append({"data": data, "realtime": realtime})

    our_pubkey = bytes.fromhex("aa" * 32)
    with (
        patch("app.packet_processor.broadcast_event", side_effect=fake_broadcast),
        patch("app.keystore.get_public_key", return_value=our_pubkey),
        patch("app.packet_processor.get_public_key", return_value=our_pubkey),
    ):
        # RF-sourced (source=None) — origin_id SHOULD be stamped
        await process_raw_packet(_pkt(_PT_TXT_MSG), timestamp=1, source=None)
        assert len(captured) == 1
        rf_broadcast = captured[0]
        assert rf_broadcast["realtime"] is True
        assert rf_broadcast["data"]["origin_id"] == "AA" * 32, (
            "RF-sourced broadcast must carry origin_id so our own downlink "
            "subscription can detect self-roundtrips via the loop guard"
        )

        captured.clear()

        # MQTT-sourced — origin_id MUST stay None so future fanout publishes
        # don't falsely claim our observer originated a remote-mesh packet
        await process_raw_packet(
            _pkt(_PT_TXT_MSG, payload=b"\xbe\xef\xca\xfe"),
            timestamp=2,
            source="mqtt:nhmesh",
        )
        assert len(captured) == 1
        mqtt_broadcast = captured[0]
        assert mqtt_broadcast["realtime"] is False, "MQTT-sourced must skip fanout"
        assert mqtt_broadcast["data"]["origin_id"] is None, (
            "MQTT-sourced broadcast must NOT stamp our pubkey as origin — "
            "we didn't observe the packet on RF"
        )


async def test_full_downlink_flow_does_not_reach_fanout_modules(
    mock_radio, mock_keystore_no_pubkey, mock_settings_off, mock_radio_stats_idle
):
    """End-to-end: ingest_external_packet for an MQTT message must NOT
    dispatch to any fanout module's on_raw / on_message / on_contact.

    This is the regression guard for the letsmesh-backfeed incident. It
    exercises the full observation path — no mock of process_raw_packet —
    with real FanoutManager wiring. If anything in packet_processor ever
    regresses and broadcasts with realtime=True for an MQTT source, one of
    these assertions fires.
    """
    from app.fanout.base import FanoutModule
    from app.fanout.manager import fanout_manager
    from app.repository.channels import ChannelRepository

    raw_calls: list[dict] = []
    msg_calls: list[dict] = []
    contact_calls: list[dict] = []

    class _Recorder(FanoutModule):
        async def start(self) -> None: pass
        async def stop(self) -> None: pass
        async def on_raw(self, data: dict) -> None:
            raw_calls.append(data)
        async def on_message(self, data: dict) -> None:
            msg_calls.append(data)
        async def on_contact(self, data: dict) -> None:
            contact_calls.append(data)
        @property
        def status(self) -> str:
            return "connected"

    # Install recorder into the global fanout_manager (what broadcast_event
    # actually dispatches to) for the duration of the test.
    recorder = _Recorder(config_id="rec-downlink-guard", config={}, name="rec")
    scope = {"messages": "all", "raw_packets": "all"}
    prior_modules = dict(fanout_manager._modules)
    fanout_manager._modules["rec-downlink-guard"] = (recorder, scope)

    # Also stub out DB-touching paths that ingest_external_packet eventually
    # calls (ChannelRepository, RawPacketRepository) — we only care about
    # fanout module reachability, not DB state.
    try:
        with (
            patch(
                "app.repository.raw_packets.RawPacketRepository.create",
                AsyncMock(return_value=(1, True)),
            ),
            patch.object(ChannelRepository, "get_all", AsyncMock(return_value=[])),
        ):
            # Ingest a GRP_TXT, TXT_MSG, ADVERT and PATH — every payload-type
            # branch in process_raw_packet.
            for payload_type in (_PT_GRP_TXT, _PT_TXT_MSG, _PT_ADVERT, 0x08):
                await ingest_external_packet(
                    _pkt(payload_type).hex(),
                    cfg=_cfg(retransmit=False),  # observation-only
                )

        assert raw_calls == [], (
            f"FEEDBACK LEAK: MQTT-sourced raw_packet reached fanout module.on_raw: "
            f"{[(c.get('source'), c.get('id')) for c in raw_calls]}"
        )
        assert msg_calls == [], (
            f"FEEDBACK LEAK: MQTT-sourced message reached fanout module.on_message: "
            f"{msg_calls}"
        )
        assert contact_calls == [], (
            f"FEEDBACK LEAK: MQTT-sourced contact reached fanout module.on_contact: "
            f"{contact_calls}"
        )
    finally:
        # Restore the global fanout_manager to whatever it was before.
        fanout_manager._modules.clear()
        fanout_manager._modules.update(prior_modules)
