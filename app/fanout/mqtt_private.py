"""Fanout module wrapping the private MQTT publisher."""

from __future__ import annotations

import json
import logging
from types import SimpleNamespace

from app.fanout.base import FanoutModule
from app.fanout.downlink import DownlinkConfig, ingest_external_packet
from app.fanout.mqtt import MqttPublisher, _build_message_topic, _build_raw_packet_topic

logger = logging.getLogger(__name__)


def _config_to_settings(config: dict) -> SimpleNamespace:
    """Map a fanout config blob to a settings namespace for the MqttPublisher."""
    return SimpleNamespace(
        mqtt_broker_host=config.get("broker_host", ""),
        mqtt_broker_port=config.get("broker_port", 1883),
        mqtt_username=config.get("username", ""),
        mqtt_password=config.get("password", ""),
        mqtt_use_tls=config.get("use_tls", False),
        mqtt_tls_insecure=config.get("tls_insecure", False),
        mqtt_topic_prefix=config.get("topic_prefix", "meshcore"),
        mqtt_publish_messages=True,
        mqtt_publish_raw_packets=True,
    )


def _downlink_topics_for_private(config: dict) -> list[tuple[str, int]]:
    """Return ``(topic, qos)`` pairs for downlink subscription on a private broker.

    If the user provided explicit ``downlink_subscribe_topics``, use those;
    otherwise derive a default from ``topic_prefix``:
      - any ``{IATA}`` / ``{PUBLIC_KEY}`` placeholders become ``+`` MQTT wildcards
        (they're used by community-style publishers like nhmesh)
      - append ``/#`` to catch every suffix the publisher emits
    """
    explicit = config.get("downlink_subscribe_topics")
    if isinstance(explicit, list) and explicit:
        return [(str(t), 0) for t in explicit if t]
    prefix = config.get("topic_prefix", "meshcore").rstrip("/")
    # Substitute templated placeholders with MQTT single-level wildcards.
    wildcarded = prefix
    for placeholder in ("{IATA}", "{iata}", "{PUBLIC_KEY}", "{public_key}"):
        wildcarded = wildcarded.replace(placeholder, "+")
    return [(f"{wildcarded}/#", 0)]


def _downlink_cfg(config: dict, config_id: str, source_label: str) -> DownlinkConfig:
    """Snapshot per-module downlink config at callback-creation time."""
    return DownlinkConfig(
        module_id=f"mqtt_private:{config_id}",
        source_label=source_label,
        retransmit=bool(config.get("downlink_retransmit", False)),
        retransmit_mode=config.get("downlink_retransmit_mode", "flood"),
        channel_filter=tuple(config.get("downlink_channel_filter", []) or []),
        stale_seconds=int(config.get("downlink_stale_seconds", 600)),
        rate_limit_per_min=int(config.get("downlink_rate_limit_per_min", 6)),
        airtime_budget_pct=float(config.get("downlink_airtime_budget_pct", 0.5)),
    )


class MqttPrivateModule(FanoutModule):
    """Wraps an MqttPublisher instance for private MQTT forwarding."""

    # Re-publishes events to a private MQTT broker; must skip MQTT-sourced
    # events to avoid backfeed loops through our downlink subscription.
    skips_mqtt_sourced = True

    def __init__(self, config_id: str, config: dict, *, name: str = "") -> None:
        super().__init__(config_id, config, name=name)
        self._publisher = MqttPublisher()
        self._publisher.set_integration_name(name or config_id)

    async def start(self) -> None:
        settings = _config_to_settings(self.config)
        if self.config.get("downlink_enabled"):
            label = self.name or self.config_id
            topics = _downlink_topics_for_private(self.config)
            self._publisher.set_inbound_subscription(topics, self._handle_inbound)
            logger.info(
                "MQTT private [%s]: downlink subscribe to %s",
                label,
                ", ".join(t for t, _ in topics),
            )
        else:
            self._publisher.clear_inbound_subscription()
        await self._publisher.start(settings)

    async def stop(self) -> None:
        await self._publisher.stop()

    async def _handle_inbound(self, topic: str, payload: bytes) -> None:
        """Parse a raw-packet MQTT envelope and hand off to downlink.

        Accepts both payload shapes:
          - our own private-broker RawPacketBroadcast JSON (``data`` = hex)
          - community-capture format used by brokers like nhmesh and letsmesh
            (``raw`` = hex, ``origin_id`` = publisher pubkey)

        Skips silently when the envelope has no recognizable raw-hex field;
        decoded-message topics (our own ``{prefix}/dm:``/``gm:``) land here too
        and are no-ops for downlink since retransmit needs the original bytes.
        """
        try:
            envelope = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            logger.debug("MQTT private inbound: non-JSON payload on %s", topic)
            return
        if not isinstance(envelope, dict):
            return
        raw_hex = envelope.get("data") or envelope.get("raw")
        if not isinstance(raw_hex, str) or not raw_hex:
            return
        origin_id = envelope.get("origin_id")
        sender_ts = envelope.get("sender_timestamp")
        cfg = _downlink_cfg(self.config, self.config_id, self.name or self.config_id)
        await ingest_external_packet(
            raw_hex,
            cfg=cfg,
            origin_id=origin_id if isinstance(origin_id, str) else None,
            sender_timestamp=int(sender_ts) if isinstance(sender_ts, int) else None,
        )

    async def on_message(self, data: dict) -> None:
        if not self._publisher.connected or self._publisher._settings is None:
            return
        prefix = self.config.get("topic_prefix", "meshcore")
        topic = _build_message_topic(prefix, data)
        await self._publisher.publish(topic, data)

    async def on_raw(self, data: dict) -> None:
        if not self._publisher.connected or self._publisher._settings is None:
            return
        prefix = self.config.get("topic_prefix", "meshcore")
        topic = _build_raw_packet_topic(prefix, data)
        await self._publisher.publish(topic, data)

    @property
    def status(self) -> str:
        if not self.config.get("broker_host"):
            return "disconnected"
        if self._publisher.last_error:
            return "error"
        return "connected" if self._publisher.connected else "disconnected"

    @property
    def last_error(self) -> str | None:
        return self._publisher.last_error
