"""Fanout module wrapping the community MQTT publisher."""

from __future__ import annotations

import json
import logging
import re
import string
from types import SimpleNamespace
from typing import Any

from app.fanout.base import FanoutModule
from app.fanout.community_mqtt import CommunityMqttPublisher, _format_raw_packet
from app.fanout.downlink import DownlinkConfig, ingest_external_packet

logger = logging.getLogger(__name__)

_IATA_RE = re.compile(r"^[A-Z]{3}$")
_DEFAULT_PACKET_TOPIC_TEMPLATE = "meshcore/{IATA}/{PUBLIC_KEY}/packets"
_TOPIC_TEMPLATE_FIELD_CANONICAL = {
    "iata": "IATA",
    "public_key": "PUBLIC_KEY",
}


def _normalize_topic_template(topic_template: str) -> str:
    """Normalize packet topic template fields to canonical uppercase placeholders."""
    template = topic_template.strip() or _DEFAULT_PACKET_TOPIC_TEMPLATE
    parts: list[str] = []
    try:
        parsed = string.Formatter().parse(template)
        for literal_text, field_name, format_spec, conversion in parsed:
            parts.append(literal_text)
            if field_name is None:
                continue
            normalized_field = _TOPIC_TEMPLATE_FIELD_CANONICAL.get(field_name.lower())
            if normalized_field is None:
                raise ValueError(f"Unsupported topic template field(s): {field_name}")
            replacement = ["{", normalized_field]
            if conversion:
                replacement.extend(["!", conversion])
            if format_spec:
                replacement.extend([":", format_spec])
            replacement.append("}")
            parts.append("".join(replacement))
    except ValueError:
        raise

    return "".join(parts)


def _config_to_settings(config: dict) -> SimpleNamespace:
    """Map a fanout config blob to a settings namespace for the CommunityMqttPublisher."""
    return SimpleNamespace(
        community_mqtt_enabled=True,
        community_mqtt_broker_host=config.get("broker_host", "mqtt-us-v1.letsmesh.net"),
        community_mqtt_broker_port=config.get("broker_port", 443),
        community_mqtt_transport=config.get("transport", "websockets"),
        community_mqtt_use_tls=config.get("use_tls", True),
        community_mqtt_tls_verify=config.get("tls_verify", True),
        community_mqtt_auth_mode=config.get("auth_mode", "token"),
        community_mqtt_username=config.get("username", ""),
        community_mqtt_password=config.get("password", ""),
        community_mqtt_iata=config.get("iata", ""),
        community_mqtt_email=config.get("email", ""),
        community_mqtt_token_audience=config.get("token_audience", ""),
    )


def _render_packet_topic(topic_template: str, *, iata: str, public_key: str) -> str:
    """Render the configured raw-packet publish topic."""
    template = _normalize_topic_template(topic_template)
    return template.format(IATA=iata, PUBLIC_KEY=public_key)


def _downlink_topics_for_community(config: dict) -> list[tuple[str, int]]:
    """Return ``(topic, qos)`` pairs for community-broker downlink subscription.

    If the user provided explicit ``downlink_subscribe_topics``, use those;
    otherwise default to ``meshcore/+/+/packets/#`` so we receive every raw
    packet shared on the broker for any IATA and any publishing node.
    """
    explicit = config.get("downlink_subscribe_topics")
    if isinstance(explicit, list) and explicit:
        return [(str(t), 0) for t in explicit if t]
    return [("meshcore/+/+/packets/#", 0)]


def _downlink_cfg(config: dict, config_id: str, source_label: str) -> DownlinkConfig:
    """Snapshot per-module downlink config at callback-creation time."""
    return DownlinkConfig(
        module_id=f"mqtt_community:{config_id}",
        source_label=source_label,
        retransmit=bool(config.get("downlink_retransmit", False)),
        retransmit_mode=config.get("downlink_retransmit_mode", "flood"),
        channel_filter=tuple(config.get("downlink_channel_filter", []) or []),
        stale_seconds=int(config.get("downlink_stale_seconds", 600)),
        rate_limit_per_min=int(config.get("downlink_rate_limit_per_min", 6)),
        airtime_budget_pct=float(config.get("downlink_airtime_budget_pct", 0.5)),
    )


class MqttCommunityModule(FanoutModule):
    """Wraps a CommunityMqttPublisher for community packet sharing."""

    # Re-publishes raw packets to community brokers (LetsMesh, Boston, etc.).
    # Skipping MQTT-sourced events here prevents the letsmesh-style backfeed
    # where a downlinked nhmesh packet gets republished under our pubkey.
    skips_mqtt_sourced = True

    def __init__(self, config_id: str, config: dict, *, name: str = "") -> None:
        super().__init__(config_id, config, name=name)
        self._publisher = CommunityMqttPublisher()
        self._publisher.set_integration_name(name or config_id)

    async def start(self) -> None:
        settings = _config_to_settings(self.config)
        if self.config.get("downlink_enabled"):
            label = self.name or self.config_id
            topics = _downlink_topics_for_community(self.config)
            self._publisher.set_inbound_subscription(topics, self._handle_inbound)
            logger.info(
                "Community MQTT [%s]: downlink subscribe to %s",
                label,
                ", ".join(t for t, _ in topics),
            )
        else:
            self._publisher.clear_inbound_subscription()
        await self._publisher.start(settings)

    async def _handle_inbound(self, topic: str, payload: bytes) -> None:
        """Parse a community-MQTT packet envelope and hand off to downlink."""
        try:
            envelope = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            logger.debug("Community MQTT inbound: non-JSON payload on %s", topic)
            return
        if not isinstance(envelope, dict):
            return
        # Community format emits raw packet hex in the "raw" field (uppercase).
        # See _format_raw_packet() for the reference shape.
        raw_hex = envelope.get("raw")
        if not isinstance(raw_hex, str) or not raw_hex:
            return
        origin_id = envelope.get("origin_id")
        cfg = _downlink_cfg(self.config, self.config_id, self.name or self.config_id)
        await ingest_external_packet(
            raw_hex,
            cfg=cfg,
            origin_id=origin_id if isinstance(origin_id, str) else None,
            # Community envelopes don't carry the original sender_timestamp;
            # leave as None so the stale guard defers to received_at.
            sender_timestamp=None,
        )

    async def stop(self) -> None:
        await self._publisher.stop()

    async def on_message(self, data: dict) -> None:
        # Community MQTT only publishes raw packets, not decoded messages.
        pass

    async def on_raw(self, data: dict) -> None:
        if not self._publisher.connected or self._publisher._settings is None:
            return
        await _publish_community_packet(self._publisher, self.config, data)

    @property
    def status(self) -> str:
        if self._publisher._is_configured():
            if self._publisher.last_error:
                return "error"
            return "connected" if self._publisher.connected else "disconnected"
        return "disconnected"

    @property
    def last_error(self) -> str | None:
        return self._publisher.last_error


async def _publish_community_packet(
    publisher: CommunityMqttPublisher,
    config: dict,
    data: dict[str, Any],
) -> None:
    """Format and publish a raw packet to the community broker."""
    try:
        from app.keystore import get_public_key
        from app.services.radio_runtime import radio_runtime as radio_manager

        public_key = get_public_key()
        if public_key is None:
            return

        pubkey_hex = public_key.hex().upper()

        device_name = ""
        if radio_manager.meshcore and radio_manager.meshcore.self_info:
            device_name = radio_manager.meshcore.self_info.get("name", "")

        packet = _format_raw_packet(data, device_name, pubkey_hex)
        iata = config.get("iata", "").upper().strip()
        if not _IATA_RE.fullmatch(iata):
            logger.debug("Community MQTT: skipping publish — no valid IATA code configured")
            return
        topic = _render_packet_topic(
            str(config.get("topic_template", _DEFAULT_PACKET_TOPIC_TEMPLATE)),
            iata=iata,
            public_key=pubkey_hex,
        )

        await publisher.publish(topic, packet)

    except Exception as e:
        logger.warning("Community MQTT broadcast error: %s", e, exc_info=True)
