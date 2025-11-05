"""MQTT analyzer - passive monitoring of MQTT protocol."""

import time
import struct
from typing import Optional, Dict
from qot.events import get_event_bus, Event, EVENT_MQTT_PUBLISH, EVENT_MQTT_CONNECT
from qot.logs.writers import get_log_manager
from qot.logs.schemas import MQTTLog
from qot.logging_setup import get_logger
from qot import metrics

logger = get_logger(__name__)


# MQTT message types
MQTT_TYPES = {
    1: "CONNECT",
    2: "CONNACK",
    3: "PUBLISH",
    4: "PUBACK",
    5: "PUBREC",
    6: "PUBREL",
    7: "PUBCOMP",
    8: "SUBSCRIBE",
    9: "SUBACK",
    10: "UNSUBSCRIBE",
    11: "UNSUBACK",
    12: "PINGREQ",
    13: "PINGRESP",
    14: "DISCONNECT",
}


class MQTTAnalyzer:
    """
    MQTT protocol analyzer.

    Passive monitoring of MQTT publish/subscribe messages.
    Extracts topics, QoS levels, and payload information.
    """

    def __init__(self, enabled: bool = True):
        """
        Initialize MQTT analyzer.

        Args:
            enabled: Whether analyzer is enabled
        """
        self.enabled = enabled
        self.event_bus = get_event_bus()
        self.log_manager = get_log_manager()

        logger.info("mqtt_analyzer_initialized", enabled=enabled)

    def process_data(
        self,
        connection_id: str,
        data: bytes,
        is_client_to_server: bool,
        src_ip: str,
        dst_ip: str,
        uid: str,
        timestamp: float
    ) -> None:
        """
        Process reassembled TCP data for MQTT.

        Args:
            connection_id: Connection identifier
            data: Reassembled TCP data
            is_client_to_server: Direction flag
            src_ip: Source IP
            dst_ip: Destination IP
            uid: Connection UID
            timestamp: Timestamp
        """
        if not self.enabled:
            return

        try:
            start_time = time.time()

            # Check if this looks like MQTT
            if self._is_mqtt(data):
                self._parse_mqtt(
                    data, src_ip, dst_ip, uid, timestamp
                )

            # Update metrics
            duration = time.time() - start_time
            metrics.analyzer_processing_duration.labels(analyzer="mqtt").observe(duration)

        except Exception as e:
            logger.error("mqtt_processing_error", error=str(e), exc_info=True)
            metrics.analyzer_errors_total.labels(analyzer="mqtt").inc()

    def _is_mqtt(self, data: bytes) -> bool:
        """Check if data looks like MQTT."""
        if len(data) < 2:
            return False

        # Check fixed header
        # First byte: message type and flags
        first_byte = data[0]
        msg_type = (first_byte >> 4) & 0x0F

        # Valid MQTT message types are 1-14
        if msg_type < 1 or msg_type > 14:
            return False

        return True

    def _parse_mqtt(
        self,
        data: bytes,
        src_ip: str,
        dst_ip: str,
        uid: str,
        timestamp: float
    ) -> None:
        """Parse MQTT packet."""
        try:
            if len(data) < 2:
                return

            # Fixed Header
            first_byte = data[0]
            msg_type = (first_byte >> 4) & 0x0F
            flags = first_byte & 0x0F

            # Extract QoS and Retain flag for PUBLISH messages
            dup = (flags >> 3) & 0x01
            qos = (flags >> 1) & 0x03
            retained = flags & 0x01

            # Remaining Length (variable length encoding)
            remaining_length, offset = self._decode_remaining_length(data[1:])
            offset += 1  # Account for first byte

            if remaining_length is None:
                return

            msg_type_name = MQTT_TYPES.get(msg_type, f"UNKNOWN({msg_type})")

            # Parse based on message type
            if msg_type == 3:  # PUBLISH
                self._parse_publish(
                    data[offset:offset + remaining_length],
                    src_ip, dst_ip, uid, timestamp,
                    qos, retained
                )

            elif msg_type == 1:  # CONNECT
                self._parse_connect(
                    data[offset:offset + remaining_length],
                    src_ip, dst_ip, uid, timestamp
                )

            else:
                # Log other message types if needed
                logger.debug(
                    "mqtt_message",
                    msg_type=msg_type_name,
                    qos=qos,
                    retained=retained
                )

        except Exception as e:
            logger.error("mqtt_parsing_error", error=str(e), exc_info=True)

    def _parse_publish(
        self,
        data: bytes,
        src_ip: str,
        dst_ip: str,
        uid: str,
        timestamp: float,
        qos: int,
        retained: bool
    ) -> None:
        """Parse MQTT PUBLISH message."""
        try:
            if len(data) < 2:
                return

            # Topic Name (UTF-8 string with length prefix)
            topic_len = struct.unpack('!H', data[0:2])[0]

            if len(data) < 2 + topic_len:
                return

            topic = data[2:2 + topic_len].decode('utf-8', errors='ignore')
            offset = 2 + topic_len

            # Message ID (if QoS > 0)
            if qos > 0:
                if len(data) < offset + 2:
                    return
                msg_id = struct.unpack('!H', data[offset:offset + 2])[0]
                offset += 2

            # Payload length
            payload_len = len(data) - offset

            # Create log entry
            mqtt_log = MQTTLog(
                ts=timestamp,
                uid=uid,
                src=src_ip,
                dst=dst_ip,
                msg_type="PUBLISH",
                topic=topic,
                qos=qos,
                retained=bool(retained),
                payload_len=payload_len
            )

            # Write to log
            self.log_manager.write('mqtt', mqtt_log.to_dict())

            # Emit event
            self.event_bus.publish_dict(
                event_type=EVENT_MQTT_PUBLISH,
                timestamp=timestamp,
                data={
                    'uid': uid,
                    'src': src_ip,
                    'dst': dst_ip,
                    'topic': topic,
                    'qos': qos,
                    'retained': bool(retained),
                    'payload_len': payload_len
                }
            )

            logger.debug(
                "mqtt_publish",
                topic=topic,
                qos=qos,
                payload_len=payload_len
            )

        except Exception as e:
            logger.error("mqtt_publish_parsing_error", error=str(e))

    def _parse_connect(
        self,
        data: bytes,
        src_ip: str,
        dst_ip: str,
        uid: str,
        timestamp: float
    ) -> None:
        """Parse MQTT CONNECT message."""
        try:
            # Protocol Name
            if len(data) < 2:
                return

            proto_len = struct.unpack('!H', data[0:2])[0]
            offset = 2 + proto_len

            # For now, just log that we saw a CONNECT
            mqtt_log = MQTTLog(
                ts=timestamp,
                uid=uid,
                src=src_ip,
                dst=dst_ip,
                msg_type="CONNECT",
                qos=0,
                retained=False,
                payload_len=0
            )

            self.log_manager.write('mqtt', mqtt_log.to_dict())

            # Emit event
            self.event_bus.publish_dict(
                event_type=EVENT_MQTT_CONNECT,
                timestamp=timestamp,
                data={
                    'uid': uid,
                    'src': src_ip,
                    'dst': dst_ip
                }
            )

            logger.debug("mqtt_connect", src=src_ip, dst=dst_ip)

        except Exception as e:
            logger.error("mqtt_connect_parsing_error", error=str(e))

    def _decode_remaining_length(self, data: bytes) -> tuple:
        """
        Decode MQTT variable length encoding.

        Returns:
            (remaining_length, bytes_consumed) or (None, 0) if invalid
        """
        try:
            multiplier = 1
            value = 0
            offset = 0

            while offset < len(data) and offset < 4:  # Max 4 bytes
                byte = data[offset]
                value += (byte & 0x7F) * multiplier

                if (byte & 0x80) == 0:
                    return value, offset + 1

                multiplier *= 128
                offset += 1

            return None, 0

        except:
            return None, 0

    def shutdown(self) -> None:
        """Shutdown the analyzer."""
        logger.info("mqtt_analyzer_shutdown")
