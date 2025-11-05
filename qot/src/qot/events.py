"""Event bus and event types for QOT."""

import queue
import threading
from typing import Dict, List, Callable, Any, Optional
from dataclasses import dataclass, field
from qot.logging_setup import get_logger
from qot import metrics

logger = get_logger(__name__)


@dataclass
class Event:
    """Base event class."""
    event_type: str
    timestamp: float
    data: Dict[str, Any] = field(default_factory=dict)


# Event type constants
EVENT_CONN_START = "conn_start"
EVENT_CONN_END = "conn_end"
EVENT_DNS_REQUEST = "dns_request"
EVENT_DNS_RESPONSE = "dns_response"
EVENT_HTTP_REQUEST = "http_request"
EVENT_HTTP_RESPONSE = "http_response"
EVENT_TLS_HANDSHAKE = "tls_handshake"
EVENT_MODBUS = "modbus"
EVENT_MQTT_PUBLISH = "mqtt_publish"
EVENT_MQTT_CONNECT = "mqtt_connect"


class EventBus:
    """
    Thread-safe event bus for pub/sub pattern.

    Supports bounded queues with backpressure handling.
    """

    def __init__(self, max_queue_size: int = 10000):
        """
        Initialize event bus.

        Args:
            max_queue_size: Maximum size of subscriber queues
        """
        self.max_queue_size = max_queue_size
        self.subscribers: Dict[str, List[Callable]] = {}
        self.subscriber_queues: Dict[str, queue.Queue] = {}
        self.lock = threading.RLock()
        self.running = True

        logger.info("event_bus_initialized", max_queue_size=max_queue_size)

    def subscribe(self, event_type: str, callback: Callable[[Event], None]) -> None:
        """
        Subscribe to an event type.

        Args:
            event_type: Type of event to subscribe to (use '*' for all events)
            callback: Callback function to handle events
        """
        with self.lock:
            if event_type not in self.subscribers:
                self.subscribers[event_type] = []
            self.subscribers[event_type].append(callback)

            logger.info("subscriber_registered", event_type=event_type)

    def unsubscribe(self, event_type: str, callback: Callable[[Event], None]) -> None:
        """
        Unsubscribe from an event type.

        Args:
            event_type: Type of event to unsubscribe from
            callback: Callback function to remove
        """
        with self.lock:
            if event_type in self.subscribers:
                try:
                    self.subscribers[event_type].remove(callback)
                    logger.info("subscriber_unregistered", event_type=event_type)
                except ValueError:
                    pass

    def publish(self, event: Event) -> bool:
        """
        Publish an event to all subscribers.

        Args:
            event: Event to publish

        Returns:
            True if event was delivered to all subscribers, False if some dropped
        """
        if not self.running:
            return False

        # Update metrics
        metrics.events_emitted_total.labels(event_type=event.event_type).inc()

        all_delivered = True

        with self.lock:
            # Get specific subscribers
            callbacks = self.subscribers.get(event.event_type, []).copy()

            # Add wildcard subscribers
            callbacks.extend(self.subscribers.get('*', []))

            # Call all subscribers
            for callback in callbacks:
                try:
                    callback(event)
                except queue.Full:
                    # Queue full, drop event
                    metrics.events_dropped_total.labels(reason="queue_full").inc()
                    logger.warning(
                        "event_dropped",
                        event_type=event.event_type,
                        reason="queue_full"
                    )
                    all_delivered = False
                except Exception as e:
                    # Subscriber error
                    metrics.events_dropped_total.labels(reason="subscriber_error").inc()
                    logger.error(
                        "subscriber_error",
                        event_type=event.event_type,
                        error=str(e),
                        exc_info=True
                    )
                    all_delivered = False

        return all_delivered

    def publish_dict(self, event_type: str, timestamp: float, data: Dict[str, Any]) -> bool:
        """
        Convenience method to publish an event from dict.

        Args:
            event_type: Type of event
            timestamp: Event timestamp
            data: Event data dictionary

        Returns:
            True if delivered successfully
        """
        event = Event(event_type=event_type, timestamp=timestamp, data=data)
        return self.publish(event)

    def shutdown(self) -> None:
        """Shutdown the event bus."""
        self.running = False
        logger.info("event_bus_shutdown")

    def get_stats(self) -> Dict[str, Any]:
        """Get event bus statistics."""
        with self.lock:
            return {
                "subscribers": {
                    event_type: len(callbacks)
                    for event_type, callbacks in self.subscribers.items()
                },
                "running": self.running
            }


# Global event bus instance
_global_bus: Optional[EventBus] = None
_bus_lock = threading.Lock()


def get_event_bus() -> EventBus:
    """Get or create the global event bus instance."""
    global _global_bus

    if _global_bus is None:
        with _bus_lock:
            if _global_bus is None:
                _global_bus = EventBus()

    return _global_bus


def reset_event_bus() -> None:
    """Reset the global event bus (mainly for testing)."""
    global _global_bus

    with _bus_lock:
        if _global_bus:
            _global_bus.shutdown()
        _global_bus = None
