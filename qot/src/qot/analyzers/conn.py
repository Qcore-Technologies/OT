"""Connection analyzer - tracks all network flows."""

import time
from scapy.all import Packet
from qot.events import get_event_bus, Event, EVENT_CONN_START, EVENT_CONN_END
from qot.capture.flow import FlowTable, Flow
from qot.logs.writers import get_log_manager
from qot.logs.schemas import ConnLog
from qot.logging_setup import get_logger
from qot import metrics

logger = get_logger(__name__)


class ConnAnalyzer:
    """
    Connection analyzer.

    Tracks all network connections and generates conn.log entries.
    """

    def __init__(
        self,
        flow_table: FlowTable,
        enabled: bool = True
    ):
        """
        Initialize connection analyzer.

        Args:
            flow_table: Flow table instance
            enabled: Whether analyzer is enabled
        """
        self.flow_table = flow_table
        self.enabled = enabled
        self.event_bus = get_event_bus()
        self.log_manager = get_log_manager()

        # Subscribe to flow events
        self.event_bus.subscribe(EVENT_CONN_START, self._handle_conn_start)
        self.event_bus.subscribe(EVENT_CONN_END, self._handle_conn_end)

        logger.info("conn_analyzer_initialized", enabled=enabled)

    def _handle_conn_start(self, event: Event) -> None:
        """Handle connection start event."""
        if not self.enabled:
            return

        try:
            # Log can happen here if needed
            logger.debug("conn_start", data=event.data)

        except Exception as e:
            logger.error("conn_start_error", error=str(e), exc_info=True)
            metrics.analyzer_errors_total.labels(analyzer="conn").inc()

    def _handle_conn_end(self, event: Event) -> None:
        """Handle connection end event and write to conn.log."""
        if not self.enabled:
            return

        try:
            start_time = time.time()

            data = event.data

            # Create conn log entry
            conn_log = ConnLog(
                ts=data.get('start_time', event.timestamp),
                uid=data.get('uid', ''),
                proto=data.get('protocol', ''),
                src=data.get('src_ip', ''),
                sport=data.get('src_port', 0),
                dst=data.get('dst_ip', ''),
                dport=data.get('dst_port', 0),
                state=data.get('state'),
                duration=data.get('duration', 0.0),
                pkts_src=data.get('pkts_to_dst', 0),
                pkts_dst=data.get('pkts_to_src', 0),
                bytes_src=data.get('bytes_to_dst', 0),
                bytes_dst=data.get('bytes_to_src', 0)
            )

            # Write to log
            self.log_manager.write('conn', conn_log.to_dict())

            # Update metrics
            duration = time.time() - start_time
            metrics.analyzer_processing_duration.labels(analyzer="conn").observe(duration)

            logger.debug("conn_logged", uid=conn_log.uid)

        except Exception as e:
            logger.error("conn_end_error", error=str(e), exc_info=True)
            metrics.analyzer_errors_total.labels(analyzer="conn").inc()

    def process_flow(self, flow: Flow) -> None:
        """
        Process a completed flow and generate conn.log entry.

        Args:
            flow: Flow object to process
        """
        if not self.enabled:
            return

        try:
            # Emit conn_end event
            flow_dict = flow.to_dict()

            self.event_bus.publish_dict(
                event_type=EVENT_CONN_END,
                timestamp=flow.last_seen,
                data=flow_dict
            )

        except Exception as e:
            logger.error("flow_processing_error", error=str(e), exc_info=True)
            metrics.analyzer_errors_total.labels(analyzer="conn").inc()

    def shutdown(self) -> None:
        """Shutdown the analyzer."""
        logger.info("conn_analyzer_shutdown")
