"""Flow tracking with TCP state machine and UDP pseudo-flows."""

import time
import threading
from enum import Enum
from dataclasses import dataclass, field
from typing import Dict, Optional, List, Tuple
from qot.util.net import make_flow_id, make_uid
from qot.util.time import current_timestamp
from qot.logging_setup import get_logger
from qot import metrics

logger = get_logger(__name__)


class TCPState(Enum):
    """TCP connection states."""
    SYN_SENT = "SYN_SENT"
    SYN_RECEIVED = "SYN_RECEIVED"
    ESTABLISHED = "ESTABLISHED"
    FIN_WAIT_1 = "FIN_WAIT_1"
    FIN_WAIT_2 = "FIN_WAIT_2"
    CLOSE_WAIT = "CLOSE_WAIT"
    CLOSING = "CLOSING"
    LAST_ACK = "LAST_ACK"
    TIME_WAIT = "TIME_WAIT"
    CLOSED = "CLOSED"
    RESET = "RESET"


@dataclass
class FlowStats:
    """Statistics for a flow."""
    pkts_to_dst: int = 0
    pkts_to_src: int = 0
    bytes_to_dst: int = 0
    bytes_to_src: int = 0


@dataclass
class Flow:
    """Represents a network flow (connection)."""
    flow_id: str
    uid: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    start_time: float
    last_seen: float
    state: Optional[TCPState] = None
    stats: FlowStats = field(default_factory=FlowStats)

    # TCP-specific
    syn_seen: bool = False
    syn_ack_seen: bool = False
    fin_seen: bool = False
    rst_seen: bool = False

    def update_activity(self, timestamp: float) -> None:
        """Update last seen timestamp."""
        self.last_seen = timestamp

    def duration(self) -> float:
        """Get flow duration in seconds."""
        return self.last_seen - self.start_time

    def is_idle(self, timeout: float) -> bool:
        """Check if flow is idle based on timeout."""
        return (time.time() - self.last_seen) > timeout

    def to_dict(self) -> dict:
        """Convert flow to dictionary."""
        return {
            "flow_id": self.flow_id,
            "uid": self.uid,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "start_time": self.start_time,
            "last_seen": self.last_seen,
            "duration": self.duration(),
            "state": self.state.value if self.state else None,
            "pkts_to_dst": self.stats.pkts_to_dst,
            "pkts_to_src": self.stats.pkts_to_src,
            "bytes_to_dst": self.stats.bytes_to_dst,
            "bytes_to_src": self.stats.bytes_to_src,
        }


class FlowTable:
    """
    Thread-safe flow tracking table.

    Tracks TCP connections with state machine and UDP pseudo-flows.
    Handles idle timeout and eviction.
    """

    def __init__(
        self,
        tcp_timeout: int = 900,
        udp_timeout: int = 60,
        check_interval: int = 30
    ):
        """
        Initialize flow table.

        Args:
            tcp_timeout: TCP idle timeout in seconds
            udp_timeout: UDP idle timeout in seconds
            check_interval: Interval for checking idle flows in seconds
        """
        self.flows: Dict[str, Flow] = {}
        self.lock = threading.RLock()
        self.tcp_timeout = tcp_timeout
        self.udp_timeout = udp_timeout
        self.check_interval = check_interval
        self.running = True

        # Start cleanup thread
        self.cleanup_thread = threading.Thread(target=self._cleanup_loop, daemon=True)
        self.cleanup_thread.start()

        logger.info(
            "flow_table_initialized",
            tcp_timeout=tcp_timeout,
            udp_timeout=udp_timeout
        )

    def get_or_create_flow(
        self,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        protocol: str,
        timestamp: float
    ) -> Flow:
        """
        Get existing flow or create new one.

        Args:
            src_ip: Source IP address
            src_port: Source port
            dst_ip: Destination IP address
            dst_port: Destination port
            protocol: Protocol (TCP, UDP, etc.)
            timestamp: Packet timestamp

        Returns:
            Flow object
        """
        flow_id = make_flow_id(src_ip, src_port, dst_ip, dst_port, protocol)

        with self.lock:
            if flow_id in self.flows:
                flow = self.flows[flow_id]
                flow.update_activity(timestamp)
                return flow

            # Create new flow
            uid = make_uid(src_ip, src_port, dst_ip, dst_port, protocol)
            flow = Flow(
                flow_id=flow_id,
                uid=uid,
                src_ip=src_ip,
                src_port=src_port,
                dst_ip=dst_ip,
                dst_port=dst_port,
                protocol=protocol.upper(),
                start_time=timestamp,
                last_seen=timestamp,
                state=TCPState.SYN_SENT if protocol.upper() == "TCP" else None
            )

            self.flows[flow_id] = flow

            # Update metrics
            metrics.flows_created_total.labels(protocol=protocol.upper()).inc()
            metrics.flows_active.set(len(self.flows))

            logger.debug("flow_created", flow_id=flow_id, protocol=protocol)

            return flow

    def update_tcp_state(
        self,
        flow: Flow,
        flags: Dict[str, bool],
        timestamp: float
    ) -> None:
        """
        Update TCP connection state based on flags.

        Args:
            flow: Flow to update
            flags: Dictionary of TCP flags (SYN, ACK, FIN, RST)
            timestamp: Packet timestamp
        """
        if flow.protocol != "TCP":
            return

        with self.lock:
            flow.update_activity(timestamp)

            # Handle RST
            if flags.get('R', False) or flags.get('RST', False):
                flow.rst_seen = True
                flow.state = TCPState.RESET
                return

            # Handle FIN
            if flags.get('F', False) or flags.get('FIN', False):
                flow.fin_seen = True
                if flow.state == TCPState.ESTABLISHED:
                    flow.state = TCPState.FIN_WAIT_1
                elif flow.state == TCPState.CLOSE_WAIT:
                    flow.state = TCPState.LAST_ACK
                return

            # Handle SYN
            if flags.get('S', False) or flags.get('SYN', False):
                flow.syn_seen = True
                if flags.get('A', False) or flags.get('ACK', False):
                    flow.syn_ack_seen = True
                    flow.state = TCPState.SYN_RECEIVED
                else:
                    flow.state = TCPState.SYN_SENT
                return

            # Handle ACK
            if flags.get('A', False) or flags.get('ACK', False):
                if flow.syn_seen and flow.syn_ack_seen:
                    if flow.state != TCPState.ESTABLISHED:
                        flow.state = TCPState.ESTABLISHED
                elif flow.state == TCPState.FIN_WAIT_1:
                    flow.state = TCPState.FIN_WAIT_2

    def update_stats(
        self,
        flow: Flow,
        packet_len: int,
        is_forward: bool
    ) -> None:
        """
        Update flow statistics.

        Args:
            flow: Flow to update
            packet_len: Length of packet
            is_forward: True if packet is src->dst, False if dst->src
        """
        with self.lock:
            if is_forward:
                flow.stats.pkts_to_dst += 1
                flow.stats.bytes_to_dst += packet_len
            else:
                flow.stats.pkts_to_src += 1
                flow.stats.bytes_to_src += packet_len

    def remove_flow(self, flow_id: str, reason: str = "timeout") -> Optional[Flow]:
        """
        Remove a flow from the table.

        Args:
            flow_id: Flow ID to remove
            reason: Reason for removal

        Returns:
            Removed flow or None
        """
        with self.lock:
            flow = self.flows.pop(flow_id, None)

            if flow:
                metrics.flows_expired_total.labels(reason=reason).inc()
                metrics.flows_active.set(len(self.flows))
                logger.debug("flow_removed", flow_id=flow_id, reason=reason)

            return flow

    def get_flow(self, flow_id: str) -> Optional[Flow]:
        """Get flow by ID."""
        with self.lock:
            return self.flows.get(flow_id)

    def get_all_flows(self) -> List[Flow]:
        """Get all active flows."""
        with self.lock:
            return list(self.flows.values())

    def _cleanup_loop(self) -> None:
        """Background thread to cleanup idle flows."""
        while self.running:
            try:
                time.sleep(self.check_interval)
                self._cleanup_idle_flows()
            except Exception as e:
                logger.error("cleanup_error", error=str(e), exc_info=True)

    def _cleanup_idle_flows(self) -> None:
        """Remove idle flows based on timeout."""
        now = time.time()
        expired_flows = []

        with self.lock:
            for flow_id, flow in list(self.flows.items()):
                timeout = self.tcp_timeout if flow.protocol == "TCP" else self.udp_timeout

                if (now - flow.last_seen) > timeout:
                    expired_flows.append(flow_id)

            # Remove expired flows
            for flow_id in expired_flows:
                self.remove_flow(flow_id, reason="idle_timeout")

        if expired_flows:
            logger.info("flows_expired", count=len(expired_flows))

    def shutdown(self) -> None:
        """Shutdown flow table and cleanup thread."""
        self.running = False
        if self.cleanup_thread.is_alive():
            self.cleanup_thread.join(timeout=5)
        logger.info("flow_table_shutdown")

    def get_stats(self) -> dict:
        """Get flow table statistics."""
        with self.lock:
            tcp_flows = sum(1 for f in self.flows.values() if f.protocol == "TCP")
            udp_flows = sum(1 for f in self.flows.values() if f.protocol == "UDP")

            return {
                "total_flows": len(self.flows),
                "tcp_flows": tcp_flows,
                "udp_flows": udp_flows,
            }
