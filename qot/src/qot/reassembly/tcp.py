"""TCP stream reassembly with memory caps."""

import threading
from typing import Dict, Optional, List, Tuple, Callable
from dataclasses import dataclass, field
from collections import defaultdict
from qot.logging_setup import get_logger
from qot import metrics

logger = get_logger(__name__)


@dataclass
class TCPSegment:
    """Represents a TCP segment."""
    seq: int
    data: bytes
    timestamp: float


@dataclass
class TCPStream:
    """Represents one direction of a TCP stream."""
    segments: Dict[int, TCPSegment] = field(default_factory=dict)
    next_seq: Optional[int] = None
    buffer: bytearray = field(default_factory=bytearray)
    bytes_buffered: int = 0
    max_bytes: int = 10485760  # 10 MB default

    def add_segment(self, seq: int, data: bytes, timestamp: float) -> bool:
        """
        Add a segment to the stream.

        Returns:
            True if added successfully, False if dropped due to memory limit
        """
        # Check memory limit
        if self.bytes_buffered + len(data) > self.max_bytes:
            metrics.reassembly_drops_total.labels(reason="memory_limit").inc()
            return False

        # Initialize next_seq if this is the first segment
        if self.next_seq is None:
            self.next_seq = seq

        # Store segment
        self.segments[seq] = TCPSegment(seq=seq, data=data, timestamp=timestamp)
        self.bytes_buffered += len(data)

        metrics.reassembly_bytes_total.inc(len(data))

        return True

    def get_ordered_data(self) -> Optional[bytes]:
        """
        Get ordered data if available.

        Returns:
            Ordered bytes if available, None otherwise
        """
        if self.next_seq is None or self.next_seq not in self.segments:
            return None

        # Collect contiguous data
        data_chunks = []
        current_seq = self.next_seq

        while current_seq in self.segments:
            segment = self.segments.pop(current_seq)
            data_chunks.append(segment.data)
            self.bytes_buffered -= len(segment.data)
            current_seq += len(segment.data)

        if data_chunks:
            self.next_seq = current_seq
            return b''.join(data_chunks)

        return None

    def has_data(self) -> bool:
        """Check if stream has buffered data."""
        return len(self.segments) > 0

    def clear(self) -> None:
        """Clear all buffered data."""
        self.segments.clear()
        self.buffer.clear()
        self.bytes_buffered = 0


@dataclass
class TCPConnection:
    """Represents a bidirectional TCP connection."""
    client_stream: TCPStream = field(default_factory=TCPStream)
    server_stream: TCPStream = field(default_factory=TCPStream)
    client_ip: str = ""
    client_port: int = 0
    server_ip: str = ""
    server_port: int = 0
    created_at: float = 0
    last_activity: float = 0

    def __post_init__(self):
        """Initialize with max bytes from config if available."""
        pass


class TCPReassembler:
    """
    TCP stream reassembler with memory caps.

    Reassembles TCP streams for protocol analyzers.
    Implements memory limits and stream eviction.
    """

    def __init__(
        self,
        max_streams: int = 32768,
        max_stream_bytes: int = 10485760,  # 10 MB
        total_mem_mb: int = 256
    ):
        """
        Initialize TCP reassembler.

        Args:
            max_streams: Maximum number of concurrent streams
            max_stream_bytes: Maximum bytes per stream
            total_mem_mb: Total memory limit in MB
        """
        self.max_streams = max_streams
        self.max_stream_bytes = max_stream_bytes
        self.total_mem_bytes = total_mem_mb * 1024 * 1024
        self.current_mem = 0

        self.connections: Dict[str, TCPConnection] = {}
        self.lock = threading.RLock()

        # Callbacks for reassembled data
        self.data_callbacks: List[Callable[[str, bytes, bool], None]] = []

        logger.info(
            "tcp_reassembler_initialized",
            max_streams=max_streams,
            max_stream_bytes=max_stream_bytes,
            total_mem_mb=total_mem_mb
        )

    def register_callback(
        self,
        callback: Callable[[str, bytes, bool], None]
    ) -> None:
        """
        Register a callback for reassembled data.

        Callback signature: (connection_id, data, is_client_to_server) -> None

        Args:
            callback: Function to call with reassembled data
        """
        with self.lock:
            self.data_callbacks.append(callback)

    def process_packet(
        self,
        connection_id: str,
        seq: int,
        data: bytes,
        is_client_to_server: bool,
        timestamp: float,
        client_ip: str = "",
        client_port: int = 0,
        server_ip: str = "",
        server_port: int = 0
    ) -> bool:
        """
        Process a TCP packet and reassemble streams.

        Args:
            connection_id: Unique connection identifier
            seq: TCP sequence number
            data: Packet payload
            is_client_to_server: Direction flag
            timestamp: Packet timestamp
            client_ip: Client IP (for new connections)
            client_port: Client port (for new connections)
            server_ip: Server IP (for new connections)
            server_port: Server port (for new connections)

        Returns:
            True if processed successfully
        """
        if len(data) == 0:
            return True

        with self.lock:
            # Get or create connection
            conn = self.connections.get(connection_id)

            if conn is None:
                # Check limits
                if len(self.connections) >= self.max_streams:
                    metrics.reassembly_drops_total.labels(reason="max_streams").inc()
                    logger.warning("max_streams_reached", max_streams=self.max_streams)
                    return False

                if self.current_mem + len(data) > self.total_mem_bytes:
                    # Try to evict old connections
                    self._evict_old_connections()

                    if self.current_mem + len(data) > self.total_mem_bytes:
                        metrics.reassembly_drops_total.labels(reason="memory_limit").inc()
                        return False

                # Create new connection
                conn = TCPConnection(
                    client_ip=client_ip,
                    client_port=client_port,
                    server_ip=server_ip,
                    server_port=server_port,
                    created_at=timestamp,
                    last_activity=timestamp
                )
                conn.client_stream.max_bytes = self.max_stream_bytes
                conn.server_stream.max_bytes = self.max_stream_bytes

                self.connections[connection_id] = conn

                metrics.reassembly_streams_active.set(len(self.connections))

            # Update activity
            conn.last_activity = timestamp

            # Add to appropriate stream
            stream = conn.client_stream if is_client_to_server else conn.server_stream

            if not stream.add_segment(seq, data, timestamp):
                return False

            self.current_mem += len(data)

            # Try to get ordered data
            ordered_data = stream.get_ordered_data()

            if ordered_data:
                self.current_mem -= len(ordered_data)

                # Call callbacks with reassembled data
                for callback in self.data_callbacks:
                    try:
                        callback(connection_id, ordered_data, is_client_to_server)
                    except Exception as e:
                        logger.error(
                            "callback_error",
                            error=str(e),
                            exc_info=True
                        )

            return True

    def remove_connection(self, connection_id: str) -> None:
        """
        Remove a connection and free its resources.

        Args:
            connection_id: Connection to remove
        """
        with self.lock:
            conn = self.connections.pop(connection_id, None)

            if conn:
                # Free memory
                freed = (
                    conn.client_stream.bytes_buffered +
                    conn.server_stream.bytes_buffered
                )
                self.current_mem = max(0, self.current_mem - freed)

                metrics.reassembly_streams_active.set(len(self.connections))

                logger.debug("connection_removed", connection_id=connection_id)

    def get_connection(self, connection_id: str) -> Optional[TCPConnection]:
        """Get connection by ID."""
        with self.lock:
            return self.connections.get(connection_id)

    def _evict_old_connections(self, count: int = 100) -> None:
        """
        Evict oldest connections to free memory.

        Args:
            count: Number of connections to evict
        """
        if not self.connections:
            return

        # Sort by last activity
        sorted_conns = sorted(
            self.connections.items(),
            key=lambda x: x[1].last_activity
        )

        # Evict oldest
        for conn_id, _ in sorted_conns[:count]:
            self.remove_connection(conn_id)
            metrics.reassembly_drops_total.labels(reason="evicted").inc()

        logger.info("connections_evicted", count=min(count, len(sorted_conns)))

    def get_stats(self) -> dict:
        """Get reassembler statistics."""
        with self.lock:
            return {
                "active_connections": len(self.connections),
                "current_mem_bytes": self.current_mem,
                "current_mem_mb": self.current_mem / (1024 * 1024),
                "max_streams": self.max_streams,
                "total_mem_mb": self.total_mem_bytes / (1024 * 1024),
            }

    def shutdown(self) -> None:
        """Shutdown reassembler and free resources."""
        with self.lock:
            self.connections.clear()
            self.current_mem = 0
            self.data_callbacks.clear()

        logger.info("tcp_reassembler_shutdown")
