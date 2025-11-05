"""Packet capture using Scapy for live and offline analysis."""

import queue
import threading
from typing import Optional, Callable, Any
from pathlib import Path
from scapy.all import sniff, rdpcap, Packet, IP, IPv6, TCP, UDP
from qot.util.time import current_timestamp
from qot.logging_setup import get_logger
from qot import metrics

logger = get_logger(__name__)


class PacketCapture:
    """
    Packet capture handler for live and offline mode.

    Supports BPF filtering, bounded queues, and backpressure handling.
    """

    def __init__(
        self,
        interface: str = "eth0",
        bpf_filter: str = "tcp or udp",
        queue_size: int = 10000,
        snaplen: int = 65535,
        promisc: bool = True,
        offline_mode: bool = False,
        pcap_file: Optional[str] = None
    ):
        """
        Initialize packet capture.

        Args:
            interface: Network interface to capture on (ignored in offline mode)
            bpf_filter: BPF filter string
            queue_size: Maximum queue size for packet buffer
            snaplen: Snapshot length (max bytes per packet)
            promisc: Enable promiscuous mode
            offline_mode: Use offline PCAP file instead of live capture
            pcap_file: Path to PCAP file (required if offline_mode=True)
        """
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.queue_size = queue_size
        self.snaplen = snaplen
        self.promisc = promisc
        self.offline_mode = offline_mode
        self.pcap_file = pcap_file

        self.packet_queue: queue.Queue = queue.Queue(maxsize=queue_size)
        self.running = False
        self.capture_thread: Optional[threading.Thread] = None

        # Packet handler callbacks
        self.packet_handlers: list[Callable[[Packet, float], None]] = []

        logger.info(
            "packet_capture_initialized",
            interface=interface,
            bpf_filter=bpf_filter,
            offline_mode=offline_mode,
            pcap_file=pcap_file
        )

    def register_handler(self, handler: Callable[[Packet, float], None]) -> None:
        """
        Register a packet handler callback.

        Args:
            handler: Function that takes (packet, timestamp) as arguments
        """
        self.packet_handlers.append(handler)
        logger.info("packet_handler_registered")

    def start(self) -> None:
        """Start packet capture."""
        if self.running:
            logger.warning("capture_already_running")
            return

        self.running = True

        if self.offline_mode:
            self.capture_thread = threading.Thread(
                target=self._offline_capture,
                daemon=True
            )
        else:
            self.capture_thread = threading.Thread(
                target=self._live_capture,
                daemon=True
            )

        self.capture_thread.start()

        # Start processing thread
        self.process_thread = threading.Thread(
            target=self._process_packets,
            daemon=True
        )
        self.process_thread.start()

        logger.info("packet_capture_started")

    def stop(self) -> None:
        """Stop packet capture."""
        if not self.running:
            return

        self.running = False

        # Wait for threads to finish
        if self.capture_thread and self.capture_thread.is_alive():
            self.capture_thread.join(timeout=5)

        if hasattr(self, 'process_thread') and self.process_thread.is_alive():
            self.process_thread.join(timeout=5)

        logger.info("packet_capture_stopped")

    def _live_capture(self) -> None:
        """Run live packet capture using Scapy."""
        try:
            logger.info(
                "starting_live_capture",
                interface=self.interface,
                filter=self.bpf_filter
            )

            sniff(
                iface=self.interface,
                filter=self.bpf_filter,
                prn=self._packet_callback,
                store=False,
                stop_filter=lambda _: not self.running,
                # snaplen not directly supported in sniff, use conf
            )

        except PermissionError:
            logger.error(
                "capture_permission_denied",
                interface=self.interface,
                msg="Root/admin privileges required for live capture"
            )
        except Exception as e:
            logger.error("capture_error", error=str(e), exc_info=True)

    def _offline_capture(self) -> None:
        """Read packets from PCAP file."""
        if not self.pcap_file:
            logger.error("offline_mode_no_pcap_file")
            return

        try:
            pcap_path = Path(self.pcap_file)

            if not pcap_path.exists():
                logger.error("pcap_file_not_found", path=self.pcap_file)
                return

            logger.info("reading_pcap_file", path=self.pcap_file)

            packets = rdpcap(str(pcap_path))
            logger.info("pcap_loaded", packet_count=len(packets))

            for pkt in packets:
                if not self.running:
                    break

                self._packet_callback(pkt)

            logger.info("pcap_processing_complete")

            # Signal completion
            self.running = False

        except Exception as e:
            logger.error("offline_capture_error", error=str(e), exc_info=True)

    def _packet_callback(self, pkt: Packet) -> None:
        """
        Callback for each captured packet.

        Args:
            pkt: Scapy packet object
        """
        try:
            timestamp = current_timestamp()

            # Update metrics
            metrics.packets_captured_total.labels(
                interface=self.interface if not self.offline_mode else "offline"
            ).inc()

            # Try to add to queue
            try:
                self.packet_queue.put_nowait((pkt, timestamp))
                metrics.queue_size.labels(queue_name="packet_queue").set(
                    self.packet_queue.qsize()
                )
            except queue.Full:
                # Queue full, drop packet
                metrics.packets_dropped_total.labels(reason="queue_full").inc()
                metrics.queue_full_total.labels(queue_name="packet_queue").inc()

        except Exception as e:
            logger.error("packet_callback_error", error=str(e))

    def _process_packets(self) -> None:
        """Process packets from queue."""
        while self.running or not self.packet_queue.empty():
            try:
                # Get packet from queue with timeout
                try:
                    pkt, timestamp = self.packet_queue.get(timeout=0.1)
                except queue.Empty:
                    continue

                # Update metrics
                metrics.packets_processed_total.inc()

                # Call all registered handlers
                for handler in self.packet_handlers:
                    try:
                        handler(pkt, timestamp)
                    except Exception as e:
                        logger.error(
                            "handler_error",
                            error=str(e),
                            exc_info=True
                        )

                self.packet_queue.task_done()

            except Exception as e:
                logger.error("packet_processing_error", error=str(e), exc_info=True)

        logger.info("packet_processing_stopped")

    def get_stats(self) -> dict:
        """Get capture statistics."""
        return {
            "running": self.running,
            "queue_size": self.packet_queue.qsize(),
            "queue_maxsize": self.queue_size,
            "offline_mode": self.offline_mode,
        }


def extract_packet_info(pkt: Packet) -> Optional[dict]:
    """
    Extract basic information from a packet.

    Args:
        pkt: Scapy packet

    Returns:
        Dictionary with packet info or None if not IP packet
    """
    info = {}

    # Check for IP layer
    if IP in pkt:
        ip_layer = pkt[IP]
        info['src_ip'] = ip_layer.src
        info['dst_ip'] = ip_layer.dst
        info['protocol'] = ip_layer.proto
        info['ip_version'] = 4
        info['packet_len'] = len(pkt)

    elif IPv6 in pkt:
        ip_layer = pkt[IPv6]
        info['src_ip'] = ip_layer.src
        info['dst_ip'] = ip_layer.dst
        info['protocol'] = ip_layer.nh
        info['ip_version'] = 6
        info['packet_len'] = len(pkt)

    else:
        return None

    # Check for TCP
    if TCP in pkt:
        tcp_layer = pkt[TCP]
        info['src_port'] = tcp_layer.sport
        info['dst_port'] = tcp_layer.dport
        info['protocol_name'] = 'TCP'
        info['seq'] = tcp_layer.seq
        info['ack'] = tcp_layer.ack
        info['flags'] = {
            'S': bool(tcp_layer.flags.S),
            'A': bool(tcp_layer.flags.A),
            'F': bool(tcp_layer.flags.F),
            'R': bool(tcp_layer.flags.R),
            'P': bool(tcp_layer.flags.P),
        }
        info['payload'] = bytes(tcp_layer.payload) if tcp_layer.payload else b''

    # Check for UDP
    elif UDP in pkt:
        udp_layer = pkt[UDP]
        info['src_port'] = udp_layer.sport
        info['dst_port'] = udp_layer.dport
        info['protocol_name'] = 'UDP'
        info['payload'] = bytes(udp_layer.payload) if udp_layer.payload else b''

    else:
        info['src_port'] = 0
        info['dst_port'] = 0
        info['protocol_name'] = 'OTHER'
        info['payload'] = b''

    return info
