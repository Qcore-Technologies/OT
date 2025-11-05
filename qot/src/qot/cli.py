"""CLI entry point for QOT using Typer."""

import sys
import signal
import threading
import time
from pathlib import Path
from typing import Optional
import typer
from scapy.all import Packet
from qot.config import load_config, QOTConfig
from qot.logging_setup import setup_logging, get_logger
from qot.capture.sniffer import PacketCapture, extract_packet_info
from qot.capture.flow import FlowTable
from qot.reassembly.tcp import TCPReassembler
from qot.analyzers.conn import ConnAnalyzer
from qot.analyzers.dns import DNSAnalyzer
from qot.analyzers.http import HTTPAnalyzer
from qot.analyzers.tls import TLSAnalyzer
from qot.analyzers.modbus import ModbusAnalyzer
from qot.analyzers.mqtt import MQTTAnalyzer
from qot.rules.engine import get_rules_engine
from qot.events import get_event_bus, EVENT_CONN_END
from qot.logs.writers import init_log_manager, get_log_manager
from qot.app import run_api_server

app = typer.Typer(
    name="qot",
    help="QOT Network Security Monitor - Zeek-like passive network analysis"
)

logger = None  # Will be initialized in commands


class QOTRuntime:
    """Runtime context for QOT."""

    def __init__(self, config: QOTConfig):
        """Initialize QOT runtime."""
        self.config = config
        self.running = False

        # Core components
        self.flow_table: Optional[FlowTable] = None
        self.reassembler: Optional[TCPReassembler] = None
        self.capture: Optional[PacketCapture] = None

        # Analyzers
        self.conn_analyzer: Optional[ConnAnalyzer] = None
        self.dns_analyzer: Optional[DNSAnalyzer] = None
        self.http_analyzer: Optional[HTTPAnalyzer] = None
        self.tls_analyzer: Optional[TLSAnalyzer] = None
        self.modbus_analyzer: Optional[ModbusAnalyzer] = None
        self.mqtt_analyzer: Optional[MQTTAnalyzer] = None

        # API server thread
        self.api_thread: Optional[threading.Thread] = None

    def initialize(self, offline_mode: bool = False, pcap_file: Optional[str] = None):
        """Initialize all components."""
        global logger

        # Setup logging
        setup_logging(self.config.log_dir)
        logger = get_logger("qot.cli")

        # Initialize log manager
        init_log_manager(
            self.config.log_dir,
            self.config.rotation.max_size_mb,
            self.config.rotation.backup_count
        )

        logger.info("qot_initializing", offline_mode=offline_mode)

        # Initialize flow table
        self.flow_table = FlowTable(
            tcp_timeout=self.config.timeouts.tcp_idle_s,
            udp_timeout=self.config.timeouts.udp_idle_s,
            check_interval=self.config.timeouts.flow_check_interval_s
        )

        # Initialize reassembler
        self.reassembler = TCPReassembler(
            max_streams=self.config.reassembly.max_streams,
            max_stream_bytes=self.config.reassembly.max_stream_bytes,
            total_mem_mb=self.config.reassembly.tcp_mem_mb
        )

        # Initialize analyzers
        self.conn_analyzer = ConnAnalyzer(
            flow_table=self.flow_table,
            enabled=self.config.analyzers.conn
        )

        self.dns_analyzer = DNSAnalyzer(enabled=self.config.analyzers.dns)
        self.http_analyzer = HTTPAnalyzer(enabled=self.config.analyzers.http)
        self.tls_analyzer = TLSAnalyzer(enabled=self.config.analyzers.tls)
        self.modbus_analyzer = ModbusAnalyzer(enabled=self.config.analyzers.modbus)
        self.mqtt_analyzer = MQTTAnalyzer(enabled=self.config.analyzers.mqtt)

        # Register reassembly callbacks
        self.reassembler.register_callback(self._handle_reassembled_data)

        # Initialize rules engine
        rules_engine = get_rules_engine()
        if self.config.rules.files:
            rules_engine.load_rules(self.config.rules.files)

        # Setup packet capture
        self.capture = PacketCapture(
            interface=self.config.iface,
            bpf_filter=self.config.bpf,
            queue_size=self.config.capture.queue_size,
            snaplen=self.config.capture.snaplen,
            promisc=self.config.capture.promisc,
            offline_mode=offline_mode,
            pcap_file=pcap_file
        )

        self.capture.register_handler(self._handle_packet)

        # Start API server in background thread
        if not offline_mode:
            self.api_thread = threading.Thread(
                target=run_api_server,
                args=(self.config,),
                daemon=True
            )
            self.api_thread.start()

        logger.info("qot_initialized")

    def start(self):
        """Start QOT."""
        self.running = True
        logger.info("qot_starting")

        # Start packet capture
        self.capture.start()

        logger.info("qot_started")

    def stop(self):
        """Stop QOT."""
        if not self.running:
            return

        self.running = False
        logger.info("qot_stopping")

        # Stop capture
        if self.capture:
            self.capture.stop()

        # Process remaining flows
        if self.flow_table and self.conn_analyzer:
            flows = self.flow_table.get_all_flows()
            for flow in flows:
                self.conn_analyzer.process_flow(flow)

        # Shutdown components
        if self.flow_table:
            self.flow_table.shutdown()

        if self.reassembler:
            self.reassembler.shutdown()

        # Flush logs
        log_manager = get_log_manager()
        log_manager.flush_all()

        logger.info("qot_stopped")

    def _handle_packet(self, pkt: Packet, timestamp: float):
        """Handle a captured packet."""
        try:
            # Extract packet info
            info = extract_packet_info(pkt)
            if not info:
                return

            # Get or create flow
            flow = self.flow_table.get_or_create_flow(
                src_ip=info['src_ip'],
                src_port=info['src_port'],
                dst_ip=info['dst_ip'],
                dst_port=info['dst_port'],
                protocol=info['protocol_name'],
                timestamp=timestamp
            )

            # Update TCP state if applicable
            if 'flags' in info:
                self.flow_table.update_tcp_state(flow, info['flags'], timestamp)

            # Determine direction
            is_forward = (
                flow.src_ip == info['src_ip'] and
                flow.src_port == info['src_port']
            )

            # Update stats
            self.flow_table.update_stats(flow, info['packet_len'], is_forward)

            # Process payload
            payload = info.get('payload', b'')

            if payload:
                # Process DNS (UDP or TCP port 53)
                if info['src_port'] == 53 or info['dst_port'] == 53:
                    self.dns_analyzer.process_packet(
                        payload=payload,
                        src_ip=info['src_ip'],
                        dst_ip=info['dst_ip'],
                        src_port=info['src_port'],
                        dst_port=info['dst_port'],
                        uid=flow.uid,
                        timestamp=timestamp,
                        trans_proto=info['protocol_name']
                    )

                # Process TCP reassembly for HTTP/TLS/Modbus/MQTT
                if info['protocol_name'] == 'TCP' and 'seq' in info:
                    self.reassembler.process_packet(
                        connection_id=flow.uid,
                        seq=info['seq'],
                        data=payload,
                        is_client_to_server=is_forward,
                        timestamp=timestamp,
                        client_ip=flow.src_ip,
                        client_port=flow.src_port,
                        server_ip=flow.dst_ip,
                        server_port=flow.dst_port
                    )

        except Exception as e:
            if logger:
                logger.error("packet_handling_error", error=str(e))

    def _handle_reassembled_data(
        self,
        connection_id: str,
        data: bytes,
        is_client_to_server: bool
    ):
        """Handle reassembled TCP stream data."""
        try:
            # Get connection info from reassembler
            conn = self.reassembler.get_connection(connection_id)
            if not conn:
                return

            src_ip = conn.client_ip if is_client_to_server else conn.server_ip
            dst_ip = conn.server_ip if is_client_to_server else conn.client_ip
            timestamp = conn.last_activity

            # Try HTTP analyzer
            self.http_analyzer.process_data(
                connection_id=connection_id,
                data=data,
                is_client_to_server=is_client_to_server,
                src_ip=src_ip,
                dst_ip=dst_ip,
                uid=connection_id,
                timestamp=timestamp
            )

            # Try TLS analyzer
            self.tls_analyzer.process_data(
                connection_id=connection_id,
                data=data,
                is_client_to_server=is_client_to_server,
                src_ip=src_ip,
                dst_ip=dst_ip,
                uid=connection_id,
                timestamp=timestamp
            )

            # Try Modbus analyzer
            self.modbus_analyzer.process_data(
                connection_id=connection_id,
                data=data,
                is_client_to_server=is_client_to_server,
                src_ip=src_ip,
                dst_ip=dst_ip,
                uid=connection_id,
                timestamp=timestamp
            )

            # Try MQTT analyzer
            self.mqtt_analyzer.process_data(
                connection_id=connection_id,
                data=data,
                is_client_to_server=is_client_to_server,
                src_ip=src_ip,
                dst_ip=dst_ip,
                uid=connection_id,
                timestamp=timestamp
            )

        except Exception as e:
            if logger:
                logger.error("reassembled_data_error", error=str(e))


@app.command()
def run(
    config: str = typer.Option(
        "./configs/qot.yaml",
        "--config",
        "-c",
        help="Path to configuration file"
    )
):
    """Run QOT in live capture mode."""
    try:
        # Load config
        cfg = load_config(config)

        # Create runtime
        runtime = QOTRuntime(cfg)

        # Initialize
        runtime.initialize(offline_mode=False)

        # Setup signal handlers
        def signal_handler(sig, frame):
            print("\nShutting down QOT...")
            runtime.stop()
            sys.exit(0)

        signal.signal(signal.SIGINT, signal_handler)
        signal.signal(signal.SIGTERM, signal_handler)

        # Start
        runtime.start()

        # Keep running
        print("QOT running... Press Ctrl+C to stop")
        print(f"API server: http://{cfg.api.host}:{cfg.api.port}")
        print(f"Metrics: http://{cfg.metrics.host}:{cfg.metrics.port}/metrics")

        while runtime.running:
            time.sleep(1)

    except Exception as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(1)


@app.command()
def offline(
    pcap: str = typer.Option(
        ...,
        "--pcap",
        "-p",
        help="Path to PCAP file"
    ),
    config: str = typer.Option(
        "./configs/qot.yaml",
        "--config",
        "-c",
        help="Path to configuration file"
    )
):
    """Run QOT in offline mode with PCAP file."""
    try:
        # Check if PCAP exists
        pcap_path = Path(pcap)
        if not pcap_path.exists():
            typer.echo(f"Error: PCAP file not found: {pcap}", err=True)
            raise typer.Exit(1)

        # Load config
        cfg = load_config(config)

        # Create runtime
        runtime = QOTRuntime(cfg)

        # Initialize in offline mode
        runtime.initialize(offline_mode=True, pcap_file=pcap)

        # Start
        runtime.start()

        # Wait for capture to complete
        print(f"Processing PCAP file: {pcap}")

        while runtime.capture.running:
            time.sleep(0.1)

        # Stop and cleanup
        runtime.stop()

        print(f"PCAP processing complete. Logs written to: {cfg.log_dir}")

    except Exception as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(1)


@app.command()
def version():
    """Show QOT version."""
    typer.echo("QOT Network Security Monitor v0.1.0")


if __name__ == "__main__":
    app()
