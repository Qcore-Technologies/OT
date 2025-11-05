"""Tests for flow table timeout handling."""

import pytest
import time
from qot.capture.flow import FlowTable, TCPState


def test_flow_table_initialization():
    """Test flow table initialization."""
    flow_table = FlowTable(tcp_timeout=900, udp_timeout=60)
    assert flow_table.tcp_timeout == 900
    assert flow_table.udp_timeout == 60


def test_flow_creation():
    """Test creating new flows."""
    flow_table = FlowTable(tcp_timeout=900, udp_timeout=60)

    # Create a TCP flow
    flow = flow_table.get_or_create_flow(
        src_ip="192.168.1.10",
        src_port=12345,
        dst_ip="93.184.216.34",
        dst_port=80,
        protocol="TCP",
        timestamp=time.time()
    )

    assert flow is not None
    assert flow.src_ip == "192.168.1.10"
    assert flow.src_port == 12345
    assert flow.dst_ip == "93.184.216.34"
    assert flow.dst_port == 80
    assert flow.protocol == "TCP"
    assert flow.state == TCPState.SYN_SENT


def test_flow_reuse():
    """Test that same flow is reused."""
    flow_table = FlowTable(tcp_timeout=900, udp_timeout=60)

    ts = time.time()

    # Create flow twice with same parameters
    flow1 = flow_table.get_or_create_flow(
        src_ip="192.168.1.10",
        src_port=12345,
        dst_ip="93.184.216.34",
        dst_port=80,
        protocol="TCP",
        timestamp=ts
    )

    flow2 = flow_table.get_or_create_flow(
        src_ip="192.168.1.10",
        src_port=12345,
        dst_ip="93.184.216.34",
        dst_port=80,
        protocol="TCP",
        timestamp=ts + 1
    )

    # Should be the same flow
    assert flow1.flow_id == flow2.flow_id
    assert flow1.uid == flow2.uid


def test_tcp_state_transitions():
    """Test TCP state machine transitions."""
    flow_table = FlowTable(tcp_timeout=900, udp_timeout=60)

    ts = time.time()

    # Create flow
    flow = flow_table.get_or_create_flow(
        src_ip="192.168.1.10",
        src_port=12345,
        dst_ip="93.184.216.34",
        dst_port=80,
        protocol="TCP",
        timestamp=ts
    )

    assert flow.state == TCPState.SYN_SENT

    # SYN+ACK
    flow_table.update_tcp_state(flow, {'S': True, 'A': True}, ts + 0.1)
    assert flow.state == TCPState.SYN_RECEIVED

    # ACK (establishes connection)
    flow_table.update_tcp_state(flow, {'A': True}, ts + 0.2)
    assert flow.state == TCPState.ESTABLISHED

    # FIN
    flow_table.update_tcp_state(flow, {'F': True}, ts + 10)
    assert flow.state == TCPState.FIN_WAIT_1

    # RST
    flow_table.update_tcp_state(flow, {'R': True}, ts + 11)
    assert flow.state == TCPState.RESET


def test_flow_stats_update():
    """Test flow statistics tracking."""
    flow_table = FlowTable(tcp_timeout=900, udp_timeout=60)

    ts = time.time()

    flow = flow_table.get_or_create_flow(
        src_ip="192.168.1.10",
        src_port=12345,
        dst_ip="93.184.216.34",
        dst_port=80,
        protocol="TCP",
        timestamp=ts
    )

    # Update stats for forward direction
    flow_table.update_stats(flow, packet_len=100, is_forward=True)
    flow_table.update_stats(flow, packet_len=200, is_forward=True)

    # Update stats for reverse direction
    flow_table.update_stats(flow, packet_len=150, is_forward=False)

    assert flow.stats.pkts_to_dst == 2
    assert flow.stats.bytes_to_dst == 300
    assert flow.stats.pkts_to_src == 1
    assert flow.stats.bytes_to_src == 150


def test_flow_idle_check():
    """Test flow idle detection."""
    flow_table = FlowTable(tcp_timeout=2, udp_timeout=1, check_interval=1)

    ts = time.time()

    # Create a UDP flow
    flow = flow_table.get_or_create_flow(
        src_ip="192.168.1.10",
        src_port=12345,
        dst_ip="8.8.8.8",
        dst_port=53,
        protocol="UDP",
        timestamp=ts - 2  # 2 seconds ago
    )

    # Flow should be idle
    assert flow.is_idle(1.0) is True

    # Update activity
    flow.update_activity(time.time())

    # Flow should not be idle anymore
    assert flow.is_idle(1.0) is False


def test_flow_removal():
    """Test manual flow removal."""
    flow_table = FlowTable(tcp_timeout=900, udp_timeout=60)

    ts = time.time()

    flow = flow_table.get_or_create_flow(
        src_ip="192.168.1.10",
        src_port=12345,
        dst_ip="93.184.216.34",
        dst_port=80,
        protocol="TCP",
        timestamp=ts
    )

    flow_id = flow.flow_id

    # Remove flow
    removed_flow = flow_table.remove_flow(flow_id, reason="test")

    assert removed_flow is not None
    assert removed_flow.flow_id == flow_id

    # Flow should no longer exist
    assert flow_table.get_flow(flow_id) is None


def test_flow_table_shutdown():
    """Test flow table shutdown."""
    flow_table = FlowTable(tcp_timeout=900, udp_timeout=60)

    # Create some flows
    for i in range(5):
        flow_table.get_or_create_flow(
            src_ip="192.168.1.10",
            src_port=10000 + i,
            dst_ip="93.184.216.34",
            dst_port=80,
            protocol="TCP",
            timestamp=time.time()
        )

    stats = flow_table.get_stats()
    assert stats['total_flows'] == 5

    # Shutdown
    flow_table.shutdown()

    # Cleanup thread should stop
    assert flow_table.running is False
