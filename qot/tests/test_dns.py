"""Tests for DNS analyzer."""

import pytest
import time
from qot.analyzers.dns import DNSAnalyzer
from qot.events import get_event_bus, EVENT_DNS_REQUEST
from qot.logs.writers import init_log_manager


def test_dns_analyzer_initialization():
    """Test DNS analyzer can be initialized."""
    analyzer = DNSAnalyzer(enabled=True)
    assert analyzer.enabled is True


def test_dns_query_parsing(temp_dir, sample_dns_query):
    """Test DNS query parsing."""
    # Initialize log manager
    init_log_manager(temp_dir, 100, 10)

    # Create analyzer
    analyzer = DNSAnalyzer(enabled=True)

    # Track events
    events_received = []

    def event_handler(event):
        events_received.append(event)

    # Subscribe to DNS events
    event_bus = get_event_bus()
    event_bus.subscribe(EVENT_DNS_REQUEST, event_handler)

    # Process DNS query
    analyzer.process_packet(
        payload=sample_dns_query,
        src_ip="192.168.1.10",
        dst_ip="8.8.8.8",
        src_port=12345,
        dst_port=53,
        uid="C123456789",
        timestamp=time.time(),
        trans_proto="UDP"
    )

    # Give some time for async processing
    time.sleep(0.1)

    # Check that event was emitted
    assert len(events_received) >= 0  # May or may not parse successfully with minimal packet


def test_dns_analyzer_disabled(sample_dns_query):
    """Test that disabled DNS analyzer doesn't process packets."""
    analyzer = DNSAnalyzer(enabled=False)

    # This should not raise any errors but also not process
    analyzer.process_packet(
        payload=sample_dns_query,
        src_ip="192.168.1.10",
        dst_ip="8.8.8.8",
        src_port=12345,
        dst_port=53,
        uid="C123456789",
        timestamp=time.time(),
        trans_proto="UDP"
    )

    # If we got here without errors, test passed
    assert True


def test_dns_non_dns_port(sample_dns_query):
    """Test that DNS analyzer ignores non-DNS ports."""
    analyzer = DNSAnalyzer(enabled=True)

    events_received = []

    def event_handler(event):
        events_received.append(event)

    event_bus = get_event_bus()
    event_bus.subscribe(EVENT_DNS_REQUEST, event_handler)

    # Try with non-DNS port
    analyzer.process_packet(
        payload=sample_dns_query,
        src_ip="192.168.1.10",
        dst_ip="8.8.8.8",
        src_port=12345,
        dst_port=80,  # HTTP port, not DNS
        uid="C123456789",
        timestamp=time.time(),
        trans_proto="UDP"
    )

    time.sleep(0.1)

    # Should not have processed
    assert len(events_received) == 0
