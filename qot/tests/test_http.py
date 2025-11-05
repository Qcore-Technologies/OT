"""Tests for HTTP analyzer."""

import pytest
import time
from qot.analyzers.http import HTTPAnalyzer
from qot.events import get_event_bus, EVENT_HTTP_REQUEST, EVENT_HTTP_RESPONSE
from qot.logs.writers import init_log_manager


def test_http_analyzer_initialization():
    """Test HTTP analyzer can be initialized."""
    analyzer = HTTPAnalyzer(enabled=True)
    assert analyzer.enabled is True


def test_http_request_parsing(temp_dir, sample_http_request):
    """Test HTTP request parsing."""
    # Initialize log manager
    init_log_manager(temp_dir, 100, 10)

    # Create analyzer
    analyzer = HTTPAnalyzer(enabled=True)

    # Track events
    events_received = []

    def event_handler(event):
        events_received.append(event)

    # Subscribe to HTTP events
    event_bus = get_event_bus()
    event_bus.subscribe(EVENT_HTTP_REQUEST, event_handler)

    # Process HTTP request
    analyzer.process_data(
        connection_id="conn1",
        data=sample_http_request,
        is_client_to_server=True,
        src_ip="192.168.1.10",
        dst_ip="93.184.216.34",
        uid="C123456789",
        timestamp=time.time()
    )

    # Give some time for async processing
    time.sleep(0.1)

    # Check that event was emitted
    assert len(events_received) == 1
    event_data = events_received[0].data

    assert event_data['method'] == 'GET'
    assert event_data['host'] == 'example.com'
    assert event_data['uri'] == '/index.html'


def test_http_response_parsing(temp_dir, sample_http_request, sample_http_response):
    """Test HTTP response parsing."""
    # Initialize log manager
    init_log_manager(temp_dir, 100, 10)

    # Create analyzer
    analyzer = HTTPAnalyzer(enabled=True)

    # Track events
    response_events = []

    def event_handler(event):
        response_events.append(event)

    event_bus = get_event_bus()
    event_bus.subscribe(EVENT_HTTP_RESPONSE, event_handler)

    # First, process the request to set up pending request
    analyzer.process_data(
        connection_id="conn1",
        data=sample_http_request,
        is_client_to_server=True,
        src_ip="192.168.1.10",
        dst_ip="93.184.216.34",
        uid="C123456789",
        timestamp=time.time()
    )

    # Now process the response
    analyzer.process_data(
        connection_id="conn1",
        data=sample_http_response,
        is_client_to_server=False,
        src_ip="93.184.216.34",
        dst_ip="192.168.1.10",
        uid="C123456789",
        timestamp=time.time()
    )

    time.sleep(0.1)

    # Check response was processed
    assert len(response_events) == 1
    event_data = response_events[0].data

    assert event_data['status'] == 200
    assert event_data['resp_bytes'] == 13


def test_http_non_http_data(temp_dir):
    """Test that HTTP analyzer ignores non-HTTP data."""
    init_log_manager(temp_dir, 100, 10)

    analyzer = HTTPAnalyzer(enabled=True)

    events_received = []

    def event_handler(event):
        events_received.append(event)

    event_bus = get_event_bus()
    event_bus.subscribe(EVENT_HTTP_REQUEST, event_handler)

    # Send non-HTTP data
    analyzer.process_data(
        connection_id="conn1",
        data=b"\x00\x01\x02\x03\x04\x05",
        is_client_to_server=True,
        src_ip="192.168.1.10",
        dst_ip="93.184.216.34",
        uid="C123456789",
        timestamp=time.time()
    )

    time.sleep(0.1)

    # Should not have processed
    assert len(events_received) == 0
