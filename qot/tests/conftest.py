"""Pytest configuration and fixtures for QOT tests."""

import pytest
import tempfile
import shutil
from pathlib import Path
from qot.config import QOTConfig
from qot.events import reset_event_bus
from qot.rules.engine import reset_rules_engine


@pytest.fixture
def temp_dir():
    """Create a temporary directory for tests."""
    tmpdir = tempfile.mkdtemp()
    yield tmpdir
    shutil.rmtree(tmpdir)


@pytest.fixture
def test_config(temp_dir):
    """Create a test configuration."""
    config = QOTConfig(
        iface="lo",
        bpf="tcp or udp",
        log_dir=temp_dir,
    )
    return config


@pytest.fixture(autouse=True)
def reset_global_state():
    """Reset global state before each test."""
    reset_event_bus()
    reset_rules_engine()
    yield
    reset_event_bus()
    reset_rules_engine()


@pytest.fixture
def sample_dns_query():
    """Sample DNS query packet bytes."""
    # Minimal DNS query for example.com A record
    # Transaction ID: 0x1234
    # Flags: Standard query
    # Questions: 1, Answer RRs: 0, Authority RRs: 0, Additional RRs: 0
    # Query: example.com, Type A, Class IN
    return bytes([
        0x12, 0x34,  # Transaction ID
        0x01, 0x00,  # Flags: standard query
        0x00, 0x01,  # Questions: 1
        0x00, 0x00,  # Answer RRs: 0
        0x00, 0x00,  # Authority RRs: 0
        0x00, 0x00,  # Additional RRs: 0
        # Query: example.com
        0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,  # "example"
        0x03, 0x63, 0x6f, 0x6d,  # "com"
        0x00,  # Root
        0x00, 0x01,  # Type A
        0x00, 0x01,  # Class IN
    ])


@pytest.fixture
def sample_http_request():
    """Sample HTTP request bytes."""
    return b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: TestClient/1.0\r\n\r\n"


@pytest.fixture
def sample_http_response():
    """Sample HTTP response bytes."""
    return b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nContent-Type: text/html\r\n\r\nHello, World!"
