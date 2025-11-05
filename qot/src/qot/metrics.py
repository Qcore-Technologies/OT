"""Prometheus metrics for QOT."""

from prometheus_client import Counter, Gauge, Histogram, generate_latest, CONTENT_TYPE_LATEST
from prometheus_client import CollectorRegistry


# Create a global registry
registry = CollectorRegistry()

# Packet capture metrics
packets_captured_total = Counter(
    'qot_packets_captured_total',
    'Total number of packets captured',
    ['interface'],
    registry=registry
)

packets_dropped_total = Counter(
    'qot_packets_dropped_total',
    'Total number of packets dropped due to backpressure',
    ['reason'],
    registry=registry
)

packets_processed_total = Counter(
    'qot_packets_processed_total',
    'Total number of packets processed',
    registry=registry
)

# Flow metrics
flows_active = Gauge(
    'qot_flows_active',
    'Number of currently active flows',
    registry=registry
)

flows_created_total = Counter(
    'qot_flows_created_total',
    'Total number of flows created',
    ['protocol'],
    registry=registry
)

flows_expired_total = Counter(
    'qot_flows_expired_total',
    'Total number of flows expired',
    ['reason'],
    registry=registry
)

# Reassembly metrics
reassembly_streams_active = Gauge(
    'qot_reassembly_streams_active',
    'Number of active TCP reassembly streams',
    registry=registry
)

reassembly_bytes_total = Counter(
    'qot_reassembly_bytes_total',
    'Total bytes reassembled',
    registry=registry
)

reassembly_drops_total = Counter(
    'qot_reassembly_drops_total',
    'Total number of reassembly drops',
    ['reason'],
    registry=registry
)

# Event metrics
events_emitted_total = Counter(
    'qot_events_emitted_total',
    'Total number of events emitted',
    ['event_type'],
    registry=registry
)

events_dropped_total = Counter(
    'qot_events_dropped_total',
    'Total number of events dropped',
    ['reason'],
    registry=registry
)

# Analyzer metrics
analyzer_processing_duration = Histogram(
    'qot_analyzer_processing_duration_seconds',
    'Time spent processing in analyzers',
    ['analyzer'],
    registry=registry,
    buckets=(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0)
)

analyzer_errors_total = Counter(
    'qot_analyzer_errors_total',
    'Total number of analyzer errors',
    ['analyzer'],
    registry=registry
)

# Log metrics
log_bytes_written_total = Counter(
    'qot_log_bytes_written_total',
    'Total bytes written to logs',
    ['log_file'],
    registry=registry
)

log_records_written_total = Counter(
    'qot_log_records_written_total',
    'Total records written to logs',
    ['log_file'],
    registry=registry
)

log_write_errors_total = Counter(
    'qot_log_write_errors_total',
    'Total number of log write errors',
    ['log_file'],
    registry=registry
)

# Rules metrics
rules_loaded = Gauge(
    'qot_rules_loaded',
    'Number of rules currently loaded',
    registry=registry
)

rules_matched_total = Counter(
    'qot_rules_matched_total',
    'Total number of rule matches',
    ['rule_name'],
    registry=registry
)

alerts_generated_total = Counter(
    'qot_alerts_generated_total',
    'Total number of alerts generated',
    ['severity'],
    registry=registry
)

# Queue metrics
queue_size = Gauge(
    'qot_queue_size',
    'Current size of processing queues',
    ['queue_name'],
    registry=registry
)

queue_full_total = Counter(
    'qot_queue_full_total',
    'Total number of times queue was full',
    ['queue_name'],
    registry=registry
)


def get_metrics() -> bytes:
    """Return Prometheus metrics in text format."""
    return generate_latest(registry)


def get_content_type() -> str:
    """Return Prometheus metrics content type."""
    return CONTENT_TYPE_LATEST
