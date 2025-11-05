# QOT Repository Structure

```
qot/
├── pyproject.toml           # Python project configuration and dependencies
├── Makefile                 # Build and development commands
├── README.md                # Main documentation
├── SECURITY.md              # Security policy and responsible use guidelines
├── LICENSE                  # MIT License
│
├── configs/
│   └── qot.yaml            # Default QOT configuration
│
├── scripts/
│   └── example.rules        # Example detection rules
│
├── dashboards/
│   └── grafana.json         # Grafana dashboard for metrics visualization
│
├── pcaps/
│   └── .gitkeep             # Placeholder for PCAP files
│
├── src/qot/                 # Main QOT source code
│   ├── __init__.py
│   ├── cli.py               # Typer CLI entry point (run/offline commands)
│   ├── app.py               # FastAPI application (metrics, health, reload)
│   ├── config.py            # YAML configuration loader and validation
│   ├── metrics.py           # Prometheus metrics definitions
│   ├── logging_setup.py     # Structlog configuration
│   ├── events.py            # Event bus (pub/sub) and event types
│   │
│   ├── rules/               # Rules DSL and engine
│   │   ├── __init__.py
│   │   ├── dsl.py           # Lark grammar and parser for rules DSL
│   │   └── engine.py        # Rules engine (event evaluation, actions)
│   │
│   ├── capture/             # Packet capture and flow tracking
│   │   ├── __init__.py
│   │   ├── sniffer.py       # Scapy-based live/offline packet capture
│   │   └── flow.py          # Flow table with TCP state machine
│   │
│   ├── reassembly/          # TCP stream reassembly
│   │   ├── __init__.py
│   │   └── tcp.py           # TCP reassembler with memory caps
│   │
│   ├── analyzers/           # Protocol analyzers
│   │   ├── __init__.py
│   │   ├── conn.py          # Connection analyzer (conn.log)
│   │   ├── dns.py           # DNS analyzer (dns.log)
│   │   ├── http.py          # HTTP/1.1 analyzer (http.log)
│   │   ├── tls.py           # TLS analyzer with JA3/JA4 (ssl.log)
│   │   ├── modbus.py        # Modbus/TCP analyzer (modbus.log)
│   │   └── mqtt.py          # MQTT analyzer (mqtt.log)
│   │
│   ├── logs/                # Logging infrastructure
│   │   ├── __init__.py
│   │   ├── schemas.py       # Zeek-like log schemas (dataclasses)
│   │   └── writers.py       # NDJSON log writers with rotation
│   │
│   └── util/                # Utility functions
│       ├── __init__.py
│       ├── time.py          # Timestamp helpers
│       ├── net.py           # Network utilities (5-tuple UID, xxhash)
│       └── ja3.py           # JA3/JA4 fingerprint computation
│
└── tests/                   # Test suite
    ├── conftest.py          # Pytest fixtures and configuration
    ├── test_dns.py          # DNS analyzer tests
    ├── test_http.py         # HTTP analyzer tests
    ├── test_flow_timeouts.py # Flow table and timeout tests
    ├── test_rules_engine.py  # Rules engine tests
    └── create_test_pcap.py   # Script to generate test PCAP files
```

## Key Components

### Core Architecture
- **cli.py**: Main entry point with `qot run` and `qot offline` commands
- **app.py**: REST API server with `/healthz`, `/metrics`, `/stats`, `/reload` endpoints
- **events.py**: Event bus for decoupled communication between components
- **config.py**: Configuration management with Pydantic validation

### Capture Layer
- **sniffer.py**: Live capture (Scapy sniff) and offline PCAP reading
- **flow.py**: 5-tuple flow tracking, TCP state machine, idle timeouts

### Processing Layer
- **tcp.py**: Stream reassembly with memory limits and eviction
- **analyzers/**: Protocol-specific parsers emitting events and logs

### Analysis Layer
- **rules/dsl.py**: Safe Lark-based DSL parser (no Python eval)
- **rules/engine.py**: Event evaluation against rules, action execution

### Output Layer
- **logs/writers.py**: NDJSON log writers with size-based rotation
- **logs/schemas.py**: Zeek-compatible log schemas
- **metrics.py**: Prometheus counters, gauges, histograms

## Data Flow

```
Packets → Sniffer → Flow Table → Reassembler → Analyzers → Event Bus
                                                                ↓
                                                    ┌───────────┼────────────┐
                                                    ↓           ↓            ↓
                                                  Logs      Rules       Metrics
                                               (NDJSON)   (Alerts)   (Prometheus)
```

## Testing Strategy

- **Unit Tests**: Individual analyzer and flow logic
- **Integration Tests**: Event flow and rule matching
- **Fixtures**: Sample packets, configs, and events
- **Coverage**: Core functionality and edge cases

## Metrics Exposed

- `qot_packets_captured_total`: Total packets captured
- `qot_packets_dropped_total`: Backpressure drops
- `qot_flows_active`: Active network flows
- `qot_events_emitted_total`: Events by type
- `qot_rules_matched_total`: Rule matches by name
- `qot_alerts_generated_total`: Alerts by severity
- `qot_log_bytes_written_total`: Log volume by file
- `qot_reassembly_streams_active`: Active TCP streams

## Log Files Generated

When QOT runs, it creates:
- `logs/conn.log`: All network connections
- `logs/dns.log`: DNS queries and responses
- `logs/http.log`: HTTP requests and responses
- `logs/ssl.log`: TLS handshakes with JA3/JA4
- `logs/modbus.log`: Modbus/TCP operations
- `logs/mqtt.log`: MQTT publish messages

All logs are NDJSON format (one JSON object per line), compatible with Zeek log processing tools.
