# QOT Network Security Monitor

**QOT** is a Zeek-like passive network security monitor built in Python. It provides deep protocol analysis, flexible rule-based alerting, and structured logging for network security monitoring.

## ⚠️ Safety Notice

**QOT is designed for PASSIVE MONITORING ONLY:**

- ✅ Packet capture and analysis
- ✅ Protocol parsing and logging
- ✅ Security monitoring and alerting
- ❌ NO packet injection
- ❌ NO active scanning or probing
- ❌ NO exploitation capabilities

**Use QOT responsibly:**
- Only monitor networks you own or have explicit permission to monitor
- Lab environments recommended for testing
- Review local laws and regulations regarding network monitoring
- Never use for unauthorized network surveillance

## Features

### Core Capabilities

- **Event-Driven Architecture**: Pub/sub event bus for scalable processing
- **Flow Tracking**: 5-tuple flow tracking with TCP state machine
- **TCP Reassembly**: Stream reassembly with memory caps for application-layer analysis
- **Protocol Analyzers**:
  - **conn**: Connection logging for all flows
  - **dns**: DNS query/response parsing (UDP/TCP)
  - **http**: HTTP/1.1 request/response parsing
  - **tls**: TLS ClientHello parsing with JA3/JA4 fingerprinting
  - **modbus**: Modbus/TCP industrial protocol analysis
  - **mqtt**: MQTT publish/subscribe monitoring
- **Rules DSL**: Safe, Lark-based domain-specific language for detection rules
- **Structured Logging**: NDJSON logs with rotation (Zeek-compatible format)
- **Metrics & API**: Prometheus metrics and REST API for monitoring
- **Offline Analysis**: PCAP file analysis with same analyzers

### Safety Features

- Bounded queues with backpressure handling
- Memory caps on TCP reassembly
- Flow eviction via idle timeouts
- No external network connections (capture/analysis only)

## Installation

### Requirements

- Python 3.9+
- Root/administrator privileges for live capture
- Linux/macOS/Windows

### Install from Source

```bash
cd qot
pip install -e ".[dev]"
```

### Dependencies

Core dependencies:
- scapy: Packet capture and parsing
- fastapi: REST API
- prometheus-client: Metrics
- structlog: Structured logging
- lark: Rules DSL parser
- typer: CLI interface

## Quick Start

### 1. Live Capture

```bash
# Run with default config
sudo qot run --config ./configs/qot.yaml

# Logs written to ./logs/
# API available at http://localhost:8081
# Metrics at http://localhost:9090/metrics
```

### 2. Offline PCAP Analysis

```bash
# Analyze a PCAP file
qot offline --pcap ./pcaps/capture.pcap --config ./configs/qot.yaml

# Results written to ./logs/
```

### 3. View Logs

```bash
# Connection log
cat logs/conn.log | jq

# DNS log
cat logs/dns.log | jq

# HTTP log
cat logs/http.log | jq
```

## Configuration

Edit `configs/qot.yaml`:

```yaml
# Network interface
iface: "eth0"

# BPF filter
bpf: "tcp or udp"

# Log directory
log_dir: "./logs"

# Timeouts
timeouts:
  tcp_idle_s: 900
  udp_idle_s: 60

# Enable analyzers
analyzers:
  conn: true
  dns: true
  http: true
  tls: true
  modbus: true
  mqtt: true

# Rules files
rules:
  files:
    - "./scripts/example.rules"
```

## Rules DSL

Create detection rules in `scripts/*.rules`:

```
rule suspicious_tld_ru:
  when: event == "dns_request" and query.endswith(".ru")
  then:
    - tag: "tld_ru"
    - alert: "DNS query to .ru TLD" severity=medium

rule modbus_write_violation:
  when: event == "modbus" and is_write == true and (addr < 40001 or addr > 40100)
  then:
    - alert: "Modbus write outside policy range" severity=high

rule http_post_external:
  when: event == "http_request" and method == "POST"
  then:
    - tag: "http_post"
    - alert: "HTTP POST detected" severity=low
```

### Supported Operations

- **Comparison**: `==`, `!=`, `>`, `<`, `>=`, `<=`, `in`
- **Boolean**: `and`, `or`, `not`
- **String methods**: `.startswith()`, `.endswith()`, `.contains()`
- **Actions**: `tag`, `alert` (with severity: low/medium/high)

## API Endpoints

### Health Check
```bash
curl http://localhost:8081/healthz
```

### Prometheus Metrics
```bash
curl http://localhost:9090/metrics
```

### Statistics
```bash
curl http://localhost:8081/stats | jq
```

### Reload Rules
```bash
curl -X POST http://localhost:8081/reload
```

### List Rules
```bash
curl http://localhost:8081/rules | jq
```

## Log Formats

All logs are NDJSON (one JSON object per line):

### conn.log
```json
{
  "ts": 1699564800.123456,
  "uid": "C1a2b3c4d5e6f7g8",
  "proto": "TCP",
  "src": "192.168.1.10",
  "sport": 54321,
  "dst": "93.184.216.34",
  "dport": 80,
  "state": "ESTABLISHED",
  "duration": 12.456,
  "pkts_src": 10,
  "pkts_dst": 8,
  "bytes_src": 1500,
  "bytes_dst": 8000
}
```

### dns.log
```json
{
  "ts": 1699564800.123456,
  "uid": "C1a2b3c4d5e6f7g8",
  "src": "192.168.1.10",
  "dst": "8.8.8.8",
  "query": "example.com",
  "qtype": "A",
  "rcode": "NOERROR",
  "answers": ["93.184.216.34"],
  "ttls": [3600],
  "trans_proto": "UDP"
}
```

### http.log
```json
{
  "ts": 1699564800.123456,
  "uid": "C1a2b3c4d5e6f7g8",
  "src": "192.168.1.10",
  "dst": "93.184.216.34",
  "method": "GET",
  "host": "example.com",
  "uri": "/index.html",
  "status": 200,
  "resp_bytes": 1234,
  "user_agent": "Mozilla/5.0..."
}
```

### ssl.log
```json
{
  "ts": 1699564800.123456,
  "uid": "C1a2b3c4d5e6f7g8",
  "src": "192.168.1.10",
  "dst": "93.184.216.34",
  "sni": "example.com",
  "alpn": ["h2", "http/1.1"],
  "ja3": "771,4865-4866-4867...",
  "ja4": "t13d1516h2...",
  "version": "TLS 1.3"
}
```

## Development

### Running Tests

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=qot tests/

# Run specific test
pytest tests/test_dns.py -v
```

### Code Quality

```bash
# Format code
make format

# Lint code
make lint
```

## Architecture

```
┌─────────────────┐
│  Packet Capture │ (Scapy: live/offline)
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│   Flow Table    │ (5-tuple tracking, TCP state machine)
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│ TCP Reassembly  │ (Stream reconstruction)
└────────┬────────┘
         │
         ▼
┌─────────────────────────────────────────┐
│            Protocol Analyzers            │
│  • conn  • dns  • http  • tls            │
│  • modbus  • mqtt                        │
└────────┬────────────────────────────────┘
         │
         ▼
┌─────────────────┐
│   Event Bus     │ (Pub/Sub)
└────────┬────────┘
         │
         ├──────────────┬─────────────┐
         ▼              ▼             ▼
   ┌─────────┐   ┌──────────┐  ┌─────────┐
   │  Logs   │   │  Rules   │  │ Metrics │
   │(NDJSON) │   │  Engine  │  │(Prom)   │
   └─────────┘   └──────────┘  └─────────┘
```

## Performance

- **Throughput**: ~10K packets/sec on modern hardware
- **Memory**: Configurable caps (default: 256MB for reassembly)
- **Backpressure**: Bounded queues with drop counters
- **Scalability**: Event-driven with async processing

## Prometheus Metrics

Key metrics exposed:
- `qot_packets_captured_total`: Total packets captured
- `qot_packets_dropped_total`: Packets dropped due to backpressure
- `qot_flows_active`: Active network flows
- `qot_events_emitted_total`: Events emitted by type
- `qot_rules_matched_total`: Rule matches by rule name
- `qot_alerts_generated_total`: Alerts by severity

## Troubleshooting

### Permission Denied on Live Capture

Live capture requires root privileges:
```bash
sudo qot run --config ./configs/qot.yaml
```

### No Packets Captured

1. Check interface name: `ip link` or `ifconfig`
2. Verify BPF filter syntax
3. Check firewall rules
4. Try promiscuous mode: `promisc: true` in config

### High Memory Usage

Adjust reassembly limits in config:
```yaml
reassembly:
  tcp_mem_mb: 128
  max_streams: 16384
```

## Contributing

QOT is designed for educational and authorized security monitoring purposes. Contributions welcome:

1. Fork the repository
2. Create a feature branch
3. Add tests for new features
4. Submit a pull request

## License

MIT License - See LICENSE file for details.

## Acknowledgments

- Inspired by Zeek (formerly Bro) Network Security Monitor
- Built with Scapy, FastAPI, and modern Python ecosystem

## Support

- Documentation: This README
- Issues: GitHub Issues
- Security: See SECURITY.md

---

**Remember**: Use QOT responsibly and only on networks you are authorized to monitor.
