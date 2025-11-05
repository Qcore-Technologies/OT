"""Zeek-like log schemas for QOT."""

from typing import Optional, List, Any, Dict
from dataclasses import dataclass, asdict


@dataclass
class ConnLog:
    """Connection log schema (conn.log)."""
    ts: float
    uid: str
    proto: str
    src: str
    sport: int
    dst: str
    dport: int
    state: Optional[str] = None
    duration: float = 0.0
    pkts_src: int = 0
    pkts_dst: int = 0
    bytes_src: int = 0
    bytes_dst: int = 0

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return asdict(self)


@dataclass
class DNSLog:
    """DNS log schema (dns.log)."""
    ts: float
    uid: str
    src: str
    dst: str
    query: str
    qtype: str
    rcode: Optional[str] = None
    answers: Optional[List[str]] = None
    ttls: Optional[List[int]] = None
    trans_proto: str = "UDP"

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        d = asdict(self)
        # Convert None lists to empty lists for JSON
        if d['answers'] is None:
            d['answers'] = []
        if d['ttls'] is None:
            d['ttls'] = []
        return d


@dataclass
class HTTPLog:
    """HTTP log schema (http.log)."""
    ts: float
    uid: str
    src: str
    dst: str
    method: Optional[str] = None
    host: Optional[str] = None
    uri: Optional[str] = None
    status: Optional[int] = None
    resp_bytes: int = 0
    user_agent: Optional[str] = None
    referrer: Optional[str] = None

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return asdict(self)


@dataclass
class SSLLog:
    """SSL/TLS log schema (ssl.log)."""
    ts: float
    uid: str
    src: str
    dst: str
    sni: Optional[str] = None
    alpn: Optional[List[str]] = None
    ja3: Optional[str] = None
    ja4: Optional[str] = None
    version: Optional[str] = None
    cipher: Optional[str] = None
    server_name: Optional[str] = None

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        d = asdict(self)
        if d['alpn'] is None:
            d['alpn'] = []
        return d


@dataclass
class ModbusLog:
    """Modbus log schema (modbus.log)."""
    ts: float
    uid: str
    src: str
    dst: str
    func_code: int
    addr: Optional[int] = None
    length: Optional[int] = None
    is_write: bool = False
    exception: Optional[int] = None

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return asdict(self)


@dataclass
class MQTTLog:
    """MQTT log schema (mqtt.log)."""
    ts: float
    uid: str
    src: str
    dst: str
    msg_type: str
    topic: Optional[str] = None
    qos: int = 0
    retained: bool = False
    payload_len: int = 0

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return asdict(self)


# Type aliases for convenience
LogRecord = Dict[str, Any]
