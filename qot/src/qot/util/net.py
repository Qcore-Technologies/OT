"""Network utilities for QOT."""

import xxhash
from typing import Tuple


def make_flow_id(
    src_ip: str, src_port: int, dst_ip: str, dst_port: int, protocol: str
) -> str:
    """
    Generate a unique flow identifier from 5-tuple.

    Uses xxhash for fast hashing with good distribution.
    Protocol is normalized to uppercase.
    """
    # Normalize protocol
    proto = protocol.upper()

    # Create deterministic flow key (bidirectional)
    # Sort by IP:port to ensure same flow ID regardless of direction
    tuple1 = (src_ip, src_port, dst_ip, dst_port, proto)
    tuple2 = (dst_ip, dst_port, src_ip, src_port, proto)

    # Use lexicographically smaller tuple for consistent hashing
    flow_tuple = min(tuple1, tuple2)

    # Create string representation
    flow_str = f"{flow_tuple[0]}:{flow_tuple[1]}-{flow_tuple[2]}:{flow_tuple[3]}/{flow_tuple[4]}"

    # Hash it
    hasher = xxhash.xxh64()
    hasher.update(flow_str.encode('utf-8'))
    return hasher.hexdigest()


def make_uid(src_ip: str, src_port: int, dst_ip: str, dst_port: int, protocol: str) -> str:
    """
    Generate a unique connection UID (Zeek-style).

    This is similar to flow_id but preserves directionality.
    Format: Cxxxxxxxxxxxxxx (16 hex chars)
    """
    proto = protocol.upper()
    conn_str = f"{src_ip}:{src_port}->{dst_ip}:{dst_port}/{proto}"

    hasher = xxhash.xxh64()
    hasher.update(conn_str.encode('utf-8'))
    return f"C{hasher.hexdigest()[:15]}"


def parse_ip_port(addr: Tuple) -> Tuple[str, int]:
    """Parse (ip, port) tuple from scapy packet."""
    if isinstance(addr, tuple) and len(addr) == 2:
        return str(addr[0]), int(addr[1])
    return str(addr), 0


def is_private_ip(ip: str) -> bool:
    """Check if IP address is in private range."""
    try:
        parts = [int(x) for x in ip.split('.')]
        if len(parts) != 4:
            return False

        # 10.0.0.0/8
        if parts[0] == 10:
            return True
        # 172.16.0.0/12
        if parts[0] == 172 and 16 <= parts[1] <= 31:
            return True
        # 192.168.0.0/16
        if parts[0] == 192 and parts[1] == 168:
            return True
        # Loopback
        if parts[0] == 127:
            return True

        return False
    except (ValueError, AttributeError):
        return False


def normalize_protocol(proto: str) -> str:
    """Normalize protocol name to uppercase."""
    return proto.upper() if proto else "UNKNOWN"
