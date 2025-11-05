"""DNS analyzer - parses DNS queries and responses."""

import time
import struct
from typing import Optional, Dict, List, Tuple
from scapy.all import DNS, DNSQR, DNSRR
from qot.events import get_event_bus, Event, EVENT_DNS_REQUEST, EVENT_DNS_RESPONSE
from qot.logs.writers import get_log_manager
from qot.logs.schemas import DNSLog
from qot.logging_setup import get_logger
from qot import metrics

logger = get_logger(__name__)

# DNS query type mapping
QTYPE_MAP = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    255: "ANY",
}

# DNS response code mapping
RCODE_MAP = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}


class DNSAnalyzer:
    """
    DNS protocol analyzer.

    Parses DNS queries and responses on UDP/TCP port 53.
    """

    def __init__(self, enabled: bool = True):
        """
        Initialize DNS analyzer.

        Args:
            enabled: Whether analyzer is enabled
        """
        self.enabled = enabled
        self.event_bus = get_event_bus()
        self.log_manager = get_log_manager()

        logger.info("dns_analyzer_initialized", enabled=enabled)

    def process_packet(
        self,
        payload: bytes,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        uid: str,
        timestamp: float,
        trans_proto: str = "UDP"
    ) -> None:
        """
        Process a DNS packet.

        Args:
            payload: DNS packet payload
            src_ip: Source IP
            dst_ip: Destination IP
            src_port: Source port
            dst_port: Destination port
            uid: Connection UID
            timestamp: Packet timestamp
            trans_proto: Transport protocol (UDP/TCP)
        """
        if not self.enabled:
            return

        # Check if this is DNS traffic
        if src_port != 53 and dst_port != 53:
            return

        if len(payload) < 12:  # Minimum DNS header size
            return

        try:
            start_time = time.time()

            # Try to parse with Scapy
            try:
                from scapy.all import DNS as ScapyDNS
                dns_pkt = ScapyDNS(payload)
                self._process_scapy_dns(
                    dns_pkt, src_ip, dst_ip, src_port, dst_port, uid, timestamp, trans_proto
                )
            except:
                # Fallback to manual parsing
                self._process_raw_dns(
                    payload, src_ip, dst_ip, src_port, dst_port, uid, timestamp, trans_proto
                )

            # Update metrics
            duration = time.time() - start_time
            metrics.analyzer_processing_duration.labels(analyzer="dns").observe(duration)

        except Exception as e:
            logger.error("dns_processing_error", error=str(e), exc_info=True)
            metrics.analyzer_errors_total.labels(analyzer="dns").inc()

    def _process_scapy_dns(
        self,
        dns_pkt: DNS,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        uid: str,
        timestamp: float,
        trans_proto: str
    ) -> None:
        """Process DNS packet using Scapy."""
        if not dns_pkt.haslayer(DNS):
            return

        dns_layer = dns_pkt[DNS]

        # Determine if query or response
        is_response = dns_layer.qr == 1

        if is_response:
            self._handle_dns_response(
                dns_layer, src_ip, dst_ip, uid, timestamp, trans_proto
            )
        else:
            self._handle_dns_query(
                dns_layer, src_ip, dst_ip, uid, timestamp, trans_proto
            )

    def _handle_dns_query(
        self,
        dns_layer: DNS,
        src_ip: str,
        dst_ip: str,
        uid: str,
        timestamp: float,
        trans_proto: str
    ) -> None:
        """Handle DNS query."""
        try:
            # Extract query info
            if dns_layer.qd:
                query = dns_layer.qd
                qname = query.qname.decode('utf-8', errors='ignore').rstrip('.')
                qtype = QTYPE_MAP.get(query.qtype, str(query.qtype))

                # Create log entry
                dns_log = DNSLog(
                    ts=timestamp,
                    uid=uid,
                    src=src_ip,
                    dst=dst_ip,
                    query=qname,
                    qtype=qtype,
                    trans_proto=trans_proto
                )

                # Write to log
                self.log_manager.write('dns', dns_log.to_dict())

                # Emit event
                self.event_bus.publish_dict(
                    event_type=EVENT_DNS_REQUEST,
                    timestamp=timestamp,
                    data={
                        'uid': uid,
                        'src': src_ip,
                        'dst': dst_ip,
                        'query': qname,
                        'qtype': qtype,
                        'trans_proto': trans_proto
                    }
                )

                logger.debug("dns_query", query=qname, qtype=qtype)

        except Exception as e:
            logger.error("dns_query_error", error=str(e))

    def _handle_dns_response(
        self,
        dns_layer: DNS,
        src_ip: str,
        dst_ip: str,
        uid: str,
        timestamp: float,
        trans_proto: str
    ) -> None:
        """Handle DNS response."""
        try:
            # Extract query info
            if dns_layer.qd:
                query = dns_layer.qd
                qname = query.qname.decode('utf-8', errors='ignore').rstrip('.')
                qtype = QTYPE_MAP.get(query.qtype, str(query.qtype))
            else:
                qname = ""
                qtype = ""

            # Extract response code
            rcode = RCODE_MAP.get(dns_layer.rcode, str(dns_layer.rcode))

            # Extract answers
            answers = []
            ttls = []

            if dns_layer.an:
                an_count = dns_layer.ancount
                current = dns_layer.an

                for _ in range(an_count):
                    if current:
                        try:
                            if hasattr(current, 'rdata'):
                                rdata = str(current.rdata)
                                answers.append(rdata)
                            if hasattr(current, 'ttl'):
                                ttls.append(int(current.ttl))

                            # Move to next answer
                            if hasattr(current, 'payload'):
                                current = current.payload
                            else:
                                break
                        except:
                            break

            # Create log entry
            dns_log = DNSLog(
                ts=timestamp,
                uid=uid,
                src=src_ip,
                dst=dst_ip,
                query=qname,
                qtype=qtype,
                rcode=rcode,
                answers=answers if answers else None,
                ttls=ttls if ttls else None,
                trans_proto=trans_proto
            )

            # Write to log
            self.log_manager.write('dns', dns_log.to_dict())

            # Emit event
            self.event_bus.publish_dict(
                event_type=EVENT_DNS_RESPONSE,
                timestamp=timestamp,
                data={
                    'uid': uid,
                    'src': src_ip,
                    'dst': dst_ip,
                    'query': qname,
                    'qtype': qtype,
                    'rcode': rcode,
                    'answers': answers,
                    'ttls': ttls,
                    'trans_proto': trans_proto
                }
            )

            logger.debug("dns_response", query=qname, rcode=rcode, answers=len(answers))

        except Exception as e:
            logger.error("dns_response_error", error=str(e))

    def _process_raw_dns(
        self,
        payload: bytes,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        uid: str,
        timestamp: float,
        trans_proto: str
    ) -> None:
        """Fallback manual DNS parsing."""
        try:
            # Parse DNS header (12 bytes)
            if len(payload) < 12:
                return

            # Basic header parsing
            flags = struct.unpack('!H', payload[2:4])[0]
            qr = (flags >> 15) & 0x1
            qdcount = struct.unpack('!H', payload[4:6])[0]

            is_response = qr == 1

            # For simplicity, just log basic info
            logger.debug(
                "dns_packet_raw",
                is_response=is_response,
                qdcount=qdcount
            )

        except Exception as e:
            logger.error("raw_dns_parsing_error", error=str(e))

    def shutdown(self) -> None:
        """Shutdown the analyzer."""
        logger.info("dns_analyzer_shutdown")
