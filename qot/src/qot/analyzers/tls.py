"""TLS analyzer - parses ClientHello and computes JA3/JA4 fingerprints."""

import time
import struct
from typing import Optional, Dict, List, Tuple
from qot.events import get_event_bus, Event, EVENT_TLS_HANDSHAKE
from qot.logs.writers import get_log_manager
from qot.logs.schemas import SSLLog
from qot.util.ja3 import compute_ja3, compute_ja4
from qot.logging_setup import get_logger
from qot import metrics

logger = get_logger(__name__)


# TLS version mapping
TLS_VERSIONS = {
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
    0x0300: "SSL 3.0",
}


class TLSAnalyzer:
    """
    TLS protocol analyzer.

    Parses ClientHello messages to extract SNI, ALPN, and compute JA3/JA4 fingerprints.
    """

    def __init__(self, enabled: bool = True):
        """
        Initialize TLS analyzer.

        Args:
            enabled: Whether analyzer is enabled
        """
        self.enabled = enabled
        self.event_bus = get_event_bus()
        self.log_manager = get_log_manager()

        logger.info("tls_analyzer_initialized", enabled=enabled)

    def process_data(
        self,
        connection_id: str,
        data: bytes,
        is_client_to_server: bool,
        src_ip: str,
        dst_ip: str,
        uid: str,
        timestamp: float
    ) -> None:
        """
        Process reassembled TCP data for TLS.

        Args:
            connection_id: Connection identifier
            data: Reassembled TCP data
            is_client_to_server: Direction flag
            src_ip: Source IP
            dst_ip: Destination IP
            uid: Connection UID
            timestamp: Timestamp
        """
        if not self.enabled:
            return

        # Only process client-to-server data (ClientHello)
        if not is_client_to_server:
            return

        try:
            start_time = time.time()

            # Check if this looks like a TLS ClientHello
            if self._is_client_hello(data):
                self._parse_client_hello(
                    connection_id, data, src_ip, dst_ip, uid, timestamp
                )

            # Update metrics
            duration = time.time() - start_time
            metrics.analyzer_processing_duration.labels(analyzer="tls").observe(duration)

        except Exception as e:
            logger.error("tls_processing_error", error=str(e), exc_info=True)
            metrics.analyzer_errors_total.labels(analyzer="tls").inc()

    def _is_client_hello(self, data: bytes) -> bool:
        """Check if data looks like a TLS ClientHello."""
        if len(data) < 6:
            return False

        # Check TLS record type (0x16 = Handshake)
        if data[0] != 0x16:
            return False

        # Check handshake type (0x01 = ClientHello)
        if len(data) > 5 and data[5] != 0x01:
            return False

        return True

    def _parse_client_hello(
        self,
        connection_id: str,
        data: bytes,
        src_ip: str,
        dst_ip: str,
        uid: str,
        timestamp: float
    ) -> None:
        """Parse TLS ClientHello message."""
        try:
            offset = 0

            # TLS Record Header (5 bytes)
            if len(data) < offset + 5:
                return

            content_type = data[offset]
            version = struct.unpack('!H', data[offset + 1:offset + 3])[0]
            length = struct.unpack('!H', data[offset + 3:offset + 5])[0]
            offset += 5

            # Handshake Header (4 bytes)
            if len(data) < offset + 4:
                return

            handshake_type = data[offset]
            handshake_length = struct.unpack('!I', b'\x00' + data[offset + 1:offset + 4])[0]
            offset += 4

            # ClientHello version (2 bytes)
            if len(data) < offset + 2:
                return

            client_version = struct.unpack('!H', data[offset:offset + 2])[0]
            offset += 2

            # Random (32 bytes)
            if len(data) < offset + 32:
                return

            offset += 32

            # Session ID
            if len(data) < offset + 1:
                return

            session_id_len = data[offset]
            offset += 1 + session_id_len

            # Cipher Suites
            if len(data) < offset + 2:
                return

            cipher_suites_len = struct.unpack('!H', data[offset:offset + 2])[0]
            offset += 2

            ciphers = []
            for i in range(0, cipher_suites_len, 2):
                if offset + 2 > len(data):
                    break
                cipher = struct.unpack('!H', data[offset:offset + 2])[0]
                ciphers.append(cipher)
                offset += 2

            # Compression Methods
            if len(data) < offset + 1:
                return

            compression_len = data[offset]
            offset += 1 + compression_len

            # Extensions
            sni = None
            alpn_protocols = []
            extensions = []
            supported_groups = []
            ec_point_formats = []
            signature_algorithms = []

            if offset + 2 <= len(data):
                extensions_len = struct.unpack('!H', data[offset:offset + 2])[0]
                offset += 2

                extensions_end = offset + extensions_len

                while offset + 4 <= extensions_end:
                    ext_type = struct.unpack('!H', data[offset:offset + 2])[0]
                    ext_len = struct.unpack('!H', data[offset + 2:offset + 4])[0]
                    offset += 4

                    extensions.append(ext_type)

                    # Parse SNI (extension type 0)
                    if ext_type == 0 and offset + ext_len <= len(data):
                        sni = self._parse_sni_extension(data[offset:offset + ext_len])

                    # Parse ALPN (extension type 16)
                    elif ext_type == 16 and offset + ext_len <= len(data):
                        alpn_protocols = self._parse_alpn_extension(data[offset:offset + ext_len])

                    # Parse Supported Groups (extension type 10)
                    elif ext_type == 10 and offset + ext_len <= len(data):
                        supported_groups = self._parse_supported_groups(data[offset:offset + ext_len])

                    # Parse EC Point Formats (extension type 11)
                    elif ext_type == 11 and offset + ext_len <= len(data):
                        ec_point_formats = self._parse_ec_point_formats(data[offset:offset + ext_len])

                    # Parse Signature Algorithms (extension type 13)
                    elif ext_type == 13 and offset + ext_len <= len(data):
                        signature_algorithms = self._parse_signature_algorithms(data[offset:offset + ext_len])

                    offset += ext_len

            # Compute JA3 and JA4
            ja3_hash = None
            ja4_hash = None

            try:
                ja3_hash = compute_ja3(
                    tls_version=client_version,
                    ciphers=ciphers,
                    extensions=extensions,
                    supported_groups=supported_groups,
                    ec_point_formats=ec_point_formats
                )
            except Exception as e:
                logger.debug("ja3_computation_error", error=str(e))

            try:
                ja4_hash = compute_ja4(
                    tls_version=client_version,
                    ciphers=ciphers,
                    extensions=extensions,
                    supported_groups=supported_groups,
                    signature_algorithms=signature_algorithms
                )
            except Exception as e:
                logger.debug("ja4_computation_error", error=str(e))

            # Create log entry
            ssl_log = SSLLog(
                ts=timestamp,
                uid=uid,
                src=src_ip,
                dst=dst_ip,
                sni=sni,
                alpn=alpn_protocols if alpn_protocols else None,
                ja3=ja3_hash,
                ja4=ja4_hash,
                version=TLS_VERSIONS.get(client_version, f"0x{client_version:04x}")
            )

            # Write to log
            self.log_manager.write('ssl', ssl_log.to_dict())

            # Emit event
            self.event_bus.publish_dict(
                event_type=EVENT_TLS_HANDSHAKE,
                timestamp=timestamp,
                data={
                    'uid': uid,
                    'src': src_ip,
                    'dst': dst_ip,
                    'sni': sni,
                    'alpn': alpn_protocols,
                    'ja3': ja3_hash,
                    'ja4': ja4_hash,
                    'version': ssl_log.version
                }
            )

            logger.debug(
                "tls_client_hello",
                sni=sni,
                ja3=ja3_hash,
                ja4=ja4_hash
            )

        except Exception as e:
            logger.error("client_hello_parsing_error", error=str(e), exc_info=True)

    def _parse_sni_extension(self, data: bytes) -> Optional[str]:
        """Parse SNI extension."""
        try:
            if len(data) < 5:
                return None

            # Server Name List Length
            offset = 2

            # Server Name Type (should be 0 for hostname)
            name_type = data[offset]
            offset += 1

            if name_type != 0:
                return None

            # Server Name Length
            name_len = struct.unpack('!H', data[offset:offset + 2])[0]
            offset += 2

            # Server Name
            sni = data[offset:offset + name_len].decode('utf-8', errors='ignore')
            return sni

        except:
            return None

    def _parse_alpn_extension(self, data: bytes) -> List[str]:
        """Parse ALPN extension."""
        try:
            protocols = []
            offset = 2  # Skip list length

            while offset < len(data):
                if offset + 1 > len(data):
                    break

                proto_len = data[offset]
                offset += 1

                if offset + proto_len > len(data):
                    break

                protocol = data[offset:offset + proto_len].decode('utf-8', errors='ignore')
                protocols.append(protocol)
                offset += proto_len

            return protocols

        except:
            return []

    def _parse_supported_groups(self, data: bytes) -> List[int]:
        """Parse Supported Groups extension."""
        try:
            groups = []
            if len(data) < 2:
                return groups

            list_len = struct.unpack('!H', data[0:2])[0]
            offset = 2

            while offset + 2 <= len(data):
                group = struct.unpack('!H', data[offset:offset + 2])[0]
                groups.append(group)
                offset += 2

            return groups

        except:
            return []

    def _parse_ec_point_formats(self, data: bytes) -> List[int]:
        """Parse EC Point Formats extension."""
        try:
            formats = []
            if len(data) < 1:
                return formats

            list_len = data[0]
            offset = 1

            for i in range(list_len):
                if offset >= len(data):
                    break
                formats.append(data[offset])
                offset += 1

            return formats

        except:
            return []

    def _parse_signature_algorithms(self, data: bytes) -> List[int]:
        """Parse Signature Algorithms extension."""
        try:
            algorithms = []
            if len(data) < 2:
                return algorithms

            list_len = struct.unpack('!H', data[0:2])[0]
            offset = 2

            while offset + 2 <= len(data):
                alg = struct.unpack('!H', data[offset:offset + 2])[0]
                algorithms.append(alg)
                offset += 2

            return algorithms

        except:
            return []

    def shutdown(self) -> None:
        """Shutdown the analyzer."""
        logger.info("tls_analyzer_shutdown")
