"""HTTP analyzer - parses HTTP/1.1 requests and responses."""

import time
import re
from typing import Optional, Dict, Tuple
from qot.events import get_event_bus, Event, EVENT_HTTP_REQUEST, EVENT_HTTP_RESPONSE
from qot.logs.writers import get_log_manager
from qot.logs.schemas import HTTPLog
from qot.logging_setup import get_logger
from qot import metrics

logger = get_logger(__name__)


class HTTPAnalyzer:
    """
    HTTP/1.1 protocol analyzer.

    Parses HTTP requests and responses from reassembled TCP streams.
    """

    def __init__(self, enabled: bool = True):
        """
        Initialize HTTP analyzer.

        Args:
            enabled: Whether analyzer is enabled
        """
        self.enabled = enabled
        self.event_bus = get_event_bus()
        self.log_manager = get_log_manager()

        # Track connection states
        self.connection_buffers: Dict[str, bytearray] = {}
        self.pending_requests: Dict[str, Dict] = {}

        logger.info("http_analyzer_initialized", enabled=enabled)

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
        Process reassembled TCP data for HTTP.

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

        try:
            start_time = time.time()

            # Check if this looks like HTTP
            if not self._is_http_data(data):
                return

            if is_client_to_server:
                # Parse HTTP request
                self._parse_http_request(
                    connection_id, data, src_ip, dst_ip, uid, timestamp
                )
            else:
                # Parse HTTP response
                self._parse_http_response(
                    connection_id, data, src_ip, dst_ip, uid, timestamp
                )

            # Update metrics
            duration = time.time() - start_time
            metrics.analyzer_processing_duration.labels(analyzer="http").observe(duration)

        except Exception as e:
            logger.error("http_processing_error", error=str(e), exc_info=True)
            metrics.analyzer_errors_total.labels(analyzer="http").inc()

    def _is_http_data(self, data: bytes) -> bool:
        """Check if data looks like HTTP."""
        if len(data) < 10:
            return False

        # Check for HTTP methods
        http_methods = [b'GET ', b'POST ', b'PUT ', b'DELETE ', b'HEAD ', b'OPTIONS ', b'PATCH ']
        for method in http_methods:
            if data.startswith(method):
                return True

        # Check for HTTP response
        if data.startswith(b'HTTP/'):
            return True

        return False

    def _parse_http_request(
        self,
        connection_id: str,
        data: bytes,
        src_ip: str,
        dst_ip: str,
        uid: str,
        timestamp: float
    ) -> None:
        """Parse HTTP request."""
        try:
            # Split into lines
            lines = data.split(b'\r\n')

            if not lines:
                return

            # Parse request line
            request_line = lines[0].decode('utf-8', errors='ignore')
            parts = request_line.split(' ')

            if len(parts) < 3:
                return

            method = parts[0]
            uri = parts[1]
            version = parts[2]

            # Parse headers
            headers = {}
            for line in lines[1:]:
                if not line:
                    break

                try:
                    header_line = line.decode('utf-8', errors='ignore')
                    if ': ' in header_line:
                        key, value = header_line.split(': ', 1)
                        headers[key.lower()] = value
                except:
                    continue

            # Extract common fields
            host = headers.get('host', '')
            user_agent = headers.get('user-agent', '')
            referrer = headers.get('referer', '')

            # Store pending request for matching with response
            self.pending_requests[connection_id] = {
                'method': method,
                'host': host,
                'uri': uri,
                'user_agent': user_agent,
                'referrer': referrer,
                'timestamp': timestamp
            }

            # Emit event
            self.event_bus.publish_dict(
                event_type=EVENT_HTTP_REQUEST,
                timestamp=timestamp,
                data={
                    'uid': uid,
                    'src': src_ip,
                    'dst': dst_ip,
                    'method': method,
                    'host': host,
                    'uri': uri,
                    'user_agent': user_agent,
                    'referrer': referrer if referrer else None
                }
            )

            logger.debug(
                "http_request",
                method=method,
                host=host,
                uri=uri
            )

        except Exception as e:
            logger.error("http_request_parsing_error", error=str(e))

    def _parse_http_response(
        self,
        connection_id: str,
        data: bytes,
        src_ip: str,
        dst_ip: str,
        uid: str,
        timestamp: float
    ) -> None:
        """Parse HTTP response."""
        try:
            # Split into lines
            lines = data.split(b'\r\n')

            if not lines:
                return

            # Parse status line
            status_line = lines[0].decode('utf-8', errors='ignore')

            # Extract status code
            match = re.search(r'HTTP/[\d.]+ (\d+)', status_line)
            if not match:
                return

            status_code = int(match.group(1))

            # Parse headers
            headers = {}
            header_end = 0

            for i, line in enumerate(lines[1:], 1):
                if not line:
                    header_end = i
                    break

                try:
                    header_line = line.decode('utf-8', errors='ignore')
                    if ': ' in header_line:
                        key, value = header_line.split(': ', 1)
                        headers[key.lower()] = value
                except:
                    continue

            # Extract content length
            content_length = headers.get('content-length', '0')
            try:
                resp_bytes = int(content_length)
            except:
                resp_bytes = len(data)

            # Get pending request if available
            request_info = self.pending_requests.pop(connection_id, {})

            # Create log entry
            http_log = HTTPLog(
                ts=request_info.get('timestamp', timestamp),
                uid=uid,
                src=dst_ip,  # Swap for response
                dst=src_ip,
                method=request_info.get('method'),
                host=request_info.get('host'),
                uri=request_info.get('uri'),
                status=status_code,
                resp_bytes=resp_bytes,
                user_agent=request_info.get('user_agent'),
                referrer=request_info.get('referrer')
            )

            # Write to log
            self.log_manager.write('http', http_log.to_dict())

            # Emit event
            self.event_bus.publish_dict(
                event_type=EVENT_HTTP_RESPONSE,
                timestamp=timestamp,
                data={
                    'uid': uid,
                    'src': src_ip,
                    'dst': dst_ip,
                    'status': status_code,
                    'resp_bytes': resp_bytes,
                    'method': request_info.get('method'),
                    'host': request_info.get('host'),
                    'uri': request_info.get('uri')
                }
            )

            logger.debug(
                "http_response",
                status=status_code,
                bytes=resp_bytes
            )

        except Exception as e:
            logger.error("http_response_parsing_error", error=str(e))

    def shutdown(self) -> None:
        """Shutdown the analyzer."""
        self.connection_buffers.clear()
        self.pending_requests.clear()
        logger.info("http_analyzer_shutdown")
