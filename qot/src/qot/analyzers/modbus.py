"""Modbus analyzer - parses Modbus/TCP protocol."""

import time
import struct
from typing import Optional, Dict
from qot.events import get_event_bus, Event, EVENT_MODBUS
from qot.logs.writers import get_log_manager
from qot.logs.schemas import ModbusLog
from qot.logging_setup import get_logger
from qot import metrics

logger = get_logger(__name__)


# Modbus function codes
MODBUS_FUNCTIONS = {
    1: "Read Coils",
    2: "Read Discrete Inputs",
    3: "Read Holding Registers",
    4: "Read Input Registers",
    5: "Write Single Coil",
    6: "Write Single Register",
    15: "Write Multiple Coils",
    16: "Write Multiple Registers",
    23: "Read/Write Multiple Registers",
}

# Write function codes
WRITE_FUNCTIONS = {5, 6, 15, 16, 23}


class ModbusAnalyzer:
    """
    Modbus/TCP protocol analyzer.

    Parses Modbus Application Protocol (MBAP) header and PDU.
    Tracks read/write operations for industrial security monitoring.
    """

    def __init__(self, enabled: bool = True):
        """
        Initialize Modbus analyzer.

        Args:
            enabled: Whether analyzer is enabled
        """
        self.enabled = enabled
        self.event_bus = get_event_bus()
        self.log_manager = get_log_manager()

        logger.info("modbus_analyzer_initialized", enabled=enabled)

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
        Process reassembled TCP data for Modbus.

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

            # Check if this looks like Modbus
            if self._is_modbus(data):
                self._parse_modbus(
                    data, src_ip, dst_ip, uid, timestamp, is_client_to_server
                )

            # Update metrics
            duration = time.time() - start_time
            metrics.analyzer_processing_duration.labels(analyzer="modbus").observe(duration)

        except Exception as e:
            logger.error("modbus_processing_error", error=str(e), exc_info=True)
            metrics.analyzer_errors_total.labels(analyzer="modbus").inc()

    def _is_modbus(self, data: bytes) -> bool:
        """Check if data looks like Modbus/TCP."""
        # Modbus/TCP has MBAP header (7 bytes) + function code
        if len(data) < 8:
            return False

        # Check protocol ID (bytes 2-3 should be 0x0000 for Modbus)
        if data[2:4] != b'\x00\x00':
            return False

        return True

    def _parse_modbus(
        self,
        data: bytes,
        src_ip: str,
        dst_ip: str,
        uid: str,
        timestamp: float,
        is_request: bool
    ) -> None:
        """Parse Modbus/TCP packet."""
        try:
            # Parse MBAP header (7 bytes)
            if len(data) < 8:
                return

            # Transaction ID (2 bytes)
            transaction_id = struct.unpack('!H', data[0:2])[0]

            # Protocol ID (2 bytes) - should be 0 for Modbus
            protocol_id = struct.unpack('!H', data[2:4])[0]

            if protocol_id != 0:
                return

            # Length (2 bytes) - number of following bytes
            length = struct.unpack('!H', data[4:6])[0]

            # Unit ID (1 byte)
            unit_id = data[6]

            # Function Code (1 byte)
            function_code = data[7]

            # Check for exception response
            is_exception = (function_code & 0x80) != 0

            if is_exception:
                exception_code = data[8] if len(data) > 8 else None
                self._log_modbus_exception(
                    src_ip, dst_ip, uid, timestamp,
                    function_code & 0x7F, exception_code
                )
                return

            # Parse based on function code
            addr = None
            reg_length = None
            is_write = function_code in WRITE_FUNCTIONS

            # Parse request data
            if is_request:
                if function_code in [1, 2, 3, 4]:  # Read functions
                    if len(data) >= 12:
                        addr = struct.unpack('!H', data[8:10])[0]
                        reg_length = struct.unpack('!H', data[10:12])[0]

                elif function_code in [5, 6]:  # Write single
                    if len(data) >= 12:
                        addr = struct.unpack('!H', data[8:10])[0]
                        reg_length = 1

                elif function_code in [15, 16]:  # Write multiple
                    if len(data) >= 12:
                        addr = struct.unpack('!H', data[8:10])[0]
                        reg_length = struct.unpack('!H', data[10:12])[0]

            # Create log entry
            modbus_log = ModbusLog(
                ts=timestamp,
                uid=uid,
                src=src_ip,
                dst=dst_ip,
                func_code=function_code,
                addr=addr,
                length=reg_length,
                is_write=is_write
            )

            # Write to log
            self.log_manager.write('modbus', modbus_log.to_dict())

            # Emit event
            self.event_bus.publish_dict(
                event_type=EVENT_MODBUS,
                timestamp=timestamp,
                data={
                    'uid': uid,
                    'src': src_ip,
                    'dst': dst_ip,
                    'func_code': function_code,
                    'func_name': MODBUS_FUNCTIONS.get(function_code, f"Unknown({function_code})"),
                    'addr': addr,
                    'length': reg_length,
                    'is_write': is_write,
                    'transaction_id': transaction_id
                }
            )

            logger.debug(
                "modbus_packet",
                func_code=function_code,
                addr=addr,
                is_write=is_write
            )

        except Exception as e:
            logger.error("modbus_parsing_error", error=str(e), exc_info=True)

    def _log_modbus_exception(
        self,
        src_ip: str,
        dst_ip: str,
        uid: str,
        timestamp: float,
        function_code: int,
        exception_code: Optional[int]
    ) -> None:
        """Log Modbus exception response."""
        try:
            modbus_log = ModbusLog(
                ts=timestamp,
                uid=uid,
                src=src_ip,
                dst=dst_ip,
                func_code=function_code,
                exception=exception_code
            )

            self.log_manager.write('modbus', modbus_log.to_dict())

            logger.debug(
                "modbus_exception",
                func_code=function_code,
                exception=exception_code
            )

        except Exception as e:
            logger.error("modbus_exception_logging_error", error=str(e))

    def shutdown(self) -> None:
        """Shutdown the analyzer."""
        logger.info("modbus_analyzer_shutdown")
