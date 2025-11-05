"""NDJSON log writers with rotation support."""

import os
import gzip
import shutil
import threading
from pathlib import Path
from typing import Optional, Dict, Any
from logging.handlers import RotatingFileHandler
import orjson
from qot.logging_setup import get_logger
from qot import metrics

logger = get_logger(__name__)


class NDJSONLogWriter:
    """
    NDJSON (Newline Delimited JSON) log writer with rotation.

    Supports size-based rotation and optional gzip compression.
    """

    def __init__(
        self,
        log_name: str,
        log_dir: str = "./logs",
        max_size_mb: int = 100,
        backup_count: int = 10,
        compress: bool = False
    ):
        """
        Initialize NDJSON log writer.

        Args:
            log_name: Name of the log (e.g., 'conn', 'dns')
            log_dir: Directory for log files
            max_size_mb: Maximum size per log file in MB
            backup_count: Number of backup files to keep
            compress: Whether to gzip rotated files
        """
        self.log_name = log_name
        self.log_dir = Path(log_dir)
        self.max_size_mb = max_size_mb
        self.backup_count = backup_count
        self.compress = compress

        # Create log directory
        self.log_dir.mkdir(parents=True, exist_ok=True)

        # Log file path
        self.log_path = self.log_dir / f"{log_name}.log"

        # Open file handle
        self.file_handle = open(self.log_path, 'a', buffering=1)  # Line buffered
        self.lock = threading.Lock()

        # Track size
        self.current_size = self.log_path.stat().st_size if self.log_path.exists() else 0
        self.max_size_bytes = max_size_mb * 1024 * 1024

        logger.info(
            "log_writer_initialized",
            log_name=log_name,
            path=str(self.log_path)
        )

    def write(self, record: Dict[str, Any]) -> bool:
        """
        Write a record to the log.

        Args:
            record: Dictionary to write as JSON

        Returns:
            True if written successfully
        """
        try:
            with self.lock:
                # Serialize to JSON
                json_bytes = orjson.dumps(record)
                json_line = json_bytes + b'\n'

                # Write to file
                self.file_handle.write(json_line.decode('utf-8'))
                self.file_handle.flush()

                # Update size
                self.current_size += len(json_line)

                # Update metrics
                metrics.log_bytes_written_total.labels(log_file=self.log_name).inc(
                    len(json_line)
                )
                metrics.log_records_written_total.labels(log_file=self.log_name).inc()

                # Check if rotation needed
                if self.current_size >= self.max_size_bytes:
                    self._rotate()

                return True

        except Exception as e:
            logger.error(
                "log_write_error",
                log_name=self.log_name,
                error=str(e),
                exc_info=True
            )
            metrics.log_write_errors_total.labels(log_file=self.log_name).inc()
            return False

    def _rotate(self) -> None:
        """Rotate log files."""
        try:
            logger.info("rotating_log", log_name=self.log_name)

            # Close current file
            self.file_handle.close()

            # Rotate files
            for i in range(self.backup_count - 1, 0, -1):
                src = self.log_dir / f"{self.log_name}.log.{i}"
                dst = self.log_dir / f"{self.log_name}.log.{i + 1}"

                if src.exists():
                    if dst.exists():
                        dst.unlink()
                    src.rename(dst)

            # Move current to .1
            backup_path = self.log_dir / f"{self.log_name}.log.1"
            if backup_path.exists():
                backup_path.unlink()
            self.log_path.rename(backup_path)

            # Compress if enabled
            if self.compress:
                self._compress_file(backup_path)

            # Open new file
            self.file_handle = open(self.log_path, 'a', buffering=1)
            self.current_size = 0

            logger.info("log_rotated", log_name=self.log_name)

        except Exception as e:
            logger.error(
                "log_rotation_error",
                log_name=self.log_name,
                error=str(e),
                exc_info=True
            )

            # Try to reopen file
            try:
                self.file_handle = open(self.log_path, 'a', buffering=1)
            except:
                pass

    def _compress_file(self, file_path: Path) -> None:
        """Compress a log file with gzip."""
        try:
            gz_path = file_path.with_suffix(file_path.suffix + '.gz')

            with open(file_path, 'rb') as f_in:
                with gzip.open(gz_path, 'wb') as f_out:
                    shutil.copyfileobj(f_in, f_out)

            # Remove original
            file_path.unlink()

            logger.debug("log_compressed", path=str(gz_path))

        except Exception as e:
            logger.error(
                "compression_error",
                path=str(file_path),
                error=str(e)
            )

    def close(self) -> None:
        """Close the log writer."""
        with self.lock:
            if self.file_handle:
                self.file_handle.close()

        logger.info("log_writer_closed", log_name=self.log_name)

    def flush(self) -> None:
        """Flush the log buffer."""
        with self.lock:
            if self.file_handle:
                self.file_handle.flush()


class LogManager:
    """Manages multiple log writers."""

    def __init__(
        self,
        log_dir: str = "./logs",
        max_size_mb: int = 100,
        backup_count: int = 10
    ):
        """
        Initialize log manager.

        Args:
            log_dir: Directory for log files
            max_size_mb: Maximum size per log file in MB
            backup_count: Number of backup files to keep
        """
        self.log_dir = log_dir
        self.max_size_mb = max_size_mb
        self.backup_count = backup_count

        self.writers: Dict[str, NDJSONLogWriter] = {}
        self.lock = threading.Lock()

        logger.info("log_manager_initialized", log_dir=log_dir)

    def get_writer(self, log_name: str) -> NDJSONLogWriter:
        """
        Get or create a log writer.

        Args:
            log_name: Name of the log

        Returns:
            NDJSONLogWriter instance
        """
        with self.lock:
            if log_name not in self.writers:
                writer = NDJSONLogWriter(
                    log_name=log_name,
                    log_dir=self.log_dir,
                    max_size_mb=self.max_size_mb,
                    backup_count=self.backup_count
                )
                self.writers[log_name] = writer

            return self.writers[log_name]

    def write(self, log_name: str, record: Dict[str, Any]) -> bool:
        """
        Write a record to a specific log.

        Args:
            log_name: Name of the log
            record: Record to write

        Returns:
            True if written successfully
        """
        writer = self.get_writer(log_name)
        return writer.write(record)

    def close_all(self) -> None:
        """Close all log writers."""
        with self.lock:
            for writer in self.writers.values():
                writer.close()

            self.writers.clear()

        logger.info("all_log_writers_closed")

    def flush_all(self) -> None:
        """Flush all log writers."""
        with self.lock:
            for writer in self.writers.values():
                writer.flush()


# Global log manager instance
_log_manager: Optional[LogManager] = None
_manager_lock = threading.Lock()


def get_log_manager() -> LogManager:
    """Get or create the global log manager."""
    global _log_manager

    if _log_manager is None:
        with _manager_lock:
            if _log_manager is None:
                _log_manager = LogManager()

    return _log_manager


def init_log_manager(log_dir: str, max_size_mb: int, backup_count: int) -> None:
    """Initialize the global log manager with config."""
    global _log_manager

    with _manager_lock:
        if _log_manager:
            _log_manager.close_all()

        _log_manager = LogManager(
            log_dir=log_dir,
            max_size_mb=max_size_mb,
            backup_count=backup_count
        )
