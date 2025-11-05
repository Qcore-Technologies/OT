"""Configuration management for QOT."""

import yaml
from pathlib import Path
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field, validator
from qot.logging_setup import get_logger

logger = get_logger(__name__)


class RotationConfig(BaseModel):
    """Log rotation configuration."""
    max_size_mb: int = Field(default=100, gt=0)
    backup_count: int = Field(default=10, ge=0)


class TimeoutsConfig(BaseModel):
    """Timeout configuration for flows."""
    tcp_idle_s: int = Field(default=900, gt=0)
    udp_idle_s: int = Field(default=60, gt=0)
    flow_check_interval_s: int = Field(default=30, gt=0)


class ReassemblyConfig(BaseModel):
    """TCP reassembly configuration."""
    tcp_mem_mb: int = Field(default=256, gt=0)
    max_streams: int = Field(default=32768, gt=0)
    max_stream_bytes: int = Field(default=10485760, gt=0)  # 10 MB


class CaptureConfig(BaseModel):
    """Packet capture configuration."""
    queue_size: int = Field(default=10000, gt=0)
    snaplen: int = Field(default=65535, gt=0)
    promisc: bool = Field(default=True)


class AnalyzersConfig(BaseModel):
    """Analyzer enable/disable configuration."""
    conn: bool = True
    dns: bool = True
    http: bool = True
    tls: bool = True
    modbus: bool = True
    mqtt: bool = True


class RulesConfig(BaseModel):
    """Rules configuration."""
    files: List[str] = Field(default_factory=list)


class APIConfig(BaseModel):
    """API server configuration."""
    host: str = "0.0.0.0"
    port: int = Field(default=8081, gt=0, lt=65536)


class MetricsConfig(BaseModel):
    """Metrics server configuration."""
    host: str = "0.0.0.0"
    port: int = Field(default=9090, gt=0, lt=65536)


class QOTConfig(BaseModel):
    """Main QOT configuration."""
    iface: str = "eth0"
    bpf: str = "tcp or udp"
    log_dir: str = "./logs"
    rotation: RotationConfig = Field(default_factory=RotationConfig)
    timeouts: TimeoutsConfig = Field(default_factory=TimeoutsConfig)
    reassembly: ReassemblyConfig = Field(default_factory=ReassemblyConfig)
    capture: CaptureConfig = Field(default_factory=CaptureConfig)
    analyzers: AnalyzersConfig = Field(default_factory=AnalyzersConfig)
    rules: RulesConfig = Field(default_factory=RulesConfig)
    api: APIConfig = Field(default_factory=APIConfig)
    metrics: MetricsConfig = Field(default_factory=MetricsConfig)

    @validator('log_dir')
    def validate_log_dir(cls, v):
        """Ensure log directory path is valid."""
        path = Path(v)
        path.mkdir(parents=True, exist_ok=True)
        return str(path)


def load_config(config_path: str) -> QOTConfig:
    """
    Load configuration from YAML file.

    Args:
        config_path: Path to YAML configuration file

    Returns:
        Validated QOTConfig object

    Raises:
        FileNotFoundError: If config file doesn't exist
        ValueError: If config is invalid
    """
    path = Path(config_path)

    if not path.exists():
        raise FileNotFoundError(f"Config file not found: {config_path}")

    logger.info("loading_config", path=config_path)

    with open(path, 'r') as f:
        data = yaml.safe_load(f)

    if data is None:
        data = {}

    try:
        config = QOTConfig(**data)
        logger.info("config_loaded", path=config_path)
        return config
    except Exception as e:
        logger.error("config_validation_error", error=str(e), exc_info=True)
        raise ValueError(f"Invalid configuration: {e}")


def save_config(config: QOTConfig, config_path: str) -> None:
    """
    Save configuration to YAML file.

    Args:
        config: QOTConfig object to save
        config_path: Path to save YAML file
    """
    path = Path(config_path)

    # Convert to dict
    data = config.dict()

    with open(path, 'w') as f:
        yaml.dump(data, f, default_flow_style=False, sort_keys=False)

    logger.info("config_saved", path=config_path)


def get_default_config() -> QOTConfig:
    """Get default configuration."""
    return QOTConfig()
