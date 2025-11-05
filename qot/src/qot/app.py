"""FastAPI application for QOT API and metrics."""

from fastapi import FastAPI, Response, HTTPException
from fastapi.responses import PlainTextResponse
from typing import Dict, Any, Optional
from qot.config import QOTConfig
from qot.rules.engine import get_rules_engine
from qot.events import get_event_bus
from qot.logs.writers import get_log_manager
from qot.logging_setup import get_logger
from qot import metrics

logger = get_logger(__name__)


def create_app(config: Optional[QOTConfig] = None) -> FastAPI:
    """
    Create FastAPI application.

    Args:
        config: QOT configuration

    Returns:
        FastAPI application instance
    """
    app = FastAPI(
        title="QOT Network Security Monitor",
        description="API for QOT network monitoring and analysis",
        version="0.1.0"
    )

    # Store config in app state
    app.state.config = config

    @app.get("/healthz")
    async def healthz() -> Dict[str, str]:
        """Health check endpoint."""
        return {
            "status": "ok",
            "service": "qot"
        }

    @app.get("/metrics")
    async def get_metrics() -> Response:
        """Prometheus metrics endpoint."""
        try:
            metrics_data = metrics.get_metrics()
            return Response(
                content=metrics_data,
                media_type=metrics.get_content_type()
            )
        except Exception as e:
            logger.error("metrics_endpoint_error", error=str(e))
            raise HTTPException(status_code=500, detail="Failed to generate metrics")

    @app.get("/stats")
    async def get_stats() -> Dict[str, Any]:
        """Get runtime statistics."""
        try:
            rules_engine = get_rules_engine()
            event_bus = get_event_bus()

            stats = {
                "rules": {
                    "loaded": rules_engine.get_rules_count(),
                    "names": rules_engine.get_rules_names()
                },
                "events": event_bus.get_stats(),
            }

            return stats

        except Exception as e:
            logger.error("stats_endpoint_error", error=str(e))
            raise HTTPException(status_code=500, detail="Failed to get stats")

    @app.post("/reload")
    async def reload_config() -> Dict[str, str]:
        """
        Reload configuration and rules atomically.

        Note: In a real implementation, this would need to coordinate
        with the main QOT process to reload config properly.
        """
        try:
            if not app.state.config:
                raise HTTPException(status_code=400, detail="No config available")

            # Reload rules
            rules_engine = get_rules_engine()
            rule_files = app.state.config.rules.files
            rules_count = rules_engine.reload_rules(rule_files)

            logger.info("config_reloaded", rules_count=rules_count)

            return {
                "status": "ok",
                "message": f"Reloaded {rules_count} rules"
            }

        except Exception as e:
            logger.error("reload_error", error=str(e))
            raise HTTPException(status_code=500, detail=f"Failed to reload: {str(e)}")

    @app.get("/rules")
    async def list_rules() -> Dict[str, Any]:
        """List all loaded rules."""
        try:
            rules_engine = get_rules_engine()

            return {
                "count": rules_engine.get_rules_count(),
                "rules": rules_engine.get_rules_names()
            }

        except Exception as e:
            logger.error("rules_list_error", error=str(e))
            raise HTTPException(status_code=500, detail="Failed to list rules")

    @app.get("/")
    async def root() -> Dict[str, str]:
        """Root endpoint."""
        return {
            "service": "QOT Network Security Monitor",
            "version": "0.1.0",
            "endpoints": {
                "health": "/healthz",
                "metrics": "/metrics",
                "stats": "/stats",
                "reload": "POST /reload",
                "rules": "/rules"
            }
        }

    return app


def run_api_server(config: QOTConfig) -> None:
    """
    Run the API server.

    Args:
        config: QOT configuration
    """
    import uvicorn

    app = create_app(config)

    logger.info(
        "starting_api_server",
        host=config.api.host,
        port=config.api.port
    )

    try:
        uvicorn.run(
            app,
            host=config.api.host,
            port=config.api.port,
            log_level="info"
        )
    except Exception as e:
        logger.error("api_server_error", error=str(e), exc_info=True)
