"""Rules engine for evaluating events against rules."""

import threading
from typing import List, Dict, Any, Callable, Optional
from qot.rules.dsl import Rule, RuleEvaluator, load_rules_from_file, TagAction, AlertAction
from qot.events import get_event_bus, Event
from qot.logging_setup import get_logger
from qot import metrics

logger = get_logger(__name__)


class RulesEngine:
    """
    Rules engine for evaluating events.

    Subscribes to all events and evaluates them against loaded rules.
    Executes actions (tags, alerts) when rules match.
    """

    def __init__(self):
        """Initialize rules engine."""
        self.rules: List[Rule] = []
        self.evaluator = RuleEvaluator()
        self.event_bus = get_event_bus()
        self.lock = threading.RLock()

        # Alert callbacks
        self.alert_callbacks: List[Callable[[str, str, str, Dict], None]] = []

        # Tag callbacks
        self.tag_callbacks: List[Callable[[str, Dict], None]] = []

        # Subscribe to all events
        self.event_bus.subscribe('*', self._handle_event)

        logger.info("rules_engine_initialized")

    def load_rules(self, rule_files: List[str]) -> int:
        """
        Load rules from files.

        Args:
            rule_files: List of rule file paths

        Returns:
            Number of rules loaded
        """
        with self.lock:
            self.rules.clear()

            for file_path in rule_files:
                try:
                    rules = load_rules_from_file(file_path)
                    self.rules.extend(rules)
                except Exception as e:
                    logger.error(
                        "rule_file_loading_error",
                        file=file_path,
                        error=str(e),
                        exc_info=True
                    )

            # Update metrics
            metrics.rules_loaded.set(len(self.rules))

            logger.info("rules_loaded", count=len(self.rules))

            return len(self.rules)

    def reload_rules(self, rule_files: List[str]) -> int:
        """
        Reload rules from files (atomic replacement).

        Args:
            rule_files: List of rule file paths

        Returns:
            Number of rules loaded
        """
        return self.load_rules(rule_files)

    def register_alert_callback(
        self,
        callback: Callable[[str, str, str, Dict], None]
    ) -> None:
        """
        Register a callback for alerts.

        Callback signature: (rule_name, message, severity, event_data) -> None

        Args:
            callback: Alert callback function
        """
        with self.lock:
            self.alert_callbacks.append(callback)

    def register_tag_callback(
        self,
        callback: Callable[[str, Dict], None]
    ) -> None:
        """
        Register a callback for tags.

        Callback signature: (tag, event_data) -> None

        Args:
            callback: Tag callback function
        """
        with self.lock:
            self.tag_callbacks.append(callback)

    def _handle_event(self, event: Event) -> None:
        """
        Handle an event from the event bus.

        Args:
            event: Event to evaluate
        """
        try:
            # Build event data dict for rule evaluation
            event_data = {
                'event': event.event_type,
                'ts': event.timestamp,
                **event.data
            }

            # Evaluate all rules
            with self.lock:
                for rule in self.rules:
                    try:
                        if self.evaluator.evaluate_predicate(rule.predicate, event_data):
                            self._execute_rule_actions(rule, event_data)

                            # Update metrics
                            metrics.rules_matched_total.labels(rule_name=rule.name).inc()

                    except Exception as e:
                        logger.error(
                            "rule_evaluation_error",
                            rule=rule.name,
                            error=str(e),
                            exc_info=True
                        )

        except Exception as e:
            logger.error("event_handling_error", error=str(e), exc_info=True)

    def _execute_rule_actions(self, rule: Rule, event_data: Dict[str, Any]) -> None:
        """
        Execute actions for a matched rule.

        Args:
            rule: Matched rule
            event_data: Event data
        """
        try:
            logger.info(
                "rule_matched",
                rule=rule.name,
                event=event_data.get('event')
            )

            for action in rule.actions:
                if isinstance(action, TagAction):
                    self._execute_tag(action.tag, event_data)

                elif isinstance(action, AlertAction):
                    self._execute_alert(
                        rule.name,
                        action.message,
                        action.severity,
                        event_data
                    )

        except Exception as e:
            logger.error(
                "action_execution_error",
                rule=rule.name,
                error=str(e),
                exc_info=True
            )

    def _execute_tag(self, tag: str, event_data: Dict[str, Any]) -> None:
        """
        Execute a tag action.

        Args:
            tag: Tag to apply
            event_data: Event data
        """
        try:
            logger.debug("tag_applied", tag=tag, event=event_data.get('event'))

            # Call tag callbacks
            for callback in self.tag_callbacks:
                try:
                    callback(tag, event_data)
                except Exception as e:
                    logger.error("tag_callback_error", error=str(e))

        except Exception as e:
            logger.error("tag_execution_error", tag=tag, error=str(e))

    def _execute_alert(
        self,
        rule_name: str,
        message: str,
        severity: str,
        event_data: Dict[str, Any]
    ) -> None:
        """
        Execute an alert action.

        Args:
            rule_name: Name of the rule that triggered
            message: Alert message
            severity: Alert severity (low/medium/high)
            event_data: Event data
        """
        try:
            logger.warning(
                "alert",
                rule=rule_name,
                message=message,
                severity=severity,
                event=event_data.get('event')
            )

            # Update metrics
            metrics.alerts_generated_total.labels(severity=severity).inc()

            # Call alert callbacks
            for callback in self.alert_callbacks:
                try:
                    callback(rule_name, message, severity, event_data)
                except Exception as e:
                    logger.error("alert_callback_error", error=str(e))

        except Exception as e:
            logger.error(
                "alert_execution_error",
                message=message,
                error=str(e)
            )

    def get_rules_count(self) -> int:
        """Get number of loaded rules."""
        with self.lock:
            return len(self.rules)

    def get_rules_names(self) -> List[str]:
        """Get names of all loaded rules."""
        with self.lock:
            return [rule.name for rule in self.rules]

    def shutdown(self) -> None:
        """Shutdown the rules engine."""
        with self.lock:
            self.rules.clear()
            self.alert_callbacks.clear()
            self.tag_callbacks.clear()

        logger.info("rules_engine_shutdown")


# Global rules engine instance
_rules_engine: Optional[RulesEngine] = None
_engine_lock = threading.Lock()


def get_rules_engine() -> RulesEngine:
    """Get or create the global rules engine."""
    global _rules_engine

    if _rules_engine is None:
        with _engine_lock:
            if _rules_engine is None:
                _rules_engine = RulesEngine()

    return _rules_engine


def reset_rules_engine() -> None:
    """Reset the global rules engine (for testing)."""
    global _rules_engine

    with _engine_lock:
        if _rules_engine:
            _rules_engine.shutdown()
        _rules_engine = None
