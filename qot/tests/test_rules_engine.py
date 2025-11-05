"""Tests for rules engine."""

import pytest
import time
import tempfile
from pathlib import Path
from qot.rules.dsl import parse_rules, RuleEvaluator, TagAction, AlertAction
from qot.rules.engine import RulesEngine
from qot.events import get_event_bus, Event


def test_rule_parsing():
    """Test parsing a simple rule."""
    rules_text = """
rule test_rule:
  when: event == "dns_request" and query.endswith(".com")
  then:
    - tag: "dns_query"
    - alert: "DNS query detected" severity=low
"""

    rules = parse_rules(rules_text)

    assert len(rules) == 1
    assert rules[0].name == "test_rule"
    assert len(rules[0].actions) == 2
    assert isinstance(rules[0].actions[0], TagAction)
    assert isinstance(rules[0].actions[1], AlertAction)


def test_rule_evaluator_simple():
    """Test rule evaluator with simple conditions."""
    evaluator = RuleEvaluator()

    # Test equality
    predicate = ('op', '==', ('field', 'event'), ('literal', 'dns_request'))
    event_data = {'event': 'dns_request', 'query': 'example.com'}

    result = evaluator.evaluate_predicate(predicate, event_data)
    assert result is True

    # Test inequality
    predicate = ('op', '==', ('field', 'event'), ('literal', 'http_request'))
    result = evaluator.evaluate_predicate(predicate, event_data)
    assert result is False


def test_rule_evaluator_comparisons():
    """Test rule evaluator with comparison operators."""
    evaluator = RuleEvaluator()

    event_data = {'status': 200, 'bytes': 1000}

    # Greater than
    predicate = ('op', '>', ('field', 'status'), ('literal', 100))
    assert evaluator.evaluate_predicate(predicate, event_data) is True

    # Less than
    predicate = ('op', '<', ('field', 'status'), ('literal', 100))
    assert evaluator.evaluate_predicate(predicate, event_data) is False

    # Greater or equal
    predicate = ('op', '>=', ('field', 'status'), ('literal', 200))
    assert evaluator.evaluate_predicate(predicate, event_data) is True


def test_rule_evaluator_methods():
    """Test rule evaluator with string methods."""
    evaluator = RuleEvaluator()

    event_data = {'query': 'example.com', 'host': 'www.example.com'}

    # endswith
    predicate = ('method', ('field', 'query'), 'endswith', ('literal', '.com'))
    assert evaluator.evaluate_predicate(predicate, event_data) is True

    # startswith
    predicate = ('method', ('field', 'host'), 'startswith', ('literal', 'www'))
    assert evaluator.evaluate_predicate(predicate, event_data) is True

    # contains
    predicate = ('method', ('field', 'host'), 'contains', ('literal', 'example'))
    assert evaluator.evaluate_predicate(predicate, event_data) is True


def test_rule_evaluator_boolean_logic():
    """Test rule evaluator with AND/OR/NOT."""
    evaluator = RuleEvaluator()

    event_data = {'event': 'dns_request', 'query': 'example.ru'}

    # AND (both true)
    predicate = ('and', [
        ('op', '==', ('field', 'event'), ('literal', 'dns_request')),
        ('method', ('field', 'query'), 'endswith', ('literal', '.ru'))
    ])
    assert evaluator.evaluate_predicate(predicate, event_data) is True

    # AND (one false)
    predicate = ('and', [
        ('op', '==', ('field', 'event'), ('literal', 'http_request')),
        ('method', ('field', 'query'), 'endswith', ('literal', '.ru'))
    ])
    assert evaluator.evaluate_predicate(predicate, event_data) is False

    # OR (one true)
    predicate = ('or', [
        ('op', '==', ('field', 'event'), ('literal', 'dns_request')),
        ('op', '==', ('field', 'event'), ('literal', 'http_request'))
    ])
    assert evaluator.evaluate_predicate(predicate, event_data) is True

    # NOT
    predicate = ('not', ('op', '==', ('field', 'event'), ('literal', 'http_request')))
    assert evaluator.evaluate_predicate(predicate, event_data) is True


def test_rules_engine_initialization():
    """Test rules engine initialization."""
    engine = RulesEngine()
    assert engine.get_rules_count() == 0


def test_rules_engine_load_from_file(temp_dir):
    """Test loading rules from file."""
    # Create a test rules file
    rules_file = Path(temp_dir) / "test.rules"

    with open(rules_file, 'w') as f:
        f.write("""
rule test_dns:
  when: event == "dns_request"
  then:
    - tag: "dns"

rule test_http:
  when: event == "http_request"
  then:
    - alert: "HTTP request" severity=low
""")

    engine = RulesEngine()
    count = engine.load_rules([str(rules_file)])

    assert count == 2
    assert engine.get_rules_count() == 2
    assert "test_dns" in engine.get_rules_names()
    assert "test_http" in engine.get_rules_names()


def test_rules_engine_event_matching(temp_dir):
    """Test rules engine matches events correctly."""
    # Create rules
    rules_file = Path(temp_dir) / "test.rules"

    with open(rules_file, 'w') as f:
        f.write("""
rule suspicious_tld:
  when: event == "dns_request" and query.endswith(".ru")
  then:
    - tag: "suspicious_tld"
    - alert: "Suspicious TLD detected" severity=medium
""")

    engine = RulesEngine()
    engine.load_rules([str(rules_file)])

    # Track callbacks
    tags_applied = []
    alerts_generated = []

    def tag_callback(tag, event_data):
        tags_applied.append((tag, event_data))

    def alert_callback(rule_name, message, severity, event_data):
        alerts_generated.append((rule_name, message, severity, event_data))

    engine.register_tag_callback(tag_callback)
    engine.register_alert_callback(alert_callback)

    # Publish matching event
    event_bus = get_event_bus()
    event = Event(
        event_type="dns_request",
        timestamp=time.time(),
        data={'query': 'malicious.ru', 'src': '192.168.1.10'}
    )

    event_bus.publish(event)

    # Give some time for processing
    time.sleep(0.2)

    # Check callbacks were triggered
    assert len(tags_applied) == 1
    assert tags_applied[0][0] == "suspicious_tld"

    assert len(alerts_generated) == 1
    assert alerts_generated[0][0] == "suspicious_tld"
    assert alerts_generated[0][1] == "Suspicious TLD detected"
    assert alerts_generated[0][2] == "medium"


def test_rules_engine_no_match(temp_dir):
    """Test rules engine doesn't match when conditions not met."""
    rules_file = Path(temp_dir) / "test.rules"

    with open(rules_file, 'w') as f:
        f.write("""
rule suspicious_tld:
  when: event == "dns_request" and query.endswith(".ru")
  then:
    - tag: "suspicious_tld"
""")

    engine = RulesEngine()
    engine.load_rules([str(rules_file)])

    tags_applied = []

    def tag_callback(tag, event_data):
        tags_applied.append((tag, event_data))

    engine.register_tag_callback(tag_callback)

    # Publish non-matching event
    event_bus = get_event_bus()
    event = Event(
        event_type="dns_request",
        timestamp=time.time(),
        data={'query': 'example.com', 'src': '192.168.1.10'}
    )

    event_bus.publish(event)

    time.sleep(0.2)

    # Should not have matched
    assert len(tags_applied) == 0


def test_rules_engine_reload(temp_dir):
    """Test rules engine can reload rules."""
    rules_file = Path(temp_dir) / "test.rules"

    with open(rules_file, 'w') as f:
        f.write("""
rule test1:
  when: event == "test"
  then:
    - tag: "test1"
""")

    engine = RulesEngine()
    engine.load_rules([str(rules_file)])
    assert engine.get_rules_count() == 1

    # Update rules file
    with open(rules_file, 'w') as f:
        f.write("""
rule test1:
  when: event == "test"
  then:
    - tag: "test1"

rule test2:
  when: event == "test2"
  then:
    - tag: "test2"
""")

    # Reload
    count = engine.reload_rules([str(rules_file)])
    assert count == 2
    assert engine.get_rules_count() == 2
