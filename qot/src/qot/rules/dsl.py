"""Rules DSL parser and evaluator using Lark."""

from typing import Any, Dict, List, Optional
from dataclasses import dataclass
from lark import Lark, Transformer, v_args, Token
from qot.logging_setup import get_logger

logger = get_logger(__name__)


# Lark grammar for QOT rules DSL
RULES_GRAMMAR = r"""
    ?start: _NL* rule+ _NL*

    rule: "rule" RULE_NAME ":" _NL+ when_clause then_clause

    when_clause: "  "? "when" ":" expr _NL+

    then_clause: "  "? "then" ":" _NL+ action+

    action: "  " "-" (tag_action | alert_action) _NL+

    tag_action: "tag" ":" STRING

    alert_action: "alert" ":" STRING "severity" "=" SEVERITY

    expr: or_expr

    or_expr: and_expr ("or" and_expr)*

    and_expr: not_expr ("and" not_expr)*

    not_expr: "not" not_expr
            | comparison

    comparison: value op value
              | value "." method "(" value ")"
              | value

    op: "==" | "!=" | ">" | "<" | ">=" | "<=" | "in"

    method: "startswith" | "endswith" | "contains"

    value: FIELD
         | STRING
         | NUMBER
         | BOOL
         | "null"

    FIELD: /[a-zA-Z_][a-zA-Z0-9_]*/

    RULE_NAME: /[a-zA-Z_][a-zA-Z0-9_]*/

    STRING: /"[^"]*"/

    NUMBER: /\d+(\.\d+)?/

    BOOL: "true" | "false"

    SEVERITY: "low" | "medium" | "high"

    _NL: /\r?\n/

    %import common.WS_INLINE
    %ignore WS_INLINE
"""


@dataclass
class TagAction:
    """Tag action."""
    tag: str


@dataclass
class AlertAction:
    """Alert action."""
    message: str
    severity: str


@dataclass
class Rule:
    """Compiled rule."""
    name: str
    predicate: Any  # AST node for the condition
    actions: List[Any]  # List of actions


class RulesTransformer(Transformer):
    """Transform parsed rules into AST."""

    def start(self, items):
        """Return list of rules."""
        return items

    def rule(self, items):
        """Create a Rule object."""
        name = items[0]
        predicate = items[1]
        actions = items[2]
        return Rule(name=name, predicate=predicate, actions=actions)

    def RULE_NAME(self, token):
        """Extract rule name."""
        return str(token)

    def when_clause(self, items):
        """Return the expression."""
        return items[0]

    def then_clause(self, items):
        """Return list of actions."""
        return items

    def action(self, items):
        """Return action object."""
        return items[0]

    def tag_action(self, items):
        """Create TagAction."""
        tag = items[0].strip('"')
        return TagAction(tag=tag)

    def alert_action(self, items):
        """Create AlertAction."""
        message = items[0].strip('"')
        severity = items[1]
        return AlertAction(message=message, severity=severity)

    def SEVERITY(self, token):
        """Return severity string."""
        return str(token)

    def expr(self, items):
        """Return expression."""
        return items[0]

    def or_expr(self, items):
        """Create OR expression."""
        if len(items) == 1:
            return items[0]
        return ('or', items)

    def and_expr(self, items):
        """Create AND expression."""
        if len(items) == 1:
            return items[0]
        return ('and', items)

    def not_expr(self, items):
        """Create NOT expression."""
        if len(items) == 2:
            return ('not', items[1])
        return items[0]

    def comparison(self, items):
        """Create comparison expression."""
        if len(items) == 1:
            return items[0]
        elif len(items) == 3:
            if items[1][0] == '.':
                # Method call: value.method(arg)
                return ('method', items[0], items[1][1], items[2])
            else:
                # Binary operation: value op value
                return ('op', items[1], items[0], items[2])
        return items[0]

    def op(self, items):
        """Return operator."""
        return str(items[0])

    def method(self, items):
        """Return method name."""
        return str(items[0])

    def value(self, items):
        """Return value."""
        return items[0]

    def FIELD(self, token):
        """Return field reference."""
        return ('field', str(token))

    def STRING(self, token):
        """Return string literal."""
        return ('literal', str(token).strip('"'))

    def NUMBER(self, token):
        """Return number literal."""
        value = str(token)
        if '.' in value:
            return ('literal', float(value))
        return ('literal', int(value))

    def BOOL(self, token):
        """Return boolean literal."""
        return ('literal', str(token) == 'true')


class RuleEvaluator:
    """Evaluates rules against events."""

    def evaluate_predicate(self, predicate: Any, event_data: Dict[str, Any]) -> bool:
        """
        Evaluate a predicate against event data.

        Args:
            predicate: Compiled predicate AST
            event_data: Event data dictionary

        Returns:
            True if predicate matches, False otherwise
        """
        try:
            return self._eval(predicate, event_data)
        except Exception as e:
            logger.error("predicate_evaluation_error", error=str(e), exc_info=True)
            return False

    def _eval(self, node: Any, data: Dict[str, Any]) -> Any:
        """Recursively evaluate AST node."""
        if isinstance(node, tuple):
            node_type = node[0]

            if node_type == 'or':
                return any(self._eval(item, data) for item in node[1])

            elif node_type == 'and':
                return all(self._eval(item, data) for item in node[1])

            elif node_type == 'not':
                return not self._eval(node[1], data)

            elif node_type == 'op':
                op = node[1]
                left = self._eval(node[2], data)
                right = self._eval(node[3], data)
                return self._apply_op(op, left, right)

            elif node_type == 'method':
                obj = self._eval(node[1], data)
                method = node[2]
                arg = self._eval(node[3], data)
                return self._apply_method(obj, method, arg)

            elif node_type == 'field':
                field_name = node[1]
                return data.get(field_name)

            elif node_type == 'literal':
                return node[1]

        return node

    def _apply_op(self, op: str, left: Any, right: Any) -> bool:
        """Apply binary operator."""
        try:
            if op == '==':
                return left == right
            elif op == '!=':
                return left != right
            elif op == '>':
                return left > right
            elif op == '<':
                return left < right
            elif op == '>=':
                return left >= right
            elif op == '<=':
                return left <= right
            elif op == 'in':
                return left in right
            else:
                logger.warning("unknown_operator", op=op)
                return False
        except Exception as e:
            logger.debug("operator_error", op=op, error=str(e))
            return False

    def _apply_method(self, obj: Any, method: str, arg: Any) -> bool:
        """Apply method call."""
        try:
            if obj is None:
                return False

            obj_str = str(obj)

            if method == 'startswith':
                return obj_str.startswith(str(arg))
            elif method == 'endswith':
                return obj_str.endswith(str(arg))
            elif method == 'contains':
                return str(arg) in obj_str
            else:
                logger.warning("unknown_method", method=method)
                return False

        except Exception as e:
            logger.debug("method_error", method=method, error=str(e))
            return False


def parse_rules(rules_text: str) -> List[Rule]:
    """
    Parse rules from text.

    Args:
        rules_text: Rules DSL text

    Returns:
        List of compiled Rule objects

    Raises:
        Exception: If parsing fails
    """
    try:
        parser = Lark(RULES_GRAMMAR, parser='lalr', transformer=RulesTransformer())
        rules = parser.parse(rules_text)
        return rules
    except Exception as e:
        logger.error("rules_parsing_error", error=str(e), exc_info=True)
        raise


def load_rules_from_file(file_path: str) -> List[Rule]:
    """
    Load and parse rules from a file.

    Args:
        file_path: Path to rules file

    Returns:
        List of compiled Rule objects
    """
    try:
        with open(file_path, 'r') as f:
            rules_text = f.read()

        rules = parse_rules(rules_text)
        logger.info("rules_loaded", file=file_path, count=len(rules))
        return rules

    except FileNotFoundError:
        logger.error("rules_file_not_found", path=file_path)
        return []
    except Exception as e:
        logger.error("rules_loading_error", path=file_path, error=str(e), exc_info=True)
        return []
