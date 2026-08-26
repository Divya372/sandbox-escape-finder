"""AST-based static analysis for sandbox-escape techniques.

Why AST and not regex? Regular expressions match *text*, not *meaning*. Code
like ``getattr(o , '__sub' + 'classes__')`` or a comment containing the words
``__subclasses__`` easily fools text search. Parsing to an Abstract Syntax Tree
lets us reason about the actual structure — "this is an attribute access whose
name is a dangerous dunder" — and report the exact line/column.

The analyzer walks the tree with an :class:`ast.NodeVisitor` and emits one
finding per suspicious node. Each finding is a plain dict so it is trivially
JSON-serializable for logs and reports.
"""

from __future__ import annotations

import ast
import string
from typing import Any, Dict, List, Optional

from .config import Config, load_config
from .techniques import DUNDER_TO_TECHNIQUE, TECHNIQUES

# Modules whose import is a strong escape signal (vs. a benign local import).
_DANGEROUS_MODULES = {"os", "sys", "subprocess", "builtins", "importlib", "ctypes", "socket", "shutil"}

# Builtins that grant filesystem or code-execution power on their own.
_DANGEROUS_BUILTINS = {"open", "eval", "exec", "compile", "breakpoint", "input"}


class _EscapeVisitor(ast.NodeVisitor):
    """Collects findings for a single source string."""

    def __init__(self, source: str) -> None:
        self._source = source
        self.findings: List[Dict[str, Any]] = []

    # -- helpers ---------------------------------------------------------
    def _segment(self, node: ast.AST) -> str:
        seg = ast.get_source_segment(self._source, node)
        return seg if seg is not None else ""

    def _add(self, node: ast.AST, technique_id: str, confidence: float, message: str) -> None:
        tech = TECHNIQUES.get(technique_id)
        self.findings.append(
            {
                "technique": technique_id,
                "technique_name": tech.name if tech else technique_id,
                "node_type": type(node).__name__,
                "lineno": getattr(node, "lineno", None),
                "col_offset": getattr(node, "col_offset", None),
                "end_lineno": getattr(node, "end_lineno", None),
                "end_col_offset": getattr(node, "end_col_offset", None),
                "matched_source": self._segment(node),
                "confidence": round(float(confidence), 3),
                "message": message,
            }
        )

    # -- visitors --------------------------------------------------------
    def visit_Attribute(self, node: ast.Attribute) -> None:
        # Direct attribute access to a telltale dunder, e.g. `x.__subclasses__`.
        name = node.attr
        tech_id = DUNDER_TO_TECHNIQUE.get(name)
        if tech_id is not None:
            conf = 0.9 if name in ("__subclasses__", "__globals__", "__builtins__") else 0.75
            self._add(node, tech_id, conf, f"attribute access to sensitive dunder '{name}'")
        elif name.startswith("__") and name.endswith("__"):
            # Generic dunder access is a weaker but real signal.
            self._add(
                node,
                "builtins_restoration",
                0.4,
                f"attribute access to dunder '{name}' (generic introspection)",
            )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func

        # __import__("os") style dynamic import.
        if isinstance(func, ast.Name) and func.id == "__import__":
            mod = self._first_str_arg(node)
            conf = 0.95 if (mod in _DANGEROUS_MODULES) else 0.8
            self._add(node, "import_call", conf, "call to __import__()")

        # Direct call to a powerful builtin: open()/eval()/exec()/compile().
        if isinstance(func, ast.Name) and func.id in _DANGEROUS_BUILTINS:
            self._add(
                node,
                "dangerous_builtin_call",
                0.85,
                f"call to dangerous builtin '{func.id}()'",
            )

        # getattr(o, "__globals__") — attribute access hidden in a string arg.
        if isinstance(func, ast.Name) and func.id == "getattr":
            key = self._nth_str_arg(node, 1)
            if key is not None:
                tech_id = DUNDER_TO_TECHNIQUE.get(key)
                if tech_id is not None:
                    self._add(
                        node,
                        tech_id,
                        0.85,
                        f"getattr() used to reach sensitive dunder '{key}'",
                    )
                elif key.startswith("__") and key.endswith("__"):
                    self._add(
                        node,
                        "builtins_restoration",
                        0.5,
                        f"getattr() used to reach dunder '{key}'",
                    )

        # "...{0.__class__}...".format(obj) — attribute access inside a format string.
        if isinstance(func, ast.Attribute) and func.attr == "format":
            const = func.value
            if isinstance(const, ast.Constant) and isinstance(const.value, str):
                if self._format_has_attribute_access(const.value):
                    self._add(
                        node,
                        "format_attribute_access",
                        0.8,
                        "str.format() field accesses an attribute/item",
                    )

        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            root = alias.name.split(".")[0]
            conf = 0.9 if root in _DANGEROUS_MODULES else 0.55
            self._add(node, "import_call", conf, f"import statement for '{alias.name}'")
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        # `from __future__ import ...` is always benign compiler guidance.
        if (node.module or "") == "__future__":
            self.generic_visit(node)
            return
        root = (node.module or "").split(".")[0]
        conf = 0.9 if root in _DANGEROUS_MODULES else 0.55
        self._add(node, "import_call", conf, f"from-import of '{node.module}'")
        self.generic_visit(node)

    # -- small parsing helpers ------------------------------------------
    @staticmethod
    def _first_str_arg(node: ast.Call) -> Optional[str]:
        if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            return node.args[0].value
        return None

    @staticmethod
    def _nth_str_arg(node: ast.Call, n: int) -> Optional[str]:
        if len(node.args) > n and isinstance(node.args[n], ast.Constant) and isinstance(node.args[n].value, str):
            return node.args[n].value
        return None

    @staticmethod
    def _format_has_attribute_access(template: str) -> bool:
        """Return True if a format string uses attribute (``.``) or item access."""
        try:
            for _, field_name, _, _ in string.Formatter().parse(template):
                if field_name and ("." in field_name or "[" in field_name):
                    return True
        except ValueError:
            # Malformed format string: treat conservatively as no match.
            return False
        return False


class StaticAnalyzer:
    """Scan Python source for known sandbox-escape techniques.

    Example:
        >>> analyzer = StaticAnalyzer({"min_confidence": 0.5})
        >>> findings = analyzer.scan("().__class__.__bases__[0].__subclasses__()")
        >>> findings[0]["technique"]
        'subclasses_traversal'
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config: Config = config if isinstance(config, Config) else load_config(config)

    def scan(self, source_code: str) -> List[Dict[str, Any]]:
        """Return findings for ``source_code``.

        On a syntax error the analyzer returns a single finding of technique
        ``"syntax_error"`` rather than raising, so a scanning pipeline over many
        snippets never crashes on one bad input.
        """
        if not isinstance(source_code, str):
            raise TypeError("source_code must be a str")

        try:
            tree = ast.parse(source_code)
        except SyntaxError as exc:
            return [
                {
                    "technique": "syntax_error",
                    "technique_name": "syntax error",
                    "node_type": "Module",
                    "lineno": exc.lineno,
                    "col_offset": exc.offset,
                    "end_lineno": exc.lineno,
                    "end_col_offset": exc.offset,
                    "matched_source": (exc.text or "").rstrip(),
                    "confidence": 1.0,
                    "message": f"source failed to parse: {exc.msg}",
                }
            ]

        visitor = _EscapeVisitor(source_code)
        visitor.visit(tree)

        enabled = set(self.config.enabled_techniques)
        threshold = self.config.min_confidence
        results = [
            f
            for f in visitor.findings
            if f["technique"] in enabled and f["confidence"] >= threshold
        ]
        results.sort(key=lambda f: (f["lineno"] or 0, f["col_offset"] or 0))
        return results

    def is_suspicious(self, source_code: str) -> bool:
        """Convenience: True if ``scan`` returns at least one finding."""
        return len(self.scan(source_code)) > 0
