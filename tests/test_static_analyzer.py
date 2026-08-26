"""Unit tests for the AST-based static analyzer.

Each technique has at least one positive snippet (must be flagged) and the
analyzer must stay quiet on innocent code (no false positives on benign input).
"""

import pytest

from sandbox_escape_finder import StaticAnalyzer


@pytest.fixture()
def analyzer():
    return StaticAnalyzer({"min_confidence": 0.5})


def _techniques(findings):
    return {f["technique"] for f in findings}


def test_subclasses_traversal_flagged(analyzer):
    findings = analyzer.scan("().__class__.__bases__[0].__subclasses__()")
    assert "subclasses_traversal" in _techniques(findings)
    # Location metadata is populated.
    assert findings[0]["lineno"] == 1
    assert findings[0]["col_offset"] is not None


def test_globals_access_flagged(analyzer):
    findings = analyzer.scan("f = lambda: 0\ng = f.__globals__")
    assert "globals_access" in _techniques(findings)


def test_import_flagged(analyzer):
    assert "import_call" in _techniques(analyzer.scan("import os"))
    assert "import_call" in _techniques(analyzer.scan("from os import system"))
    assert "import_call" in _techniques(analyzer.scan("__import__('os')"))


def test_dangerous_builtin_flagged(analyzer):
    assert "dangerous_builtin_call" in _techniques(analyzer.scan("open('x','w')"))
    assert "dangerous_builtin_call" in _techniques(analyzer.scan("eval('1+1')"))


def test_format_attribute_access_flagged(analyzer):
    findings = analyzer.scan('"{0.__class__}".format(())')
    assert "format_attribute_access" in _techniques(findings)


def test_frame_introspection_flagged(analyzer):
    src = "def g():\n    yield\nx = g().gi_frame.f_globals"
    assert "frame_introspection" in _techniques(analyzer.scan(src))


def test_getattr_constant_dunder_flagged(analyzer):
    findings = analyzer.scan("getattr((), '__class__')")
    assert "subclasses_traversal" in _techniques(findings)


def test_benign_code_not_flagged(analyzer):
    assert analyzer.scan("result = sum(range(10))") == []
    assert analyzer.scan("x = [i*i for i in range(5)]") == []


def test_future_import_not_flagged(analyzer):
    # `from __future__ import ...` is benign and must not be flagged.
    assert analyzer.scan("from __future__ import annotations") == []


def test_obfuscated_getattr_is_false_negative(analyzer):
    # Building the dunder name at runtime defeats static detection: this is the
    # documented false negative that motivates the dynamic prober.
    src = "cls = getattr((), '__cla' + 'ss__')"
    assert analyzer.scan(src) == []


def test_syntax_error_reported_not_raised(analyzer):
    findings = analyzer.scan("def (:")
    assert len(findings) == 1
    assert findings[0]["technique"] == "syntax_error"


def test_min_confidence_filters(analyzer):
    # A generic dunder access has confidence 0.4; default threshold 0.5 drops it.
    low = StaticAnalyzer({"min_confidence": 0.5}).scan("x.__dict__")
    high = StaticAnalyzer({"min_confidence": 0.3}).scan("x.__dict__")
    assert low == []
    assert len(high) >= 1


def test_disable_technique_via_config():
    analyzer = StaticAnalyzer({"enabled_techniques": ["import_call"]})
    findings = analyzer.scan("import os\n().__class__.__subclasses__()")
    assert _techniques(findings) == {"import_call"}
