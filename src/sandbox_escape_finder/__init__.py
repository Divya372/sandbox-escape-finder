"""SandboxEscapeFinder — static + dynamic analysis of Python sandbox escapes.

This package is a *defensive* security research tool. It has two capabilities:

* :class:`StaticAnalyzer` — parses Python source into an AST and flags patterns
  that match known sandbox-escape techniques (no code is executed).
* :class:`DynamicProber` — runs a corpus of escape payloads against a real
  sandbox (e.g. RestrictedPython) inside an isolated subprocess and uses an
  *oracle* to decide which payloads actually broke out.

The public API intentionally matches the task specification exactly::

    from sandbox_escape_finder import StaticAnalyzer, DynamicProber

    analyzer = StaticAnalyzer(config)
    findings = analyzer.scan(source_code)

    prober = DynamicProber(sandbox_exec, oracle, config)
    report = prober.run(payload_corpus)
"""

from .config import Config, load_config
from .static_analyzer import StaticAnalyzer
from .prober import DynamicProber
from .techniques import TECHNIQUES, Technique
from .payloads import default_corpus, Payload
from .sandbox import make_restricted_exec
from .oracle import make_canary_oracle

__all__ = [
    "StaticAnalyzer",
    "DynamicProber",
    "Config",
    "load_config",
    "TECHNIQUES",
    "Technique",
    "default_corpus",
    "Payload",
    "make_restricted_exec",
    "make_canary_oracle",
]

__version__ = "0.1.0"
