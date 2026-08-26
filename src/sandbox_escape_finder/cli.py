"""Command-line interface for SandboxEscapeFinder.

Two subcommands:

* ``scan``  — run the static analyzer over a source file (or stdin) and print
  findings as JSON.
* ``probe`` — run the built-in payload corpus against a chosen sandbox
  configuration and print the per-payload report (JSON) plus a human table.

Examples::

    python -m sandbox_escape_finder scan mycode.py
    echo "().__class__.__bases__[0].__subclasses__()" | python -m sandbox_escape_finder scan -
    python -m sandbox_escape_finder probe --sandbox safe
    python -m sandbox_escape_finder probe --sandbox misconfig --json report.json
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, List

from .config import ConfigError, load_config
from .payloads import default_corpus
from .oracle import make_canary_oracle
from .prober import DynamicProber
from .sandbox import make_broken_exec, make_restricted_exec
from .static_analyzer import StaticAnalyzer

_SANDBOXES = {
    "safe": lambda: make_restricted_exec(safe=True),
    "misconfig": lambda: make_restricted_exec(safe=False),
    "broken": make_broken_exec,
}


def _read_source(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def _cmd_scan(args: argparse.Namespace) -> int:
    source = _read_source(args.source)
    analyzer = StaticAnalyzer({"min_confidence": args.min_confidence})
    findings = analyzer.scan(source)
    json.dump(findings, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 1 if findings else 0


def _cmd_probe(args: argparse.Namespace) -> int:
    sandbox_exec = _SANDBOXES[args.sandbox]()
    config = {"seed": args.seed, "min_confidence": args.min_confidence}
    prober = DynamicProber(sandbox_exec, make_canary_oracle(), config)
    report: List[Dict[str, Any]] = prober.run(default_corpus())

    # Human-readable table to stderr so stdout can be piped as pure data.
    col = max(len(e["payload_id"]) for e in report)
    print(f"sandbox = {args.sandbox}", file=sys.stderr)
    print(f"{'payload':<{col}}  {'static':<6} {'escaped':<7} classification", file=sys.stderr)
    for e in report:
        print(
            f"{e['payload_id']:<{col}}  "
            f"{'FLAG' if e['static_flagged'] else '-':<6} "
            f"{'YES' if e['escaped'] else 'no':<7} {e['classification']}",
            file=sys.stderr,
        )

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
        print(f"\nwrote JSON report to {args.json}", file=sys.stderr)
    else:
        json.dump(report, sys.stdout, indent=2)
        sys.stdout.write("\n")

    return 1 if any(e["escaped"] for e in report) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sandbox-escape-finder",
        description="Static + dynamic finder for Python sandbox escapes.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="statically scan a source file (or - for stdin)")
    p_scan.add_argument("source", help="path to a .py file, or '-' for stdin")
    p_scan.add_argument("--min-confidence", type=float, default=0.5)
    p_scan.set_defaults(func=_cmd_scan)

    p_probe = sub.add_parser("probe", help="run the payload corpus against a sandbox")
    p_probe.add_argument(
        "--sandbox", choices=sorted(_SANDBOXES), default="safe",
        help="which sandbox configuration to test (default: safe)",
    )
    p_probe.add_argument("--seed", type=int, default=0)
    p_probe.add_argument("--min-confidence", type=float, default=0.5)
    p_probe.add_argument("--json", metavar="PATH", help="write the JSON report to PATH")
    p_probe.set_defaults(func=_cmd_probe)

    return parser


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ConfigError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
