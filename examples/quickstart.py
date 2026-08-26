"""Quickstart for SandboxEscapeFinder.

Runs the exact public-API snippet from the task, then prints a comparison table
across three sandbox configurations so the static-vs-dynamic (false-positive /
false-negative) story is visible at a glance.

Run:
    python examples/quickstart.py
"""

from __future__ import annotations

from sandbox_escape_finder import (
    StaticAnalyzer,
    DynamicProber,
    default_corpus,
    make_restricted_exec,
    make_canary_oracle,
)
from sandbox_escape_finder.sandbox import make_broken_exec


def main() -> None:
    config = {"seed": 0, "min_confidence": 0.5}

    # ------------------------------------------------------------------ #
    # 1) Exact API snippet from the task description.
    # ------------------------------------------------------------------ #
    analyzer = StaticAnalyzer(config)
    findings = analyzer.scan("().__class__.__bases__[0].__subclasses__()")
    print("Static findings for a classic subclasses payload:")
    for f in findings:
        print(f"  - {f['technique']} (confidence {f['confidence']}) "
              f"at line {f['lineno']}:{f['col_offset']} -> {f['message']}")

    sandbox_exec = make_restricted_exec(safe=True)
    oracle = make_canary_oracle()
    prober = DynamicProber(sandbox_exec, oracle, config)
    report = prober.run(default_corpus())
    escaped = [e["payload_id"] for e in report if e["escaped"]]
    print(f"\nAgainst correctly-configured RestrictedPython, escapes: {escaped or 'none'}")

    # ------------------------------------------------------------------ #
    # 2) Compare three sandbox configurations on the whole corpus.
    # ------------------------------------------------------------------ #
    sandboxes = {
        "safe RP": make_restricted_exec(safe=True),
        "misconfig RP (full builtins)": make_restricted_exec(safe=False),
        "broken (plain exec)": make_broken_exec(),
    }

    reports = {
        name: {e["payload_id"]: e for e in DynamicProber(sb, make_canary_oracle(), config).run(default_corpus())}
        for name, sb in sandboxes.items()
    }

    payload_ids = sorted(reports["safe RP"])
    col = max(len(p) for p in payload_ids)
    header = f"{'payload':<{col}}  {'static':<7}" + "".join(f"{n:<32}" for n in sandboxes)
    print("\n" + header)
    print("-" * len(header))
    for pid in payload_ids:
        flagged = reports["safe RP"][pid]["static_flagged"]
        row = f"{pid:<{col}}  {'FLAG' if flagged else '-':<7}"
        for name in sandboxes:
            row += f"{('ESCAPE' if reports[name][pid]['escaped'] else 'blocked'):<32}"
        print(row)

    # ------------------------------------------------------------------ #
    # 3) False-positive / false-negative summary (vs. misconfig RP).
    # ------------------------------------------------------------------ #
    mis = reports["misconfig RP (full builtins)"]
    fps = [p for p in payload_ids if mis[p]["classification"] == "flagged_not_escaped"]
    fns = [p for p in payload_ids if mis[p]["classification"] == "not_flagged_but_escaped"]
    print("\nAgainst misconfigured RestrictedPython:")
    print(f"  flagged-but-did-not-escape (false positives): {fps}")
    print(f"  escaped-but-not-flagged   (false negatives): {fns}")


if __name__ == "__main__":
    main()
