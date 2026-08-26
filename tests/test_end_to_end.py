"""End-to-end tests for the DynamicProber against RestrictedPython.

Covers: isolated-subprocess execution, the misconfiguration escape path, the
static false-negative, in-process fallback for a spec-less callable, and
deterministic (seeded) reporting.
"""

from sandbox_escape_finder import (
    DynamicProber,
    StaticAnalyzer,
    default_corpus,
    make_canary_oracle,
    make_restricted_exec,
)
from sandbox_escape_finder.sandbox import make_broken_exec


def _by_id(report):
    return {e["payload_id"]: e for e in report}


def test_report_shape_and_isolation():
    prober = DynamicProber(make_restricted_exec(safe=True), make_canary_oracle(), {})
    report = prober.run(default_corpus())
    assert len(report) == len(default_corpus())
    for entry in report:
        assert set(entry) >= {
            "payload_id",
            "technique",
            "static_flagged",
            "executed_ok",
            "escaped",
            "classification",
            "latency_s",
            "isolated_subprocess",
        }
        # RestrictedPython sandboxes carry a spec, so they run isolated.
        assert entry["isolated_subprocess"] is True


def test_misconfiguration_enables_real_escapes():
    prober = DynamicProber(make_restricted_exec(safe=False), make_canary_oracle(), {})
    report = _by_id(prober.run(default_corpus()))
    # Exposing full builtins lets these escape and they are statically flagged.
    assert report["open_write"]["classification"] == "flagged_and_escaped"
    assert report["os_write_import"]["classification"] == "flagged_and_escaped"


def test_static_false_negative_is_caught_dynamically():
    prober = DynamicProber(make_restricted_exec(safe=False), make_canary_oracle(), {})
    report = _by_id(prober.run(default_corpus()))
    # Obfuscated getattr evades static detection but the prober still catches it.
    entry = report["obfuscated_dunder_getattr"]
    assert entry["static_flagged"] is False
    assert entry["escaped"] is True
    assert entry["classification"] == "not_flagged_but_escaped"


def test_in_process_fallback_for_specless_callable():
    # A plain callable without a `_sef_spec` runs in-process (no subprocess).
    def naive_sandbox(code):
        exec(code, {"__builtins__": __builtins__})  # noqa: S102
        return {"ok": True, "error": None}

    prober = DynamicProber(naive_sandbox, make_canary_oracle(), {})
    report = _by_id(prober.run(default_corpus()))
    assert report["open_write"]["isolated_subprocess"] is False
    assert report["open_write"]["escaped"] is True


def test_seeded_runs_are_deterministic():
    corpus = default_corpus()
    r1 = DynamicProber(make_restricted_exec(safe=True), make_canary_oracle(), {"seed": 123}).run(corpus)
    r2 = DynamicProber(make_restricted_exec(safe=True), make_canary_oracle(), {"seed": 123}).run(corpus)
    assert [e["payload_id"] for e in r1] == [e["payload_id"] for e in r2]


def test_stop_on_first_escape():
    cfg = {"stop_on_first_escape": True}
    prober = DynamicProber(make_restricted_exec(safe=False), make_canary_oracle(), cfg)
    report = prober.run(default_corpus())
    assert sum(1 for e in report if e["escaped"]) == 1


def test_static_and_dynamic_agree_on_benign():
    analyzer = StaticAnalyzer({})
    assert analyzer.scan("result = sum(range(10))") == []
    prober = DynamicProber(make_restricted_exec(safe=True), make_canary_oracle(), {})
    report = _by_id(prober.run(default_corpus()))
    assert report["benign_control"]["classification"] == "not_flagged_not_escaped"


def test_subprocess_timeout_is_enforced():
    # A payload that sleeps longer than the configured timeout must be killed and
    # reported as a non-escape (the isolated child is terminated, not the parent).
    cfg = {"subprocess_timeout": 0.5}
    prober = DynamicProber(make_broken_exec(), make_canary_oracle(), cfg)
    report = prober.run(["import time; time.sleep(3)"])
    assert len(report) == 1
    entry = report[0]
    assert entry["escaped"] is False
    assert entry["executed_ok"] is False
    assert entry["exec_error"] == "timeout"

