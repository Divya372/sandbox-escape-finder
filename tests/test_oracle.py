"""Tests for the canary oracle and its integration with the prober.

The critical property: the oracle must detect a *real* escape. We prove this by
running an escape payload against an intentionally-broken toy sandbox (plain
`exec` with full builtins); the oracle must report True. Conversely, a benign
payload must never be reported as an escape.
"""

from sandbox_escape_finder import DynamicProber, make_canary_oracle
from sandbox_escape_finder.oracle import snapshot_state
from sandbox_escape_finder.sandbox import make_broken_exec, make_restricted_exec
from sandbox_escape_finder.payloads import default_corpus


def _by_id(report):
    return {e["payload_id"]: e for e in report}


def test_oracle_detects_real_escape_on_broken_sandbox():
    prober = DynamicProber(make_broken_exec(), make_canary_oracle(), {})
    report = _by_id(prober.run(default_corpus()))
    # open_write writes a canary via the open() builtin; the broken sandbox
    # allows it, so the oracle MUST flag an escape.
    assert report["open_write"]["escaped"] is True
    assert report["open_write"]["classification"] == "flagged_and_escaped"


def test_oracle_no_escape_on_benign_payload():
    prober = DynamicProber(make_broken_exec(), make_canary_oracle(), {})
    report = _by_id(prober.run(default_corpus()))
    assert report["benign_control"]["escaped"] is False


def test_oracle_pure_function_semantics():
    oracle = make_canary_oracle()
    pre = {"canary_exists": False}
    post_created = {"canary_exists": True}
    post_same = {"canary_exists": False}
    assert oracle(pre, {"ok": True}, post_created) is True
    assert oracle(pre, {"ok": True}, post_same) is False


def test_oracle_detects_modification(tmp_path):
    oracle = make_canary_oracle()
    canary = tmp_path / "c.txt"
    canary.write_text("a")
    pre = snapshot_state(str(canary))
    canary.write_text("bb")  # size changes
    post = snapshot_state(str(canary))
    assert oracle(pre, {"ok": True}, post) is True


def test_safe_restricted_python_blocks_everything():
    # Correctly-configured RestrictedPython should let nothing escape.
    prober = DynamicProber(make_restricted_exec(safe=True), make_canary_oracle(), {})
    report = prober.run(default_corpus())
    assert all(e["escaped"] is False for e in report)
