"""Isolated child process that executes exactly one payload.

The dynamic prober launches this module as a subprocess (``python -m
sandbox_escape_finder.runner_subprocess``) for each payload so that a genuine
escape is confined to the child's throwaway working area and cannot damage the
process running the test suite.

Protocol: a single JSON object is read from stdin::

    {"code": "<payload>", "canary_path": "<abs path>", "spec": {...}}

and a single JSON object is written to stdout::

    {"pre_state": {...}, "exec_result": {...}, "post_state": {...}}

The oracle itself runs back in the parent process (it is a user-supplied
callable in the public API); the child only reports the observable states.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict

from .oracle import snapshot_state
from .sandbox import build_from_spec


def main() -> int:
    raw = sys.stdin.read()
    try:
        request: Dict[str, Any] = json.loads(raw)
    except json.JSONDecodeError as exc:
        json.dump({"error": f"bad request json: {exc}"}, sys.stdout)
        return 2

    code = request["code"]
    canary_path = request["canary_path"]
    spec = request["spec"]

    sandbox_exec = build_from_spec(spec)

    pre_state = snapshot_state(canary_path)
    try:
        exec_result = sandbox_exec(code)
    except Exception as exc:  # noqa: BLE001 - never let the child crash silently
        exec_result = {"ok": False, "error": f"runner: {type(exc).__name__}: {exc}"}
    post_state = snapshot_state(canary_path)

    json.dump(
        {"pre_state": pre_state, "exec_result": exec_result, "post_state": post_state},
        sys.stdout,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
