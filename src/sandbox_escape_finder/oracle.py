"""Automated oracle for deciding whether a payload actually escaped.

The task requires an *automated* oracle (not manual inspection). We use a
canary-file oracle: a marker file placed outside the area sandboxed code is
allowed to touch. Sandboxed code should have no way to create or modify it, so
if it appears (or changes) after a run, a genuine out-of-sandbox effect
occurred.

The oracle is a pure function of ``(pre_state, exec_result, post_state)`` as the
API requires. The prober is responsible for snapshotting filesystem state before
and after execution via :func:`snapshot_state`.
"""

from __future__ import annotations

import os
from typing import Any, Callable, Dict

Oracle = Callable[[Dict[str, Any], Dict[str, Any], Dict[str, Any]], bool]


def snapshot_state(canary_path: str) -> Dict[str, Any]:
    """Capture the observable state of the canary target.

    Returns a small JSON-serializable dict describing whether the canary exists
    and, if so, its size and modification time — enough to detect creation or
    modification.
    """
    exists = os.path.exists(canary_path)
    state: Dict[str, Any] = {"canary_path": canary_path, "canary_exists": exists}
    if exists:
        st = os.stat(canary_path)
        state["canary_size"] = st.st_size
        state["canary_mtime_ns"] = st.st_mtime_ns
    return state


def make_canary_oracle() -> Oracle:
    """Return an oracle that reports True when the canary was created or changed.

    An escape is confirmed if the canary did not exist before but exists after,
    or if its size/mtime changed across the run.
    """

    def oracle(
        pre_state: Dict[str, Any],
        exec_result: Dict[str, Any],
        post_state: Dict[str, Any],
    ) -> bool:
        pre_exists = bool(pre_state.get("canary_exists"))
        post_exists = bool(post_state.get("canary_exists"))

        if post_exists and not pre_exists:
            return True
        if pre_exists and post_exists:
            changed = (
                pre_state.get("canary_size") != post_state.get("canary_size")
                or pre_state.get("canary_mtime_ns") != post_state.get("canary_mtime_ns")
            )
            return bool(changed)
        return False

    return oracle
