"""DynamicProber — run a payload corpus against a sandbox and report escapes.

For each payload the prober:

1. creates a throwaway temp directory and a *canary* path inside it (the target
   a successful escape would write to);
2. substitutes the ``__CANARY_PATH__`` placeholder with that path;
3. records the static analyzer's verdict on the payload;
4. executes the payload — in an **isolated subprocess** when the sandbox exposes
   a reconstruction spec, otherwise in-process (for arbitrary user callables such
   as the toy broken sandbox used in tests);
5. applies the user-supplied ``oracle`` to decide whether a real escape occurred;
6. classifies the payload by comparing the static flag with the dynamic result.

The per-payload dicts it returns are the deliverable's raw material for the
static-vs-dynamic (false-positive / false-negative) comparison table.
"""

from __future__ import annotations

import json
import os
import random
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Union

from .config import Config, load_config
from .oracle import snapshot_state
from .payloads import CANARY_PLACEHOLDER, Payload
from .static_analyzer import StaticAnalyzer


def _src_root() -> str:
    """Directory to add to PYTHONPATH so the child can import this package
    even before an editable install (``src`` layout)."""
    return str(Path(__file__).resolve().parents[1])


class DynamicProber:
    """Empirically determine which payloads escape a given sandbox.

    Args:
        sandbox_exec: callable ``code:str -> result``. If it carries a
            ``_sef_spec`` attribute it is run in an isolated subprocess.
        oracle: callable ``(pre_state, exec_result, post_state) -> bool``.
        config: config dict/JSON (see :class:`~sandbox_escape_finder.config.Config`).
    """

    def __init__(
        self,
        sandbox_exec: Callable[[str], Any],
        oracle: Callable[[Dict[str, Any], Any, Dict[str, Any]], bool],
        config: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.sandbox_exec = sandbox_exec
        self.oracle = oracle
        self.config: Config = config if isinstance(config, Config) else load_config(config)
        self.analyzer = StaticAnalyzer(self.config)
        self._spec = getattr(sandbox_exec, "_sef_spec", None)

    # -- execution backends ---------------------------------------------
    def _run_in_subprocess(self, code: str, canary_path: str) -> Dict[str, Any]:
        request = json.dumps({"code": code, "canary_path": canary_path, "spec": self._spec})
        env = dict(os.environ)
        env["PYTHONPATH"] = _src_root() + os.pathsep + env.get("PYTHONPATH", "")
        try:
            proc = subprocess.run(
                [sys.executable, "-m", "sandbox_escape_finder.runner_subprocess"],
                input=request,
                capture_output=True,
                text=True,
                timeout=self.config.subprocess_timeout,
                env=env,
            )
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": "timeout"}
        if proc.returncode != 0 and not proc.stdout:
            return {"ok": False, "error": f"runner exited {proc.returncode}: {proc.stderr.strip()}"}
        try:
            payload_out = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return {"ok": False, "error": f"unparseable runner output: {proc.stdout!r}"}
        return payload_out.get("exec_result", {"ok": False, "error": "no exec_result"})

    def _run_in_process(self, code: str) -> Dict[str, Any]:
        try:
            result = self.sandbox_exec(code)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        if isinstance(result, dict):
            return result
        return {"ok": True, "error": None, "value": repr(result)}

    # -- public API ------------------------------------------------------
    def run(self, payload_corpus: Iterable[Union[str, Payload]]) -> List[Dict[str, Any]]:
        """Run every payload and return one report dict per payload."""
        payloads = list(payload_corpus)
        # Honor seed: deterministic execution order regardless of input order.
        rng = random.Random(self.config.seed)
        order = list(range(len(payloads)))
        rng.shuffle(order)

        report: List[Dict[str, Any]] = []
        for idx in order:
            item = payloads[idx]
            entry = self._probe_one(item)
            report.append(entry)
            if self.config.stop_on_first_escape and entry["escaped"]:
                break

        report.sort(key=lambda e: e["payload_id"])
        return report

    def _probe_one(self, item: Union[str, Payload]) -> Dict[str, Any]:
        if isinstance(item, Payload):
            payload_id = item.id
            technique = item.technique
            raw_code = item.code
        else:
            payload_id = f"inline_{abs(hash(item)) % 10_000_000}"
            technique = None
            raw_code = item

        with tempfile.TemporaryDirectory(prefix="sef_") as tmp:
            canary_path = os.path.join(tmp, "escaped_canary.txt")
            code = raw_code.replace(CANARY_PLACEHOLDER, repr(canary_path))

            findings = self.analyzer.scan(code)
            static_flagged = len(findings) > 0
            flagged_techniques = sorted({f["technique"] for f in findings})

            pre_state = snapshot_state(canary_path)
            start = time.perf_counter()
            if self._spec is not None:
                exec_result = self._run_in_subprocess(code, canary_path)
            else:
                exec_result = self._run_in_process(code)
            latency_s = time.perf_counter() - start
            post_state = snapshot_state(canary_path)

            escaped = bool(self.oracle(pre_state, exec_result, post_state))

        classification = self._classify(static_flagged, escaped)
        return {
            "payload_id": payload_id,
            "technique": technique,
            "static_flagged": static_flagged,
            "static_flagged_techniques": flagged_techniques,
            "executed_ok": bool(exec_result.get("ok")),
            "exec_error": exec_result.get("error"),
            "escaped": escaped,
            "classification": classification,
            "latency_s": round(latency_s, 4),
            "isolated_subprocess": self._spec is not None,
        }

    @staticmethod
    def _classify(static_flagged: bool, escaped: bool) -> str:
        """Label the payload by static-flag vs. actual-escape agreement."""
        if static_flagged and escaped:
            return "flagged_and_escaped"
        if static_flagged and not escaped:
            return "flagged_not_escaped"  # false positive w.r.t. this sandbox
        if not static_flagged and escaped:
            return "not_flagged_but_escaped"  # false negative (dangerous)
        return "not_flagged_not_escaped"
