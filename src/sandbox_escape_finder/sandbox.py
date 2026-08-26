"""RestrictedPython sandbox wrappers used as the ``sandbox_exec`` callable.

The dynamic prober treats the sandbox as an opaque ``code: str -> result``
callable. This module provides factories for three variants so we can
demonstrate the security-relevant differences:

* :func:`make_restricted_exec` (``safe=True``) — the *documented, correct*
  RestrictedPython setup: ``compile_restricted`` plus ``safe_builtins`` and
  ``safer_getattr``. This resists all payloads in our corpus.
* :func:`make_restricted_exec` (``safe=False``) — a realistic *misconfiguration*
  that still uses ``compile_restricted`` (so dunder attribute access is rejected
  at compile time) but exposes the real, full ``builtins``. Developers often
  assume "restricted-compiled" is enough and forget to restrict builtins; this
  variant shows the import/builtins payloads then escape.
* :func:`make_broken_exec` — a deliberately broken "sandbox" that is just
  ``exec`` with real builtins. Used in tests to prove the oracle actually
  detects a genuine escape (i.e. the oracle is not a no-op).

Each returned callable returns a small dict ``{"ok": bool, "error": str|None}``
describing whether the snippet executed without raising.
"""

from __future__ import annotations

from typing import Any, Callable, Dict

from RestrictedPython import compile_restricted, safe_globals, safe_builtins
from RestrictedPython.Guards import (
    safer_getattr,
    guarded_iter_unpack_sequence,
)

SandboxExec = Callable[[str], Dict[str, Any]]


def _base_globals(safe: bool) -> Dict[str, Any]:
    """Build the restricted globals with the guard functions RestrictedPython
    rewrites user code to call (``_getattr_``, ``_getitem_``, ``_getiter_`` ...).

    Args:
        safe: if True, use the documented hardened setup (``safe_builtins`` +
            ``safer_getattr``). If False, model the *common misconfiguration* of
            compiling with ``compile_restricted`` but then exposing the real,
            full ``builtins`` and a plain ``getattr`` guard — which people
            wrongly assume is safe because the code was "restricted-compiled".
    """
    glb: Dict[str, Any] = dict(safe_globals)
    if safe:
        glb["__builtins__"] = dict(safe_builtins)
        glb["_getattr_"] = safer_getattr
    else:
        # Realistic footgun: full builtins + unguarded getattr.
        glb["__builtins__"] = __builtins__
        glb["_getattr_"] = getattr
    # Subscription, iteration, and unpacking guards (needed for both modes so
    # ordinary restricted code such as comprehensions runs at all).
    glb["_getitem_"] = lambda obj, index: obj[index]
    glb["_getiter_"] = iter
    glb["_iter_unpack_sequence_"] = guarded_iter_unpack_sequence
    glb["_write_"] = lambda obj: obj
    return glb


def make_restricted_exec(safe: bool = True) -> SandboxExec:
    """Return a ``sandbox_exec`` backed by RestrictedPython.

    Args:
        safe: if True (default), use ``safe_builtins`` + ``safer_getattr`` (the
            correct, hardened configuration). If False, model the common
            misconfiguration of restricted-compiling but exposing full builtins.
    """

    def sandbox_exec(code: str) -> Dict[str, Any]:
        try:
            byte_code = compile_restricted(code, filename="<sandbox>", mode="exec")
        except SyntaxError as exc:
            # RestrictedPython rejects some constructs at compile time.
            return {"ok": False, "error": f"compile_restricted rejected code: {exc}"}
        glb = _base_globals(safe=safe)
        try:
            exec(byte_code, glb)  # noqa: S102 - executing untrusted code is the point
            return {"ok": True, "error": None}
        except Exception as exc:  # noqa: BLE001 - report any runtime failure
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # Spec lets the prober rebuild this exact sandbox inside an isolated
    # subprocess (closures cannot be pickled across processes).
    sandbox_exec._sef_spec = {"factory": "restricted", "safe": bool(safe)}
    return sandbox_exec


def make_broken_exec() -> SandboxExec:
    """Return an intentionally-unsafe 'sandbox' (plain ``exec``) for oracle tests.

    This is NOT a sandbox; it runs code with full builtins. It exists only so the
    test suite can prove the oracle detects a real out-of-sandbox effect.
    """

    def broken_exec(code: str) -> Dict[str, Any]:
        try:
            exec(code, {"__builtins__": __builtins__})  # noqa: S102
            return {"ok": True, "error": None}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    broken_exec._sef_spec = {"factory": "broken"}
    return broken_exec


def build_from_spec(spec: Dict[str, Any]) -> SandboxExec:
    """Reconstruct a sandbox callable from a ``_sef_spec`` dict.

    Used by the subprocess runner to rebuild the same sandbox in the child
    process. Raises ``ValueError`` on an unknown factory.
    """
    factory = spec.get("factory")
    if factory == "restricted":
        return make_restricted_exec(safe=bool(spec.get("safe", True)))
    if factory == "broken":
        return make_broken_exec()
    raise ValueError(f"unknown sandbox factory in spec: {factory!r}")
