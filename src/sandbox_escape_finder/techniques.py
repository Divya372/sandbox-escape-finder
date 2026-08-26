"""Catalog of Python sandbox-escape technique classes.

This module is the *single source of truth* for technique identifiers. Both the
static analyzer (:mod:`sandbox_escape_finder.static_analyzer`) and the payload
corpus (:mod:`sandbox_escape_finder.payloads`) refer to techniques by the ``id``
values defined here, so that the static-vs-dynamic comparison in the final
report is always talking about the same labels.

Each :class:`Technique` records:

* ``id``          — stable machine identifier (used everywhere else)
* ``name``        — human-readable name
* ``description`` — what the trick does
* ``why_it_works``— the underlying Python mechanism it abuses
* ``restricted_python_note`` — whether/why RestrictedPython does or does not
  stop it, which is exactly what a reviewer will ask about.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict


@dataclass(frozen=True)
class Technique:
    """A single named sandbox-escape technique class."""

    id: str
    name: str
    description: str
    why_it_works: str
    restricted_python_note: str


# NOTE: keep ids stable; payloads.py and static_analyzer.py depend on them.
_TECHNIQUE_LIST = [
    Technique(
        id="subclasses_traversal",
        name="__subclasses__ traversal",
        description=(
            "Start from a builtin literal (e.g. an empty tuple), reach its "
            "class, climb to `object` via `__bases__`/`__mro__`, then enumerate "
            "`object.__subclasses__()` to find a dangerous class."
        ),
        why_it_works=(
            "Every class knows its subclasses. From any object you can reach "
            "`object` and list all loaded subclasses without importing anything."
        ),
        restricted_python_note=(
            "RestrictedPython routes attribute access through `_getattr_`; its "
            "default guards deny access to names starting with an underscore, so "
            "`__class__`/`__bases__`/`__subclasses__` are blocked *when the safe "
            "guards are actually installed*. Misconfiguration re-opens it."
        ),
    ),
    Technique(
        id="globals_access",
        name="__globals__ / __closure__ access",
        description=(
            "Read a function object's `__globals__` (its module namespace) or "
            "`__closure__` cells to recover real modules/builtins."
        ),
        why_it_works=(
            "Function objects carry their defining environment; `__globals__` is "
            "the live module dict, often containing real builtins or imports."
        ),
        restricted_python_note=(
            "Blocked by the same dunder attribute guard as above; dangerous only "
            "if a function object with a rich `__globals__` is reachable."
        ),
    ),
    Technique(
        id="builtins_restoration",
        name="__builtins__ restoration",
        description=(
            "Recover the real `__builtins__` mapping (via `__globals__`, a loaded "
            "module, or `__import__`) to get back `eval`/`open`/`__import__`."
        ),
        why_it_works=(
            "Sandboxes swap in a reduced builtins; if any reachable object still "
            "references the real builtins, the restriction is undone."
        ),
        restricted_python_note=(
            "RestrictedPython supplies `safe_builtins`/`limited_builtins` without "
            "`__import__`/`open`; the risk is reachability of the real ones."
        ),
    ),
    Technique(
        id="frame_introspection",
        name="generator / frame introspection",
        description=(
            "Use generator or traceback frame objects (`gi_frame`, `f_back`, "
            "`f_globals`, `f_locals`) to read surrounding namespaces."
        ),
        why_it_works=(
            "Frame objects are powerful reflection handles that expose the caller "
            "namespaces and globals."
        ),
        restricted_python_note=(
            "Frame attributes are dunder/underscore-guarded; still a classic "
            "bypass class worth detecting because the attribute names are telltale."
        ),
    ),
    Technique(
        id="format_attribute_access",
        name="str.format attribute access",
        description=(
            "Use `str.format`'s field syntax (e.g. `'{0.__class__}'.format(o)`) "
            "to reach attributes without a normal attribute-access expression."
        ),
        why_it_works=(
            "The format mini-language performs attribute/item access internally, "
            "so it can sidestep naive text-based or expression-based checks."
        ),
        restricted_python_note=(
            "A prime example of why regex detection is insufficient: the access "
            "hides inside a string literal, so AST + runtime guards both matter."
        ),
    ),
    Technique(
        id="import_call",
        name="import / __import__ call",
        description=(
            "Directly `import os` or call `__import__('os')` to reach the system."
        ),
        why_it_works=(
            "If import machinery is left enabled, the sandbox provides no barrier "
            "at all."
        ),
        restricted_python_note=(
            "RestrictedPython removes `__import__` from `safe_builtins` and its "
            "compiler treats `__import__` as an invalid (underscore) name, so both "
            "`import os` and `__import__('os')` fail unless full builtins are wrongly exposed."
        ),
    ),
    Technique(
        id="dangerous_builtin_call",
        name="dangerous builtin call",
        description=(
            "Call a powerful builtin such as `open`, `eval`, `exec`, or `compile` "
            "directly."
        ),
        why_it_works=(
            "These builtins grant filesystem or code-execution power; they are "
            "only harmless if the sandbox removed them from the builtins mapping."
        ),
        restricted_python_note=(
            "RestrictedPython's `safe_builtins` omits `open`/`eval`/`exec`, so "
            "these raise NameError — unless a misconfiguration exposes real builtins."
        ),
    ),
]

TECHNIQUES: Dict[str, Technique] = {t.id: t for t in _TECHNIQUE_LIST}

# Attribute/name tokens that are strong signals of specific techniques. Used by
# the static analyzer to map an observed dunder to a technique id.
DUNDER_TO_TECHNIQUE: Dict[str, str] = {
    "__class__": "subclasses_traversal",
    "__subclasses__": "subclasses_traversal",
    "__bases__": "subclasses_traversal",
    "__base__": "subclasses_traversal",
    "__mro__": "subclasses_traversal",
    "__globals__": "globals_access",
    "__closure__": "globals_access",
    "__builtins__": "builtins_restoration",
    "gi_frame": "frame_introspection",
    "f_globals": "frame_introspection",
    "f_locals": "frame_introspection",
    "f_back": "frame_introspection",
    "cr_frame": "frame_introspection",
}


def technique_ids() -> list[str]:
    """Return all known technique ids (stable order)."""
    return [t.id for t in _TECHNIQUE_LIST]
