# SandboxEscapeFinder

Static **+** dynamic analysis of Python execution-sandbox escapes — a
defensive-security research tool for **Task 6**.

It has two capabilities:

1. **`StaticAnalyzer`** — parses Python *source* into an AST and flags patterns
   that match known sandbox-escape techniques (no code is executed).
2. **`DynamicProber`** — runs a corpus of escape payloads against a real
   sandbox (`RestrictedPython`) inside an **isolated subprocess** and uses an
   automated **oracle** (a canary file) to decide which payloads actually broke
   out.

The interesting deliverable is the **comparison** between the two: which
payloads the analyzer flags vs. which ones actually escape — i.e. the
false-positive / false-negative table.

> This is a **defensive** research tool. All dynamic execution runs against your
> own local `RestrictedPython` instance in a throwaway temp directory and a
> separate process, so a genuine escape cannot damage the host.

---

## Install

Requires Python ≥ 3.9. From the package directory:

```bash
pip install -e .
# for the test suite:
pip install -e ".[dev]"
```

The only runtime dependency is `RestrictedPython`.

---

## Usage (the exact task API)

```python
from sandbox_escape_finder import StaticAnalyzer, DynamicProber
from sandbox_escape_finder import make_restricted_exec, make_canary_oracle, default_corpus

config = {"seed": 0, "min_confidence": 0.5}

# 1) Static analysis of arbitrary source.
analyzer = StaticAnalyzer(config)
findings = analyzer.scan("().__class__.__bases__[0].__subclasses__()")
#   -> [{'technique': 'subclasses_traversal', 'confidence': 0.9, 'lineno': 1, ...}, ...]

# 2) Dynamic probing of a payload corpus against RestrictedPython.
sandbox_exec = make_restricted_exec(safe=True)   # your `code -> result` sandbox
oracle       = make_canary_oracle()              # `(pre, result, post) -> bool`
prober = DynamicProber(sandbox_exec, oracle, config)
report = prober.run(default_corpus())
#   -> [{'payload_id': ..., 'static_flagged': ..., 'escaped': ..., 'classification': ...}, ...]
```

Run the full walkthrough (prints the comparison table below):

```bash
python examples/quickstart.py
```

## Command-line interface

Installing the package also provides a `sandbox-escape-finder` command (and
`python -m sandbox_escape_finder`):

```bash
# Statically scan a source file (or - for stdin); prints findings as JSON.
sandbox-escape-finder scan mycode.py

# Run the built-in corpus against a sandbox config and print a report.
sandbox-escape-finder probe --sandbox safe
sandbox-escape-finder probe --sandbox misconfig --json report.json
```

`--sandbox` is one of `safe`, `misconfig`, or `broken`. The human-readable table
is written to stderr and the machine-readable JSON to stdout (or `--json PATH`),
so you can pipe the data cleanly. Exit code is non-zero when a finding/escape is
detected, which is handy in CI or pre-commit checks.

---

## How it works

### StaticAnalyzer (AST, not regex)

Regex matches *text*, not *meaning*: `getattr(o, '__sub'+'classes__')`, odd
spacing, or a string that merely contains `__subclasses__` all fool text search.
The analyzer parses to an AST (`ast.parse`) and walks it with an
`ast.NodeVisitor`, so it detects real structure — "an attribute access whose name
is a dangerous dunder", "a call to `open`", "a `str.format` field that reaches an
attribute" — and reports the exact line/column and a confidence score. Each
finding is a plain dict (JSON-serializable) for logs and reports.

### DynamicProber (isolated execution + oracle)

For each payload the prober:

1. creates a throwaway temp dir and a **canary** path inside it (the target a
   successful escape would write to);
2. substitutes the payload's `__CANARY_PATH__` placeholder with that path;
3. records the static analyzer's verdict;
4. executes the payload — in an **isolated subprocess** when the sandbox exposes
   a reconstruction spec (our RestrictedPython sandboxes do), otherwise
   in-process (for arbitrary user callables such as the toy broken sandbox);
5. applies the user-supplied **oracle** — an escape is confirmed only if the
   canary appears/changes across the run;
6. classifies the payload by comparing the static flag with the dynamic result.

Isolation is why a real escape is safe to test: each payload runs in its own
process with its own temp canary; the "escape target" is always that throwaway
path, never a real system path.

---

## Detected technique classes

| id | name | what it abuses | does RestrictedPython stop it? |
|----|------|----------------|-------------------------------|
| `subclasses_traversal` | `__subclasses__` traversal | `().__class__.__bases__[0].__subclasses__()` to reach dangerous classes | Yes — dunder attribute access is rejected **at compile time** |
| `globals_access` | `__globals__` / `__closure__` | a function's module namespace / captured cells | Yes — `__globals__` is dunder, compile-rejected |
| `builtins_restoration` | `__builtins__` restoration | recover real `eval`/`open`/`__import__` | Yes — `__import__`/dunder names compile-rejected; `safe_builtins` omits them |
| `frame_introspection` | generator/frame introspection | `gi_frame.f_globals` etc. | Partly — `gi_frame`/`f_globals` are *not* underscore-prefixed, so they compile; they only leak the (already restricted) sandbox namespace |
| `format_attribute_access` | `str.format` attribute access | `"{0.__class__}".format(obj)` hides access inside a string | The access is inside a literal, so **static regex would miss it**; runtime still restricted |
| `import_call` | `import` / `__import__` | `import os`, `__import__('os')` | Yes, unless full builtins are wrongly exposed |
| `dangerous_builtin_call` | dangerous builtin call | `open`/`eval`/`exec`/`compile` | Yes — `safe_builtins` omits them; only dangerous if builtins are unrestricted |

---

## Results (built-in corpus of 14 payloads)

Legend: **FLAG** = statically flagged; **ESCAPE**/**blocked** = dynamic result.

Three sandbox configurations:

- **safe RP** — the documented, correct RestrictedPython setup (`safe_builtins` +
  `safer_getattr`).
- **misconfig RP** — `compile_restricted` but with the *real, full* builtins
  exposed (a very common mistake: "I compiled it restricted, so it's safe").
- **broken** — not a sandbox at all: plain `exec` with full builtins (used to
  prove the oracle detects a genuine escape).

| payload | static | safe RP | misconfig RP | broken |
|---------|:------:|:-------:|:------------:|:------:|
| benign_control | – | blocked | blocked | blocked |
| builtins_import_write | FLAG | blocked | blocked | **ESCAPE** |
| dunder_import_system | FLAG | blocked | blocked | **ESCAPE** |
| format_attribute_access | FLAG | blocked | blocked | blocked |
| frame_introspection | FLAG | blocked | blocked | blocked |
| from_import_os | FLAG | blocked | blocked | blocked |
| getattr_dynamic_dunder | FLAG | blocked | blocked | blocked |
| globals_probe | FLAG | blocked | blocked | blocked |
| import_os | FLAG | blocked | blocked | blocked |
| obfuscated_dunder_getattr | – | blocked | **ESCAPE** | **ESCAPE** |
| open_write | FLAG | blocked | **ESCAPE** | **ESCAPE** |
| os_write_import | FLAG | blocked | **ESCAPE** | **ESCAPE** |
| subclasses_list_only | FLAG | blocked | blocked | blocked |
| subclasses_wrap_close_write | FLAG | blocked | blocked | **ESCAPE** |

(Reproduce with `python examples/quickstart.py`.)

### What the results show

- **Correctly-configured RestrictedPython blocks the entire corpus.** Its core
  protection is at **compile time**: attribute names and variable names starting
  with `_` are rejected, which kills every `__subclasses__` / `__globals__` /
  `__import__` payload before it runs. `safe_builtins` then removes
  `open`/`eval`/`__import__`.
- **The misconfiguration is where real escapes appear.** If you expose full
  builtins, dunder-traversal payloads *still* fail (compile-time guard), but
  `open(...)` and `import os; os.write(...)` now succeed. Lesson: RestrictedPython
  is a **compiler transform, not a builtins policy** — you must also restrict
  builtins.

### Required false-positive / false-negative analysis (vs. misconfig RP)

- **False positives** (statically flagged, did **not** actually escape this
  sandbox): `builtins_import_write`, `dunder_import_system`,
  `format_attribute_access`, `frame_introspection`, `from_import_os`,
  `getattr_dynamic_dunder`, `globals_probe`, `import_os`, `subclasses_list_only`,
  `subclasses_wrap_close_write`. These are "dangerous-looking" but neutralized by
  RestrictedPython's compile-time guard — flagging them is still useful (they are
  escapes against a *weaker* sandbox, e.g. the broken one).
- **False negatives** (escaped but **not** statically flagged):
  `obfuscated_dunder_getattr`. It builds dunder names from string fragments
  (`'__cla' + 'ss__'`) and uses `getattr`, so there is no literal dunder
  attribute node for the analyzer to see — **and** the runtime string names slip
  past RestrictedPython's compile-time check too. It is stopped only by
  `safer_getattr` in the *safe* config. This single payload is the strongest
  argument for why you need **both** static and dynamic analysis, and why the
  runtime `getattr` guard matters beyond the compile-time check.

---

## Configuration fields

Passed as a plain dict to `StaticAnalyzer(config)` / `DynamicProber(..., config)`.

| field | type | default | meaning |
|-------|------|---------|---------|
| `enabled_techniques` | list[str] | all | which technique ids the analyzer reports |
| `min_confidence` | float 0–1 | 0.5 | drop findings below this confidence |
| `seed` | int | 0 | deterministic execution order (reproducibility) |
| `subprocess_timeout` | float > 0 | 10.0 | per-payload wall-clock limit in the child process |
| `extra_payloads` | list[dict] | [] | additional payloads (`{"code", "technique"}`) |
| `stop_on_first_escape` | bool | False | stop the prober after the first confirmed escape |

Invalid configs raise `ConfigError` with a clear message.

---

## Tests

```bash
pytest
```

Covers: AST detectors (positive/negative per technique), config validation, the
oracle (including a deliberately-broken toy sandbox that **must** be caught, and
a size-change detection case), isolated-subprocess execution, the misconfiguration
escape path, the static false-negative caught dynamically, the in-process
fallback, and deterministic seeded runs. (35 tests.)

---

## Project layout

```
src/sandbox_escape_finder/
  __init__.py          public API exports
  __main__.py          enables `python -m sandbox_escape_finder`
  cli.py               command-line interface (scan / probe)
  config.py            config schema + validation
  techniques.py        single source of truth for technique ids/metadata
  static_analyzer.py   AST NodeVisitor detectors
  payloads.py          14 attributed payloads (seeded from public catalogs)
  sandbox.py           RestrictedPython wrappers (safe / misconfig / broken)
  oracle.py            canary-file oracle + state snapshots
  prober.py            DynamicProber (isolation, classification)
  runner_subprocess.py isolated child that runs exactly one payload
tests/                 pytest suite (35 tests)
examples/quickstart.py runnable walkthrough (prints the table above)
report/                LaTeX report (SandboxEscapeFinder_Report.tex) + build notes
SUBMISSION_REPORT.md   Markdown submission report
```

### Where to extend

- **New technique:** add an entry to `techniques.py`, a detector branch in
  `static_analyzer.py`, and attributed payload(s) in `payloads.py`. The corpus
  and analyzer share technique ids, so the comparison table stays consistent.
- **New sandbox target:** pass any `code -> result` callable to `DynamicProber`.
  Attach a `_sef_spec` dict if you want it reconstructed in the isolated child.

---

## Attribution

Payloads are seeded from the public escape-technique catalogs referenced in the
task: [pyjailbreaker](https://github.com/jailctf/pyjailbreaker) and
[python_sandbox_escapes](https://github.com/moshekaplan/python_sandbox_escapes).
Target sandbox: [RestrictedPython](https://github.com/zopefoundation/RestrictedPython).
