# SandboxEscapeFinder — Submission Report

**Task:** #6 — Static + Dynamic Escape Finder for Python Sandboxes
**Author:** Divya Soni
**Target sandbox:** `RestrictedPython`
**Language / runtime:** Python ≥ 3.9 (developed on 3.11)
**Status:** installable package, 35 passing tests, runnable end-to-end and via a CLI

---

## 1. Summary

`SandboxEscapeFinder` evaluates how robust a Python execution sandbox is against
well-known escape techniques. It does this two ways and compares them:

1. **Static analysis** — an AST-based scanner that flags source code matching
   known escape-technique classes, without executing anything.
2. **Dynamic probing** — a runner that executes a corpus of escape payloads
   against a real `RestrictedPython` sandbox **inside an isolated subprocess**,
   and uses an automated **canary-file oracle** to determine which payloads
   actually broke out.

The headline deliverable is the **agreement/disagreement** between the two —
false positives (flagged but harmless against a given sandbox) and false
negatives (escaped but not flagged) — which is exactly what tells you where a
purely static or purely dynamic approach would mislead you.

This is a **defensive** research tool: all dynamic execution targets a local
sandbox instance in a throwaway temporary directory inside a separate process,
so a genuine escape cannot affect the host.

---

## 2. Public API (matches the task specification exactly)

```python
from sandbox_escape_finder import StaticAnalyzer, DynamicProber

analyzer = StaticAnalyzer(config)
findings = analyzer.scan(source_code)          # -> list[dict]

prober = DynamicProber(sandbox_exec, oracle, config)
report = prober.run(payload_corpus)            # -> list[dict]
```

`sandbox_exec` is a `code:str -> result` callable; `oracle` is a
`(pre_state, exec_result, post_state) -> bool` callable; both are **injected**,
so a reviewer can plug in a different sandbox or a different escape definition
without touching the core.

---

## 3. How to run

```bash
pip install -e .            # install (only dependency: RestrictedPython)
pip install -e ".[dev]"     # + pytest for the test suite

pytest                      # 35 tests
python examples/quickstart.py   # end-to-end walkthrough + results table

# command-line interface:
sandbox-escape-finder scan path/to/code.py
sandbox-escape-finder probe --sandbox misconfig --json report.json
```

---

## 4. Design and architecture

```
source code ─────────────────> StaticAnalyzer.scan() ──> findings

payload corpus + config ─────> DynamicProber.run():
    per payload:
      1. create throwaway temp dir + canary path
      2. substitute __CANARY_PATH__ placeholder
      3. record static verdict (reuses StaticAnalyzer)
      4. execute in isolated subprocess ──> runner_subprocess ──> sandbox_exec
      5. oracle(pre, result, post) -> escaped?
      6. classify (static flag vs. actual escape)
    ──> report
```

**Module responsibilities**

| Module | Responsibility |
|--------|----------------|
| `techniques.py` | Single source of truth for the 7 technique classes (id, description, why it works, whether RestrictedPython stops it). Both the analyzer and the corpus reference these ids, so the comparison is always apples-to-apples. |
| `config.py` | Typed, validated, data-driven config (`Config` + `load_config`); fails loudly on bad input. |
| `static_analyzer.py` | `ast.NodeVisitor` that flags techniques and reports the exact source location + a confidence score. |
| `payloads.py` | 14 attributed payloads seeded from public catalogs, incl. inspection-only, a benign control, and an obfuscated evasion. |
| `sandbox.py` | Three `RestrictedPython` wrappers: correct, misconfigured, and deliberately-broken. |
| `oracle.py` | Canary-file oracle + filesystem state snapshots. |
| `runner_subprocess.py` | Isolated child that runs exactly one payload and reports observable states. |
| `prober.py` | `DynamicProber` — orchestration, isolation, classification. |
| `cli.py` / `__main__.py` | Command-line interface (`scan`, `probe`). |

**Key design decisions (and why)**

- **AST over regex.** Regex matches text and is defeated by obfuscation, spacing,
  or strings that merely contain the words. The AST is the real parsed structure,
  enabling precise detection ("attribute access to a dangerous dunder") with
  exact line/column and far fewer false hits.
- **Dependency injection of `sandbox_exec` and `oracle`.** This matches the task
  API and makes the tool extensible and testable — the test suite injects a
  deliberately-broken sandbox to prove the oracle actually fires.
- **Subprocess isolation.** Each payload runs in its own process with its own
  temp canary; this both contains a real escape and lets the prober enforce a
  timeout on hung/heavy payloads.
- **Canary-file oracle.** An escape is confirmed only by an objective,
  out-of-sandbox side effect (a file created/modified outside the allowed area),
  not by eyeballing output — so a test can assert on it.
- **Everything config-driven and JSON-serializable.** Reproducible runs (via
  `seed`), easy logging, and clean CLI piping.

---

## 5. Detected technique classes

| id | technique | does RestrictedPython stop it? |
|----|-----------|--------------------------------|
| `subclasses_traversal` | `().__class__.__bases__[0].__subclasses__()` | Yes — dunder attribute access rejected at **compile time** |
| `globals_access` | function `__globals__` / `__closure__` | Yes — `__globals__` is dunder, compile-rejected |
| `builtins_restoration` | recover real `eval`/`open`/`__import__` | Yes — `__import__`/dunder rejected; `safe_builtins` omits them |
| `frame_introspection` | generator `gi_frame.f_globals` | Names are not underscore-prefixed, so they compile; only leak the already-restricted namespace |
| `format_attribute_access` | `"{0.__class__}".format(x)` | Access hidden in a string literal — why AST + runtime guards both matter |
| `import_call` | `import os` / `__import__('os')` | Yes, unless full builtins are wrongly exposed |
| `dangerous_builtin_call` | `open`/`eval`/`exec`/`compile` | Yes — `safe_builtins` omits them; dangerous only if builtins are unrestricted |

---

## 6. Results (built-in corpus of 14 payloads)

Three sandbox configurations:

- **safe RP** — correct setup (`safe_builtins` + `safer_getattr`).
- **misconfig RP** — `compile_restricted` but with the **real, full** builtins
  exposed (a very common mistake).
- **broken** — not a sandbox: plain `exec` (used to prove the oracle detects a
  real escape).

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

### Findings

1. **Correctly-configured RestrictedPython blocks the entire corpus.** Its
   primary defense is at **compile time**: it rejects attribute and variable
   names starting with `_`, which neutralizes every `__subclasses__` /
   `__globals__` / `__import__` payload before execution; `safe_builtins` then
   removes `open`/`eval`/`__import__`.
2. **The danger is misconfiguration.** With full builtins exposed, dunder
   traversal still fails (compile-time guard), but `open(...)` and
   `import os; os.write(...)` succeed. Lesson: *RestrictedPython is a compiler
   transform, not a builtins policy.*

### Required false-positive / false-negative analysis (vs. misconfig RP)

- **False positives** (flagged, did not escape this sandbox): the import/dunder
  payloads whose tricks are neutralized by the compile-time guard. Flagging them
  is still useful — they *do* escape a weaker sandbox (see the "broken" column).
- **False negative** (escaped, not flagged): `obfuscated_dunder_getattr`. It
  builds dunder names from string fragments (`'__cla' + 'ss__'`) and uses
  `getattr`, so there is no literal dunder node for the analyzer to see — and the
  runtime string names also slip past RestrictedPython's compile-time check. It
  is stopped only by `safer_getattr` in the safe config. **This single payload is
  the strongest argument for combining static and dynamic analysis.**

---

## 7. Testing

`pytest` runs 35 tests across four files:

- **`test_config.py`** — validation (defaults, wrong types, unknown keys,
  bad ranges, extra-payload schema, round-trip).
- **`test_static_analyzer.py`** — one positive per technique, benign/`__future__`
  code stays quiet, the obfuscated snippet confirmed as a false negative, syntax
  errors reported not raised, confidence filtering, technique disabling.
- **`test_oracle.py`** — oracle detects a real escape on the broken sandbox
  (proves it is not a no-op), no escape on benign input, pure-function semantics,
  size-change detection, and safe RP blocks the whole corpus.
- **`test_end_to_end.py`** — report shape + isolation flag, misconfiguration
  escapes, the false negative caught dynamically, in-process fallback,
  deterministic seeded runs, `stop_on_first_escape`, and **subprocess timeout
  enforcement**.

---

## 8. Assumptions, scope, and limitations (stated honestly)

- **Static analysis is intentionally conservative.** It detects the *named*
  technique classes; runtime-constructed names, encodings (`chr`/`base64`), and
  novel gadgets are out of scope by design — which is precisely why the dynamic
  prober exists. The false negative in the corpus documents this boundary.
- **The oracle detects one concrete effect** — a canary file created/modified
  outside the sandbox. Other escape effects (network egress, environment
  mutation) would need additional oracles; the oracle is pluggable to allow that.
- **Isolation is process-level, not OS-level.** A subprocess with a throwaway
  temp dir contains the payloads in this corpus safely, but it is not a security
  boundary against a determined attacker (no seccomp/containers). For adversarial
  research the next step would be a container or gVisor sandbox around the child.
- **Results are Python-version sensitive.** The `object.__subclasses__()` gadget
  set changes between interpreter versions; the corpus searches by class name
  (`_wrap_close`) rather than a fixed index to stay robust, and was validated on
  CPython 3.11.

---

## 9. Suggested next steps / extensions

If this direction is useful for the group, natural extensions are:

1. **Stronger isolation** for the dynamic prober (container / gVisor / seccomp)
   so genuinely adversarial payloads can be run safely.
2. **More oracles**: network-egress detection, environment/`sys.modules`
   mutation, resource-exhaustion — selectable via config.
3. **Broader corpus** auto-imported from the public catalogs, with provenance
   metadata, and mutation/fuzzing of payloads to probe for novel escapes.
4. **More targets**: adapters for other sandboxes (PyPy sandbox, `seccomp`-based
   runners, WASM/Pyodide) behind the same `sandbox_exec` interface.
5. **Data-flow-aware static analysis** to catch obfuscated dunder construction
   (track string concatenation feeding `getattr`), shrinking the false-negative
   gap.
6. **CI integration** (GitHub Actions running `pytest` + `ruff`/`mypy`) and a
   coverage gate.

---

## 10. What I can explain in the meeting

- The full module layout and why each responsibility is separated.
- Line-by-line behavior of the AST visitor and every detector.
- Why RestrictedPython's protection is primarily compile-time, and precisely why
  each payload does or does not escape each configuration.
- The isolation and oracle design, and their failure modes.
- How I would extend the tool to a new technique, a new sandbox, or a new oracle.

---

*Files: `README.md` (usage + full technique/results tables), `CODE_EXPLANATION.md`
(a per-file walkthrough), `examples/quickstart.py` (reproduces the results), and
the `tests/` suite.*
