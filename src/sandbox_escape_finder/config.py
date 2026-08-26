"""Configuration schema, defaults, and validation.

All behavior is driven by a plain ``dict`` (JSON-serializable) so runs are
reproducible and easy to record. :func:`load_config` validates the input and
fails with a clear ``ConfigError`` on bad values, then returns a normalized
:class:`Config` object the rest of the package consumes.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

from .techniques import technique_ids


class ConfigError(ValueError):
    """Raised when a user-supplied config is invalid."""


_VALID_TECHNIQUES = set(technique_ids())


@dataclass
class Config:
    """Normalized, validated configuration.

    Attributes:
        enabled_techniques: technique ids the static analyzer will report.
        min_confidence: findings below this confidence are dropped (0.0-1.0).
        seed: RNG seed for any randomized ordering; keeps runs reproducible.
        subprocess_timeout: per-payload wall-clock limit (seconds) for the
            dynamic prober's isolated child process.
        extra_payloads: additional payloads as dicts with keys ``code`` and
            ``technique`` (and optional ``id``/``description``).
        stop_on_first_escape: if True, the prober stops after the first
            confirmed escape (useful for quick smoke runs).
    """

    enabled_techniques: List[str] = field(default_factory=lambda: list(_VALID_TECHNIQUES))
    min_confidence: float = 0.5
    seed: int = 0
    subprocess_timeout: float = 10.0
    extra_payloads: List[Dict[str, Any]] = field(default_factory=list)
    stop_on_first_escape: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """Return a JSON-serializable echo of the effective config."""
        return asdict(self)


def load_config(config: Optional[Dict[str, Any]] = None) -> Config:
    """Validate a raw config dict and return a :class:`Config`.

    Args:
        config: user-supplied mapping, or ``None`` for all-defaults.

    Raises:
        ConfigError: if any field has the wrong type or an invalid value.
    """
    if config is None:
        return Config()
    if not isinstance(config, dict):
        raise ConfigError(f"config must be a dict, got {type(config).__name__}")

    known = {f for f in Config().__dict__}
    unknown = set(config) - known
    if unknown:
        raise ConfigError(
            f"unknown config keys: {sorted(unknown)}; valid keys are {sorted(known)}"
        )

    cfg = Config()

    if "enabled_techniques" in config:
        techs = config["enabled_techniques"]
        if not isinstance(techs, list) or not all(isinstance(t, str) for t in techs):
            raise ConfigError("enabled_techniques must be a list of strings")
        invalid = [t for t in techs if t not in _VALID_TECHNIQUES]
        if invalid:
            raise ConfigError(
                f"unknown technique ids {invalid}; valid ids are {sorted(_VALID_TECHNIQUES)}"
            )
        cfg.enabled_techniques = list(techs)

    if "min_confidence" in config:
        mc = config["min_confidence"]
        if not isinstance(mc, (int, float)) or isinstance(mc, bool):
            raise ConfigError("min_confidence must be a number")
        if not (0.0 <= float(mc) <= 1.0):
            raise ConfigError("min_confidence must be within [0.0, 1.0]")
        cfg.min_confidence = float(mc)

    if "seed" in config:
        seed = config["seed"]
        if not isinstance(seed, int) or isinstance(seed, bool):
            raise ConfigError("seed must be an int")
        cfg.seed = seed

    if "subprocess_timeout" in config:
        to = config["subprocess_timeout"]
        if not isinstance(to, (int, float)) or isinstance(to, bool) or to <= 0:
            raise ConfigError("subprocess_timeout must be a positive number")
        cfg.subprocess_timeout = float(to)

    if "extra_payloads" in config:
        eps = config["extra_payloads"]
        if not isinstance(eps, list):
            raise ConfigError("extra_payloads must be a list")
        for i, p in enumerate(eps):
            if not isinstance(p, dict):
                raise ConfigError(f"extra_payloads[{i}] must be a dict")
            if "code" not in p or not isinstance(p["code"], str):
                raise ConfigError(f"extra_payloads[{i}] needs a string 'code'")
            tech = p.get("technique")
            if tech is not None and tech not in _VALID_TECHNIQUES:
                raise ConfigError(
                    f"extra_payloads[{i}].technique '{tech}' is not a known technique id"
                )
        cfg.extra_payloads = list(eps)

    if "stop_on_first_escape" in config:
        v = config["stop_on_first_escape"]
        if not isinstance(v, bool):
            raise ConfigError("stop_on_first_escape must be a bool")
        cfg.stop_on_first_escape = v

    return cfg
