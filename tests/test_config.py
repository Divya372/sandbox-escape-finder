"""Config validation tests."""

import pytest

from sandbox_escape_finder import load_config
from sandbox_escape_finder.config import Config, ConfigError


def test_defaults():
    cfg = load_config(None)
    assert isinstance(cfg, Config)
    assert 0.0 <= cfg.min_confidence <= 1.0
    assert cfg.seed == 0


def test_rejects_non_dict():
    with pytest.raises(ConfigError):
        load_config([1, 2, 3])


def test_rejects_unknown_key():
    with pytest.raises(ConfigError):
        load_config({"not_a_real_key": 1})


def test_rejects_bad_confidence():
    with pytest.raises(ConfigError):
        load_config({"min_confidence": 5})
    with pytest.raises(ConfigError):
        load_config({"min_confidence": "high"})


def test_rejects_unknown_technique():
    with pytest.raises(ConfigError):
        load_config({"enabled_techniques": ["does_not_exist"]})


def test_rejects_bad_seed():
    with pytest.raises(ConfigError):
        load_config({"seed": "zero"})


def test_rejects_bad_timeout():
    with pytest.raises(ConfigError):
        load_config({"subprocess_timeout": 0})


def test_extra_payloads_validation():
    with pytest.raises(ConfigError):
        load_config({"extra_payloads": [{"technique": "import_call"}]})  # missing code
    cfg = load_config({"extra_payloads": [{"code": "import os", "technique": "import_call"}]})
    assert len(cfg.extra_payloads) == 1


def test_config_roundtrips_to_dict():
    cfg = load_config({"seed": 7, "min_confidence": 0.6})
    d = cfg.to_dict()
    assert d["seed"] == 7
    assert d["min_confidence"] == 0.6
