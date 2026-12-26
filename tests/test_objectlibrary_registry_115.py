import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "objectlibrary_registry_115",
    Path(__file__).resolve().parents[1] / "tools" / "objectlibrary_registry_115.py")
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


def test_default_returns_the_same_singleton():
    first = mod.ObjectLibrary.default()
    second = mod.ObjectLibrary.default()
    assert first is second


def test_registration_via_one_default_is_visible_via_another():
    first = mod.ObjectLibrary.default()
    before = mod.ObjectLibrary.default().count()
    first.insert("SingletonProbeEnv", "Env", "ProbeFactory")
    after = mod.ObjectLibrary.default().count()
    assert after[1] == before[1] + 1
