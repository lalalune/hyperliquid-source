"""systemclock_installers_115 static refusal.

Refusals formatted the rejected value with %r, invoking its
__repr__: a raising repr replaced the refusal exception with its
own, and any repr side effect ran on the refusal path.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

class _Evil:
    calls = 0
    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")

class _EvilInt(int):
    calls = 0
    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")

class _EvilStr(str):
    calls = 0
    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")

def _refuses(fn, exc=ValueError):
    for cls in (_Evil, _EvilInt, _EvilStr):
        cls.calls = 0
    try:
        fn()
    except exc:
        pass
    else:
        raise AssertionError("malformed value was not refused")
    assert _Evil.calls == 0 and _EvilInt.calls == 0
    assert _EvilStr.calls == 0


from systemclock_installers_115 import (  # noqa: E402
    OptionsVector, Registry, ThunkFunction, manager_dispatch)

def test_bad_values_refuse_statically():
    _refuses(lambda: OptionsVector().append(_EvilStr("x"), 1, 2))
    _refuses(lambda: OptionsVector().append(_Evil(), 1, 2))
    _refuses(lambda: manager_dispatch(0, None, None, _EvilInt(1)))
    _refuses(lambda: Registry().insert(
        _EvilStr("MockEnv"), ThunkFunction(0x5FCC5D0, 0x5FCD5B0)))
    _refuses(lambda: Registry().insert(
        _Evil(), ThunkFunction(0x5FCC5D0, 0x5FCD5B0)))

def test_well_formed_unchanged():
    vec = OptionsVector()
    rec = vec.append("x" * 16, "a", 1)
    assert rec == {"name": "x" * 16, "ptr1": "a", "ptr2": 1, "heap": True}
    dest = ThunkFunction(0x5FCC600, 0x5FCF450)
    assert manager_dispatch(0x5FCC600, dest, "src", 1) == 0
    assert dest.storage == "src"
