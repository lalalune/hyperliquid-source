"""fallback_lookup_52b60_115 static refusal.

Refusals formatted the rejected value with %r, invoking its
__repr__: a raising repr replaced the ValueError with its own
exception, and any repr side effect ran on the refusal path.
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

class _EvilFloat(float):
    calls = 0
    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")

def _refuses(fn):
    for cls in (_Evil, _EvilInt, _EvilStr, _EvilFloat):
        cls.calls = 0
    try:
        fn()
    except ValueError:
        pass
    else:
        raise AssertionError("malformed value was not refused")
    assert _Evil.calls == 0 and _EvilInt.calls == 0
    assert _EvilStr.calls == 0 and _EvilFloat.calls == 0


from fallback_lookup_52b60_115 import fallback_lookup  # noqa: E402

def test_bad_values_refuse_statically():
    obj = {"array_0xd10": [0x8000], "default_0xd08": 0x9000}
    miss = lambda q, i: None  # noqa: E731
    for bad in (_EvilInt(1), _EvilFloat(1.0)):
        # Query spelling, callee-result slot, object slot.
        _refuses(lambda bad=bad: fallback_lookup(obj, bad, 0, miss))
        _refuses(lambda bad=bad: fallback_lookup(
            obj, "q", 0, lambda q, i: bad))
        _refuses(lambda bad=bad: fallback_lookup(bad, "q", 0, miss))
        # Array-entry and default slots.
        _refuses(lambda bad=bad: fallback_lookup(
            {"array_0xd10": [bad], "default_0xd08": 0x9000},
            "q", 0, miss))
        _refuses(lambda bad=bad: fallback_lookup(
            {"array_0xd10": [None], "default_0xd08": bad},
            "q", 0, miss))

def test_well_formed_unchanged():
    obj = {"array_0xd10": [0x8000], "default_0xd08": 0x9000}
    assert fallback_lookup(obj, "q", 0, lambda q, i: 0x6000) == 0x6000
    assert fallback_lookup(obj, "q", 0, lambda q, i: None) == 0x8000
    obj = {"array_0xd10": [None], "default_0xd08": 0x9000}
    assert fallback_lookup(obj, "q", 0, lambda q, i: None) == 0x9000
