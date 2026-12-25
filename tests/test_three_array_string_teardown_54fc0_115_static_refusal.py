"""Static refusal for tools/three_array_string_teardown_54fc0_115.py.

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

def _refuses(fn):
    _Evil.calls = 0
    _EvilInt.calls = 0
    _EvilStr.calls = 0
    try:
        fn()
    except ValueError:
        pass
    else:
        raise AssertionError("malformed value was not refused")
    assert _Evil.calls == 0 and _EvilInt.calls == 0
    assert _EvilStr.calls == 0

from three_array_string_teardown_54fc0_115 import teardown  # noqa: E402

def _holder(a):
    return {"A": a, "B": (False, [], 0), "C": (False, [], 0)}

def test_bad_values_refuse_statically():
    _refuses(lambda: teardown(_Evil()))
    _refuses(lambda: teardown(_holder(_Evil())))
    _refuses(lambda: teardown(_holder((_Evil(), [], 0))))
    _refuses(lambda: teardown(_holder((True, _Evil(), 0))))
    _refuses(lambda: teardown(_holder((True, [_Evil()], 64))))
    _refuses(lambda: teardown(_holder((True, [(_Evil(), 1)], 64))))
    _refuses(lambda: teardown(
        _holder((True, [(True, _EvilInt(1))], 64))))

def test_well_formed_unchanged():
    assert teardown(_holder(
        (True, [(True, 4), (False, 999)], 64))) == [
        ("elem", "A", 0, 5), ("buffer", "A", 64)]
    assert teardown(_holder((False, [], 0))) == []
