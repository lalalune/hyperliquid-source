"""node115_dispatch_construct static refusal.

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


from node115_dispatch_construct import FAILURES, check  # noqa: E402

def test_bad_values_refuse_statically():
    _refuses(lambda: check(_EvilStr("x"), True))
    _refuses(lambda: check(_Evil(), True))
    _refuses(lambda: check("x", _Evil()))
    _refuses(lambda: check("x", True, _EvilStr("d")))
    _refuses(lambda: check("x", True, _Evil()))

def test_well_formed_unchanged():
    saved = list(FAILURES)
    try:
        check("valid", True, "d")
        assert FAILURES == saved
    finally:
        FAILURES[:] = saved
