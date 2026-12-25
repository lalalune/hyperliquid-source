"""threshold_store_115 static refusal.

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


from threshold_store_115 import collection, make_element, make_obj, recompute  # noqa: E402

def _obj(scan_inline):
    return make_obj(f28=10, f30=20, scan_inline=scan_inline, scan_extra=1)

def test_bad_values_refuse_statically():
    _refuses(lambda: recompute(_obj([_Evil()])))
    _refuses(lambda: recompute(_obj([(0, _Evil())])))
    _refuses(lambda: recompute(_obj([(0, {_EvilStr("x"): 1})])))
    _refuses(lambda: recompute(_obj([(0, {"value": _Evil()})])))

def test_well_formed_unchanged():
    rec = lambda v: (0, make_element(0, v))
    obj = make_obj(f28=10, f30=20,
                   scan_inline=[rec(5), rec(25), rec(30)], scan_extra=3)
    recompute(obj)
    assert collection(obj) == [rec(5)]
    assert obj["f28"] == 25
