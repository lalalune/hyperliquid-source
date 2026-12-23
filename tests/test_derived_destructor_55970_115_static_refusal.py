"""derived_destructor_55970_115 static refusal.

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

from derived_destructor_55970_115 import (  # noqa: E402
    BASE_VPTR, Obj, Ref, complete_destroy, deleting_destroy)

def test_bad_values_refuse_statically():
    _refuses(lambda: complete_destroy(
        Obj((True, [(True, _Evil())], 0))))
    _refuses(lambda: complete_destroy(
        Obj((True, [], _EvilInt(0)))))
    _refuses(lambda: complete_destroy(
        Obj((True, [(True, _EvilStr("5"))], 0))))
    ref = Ref("r", strong=1)
    ref.strong = _Evil()
    _refuses(lambda: complete_destroy(
        Obj((False, [], 0), ptr38=ref)))
    obj = Obj((False, [], 0))
    del obj.vec
    _refuses(lambda: complete_destroy(obj))

def test_well_formed_unchanged():
    a = complete_destroy(Obj((True, [], 0)))
    assert a.frees == [("buffer", 0)] and a.vptr == BASE_VPTR
    b = deleting_destroy(Obj((True, [(True, 10)], 64)))
    assert b.frees == [("elem", 0, 11), ("buffer", 64),
                       ("self", 0x48)] and b.self_freed
