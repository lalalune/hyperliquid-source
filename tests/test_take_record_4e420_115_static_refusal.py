"""take_record_4e420_115 static refusal.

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


from take_record_4e420_115 import Record, Source, move_assign, run  # noqa: E402

def _hooks():
    return [lambda *args: None] * 7

def test_bad_values_refuse_statically():
    for bad in (_EvilInt(1), _EvilFloat(1.0), _EvilStr("slot")):
        _refuses(lambda bad=bad: run(
            Record(), Source(slot=bad), *_hooks()))
        _refuses(lambda bad=bad: move_assign(
            Record(pointer=bad), Record(value=2), lambda p: None))
        _refuses(lambda bad=bad: move_assign(
            Record(), Record(value=2, pointer=bad), lambda p: None))
    src = Record(value=2)
    del src.value
    _refuses(lambda: move_assign(Record(), src, lambda p: None))

def test_well_formed_unchanged():
    calls = []
    dest = Record(value=1, flags=1, pointer="old-dest")
    src = Record(value=2, flags=2, pointer="new")
    move_assign(dest, src, lambda p: calls.append(p))
    assert (dest.value, dest.flags, dest.pointer) == (2, 2, "new")
    assert (src.value, src.flags, src.pointer) == (0, 0, None)
    assert calls == ["old-dest"]
