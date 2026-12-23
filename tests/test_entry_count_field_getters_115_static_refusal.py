"""entry_count_field_getters_115 static refusal.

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
    for cls in (_Evil, _EvilInt, _EvilStr):
        cls.calls = 0
    try:
        fn()
    except ValueError:
        pass
    else:
        raise AssertionError("malformed value was not refused")
    assert _Evil.calls == 0 and _EvilInt.calls == 0
    assert _EvilStr.calls == 0


from entry_count_field_getters_115 import (  # noqa: E402
    count_getter, field_770_getter, field_1228_getter,
    guarded_field_getter, signed_field_getter)

def test_bad_values_refuse_statically():
    for bad in (_Evil(), _EvilInt(1), _EvilStr("a")):
        _refuses(lambda bad=bad: field_770_getter({"f770": bad}))
        _refuses(lambda bad=bad: signed_field_getter({"f1438": bad}))
        _refuses(lambda bad=bad: count_getter(
            {"sub30": {"begin": bad, "end": 0x1050}}))
        _refuses(lambda bad=bad: guarded_field_getter(
            {"ptr": bad, "sentinel": 0x2000}))

def test_well_formed_unchanged():
    assert count_getter({"sub30": {"begin": 0x1000, "end": 0x1050}}) == (1, 5)
    assert signed_field_getter({"f1438": 0xFFFFFFFF}) == (1, -1)
    assert field_770_getter({"f770": 42}) == (1, 42)
    assert field_1228_getter({"f1228": 42}) == (1, 42)
    assert guarded_field_getter({"ptr": 0x2000, "sentinel": 0x2000}) == (1, 0)
    assert guarded_field_getter(
        {"ptr": 0x3000, "sentinel": 0x2000, "field30": 7}) == (1, 7)
