"""last_slot_scan_52bb0_115 static refusal.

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


from last_slot_scan_52bb0_115 import last_slot_scan  # noqa: E402

def _never(idx):
    raise AssertionError("fallback must not be called")

def _never_count(count):
    raise AssertionError("fallback must not be called")

def test_bad_values_refuse_statically():
    _refuses(lambda: last_slot_scan(_EvilInt(2), [], _never, _never_count))
    _refuses(lambda: last_slot_scan(2, _Evil(), _never, _never_count))
    _refuses(lambda: last_slot_scan(2, {1: _Evil()}, _never, _never_count))
    _refuses(lambda: last_slot_scan(
        2, {1: (_EvilInt(0), 16)}, _never, _never_count))
    _refuses(lambda: last_slot_scan(
        2, {1: (0, 0)}, lambda idx: 1, _Evil()))
    _refuses(lambda: last_slot_scan(
        2, {1: (0, 0)}, lambda idx: _EvilInt(1), lambda count: 2))

def test_well_formed_unchanged():
    result, _events = last_slot_scan(
        2, [(0, 0), (0, 16)], _never, _never_count)
    assert result == 2
