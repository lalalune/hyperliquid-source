"""string_field_refresh_54d10_115 static refusal.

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

from string_field_refresh_54d10_115 import refresh_string_field  # noqa: E402

def _sso(data):
    return {"data": data, "heap": False, "capacity": None}

def _heap(data, capacity):
    return {"data": data, "heap": True, "capacity": capacity}

def test_bad_values_refuse_statically():
    _refuses(lambda: refresh_string_field(
        {"data": b"old", "heap": _Evil(), "capacity": None},
        _sso(b"new")))
    _refuses(lambda: refresh_string_field(
        _sso(b"old"),
        {"data": _EvilStr("new"), "heap": False, "capacity": None}))
    _refuses(lambda: refresh_string_field(
        _sso(b"old"), _heap(b"new", _EvilInt(32))))
    _refuses(lambda: refresh_string_field(
        _sso(b"old"), _heap(b"new", _Evil())))

def test_well_formed_unchanged():
    dest, frees = refresh_string_field(_sso(b"old"), _heap(b"new-value", 32))
    assert dest == _heap(b"new-value", 32) and frees == []
    dest, frees = refresh_string_field(_heap(b"old-value", 48), _sso(b"new"))
    assert dest == _heap(b"new", 48) and frees == []
