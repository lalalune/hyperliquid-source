"""string_range_fill_4a6a0_115 static refusal.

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

from string_range_fill_4a6a0_115 import (  # noqa: E402
    fresh_string, string_range_fill)

def test_bad_values_refuse_statically():
    for bad in (_Evil(), _EvilInt(1), _EvilStr("1")):
        dest = fresh_string()
        dest.size = bad
        _refuses(lambda dest=dest: dest.data)
    dest = fresh_string()
    del dest.buffer
    _refuses(lambda: string_range_fill(dest, b"x"))

def test_well_formed_unchanged():
    dest = fresh_string()
    assert string_range_fill(dest, b"hi") is dest
    assert dest.data == b"hi" and dest.size == 2
    assert dest.terminator == 0
    long_dest = fresh_string()
    string_range_fill(long_dest, b"x" * 20)
    assert long_dest.data == b"x" * 20
    assert long_dest.capacity >= 20 and not long_dest.inline
