"""Static refusals for tools/compaction_dump_66e0_115.py.

The exact-input refusals formatted the rejected value(s) with
%r, invoking __repr__: a raising repr replaced the ValueError
with its own exception, and any repr side effect ran on the
refusal path.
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

def _refuses(fn, exc):
    _Evil.calls = 0
    _EvilInt.calls = 0
    try:
        fn()
    except exc:
        pass
    else:
        raise AssertionError("malformed value was not refused")
    assert _Evil.calls == 0 and _EvilInt.calls == 0

from compaction_dump_66e0_115 import (  # noqa: E402
    STRUCT_SIZE, accumulate_192, filler_skip, i64, priority_count,
    priority_name, struct_i64, sum_s, to_decimal, u64, u64_to_double)


def test_bad_exact_ints_refuse_statically():
    for fn in (u64, i64, u64_to_double, to_decimal, priority_name):
        _refuses(lambda fn=fn: fn(_Evil()), ValueError)
        _refuses(lambda fn=fn: fn(_EvilInt(1)), ValueError)


def test_bad_ranges_and_flags_refuse_statically():
    _refuses(lambda: priority_count(_Evil(), STRUCT_SIZE), ValueError)
    _refuses(lambda: priority_count(0, _EvilInt(STRUCT_SIZE)), ValueError)
    _refuses(lambda: filler_skip(_Evil(), 0), ValueError)
    _refuses(lambda: filler_skip(True, _Evil()), ValueError)


def test_bad_structs_and_elements_refuse_statically():
    _refuses(lambda: accumulate_192(_Evil(), bytes(STRUCT_SIZE)), ValueError)
    _refuses(lambda: accumulate_192(bytearray(STRUCT_SIZE), _Evil()),
             ValueError)
    _refuses(lambda: struct_i64(_Evil(), 0), ValueError)
    _refuses(lambda: struct_i64(bytes(8), _Evil()), ValueError)
    _refuses(lambda: sum_s(_Evil()), ValueError)
    _refuses(lambda: sum_s([_Evil()]), ValueError)
    _refuses(lambda: sum_s([(False, _Evil())]), ValueError)


def test_well_formed_unchanged():
    assert u64(-1) == (1 << 64) - 1
    assert i64(-1) == -1
    assert u64_to_double(3) == 3.0
    assert to_decimal(42) == "42"
    assert priority_name(1) == "Low"
    assert priority_name(9) == "Invalid"
    assert priority_count(0, 2 * STRUCT_SIZE) == 2
    assert filler_skip(True, 0) is True
    assert filler_skip(True, 1) is False
    assert struct_i64(bytes([1]) + bytes(7), 0) == 1
    assert sum_s([(False, 5), (True, 99)]) == 5
    dst = bytearray(STRUCT_SIZE)
    assert accumulate_192(dst, bytes(STRUCT_SIZE)) is dst
    assert dst == bytearray(STRUCT_SIZE)
