"""Static refusals for tools/snapshot_consumer_97b0_115.py.

_exact_qword/format_f formatted the rejected value with %r,
invoking its __repr__: a raising repr replaced the ValueError
with its own exception, and any repr side effect ran on the
refusal path.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from snapshot_consumer_97b0_115 import (  # noqa: E402
    build_map, div100, format_f, to_decimal, u64_to_double)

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

def _refuses(fn):
    _Evil.calls = 0
    _EvilInt.calls = 0
    try:
        fn()
    except ValueError:
        pass
    else:
        raise AssertionError("malformed value did not raise ValueError")
    assert _Evil.calls == 0 and _EvilInt.calls == 0

class _EvilFloat(float):
    calls = 0
    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")

def test_bad_qword_refuses_statically():
    _refuses(lambda: to_decimal(_Evil()))
    _refuses(lambda: div100(_EvilInt(1)))
    _refuses(lambda: u64_to_double(_Evil()))
    _refuses(lambda: build_map([_Evil()] + [0] * 8, 0, 0))

def test_bad_float_refuses_statically():
    _refuses(lambda: format_f(_Evil()))
    _EvilFloat.calls = 0
    try:
        format_f(_EvilFloat(1.5))
    except ValueError:
        pass
    else:
        raise AssertionError("float subclass did not raise")
    assert _EvilFloat.calls == 0

def test_well_formed_unchanged():
    assert to_decimal(12345) == "12345"
    assert div100(12345) == (123, 45)
    assert u64_to_double(7) == 7.0
    assert format_f(1.5) == "1.500000"
    out = build_map([1] * 9, 2000000, 1000000)
    assert out["db.wal_bytes_written"] == "1"
    assert out["db.uptime"] == "1.000000"
