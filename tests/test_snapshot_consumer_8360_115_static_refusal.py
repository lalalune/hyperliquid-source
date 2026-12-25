"""Static qword refusal for tools/snapshot_consumer_8360_115.py.

_qword formatted the rejected value with %r, invoking its
__repr__: a raising repr replaced the ValueError with its own
exception, and any repr side effect ran on the refusal path.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from snapshot_consumer_8360_115 import (  # noqa: E402
    divide_by_1e6, elapsed_ns, to_string_u64, u64_to_f64)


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


def test_bad_qword_refuses_statically():
    for bad in (_Evil(), _EvilInt(7)):
        for fn in (to_string_u64, u64_to_f64, divide_by_1e6):
            type(bad).calls = 0
            try:
                fn(bad)
            except ValueError:
                pass
            else:
                raise AssertionError("bad qword did not raise")
            assert type(bad).calls == 0
    _Evil.calls = 0
    try:
        elapsed_ns(_Evil(), 1)
    except ValueError:
        pass
    else:
        raise AssertionError("bad last_value did not raise")
    assert _Evil.calls == 0


def test_well_formed_unchanged():
    assert to_string_u64(12345) == "12345"
    assert u64_to_f64(7) == 7.0
    assert divide_by_1e6(2_500_000) == 2
    assert elapsed_ns(10, 3) == 7
    assert elapsed_ns(3, 10) == 0
