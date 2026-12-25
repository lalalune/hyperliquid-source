"""Static refusal for tools/shared_table_resize_115.py.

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

def _refuses(fn):
    _Evil.calls = 0
    _EvilInt.calls = 0
    try:
        fn()
    except ValueError:
        pass
    else:
        raise AssertionError("malformed value was not refused")
    assert _Evil.calls == 0 and _EvilInt.calls == 0

from shared_table_resize_115 import (  # noqa: E402
    allocation_bytes, free_size, size_for_hw)

def test_bad_values_refuse_statically():
    _refuses(lambda: size_for_hw(_Evil()))
    _refuses(lambda: allocation_bytes(_EvilInt(1)))
    _refuses(lambda: free_size(_Evil()))

def test_well_formed_unchanged():
    assert size_for_hw(8) == (3, 8)
    assert size_for_hw(9) == (4, 16)
    assert allocation_bytes(2) == 40
    assert free_size(2) == 40
