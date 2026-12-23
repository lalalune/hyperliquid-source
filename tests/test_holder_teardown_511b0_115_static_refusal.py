"""Static refusal for tools/holder_teardown_511b0_115.py.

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

from holder_teardown_511b0_115 import (  # noqa: E402
    empty_holder, teardown_holder)

def test_bad_values_refuse_statically():
    holder = empty_holder()
    holder["tail_scalar"] = _EvilInt(1)
    _refuses(lambda: teardown_holder(holder))
    _refuses(lambda: teardown_holder(_Evil()))
    holder = empty_holder()
    holder["records"] = _Evil()
    _refuses(lambda: teardown_holder(holder))

def test_well_formed_unchanged():
    assert teardown_holder(empty_holder()) == []
    holder = empty_holder()
    holder["tail_scalar"] = 0x1000
    assert teardown_holder(holder) == [
        ("call", 0x5F3C850, 0x1000), ("delete", 0x1000, 0x10)]
    assert holder["tail_scalar"] is None
