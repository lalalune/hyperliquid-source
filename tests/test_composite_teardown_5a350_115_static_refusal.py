"""composite_teardown_5a350_115 static refusal.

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

from composite_teardown_5a350_115 import (  # noqa: E402
    Holder, Record, destruct)

def test_bad_values_refuse_statically():
    _refuses(lambda: destruct(_Evil()))
    _refuses(lambda: Holder(chunk_ptrs=_Evil()))
    _refuses(lambda: Holder(chunks=_Evil()))
    _refuses(lambda: Holder(records=_Evil()))
    _refuses(lambda: Record(nodes=_Evil()))
    _refuses(lambda: Record(nodes=[_EvilStr("x")]))
    _refuses(lambda: Record(buf_count=_EvilInt(1)))
    holder = Holder()
    holder.chunk_ptrs = _Evil()
    _refuses(lambda: destruct(holder))
    holder = Holder()
    holder.chunk_begin = _EvilInt(1)
    _refuses(lambda: destruct(holder))

def test_well_formed_unchanged():
    assert destruct(Holder()) == [("return",)]
    record = Record(nodes=["a"], buf_begin=0x1000, buf_count=2)
    assert record.nodes == ["a"] and record.buf_count == 2
