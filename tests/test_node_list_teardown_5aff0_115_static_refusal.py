"""Static refusal for tools/node_list_teardown_5aff0_115.py.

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

from node_list_teardown_5aff0_115 import destroy  # noqa: E402

def _holder(**over):
    holder = {"nodes": [], "begin": None, "count": 0, "inline": False}
    holder.update(over)
    return holder

def test_bad_values_refuse_statically():
    _refuses(lambda: destroy(_Evil()))
    _refuses(lambda: destroy(_holder(count=_EvilInt(1))))
    _refuses(lambda: destroy(_holder(begin=_Evil())))
    _refuses(lambda: destroy(_holder(nodes=_Evil())))

def test_well_formed_unchanged():
    assert destroy(_holder(nodes=[object(), object()],
                           begin=0x1000, count=2)) == [
        ("free", 16), ("free", 16), ("zero", 16), ("free_span", 16)]
    assert destroy(_holder(begin=0x1000, count=1, inline=True)) == [
        ("zero", 8)]
