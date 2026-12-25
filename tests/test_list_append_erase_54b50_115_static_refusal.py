"""list_append_erase_54b50_115 static refusal.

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

from list_append_erase_54b50_115 import (  # noqa: E402
    Holder, Slot, append, erase, install_handle)

def test_bad_values_refuse_statically():
    for bad in (_Evil(), _EvilInt(1), _EvilStr("1")):
        holder = Holder("v")
        holder.size = bad
        _refuses(lambda holder=holder: append(holder))
    holder = Holder("v")
    del holder.size
    _refuses(lambda: append(holder))

def test_well_formed_unchanged():
    holder = Holder("a")
    node = append(holder)
    assert holder.values() == ["a"] and holder.size == 1
    slot = Slot()
    assert install_handle(slot, node) == []
    assert erase(holder, slot) == [("node", 0x18), ("cell", 8)]
    assert holder.values() == [] and holder.size == 0
