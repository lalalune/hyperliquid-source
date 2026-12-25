"""sentinel_chain_dispatch_115 static refusal.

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
    for cls in (_Evil, _EvilInt, _EvilStr):
        cls.calls = 0
    try:
        fn()
    except ValueError:
        pass
    else:
        raise AssertionError("malformed value was not refused")
    assert _Evil.calls == 0 and _EvilInt.calls == 0
    assert _EvilStr.calls == 0


from sentinel_chain_dispatch_115 import run_sentinel  # noqa: E402

def _chain(slot_id):
    node = {"slot_id": slot_id, "handler": lambda n: "r0", "next": None}
    return {"slot_id": 0, "handler": lambda n: "receiver", "next": node}

def test_bad_values_refuse_statically():
    for bad in (_Evil(), _EvilInt(0x70), _EvilStr("a")):
        _refuses(lambda bad=bad: run_sentinel(_chain(0x1111), bad))
        _refuses(lambda bad=bad: run_sentinel(_chain(bad), 0x70))

def test_well_formed_unchanged():
    assert run_sentinel(_chain(0x1111), 0x70) == "r0"
