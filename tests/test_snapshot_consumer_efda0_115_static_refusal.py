"""snapshot_consumer_efda0_115 static refusal.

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

from snapshot_consumer_efda0_115 import (  # noqa: E402
    elapsed_ns, format_human_size, render_snapshot, u64_to_f64)

def _snapshot(**over):
    snap = {
        "name": "test@0x1234#56", "capacity": 1048576,
        "usage": 524288, "table_size": 7, "occupancy": 3,
        "sequence": 5, "no_progress": 2, "prev_value": 1000000000,
        "last_value": 1500000000,
        "counts": [3] + [0] * 13,
        "values": [2048] + [0] * 13,
    }
    snap.update(over)
    return snap

def test_bad_values_refuse_statically():
    _refuses(lambda: u64_to_f64(_Evil()))
    _refuses(lambda: u64_to_f64(_EvilInt(1)))
    _refuses(lambda: format_human_size(_EvilStr("x")))
    _refuses(lambda: elapsed_ns(_Evil(), 0))
    _refuses(lambda: render_snapshot(
        _snapshot(sequence=_Evil()), [{"slot": 1, "value": 1500000000}]))
    _refuses(lambda: render_snapshot(
        _snapshot(no_progress=_EvilInt(2)),
        [{"slot": 1, "value": 1500000000}]))

def test_well_formed_unchanged():
    assert format_human_size(1048576) == "1.00 MB"
    assert elapsed_ns(1500000000, 1000000000) == 500000000
    text = render_snapshot(
        _snapshot(), [{"slot": 1, "value": 1500000000}])
    assert "collections: 5" in text and "last_copies: 2" in text
