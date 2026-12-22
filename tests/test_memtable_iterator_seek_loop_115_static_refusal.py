"""Static refusal for tools/memtable_iterator_seek_loop_115.py.

_exact_int formatted the rejected value with %r, invoking its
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

from memtable_iterator_seek_loop_115 import (  # noqa: E402
    mask_bits, probe_base, probe_passes, ror12)


def test_bad_scalars_refuse_statically():
    _refuses(lambda: ror12(_Evil()), ValueError)
    _refuses(lambda: ror12(_EvilInt(1)), ValueError)
    _refuses(lambda: probe_base(_Evil(), 1), ValueError)
    _refuses(lambda: probe_base(1, _EvilInt(1)), ValueError)
    _refuses(lambda: mask_bits(_Evil()), ValueError)
    _refuses(lambda: probe_passes([0], 1, _Evil(), 1), ValueError)


def test_well_formed_unchanged():
    assert ror12(1) == 1 << 52
    assert probe_base(2, 1 << 31) == 1
    assert mask_bits(0) == (0, 0)
