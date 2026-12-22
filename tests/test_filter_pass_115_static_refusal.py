"""Static refusal for tools/filter_pass_115.py.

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

from filter_pass_115 import Element, PassObject, filter_pass  # noqa: E402

def test_bad_values_refuse_statically():
    _refuses(lambda: Element(_Evil(), 0, 0, 0, 0))
    _refuses(lambda: Element(0, 0, 0, 0, _EvilInt(1)))

def test_well_formed_unchanged():
    assert Element(1, 2, 3, 4, 5).f28 == 1
    obj = PassObject(1, [(1, 0)], [],
                     {(0, 0): Element(7, 10, 18, 20, 28)})
    assert filter_pass(obj, lambda *args: False) is None
    assert obj.scan_records == [(0, 7)]
