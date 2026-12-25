"""composite_destructor_50de0_115 static refusal.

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

from composite_destructor_50de0_115 import (  # noqa: E402
    CompositeObject, Element, SENTINEL_SLOT, destroy_composite)

def _mutated(field, value):
    obj = CompositeObject("x")
    setattr(obj, field, value)
    return obj

def test_bad_values_refuse_statically():
    _refuses(lambda: destroy_composite(
        _mutated("elem_first_count", _Evil())))
    _refuses(lambda: destroy_composite(
        _mutated("ptr_first_count", _EvilInt(1))))
    _refuses(lambda: destroy_composite(
        _mutated("elem_first_count", _EvilStr("1"))))
    obj = CompositeObject("x")
    del obj.name
    _refuses(lambda: destroy_composite(obj))

def test_well_formed_unchanged():
    assert destroy_composite(CompositeObject("empty")) == [
        ("reset_elem_count", 0), ("reset_elem_end",),
        ("clear_ptr_count", 0), ("reset_ptr_end",)]
    elem = Element("e0", ("inline", "s0", None), [
        ("live-obj", 0x5d49000), ("skip-obj", SENTINEL_SLOT)])
    assert destroy_composite(CompositeObject(
        "p1", elem_first=[elem], elem_first_count=1)) == [
        ("virtual_call", "e0", "live-obj"),
        ("reset_elem_count", 0), ("reset_elem_end",),
        ("clear_ptr_count", 0), ("reset_ptr_end",)]
