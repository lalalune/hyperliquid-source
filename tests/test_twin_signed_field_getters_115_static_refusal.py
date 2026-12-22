"""Static exact-integer refusal for tools/twin_signed_field_getters_115.py.

_signed32 formatted the rejected value with %r, invoking its
__repr__: a raising repr replaced the ValueError with its own
exception, and any repr side effect ran on the refusal path.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from twin_signed_field_getters_115 import (  # noqa: E402
    getter_a, getter_b, leaf_a, leaf_b)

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
        raise AssertionError("malformed value did not raise ValueError")
    assert _Evil.calls == 0 and _EvilInt.calls == 0

def _outer(field10, field28):
    return {"field788": {"field8f0": {"field8": {
        "field10": field10, "field28": field28}}}}

def test_bad_fields_refuse_statically():
    _refuses(lambda: leaf_a({"field8": {
        "field10": _Evil(), "field28": 0}}))
    _refuses(lambda: leaf_b({"field8": {
        "field10": 0, "field28": _EvilInt(1)}}))

def test_bad_getter_refuses_before_store():
    out = [123]
    _refuses(lambda: getter_a(_outer(_Evil(), 0), out))
    assert out == [123]
    _refuses(lambda: getter_b(_outer(0, _EvilInt(1)), out))
    assert out == [123]

def test_well_formed_unchanged():
    assert leaf_a({"field8": {"field10": 0xFFFFFFFF,
                              "field28": 7}}) == -1
    assert leaf_b({"field8": {"field10": 7,
                              "field28": 0x80000000}}) == -2147483648
    out = [0]
    assert getter_a(_outer(42, 7), out) == 1 and out == [42]
    assert getter_b(_outer(42, 7), out) == 1 and out == [7]
