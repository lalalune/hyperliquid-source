"""Static refusal for tools/sibling_getters_115.py.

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

from sibling_getters_115 import field_load, getter_field, list_sum  # noqa: E402

def test_bad_values_refuse_statically():
    _refuses(lambda: list_sum(
        {"first": "n0"},
        {"n0": {"payload": _Evil(), "next": "HEADER"}},
        lambda p: p))
    _refuses(lambda: field_load({"field_0x18": _EvilInt(1)}))
    _refuses(lambda: getter_field(_Evil(), {"field_0x18": 1}))

def test_well_formed_unchanged():
    assert field_load({"field_0x18": 5}) == 5
    assert list_sum({"first": "n0"},
                    {"n0": {"payload": 3, "next": "HEADER"}},
                    lambda p: p) == 3
    assert getter_field(10, {"field_0x18": 5}) == (15, 1)
