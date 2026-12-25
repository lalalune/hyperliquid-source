"""Static refusal for tools/element_teardown_115.py.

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

from element_teardown_115 import (  # noqa: E402
    destroy_loop_vector, destroy_plain_vector, destroy_string)

def test_bad_values_refuse_statically():
    _refuses(lambda: destroy_string(_Evil()))
    _refuses(lambda: destroy_string(
        {"ptr": _EvilInt(1), "cap": 0, "cap_addr": 0x1000}))
    _refuses(lambda: destroy_loop_vector({}, _EvilInt(1), ()))
    _refuses(lambda: destroy_loop_vector(
        {}, 0x28, [_EvilStr("string_0x08")]))

def test_well_formed_unchanged():
    assert destroy_string(
        {"ptr": 0x1000, "cap": 99, "cap_addr": 0x1000}) is None
    assert destroy_string(
        {"ptr": 0x2000, "cap": 4, "cap_addr": 0x1000}) == (0x2000, 5)
    assert destroy_plain_vector({"begin": 0, "cap": 99}) is None
    assert destroy_plain_vector(
        {"begin": 0x2000, "cap": 0x2040}) == (0x2000, 0x40)
