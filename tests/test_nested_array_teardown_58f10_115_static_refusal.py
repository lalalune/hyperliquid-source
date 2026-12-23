"""nested_array_teardown_58f10_115 static refusal.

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

from nested_array_teardown_58f10_115 import nested_array_teardown  # noqa: E402

def test_bad_values_refuse_statically():
    _refuses(lambda: nested_array_teardown(_Evil()))
    _refuses(lambda: nested_array_teardown(_EvilStr("x")))
    _refuses(lambda: nested_array_teardown(
        {"elements": _Evil(), "begin_nonnull": True,
         "buffer_bytes": 8}))
    _refuses(lambda: nested_array_teardown(
        {"elements": [_Evil()], "begin_nonnull": True,
         "buffer_bytes": 8}))
    _refuses(lambda: nested_array_teardown(
        {"elements": [_EvilStr("x")], "begin_nonnull": True,
         "buffer_bytes": 8}))

def test_well_formed_unchanged():
    assert nested_array_teardown(None) == []
    assert nested_array_teardown(
        {"elements": [], "begin_nonnull": True,
         "buffer_bytes": 24}) == [
        ("free_buffer", 24), ("free_inner", 0x18)]
    assert nested_array_teardown(
        {"elements": [{"string_alloc": True, "capacity": 15}],
         "begin_nonnull": True, "buffer_bytes": 8}) == [
        ("free_string", 16), ("free_element", 0x20),
        ("free_buffer", 8), ("free_inner", 0x18)]
