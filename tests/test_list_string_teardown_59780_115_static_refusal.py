"""list_string_teardown_59780_115 static refusal.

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

from list_string_teardown_59780_115 import (  # noqa: E402
    dispose_string, list_string_teardown)

def test_bad_values_refuse_statically():
    _refuses(lambda: list_string_teardown(_Evil()))
    _refuses(lambda: list_string_teardown(
        {"nodes": _Evil(), "buffer": "heap", "count": 0}))
    _refuses(lambda: list_string_teardown(
        {"nodes": [], "buffer": "heap", "count": _EvilInt(1)}))
    _refuses(lambda: dispose_string(_Evil()))
    _refuses(lambda: dispose_string(("short", _Evil())))
    _refuses(lambda: dispose_string((_EvilStr("x"),)))
    _refuses(lambda: dispose_string(("heap", _EvilInt(1))))

def test_well_formed_unchanged():
    assert dispose_string(("short",)) == "skip_string"
    assert dispose_string(("heap", 3)) == ("free_string", 4)
    assert list_string_teardown(
        {"nodes": [("short",), ("heap", 3)],
         "buffer": "inline", "count": 2}) == [
        (0, "skip_string"), (0, "free_node", 0x38),
        (1, "free_string", 4), (1, "free_node", 0x38),
        ("memset_buffer", 16), ("zero_slots", (0x10, 0x18)),
        "return_inline_buffer"]
