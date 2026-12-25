"""Static refusal for tools/string_move_115.py.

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

from string_move_115 import HeapBuffer, StringObj  # noqa: E402

def test_bad_values_refuse_statically():
    _refuses(lambda: HeapBuffer(_Evil()))
    _refuses(lambda: HeapBuffer(b"x", _EvilInt(20)))
    obj = StringObj(b"hi")
    obj.ptr = _Evil()
    _refuses(obj.content)

def test_well_formed_unchanged():
    assert StringObj(b"hi").content() == b"hi"
    assert HeapBuffer(b"abc", 15).content()[:3] == b"abc"
