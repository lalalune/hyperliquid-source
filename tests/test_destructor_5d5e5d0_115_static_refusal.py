"""Static refusal for tools/destructor_5d5e5d0_115.py.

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

from destructor_5d5e5d0_115 import (  # noqa: E402
    STRING_OFFSETS, Node, StringField, destroy_object)

def _obj():
    return {"trees": {0x318: None, 0x2E8: None},
            "strings": {o: StringField("inline") for o in STRING_OFFSETS}}

def test_bad_values_refuse_statically():
    _refuses(lambda: StringField(_Evil()))
    _refuses(lambda: StringField("heap", _EvilInt(1)).delete_size())
    field = StringField("inline")
    field.kind = _Evil()
    _refuses(field.delete_size)
    obj = _obj()
    obj["strings"][0x3B8] = _Evil()
    _refuses(lambda: destroy_object(obj))

def test_well_formed_unchanged():
    assert destroy_object(_obj()) == []
    obj = _obj()
    obj["strings"][0x3B8] = StringField("heap", 4)
    obj["trees"][0x318] = Node("n")
    assert destroy_object(obj) == [
        ("delete-string", "0x3b8", 5), ("delete-node", "n", 0x60)]
