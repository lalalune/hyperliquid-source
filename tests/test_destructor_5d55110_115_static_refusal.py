"""destructor_5d55110_115 static refusal.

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

from destructor_5d55110_115 import (  # noqa: E402
    NODE_SIZE, STRING_OFFSETS, Node, StringField, destroy_object)

def _obj(**over):
    obj = {"teardown_list": None, "inline_list": None,
           "strings": {o: StringField("inline")
                       for o in STRING_OFFSETS}}
    obj.update(over)
    return obj

def test_bad_values_refuse_statically():
    _refuses(lambda: StringField(_Evil()))
    _refuses(lambda: StringField(_EvilStr("heap")))
    for bad in (_Evil(), _EvilInt(3), _EvilStr("3")):
        field = StringField("heap", capacity=bad)
        _refuses(lambda field=field: field.delete_size())
    obj = _obj()
    obj["strings"][0] = _Evil()
    _refuses(lambda: destroy_object(obj))
    node = Node(_Evil())
    node.child = node
    _refuses(lambda: destroy_object(_obj(inline_list=node)))
    field = StringField("inline")
    del field.kind
    _refuses(lambda: field.delete_size())

def test_well_formed_unchanged():
    assert destroy_object(_obj()) == []
    obj = _obj(inline_list=Node("n1"))
    obj["strings"][0] = StringField("heap", capacity=10)
    assert destroy_object(obj) == [
        ("delete-node", "n1", NODE_SIZE),
        ("delete-string", "0x0", 11)]
