"""Static refusal for tools/vector_destructor_115.py.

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

from vector_destructor_115 import (  # noqa: E402
    STRING_OFFSETS, TREE_OFFSETS, Node, StringField, destroy_vector)

def _element():
    return {"trees": {o: None for o in TREE_OFFSETS},
            "strings": {o: StringField("inline")
                        for o in STRING_OFFSETS}}

def _vector(element):
    return {"begin_present": True, "elements": [element],
            "capacity_bytes": 0x3F0}

def test_bad_values_refuse_statically():
    _refuses(lambda: StringField(_Evil()))
    _refuses(lambda: StringField("heap", _EvilInt(1)).delete_size())
    field = StringField("inline")
    field.kind = _Evil()
    _refuses(field.delete_size)
    element = _element()
    element["strings"][0x3B8] = _Evil()
    _refuses(lambda: destroy_vector(_vector(element)))
    element = _element()
    node = Node(_EvilStr("n"))
    node.next = node
    element["trees"][0x318] = node
    _refuses(lambda: destroy_vector(_vector(element)))

def test_well_formed_unchanged():
    assert destroy_vector({"begin_present": False, "elements": [],
                           "capacity_bytes": 0}) == []
    assert destroy_vector(_vector(_element())) == [
        ("delete-storage", 0x3F0)]
