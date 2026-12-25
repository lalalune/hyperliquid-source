"""two_tree_destructor_115 static refusal.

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
    for cls in (_Evil, _EvilInt, _EvilStr):
        cls.calls = 0
    try:
        fn()
    except ValueError:
        pass
    else:
        raise AssertionError("malformed value was not refused")
    assert _Evil.calls == 0 and _EvilInt.calls == 0
    assert _EvilStr.calls == 0


from two_tree_destructor_115 import (  # noqa: E402
    Node, StringField, destroy_object)

_OFFSETS = (0x228, 0x208, 0x1E8, 0x1C8, 0x1A8, 0x188,
            0x168, 0x148, 0x128, 0x108, 0xE8, 0xC8)

def _obj(t288=None, strings=None):
    base = {offset: StringField("inline") for offset in _OFFSETS}
    if strings:
        base.update(strings)
    return {"trees": {0x288: t288, 0x258: None}, "strings": base}

def test_bad_values_refuse_statically():
    # bad-kind refusal (StringField.__init__ / delete_size)
    for bad in (_Evil(), _EvilInt(1), _EvilStr("heap")):
        _refuses(lambda bad=bad: StringField(bad))
    field = StringField("heap", 4)
    field.kind = _Evil()
    _refuses(field.delete_size)
    # qword refusal (_qword): heap capacity spellings
    for bad in (_Evil(), _EvilInt(1), _EvilStr("4")):
        _refuses(lambda bad=bad: StringField("heap", bad).delete_size())
    # bad-field refusal (_check_string) via destroy_object
    _refuses(lambda: destroy_object(_obj(strings={0x228: _Evil()})))
    # cyclic refusal stays ValueError
    node = Node("n")
    node.child = node
    _refuses(lambda: destroy_object(_obj(t288=node)))

def test_well_formed_unchanged():
    assert destroy_object(_obj()) == []
    node = Node("n", str_a=StringField("heap", 10),
                str_b=StringField("heap", 20))
    assert destroy_object(_obj(t288=node)) == [
        ("delete-string-B", "n", 21), ("delete-string-A", "n", 11),
        ("delete-node", "n", 0x60)]
