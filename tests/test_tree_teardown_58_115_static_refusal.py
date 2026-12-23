"""tree_teardown_58_115 static refusal.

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

class _EvilStr(str):
    calls = 0
    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")

class _EvilList(list):
    calls = 0
    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")

def _refuses(fn):
    for cls in (_Evil, _EvilStr, _EvilList):
        cls.calls = 0
    try:
        fn()
    except ValueError:
        pass
    else:
        raise AssertionError("malformed value was not refused")
    assert _Evil.calls == 0 and _EvilStr.calls == 0
    assert _EvilList.calls == 0


from tree_teardown_58_115 import Node58, destroy  # noqa: E402

def test_bad_values_refuse_statically():
    # exact-Node58 refusal (_snapshot): head spellings
    for bad in (_Evil(), _EvilStr("a"), _EvilList()):
        _refuses(lambda bad=bad: destroy(bad))
    # cycle refusal formats the (unvalidated) node name
    node = Node58(_Evil())
    node.next = node
    _refuses(lambda: destroy(node))
    # dangling pointer refusal stays ValueError
    _refuses(lambda: destroy(0x1234))

def test_well_formed_unchanged():
    assert destroy(None) == []
    d = Node58("d")
    b = Node58("b", child=d)
    c = Node58("c")
    a = Node58("a", child=b, next=c)
    assert destroy(a) == [("delete", "d", 0x58), ("delete", "b", 0x58),
                          ("delete", "a", 0x58), ("delete", "c", 0x58)]
    assert destroy(Node58("a", nested=object())) == [
        ("nested", "a"), ("delete", "a", 0x58)]
