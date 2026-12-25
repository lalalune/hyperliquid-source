"""Static refusals for tools/tree_assign_48_115.py.

_exact/_exact_string formatted the rejected value with %r,
invoking its __repr__: a raising repr replaced the ValueError
with its own exception, and any repr side effect ran on the
refusal path.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from tree_assign_48_115 import Container, Node, assign  # noqa: E402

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
        raise AssertionError("malformed value did not raise ValueError")
    assert _Evil.calls == 0 and _EvilInt.calls == 0

def test_bad_fields_refuse_statically():
    _refuses(lambda: assign(Container(), Container(
        root=Node("r", tag=_Evil()), count=1), []))
    _refuses(lambda: assign(Container(), Container(
        root=Node("r", extra40=_EvilInt(1)), count=1), []))
    _refuses(lambda: assign(Container(), Container(
        root=Node("r"), count=_Evil()), []))

def test_bad_string_refuses_statically():
    node = Node("r", s="ok")
    node.s = _Evil()
    dst = Container(root=Node("old"), count=1)
    old = dst.root
    _refuses(lambda: assign(dst, Container(root=node, count=1), []))
    assert dst.root is old and dst.count == 1

def test_well_formed_unchanged():
    dst = Container()
    events = []
    assign(dst, Container(
        root=Node("S", tag=9, s="solo", extra40=99), count=1), events)
    assert dst.count == 1
    assert dst.root.tag == 9 and dst.root.s == "solo"
    assert dst.root.extra40 == 99
    assert events == [("alloc", "fresh0", 0x48)]
