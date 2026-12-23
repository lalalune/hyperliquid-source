"""tree_teardown_hook_115 static refusal.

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

class _EvilFloat(float):
    calls = 0
    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")

def _refuses(fn):
    for cls in (_Evil, _EvilInt, _EvilStr, _EvilFloat):
        cls.calls = 0
    try:
        fn()
    except ValueError:
        pass
    else:
        raise AssertionError("malformed value was not refused")
    assert _Evil.calls == 0 and _EvilInt.calls == 0
    assert _EvilStr.calls == 0 and _EvilFloat.calls == 0


from tree_teardown_hook_115 import Node, destroy_chain  # noqa: E402

def test_bad_values_refuse_statically():
    _refuses(lambda: destroy_chain(_Evil()))
    _refuses(lambda: destroy_chain(Node("a", child=_Evil())))
    _refuses(lambda: destroy_chain(Node("a", next_=_EvilStr("b"))))
    # Dangling exact-int pointer: static message, value not rendered.
    try:
        destroy_chain(12345)
    except ValueError as exc:
        assert "12345" not in str(exc)
    else:
        raise AssertionError("dangling pointer was not refused")
    # Cyclic tree still refuses (name is an exact str, kept via %s).
    node = Node("a")
    node.next = node
    _refuses(lambda: destroy_chain(node))

def test_well_formed_unchanged():
    calls = []
    head = Node("a", hook=lambda *args: calls.append(args),
                child=Node("b"), next_=Node("c"))
    assert destroy_chain(head) == [
        ("node", "b", 0x48), ("hook", "a", 3),
        ("node", "a", 0x48), ("node", "c", 0x48)]
    assert len(calls) == 1 and calls[0][0] is head
    assert calls[0][1] is head and calls[0][2] == 3
    assert destroy_chain(None) == []
