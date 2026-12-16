"""Tests for tools/deep_tree_teardown_55d50_115.py (RE-001, node #115).

Run without pytest (not installed on this VM) by importing the module
and calling every test_* function; verify.py does exactly that.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from deep_tree_teardown_55d50_115 import Node, Ref, dispose_node, teardown


def _names(events):
    return [e[1] for e in events if e[0] == "delete_node"]


def test_null_root_is_noop():
    events = []
    teardown(None, events)
    assert events == []


def test_single_node_sso_null_ref():
    node = Node("R")
    events = []
    teardown(node, events)
    assert events == [("delete_node", "R", 0x50)]
    assert node.disposed is True


def test_single_node_heap_string_and_ref():
    ref = Ref("P", owners=1)
    node = Node("R", ref=ref, heap_string=True, capacity=15)
    events = []
    teardown(node, events)
    assert events == [("release", "P"), ("destroy", "P"),
                      ("delete_string", 16), ("delete_node", "R", 0x50)]
    assert ref.destroyed is True


def test_ref_survives_when_owners_remain():
    ref = Ref("P", owners=2)
    node = Node("R", ref=ref)
    events = []
    teardown(node, events)
    assert ref.owners == 1 and ref.destroyed is False
    assert ("destroy", "P") not in events


def test_post_order_tree():
    # R down A; A down C, A next B; B down D.
    c = Node("C")
    d = Node("D")
    b = Node("B", down=d)
    a = Node("A", down=c, next=b)
    r = Node("R", down=a)
    events = []
    teardown(r, events)
    assert _names(events) == ["C", "A", "D", "B", "R"]


def test_sibling_chain_in_order():
    s2 = Node("S2")
    s1 = Node("S1", next=s2)
    r = Node("R", next=s1)
    events = []
    teardown(r, events)
    assert _names(events) == ["R", "S1", "S2"]


def test_deep_chain_beyond_eight_level_unroll():
    # A 12-deep down chain: the binary unrolls 8 levels then recurses,
    # so disposal must still be deepest-first for the whole chain.
    head = Node("N0")
    cur = head
    for i in range(1, 12):
        nxt = Node(f"N{i}")
        cur.down = nxt
        cur = nxt
    events = []
    teardown(head, events)
    assert _names(events) == [f"N{i}" for i in range(11, -1, -1)]


def test_dispose_node_event_order():
    ref = Ref("P", owners=1)
    node = Node("R", ref=ref, heap_string=True, capacity=0)
    events = []
    dispose_node(node, events)
    assert events == [("release", "P"), ("destroy", "P"),
                      ("delete_string", 1), ("delete_node", "R", 0x50)]


def _assert_value_error(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_heap_capacity_read_at_native_qword_width():
    for capacity, size in (((1 << 64) + 7, 8), (-1, 0), (1 << 64, 1)):
        events = []
        teardown(Node("R", heap_string=True, capacity=capacity), events)
        assert ("delete_string", size) in events, events
    # Inline capacity is never read, whatever it holds.
    events = []
    teardown(Node("R", heap_string=False, capacity="junk"), events)
    assert _names(events) == ["R"]


def test_invalid_heap_capacity_rejected():
    for capacity in (True, 1.5, "15", None):
        node = Node("R", heap_string=True, capacity=capacity)
        _assert_value_error(lambda n=node: teardown(n, []))
        assert node.disposed is False


def test_non_bool_heap_string_rejected():
    for heap_string in ("yes", 1):
        node = Node("R", heap_string=heap_string, capacity=3)
        _assert_value_error(lambda n=node: teardown(n, []))


def test_capacity_wraps_at_qword_width():
    events = []
    teardown(Node("R", heap_string=True, capacity=2 ** 64 - 1), events)
    assert ("delete_string", 0) in events


def test_second_teardown_rejected_without_double_free():
    ref = Ref("P", owners=1)
    node = Node("R", ref=ref, heap_string=True, capacity=15)
    events = []
    teardown(node, events)
    _assert_value_error(lambda: teardown(node, events))
    assert events.count(("delete_node", "R", 0x50)) == 1
    assert ref.owners == 0


def test_ref_without_live_owner_rejected():
    for owners in (0, -1, True, 1.5):
        node = Node("R", ref=Ref("P", owners=owners))
        _assert_value_error(lambda n=node: teardown(n, []))


def test_shared_or_cyclic_node_rejected_before_disposal():
    shared = Node("S")
    events = []
    _assert_value_error(
        lambda: teardown(Node("R", down=shared, next=shared), events))
    assert events == [] and shared.disposed is False
    cyclic = Node("A")
    cyclic.down = cyclic
    _assert_value_error(lambda: teardown(cyclic, []))


def test_ref_released_more_than_owners_rejected_before_disposal():
    ref = Ref("P", owners=1)
    root = Node("R", ref=ref, down=Node("C", ref=ref))
    events = []
    _assert_value_error(lambda: teardown(root, events))
    assert events == [] and ref.owners == 1


def test_invalid_deep_node_rejected_without_partial_disposal():
    root = Node("R", down=Node("C", heap_string=True, capacity=True))
    events = []
    _assert_value_error(lambda: teardown(root, events))
    assert events == []


def test_sibling_loaded_after_child_and_before_release():
    # The event sink changes links at observable calls to distinguish the
    # load from a read on entry or a read after the node was destroyed.
    for depth in (0, 1, 7, 8, 9, 17, 18):
        original = Node("original")
        saved = Node("saved")
        late = Node("late")
        parent = Node("parent", down=Node("child"), next=original,
                      ref=Ref("P", owners=1), heap_string=True, capacity=7)
        root = parent
        for i in range(depth):
            root = Node(i, down=root)

        class Trace(list):
            def append(self, event):
                super().append(event)
                if event == ("delete_node", "child", 0x50):
                    parent.next = saved
                if event == ("release", "P"):
                    parent.next = late
                    parent.capacity = 31

        events = Trace()
        teardown(root, events)
        assert _names(events) == ["child", "parent", "saved", *range(depth)]
        assert ("delete_string", 32) in events
        assert not original.disposed and not late.disposed


def test_long_sibling_chain_including_invalid_tail():
    tail = root = Node(4095)
    for i in reversed(range(4095)):
        root = Node(i, next=root)
    tail.next = root
    events = []
    _assert_value_error(lambda: teardown(root, events))
    assert events == [] and not root.disposed
    tail.next = None
    teardown(root, events)
    assert _names(events) == list(range(4096))


def test_deep_chain_returns_to_pending_siblings():
    root = None
    for i in range(2048):
        root = Node(i, down=root, next=Node(i + 2048))
    events = []
    teardown(root, events)
    assert _names(events) == [k for i in range(2048) for k in (i, i + 2048)]



class DeepTreeTeardown55d50115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'tools', 'deep_tree_teardown_55d50_115.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        class _L(list):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.Ref(_S('a'))
        with self.assertRaises(ValueError):
            tool.Node(_S('a'))
        with self.assertRaises(ValueError):
            tool.teardown(None, 'x')
        with self.assertRaises(ValueError):
            tool._qword(_S('x'), 1)
        events = []
        tool.teardown(tool.Node('a'), events)
        self.assertEqual(events, [('delete_node', 'a', 80)])

