"""Tests for tools/node_tree_teardown_55aa0_115.py (node #115, 0x5d55aa0).

pytest is not installed on this VM; the packet verify.py invokes every
test_* function here directly, so each test is self-contained.
Events are ("release", payload) and ("free", node, 0x38), in the
routine's post-order: a node's +0x18 subtree first, then the node,
then its +0x10 chain.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from node_tree_teardown_55aa0_115 import NODE_SIZE, Node, destroy


def _run(root):
    events = []
    destroy(root, events.append)
    return events


def test_null_root_emits_nothing():
    assert _run(None) == []


def test_single_node_releases_then_frees():
    node = Node(payload="p")
    assert _run(node) == [("release", "p"), ("free", node, NODE_SIZE)]
    assert NODE_SIZE == 0x38


def test_single_node_null_payload_still_frees():
    node = Node(payload=None)
    assert _run(node) == [("free", node, NODE_SIZE)]


def test_next_chain_in_order():
    a = Node(payload="a")
    b = Node(payload="b")
    c = Node(payload=None)
    a.next = b
    b.next = c
    assert _run(a) == [("release", "a"), ("free", a, NODE_SIZE),
                       ("release", "b"), ("free", b, NODE_SIZE),
                       ("free", c, NODE_SIZE)]


def test_down_chain_deepest_first():
    leaf = Node(payload="leaf")
    mid = Node(payload="mid", down=leaf)
    root = Node(payload="root", down=mid)
    assert _run(root) == [("release", "leaf"), ("free", leaf, NODE_SIZE),
                          ("release", "mid"), ("free", mid, NODE_SIZE),
                          ("release", "root"), ("free", root, NODE_SIZE)]


def test_full_tree_post_order():
    a1 = Node(payload="a1")
    a2 = Node(payload="a2")
    a = Node(payload="a", down=a1)
    a1.next = a2
    s = Node(payload="s")
    root = Node(payload="r", down=a)
    root.next = s
    assert _run(root) == [("release", "a1"), ("free", a1, NODE_SIZE),
                          ("release", "a2"), ("free", a2, NODE_SIZE),
                          ("release", "a"), ("free", a, NODE_SIZE),
                          ("release", "r"), ("free", root, NODE_SIZE),
                          ("release", "s"), ("free", s, NODE_SIZE)]


def test_release_precedes_free_for_every_node():
    n1 = Node(payload="x", down=Node(payload="y"))
    events = _run(n1)
    for i, event in enumerate(events):
        if event[0] == "release":
            node = n1.down if event[1] == "y" else n1
            assert ("free", node, NODE_SIZE) in events[i + 1:]


def test_deep_down_chain():
    nodes = [Node(payload=str(i)) for i in range(10)]
    for upper, lower in zip(nodes, nodes[1:]):
        upper.down = lower
    events = _run(nodes[0])
    assert [e[1] for e in events if e[0] == "release"] == \
        [str(i) for i in reversed(range(10))]
    assert len(events) == 20


def test_payload_pointer_read_at_qword_width():
    node = Node(payload=1 << 64)
    assert _run(node) == [("free", node, NODE_SIZE)]
    node = Node(payload=(1 << 64) + 0x5000)
    assert _run(node) == [("release", 0x5000), ("free", node, NODE_SIZE)]
    try:
        _run(Node(payload=True))
        raise AssertionError("bool payload did not raise")
    except ValueError:
        pass
    # Bool payload on a node with a down child refuses before
    # the down-chain is destroyed: no events at all.
    events = []
    try:
        destroy(Node(payload=True, down=Node(payload="c")),
                events.append)
        raise AssertionError("bool payload with down did not raise")
    except ValueError:
        pass
    assert events == []


def test_exact_shapes_refused_before_any_emit():
    class WideZero(int):
        pass

    class SubNode(Node):
        pass

    class Duck:
        payload = "p"
        down = None
        next = None

    def refused(root):
        events = []
        try:
            destroy(root, events.append)
        except ValueError:
            assert events == [], events
            return
        raise AssertionError("expected ValueError, got %r" % (events,))

    # Int-subclass payloads (wide zero included) are not pointer
    # spellings and must not be released as-is.
    refused(Node(payload=WideZero(1 << 64)))
    refused(Node(payload=WideZero(0x5000)))
    # Non-Node links and roots, Node subclasses included.
    refused(SubNode(payload="p"))
    refused(Duck())
    refused(Node(payload="p", down=Duck()))
    refused(Node(payload="p", next="sibling"))
    refused(Node(payload="p", down=SubNode(payload="c")))
    # A malformed node after a valid prefix refuses with nothing
    # emitted, in both the next chain and a down subtree.
    refused(Node(payload="a", next=Node(payload=True)))
    refused(Node(payload="a", down=Node(payload="c",
                                        next=Node(payload=WideZero(1)))))
    # Missing slots refuse cleanly instead of AttributeError.
    broken = Node(payload="p")
    del broken.next
    refused(Node(payload="a", next=broken))
    # Payload identities and exact-int qword spellings still work,
    # and emit mutating the tree cannot change the snapshot.
    root = Node(payload="r", down=Node(payload=(1 << 64) + 0x5000))
    root.next = Node(payload=None)
    events = []

    def mutating_emit(event):
        events.append(event)
        root.down = None
        root.next = None

    destroy(root, mutating_emit)
    assert [e[0] for e in events] == ["release", "free", "release",
                                      "free", "free"], events
    assert events[0] == ("release", 0x5000), events


def test_revisited_nodes_and_extra_slots_refused():
    shared = Node(payload="s")
    events = []
    try:
        destroy(Node(payload="r", down=shared, next=shared),
                events.append)
    except ValueError:
        assert events == [], events
    else:
        raise AssertionError("shared node freed twice did not raise")
    cyclic = Node(payload="c")
    cyclic.next = cyclic
    try:
        destroy(cyclic, events.append)
    except ValueError:
        assert events == [], events
    else:
        raise AssertionError("cyclic next chain did not raise")
    extra = Node(payload="x")
    extra.extra = 1
    try:
        destroy(extra, events.append)
    except ValueError:
        assert events == [], events
    else:
        raise AssertionError("extra node slot did not raise")
    try:
        destroy(None, "junk")
    except TypeError:
        pass
    else:
        raise AssertionError("non-callable emit did not raise")


def test_very_deep_down_chain_does_not_recurse():
    # A 5000-deep +0x18 chain exceeds Python's default recursion
    # limit; teardown must walk it iteratively and still emit the
    # deepest node first, with no events if the deep leaf is bad.
    nodes = [Node(payload=str(i)) for i in range(5000)]
    for upper, lower in zip(nodes, nodes[1:]):
        upper.down = lower
    events = _run(nodes[0])
    assert [e[1] for e in events if e[0] == "release"] == \
        [str(i) for i in reversed(range(5000))]
    assert [e[1] for e in events if e[0] == "free"] == \
        list(reversed(nodes))
    assert len(events) == 10000
    nodes[-1].payload = True
    bad_events = []
    try:
        destroy(nodes[0], bad_events.append)
    except ValueError:
        pass
    else:
        raise AssertionError("deep bool payload did not raise")
    assert bad_events == []


def test_exact_slot_keys_required():
    # A str-subclass key in the instance dict hash-equals the
    # slot name, so membership and the slot-set comparison both
    # spelled payload/down/next through a key nobody stored
    # under its documented name.
    class SubStr(str):
        pass

    for slot in ("payload", "down", "next"):
        node = Node(payload="p")
        state = node.__dict__
        state[SubStr(slot)] = state.pop(slot)
        events = []
        try:
            destroy(node, events.append)
        except ValueError:
            assert events == [], events
        else:
            raise AssertionError(
                "respelled slot key accepted: %r" % slot)
    # Exact slot keys still tear down as before.
    node = Node(payload="p")
    assert _run(node) == [("release", "p"),
                          ("free", node, NODE_SIZE)]


def test_numeric_payload_spellings_refuse_before_emit():
    # Float/complex/Decimal/Fraction payloads are numeric, not
    # pointer spellings: 0.0/Decimal(0) alias the null +0x30
    # payload yet were released as live instead of refusing
    # like True, before any event.
    from decimal import Decimal
    from fractions import Fraction
    for bad in (0.0, 1.5, 0j, Decimal(0), Fraction(0),
                Decimal(0x5000), Fraction(0x5000)):
        events = []
        try:
            destroy(Node(payload="a", down=Node(payload=bad)),
                    events.append)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "numeric payload accepted: %r" % (bad,))
        assert events == [], events
    node = Node(payload=0x5000)
    assert _run(node) == [("release", 0x5000),
                          ("free", node, NODE_SIZE)]


def test_refusals_are_static_for_exploding_repr():
    # Refusals must not render the refused value: formatting it with
    # %r invokes its __repr__, letting a raising repr replace the
    # documented ValueError (and running repr side effects).
    class Evil:
        calls = 0

        def __repr__(self):
            type(self).calls += 1
            raise RuntimeError("repr boom")

    class EvilInt(int):
        calls = 0

        def __repr__(self):
            type(self).calls += 1
            raise RuntimeError("repr boom")

    def refuses(root):
        Evil.calls = 0
        EvilInt.calls = 0
        events = []
        try:
            destroy(root, events.append)
        except ValueError:
            pass
        else:
            raise AssertionError("malformed value was not refused")
        assert events == [], events
        assert Evil.calls == 0 and EvilInt.calls == 0

    refuses(Evil())                       # non-exact root
    refuses(Node(down=Evil()))            # non-exact down link
    refuses(Node(payload=EvilInt(1)))     # numeric payload spelling
    extra = Node(payload="p")
    extra.bonus = 1
    refuses(extra)                        # extra slots
    cyclic = Node()
    cyclic.down = cyclic
    refuses(cyclic)                       # revisited node

    # Well-formed input is unchanged.
    node = Node(payload="p")
    assert _run(node) == [("release", "p"),
                          ("free", node, NODE_SIZE)]


def test_zero_qword_root_and_links_are_null():
    # test %rdi,%rdi at 0x5d55ab3 (root), test %rax,%rax at
    # 0x5d55ac9 (+0x18) and test %rbx,%rbx at 0x5d55d1c (+0x10).
    for null in (0, 1 << 64, -(1 << 64)):
        assert _run(null) == []
        leaf = Node(payload="l", down=null, next=null)
        sibling = Node(payload=null, down=null, next=null)
        root = Node(payload="r", down=leaf, next=sibling)
        assert _run(root) == [
            ("release", "l"), ("free", leaf, NODE_SIZE),
            ("release", "r"), ("free", root, NODE_SIZE),
            ("free", sibling, NODE_SIZE)]


def test_non_null_or_inexact_links_still_refuse():
    class ZeroInt(int):
        pass

    for bad in (False, True, 0.0, ZeroInt(0), 1, 0x5000,
                (1 << 64) + 1, "", b""):
        for root in (bad, Node(payload="p", down=bad),
                     Node(payload="p", next=bad)):
            events = []
            try:
                destroy(root, events.append)
            except ValueError:
                assert events == [], events
            else:
                raise AssertionError("bad link accepted: %r" % (bad,))
