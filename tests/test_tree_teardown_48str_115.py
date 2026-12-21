"""Tests for the node #115 0x48-byte tree teardown model
(tools/tree_teardown_48str_115.py, RE-001 work item
RE-001-tree-teardown-48str-115). Each check counts; the run prints
"<n> checks pass" on success.

Expectations are target-grounded: the per-node sequence (string
dispose, then node delete 0x48, successor loaded before the deletes)
and the post-order (children before parent, siblings in chain order)
are read from the whole-function excerpt in the packet; the 10-level
case exercises the recursion the binary uses past the root and eight inline child levels.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from tree_teardown_48str_115 import Node, StringField, destroy_chain, node_order

CHECKS = [0]


def check(condition, label):
    assert condition, label
    CHECKS[0] += 1


def heap(data, cap):
    return StringField(data, inline=False, capacity=cap)


def expect_raises(fn, label):
    try:
        fn()
    except ValueError:
        CHECKS[0] += 1
    else:
        raise AssertionError(label)


def main():
    # Null head destroys nothing.
    check(destroy_chain(None) == [], "null head destroys nothing")

    # Single inline node: no heap delete, node delete 0x48.
    check(destroy_chain(Node("a")) ==
          [("string", "a", None), ("node", "a", 0x48)],
          "single inline node")

    # Single heap node: delete size is capacity + 1.
    check(destroy_chain(Node("a", string=heap(b"hello", 15))) ==
          [("string", "a", 16), ("node", "a", 0x48)],
          "heap delete size is cap + 1")

    # Heap string with spare capacity still frees cap + 1.
    check(destroy_chain(Node("a", string=heap(b"hi", 31)))[0] ==
          ("string", "a", 32), "spare capacity frees cap + 1")

    # Sibling chain order.
    head = Node("a", next_=Node("b", next_=Node("c")))
    check(node_order(head) == ["a", "b", "c"], "sibling chain order")

    # Child before parent.
    head = Node("a", child=Node("b", next_=Node("c")))
    check(node_order(head) == ["b", "c", "a"], "child before parent")

    # Worked mixed tree:
    #   a
    #  / \
    # b   c
    # |   |
    # d   e
    # plus a's sibling f, whose child is g.
    tree = Node("a",
                child=Node("b", child=Node("d"),
                           next_=Node("c", child=Node("e"))),
                next_=Node("f", child=Node("g")))
    check(node_order(tree) == ["d", "b", "e", "c", "a", "g", "f"],
          "worked mixed tree order")
    events = destroy_chain(tree)
    for i in range(0, len(events), 2):
        check(events[i][0] == "string" and events[i + 1][0] == "node"
              and events[i][1] == events[i + 1][1]
              and events[i + 1][2] == 0x48,
              "string event precedes its node event")

    # Ten-level child chain: deepest first, then back up.
    head = Node("n0")
    cursor = head
    for i in range(1, 10):
        child = Node("n%d" % i)
        cursor.child = child
        cursor = child
    check(node_order(head) == ["n%d" % i for i in range(9, -1, -1)],
          "ten-level chain order")

    # Deep child chain past Python's recursion limit: the binary
    # recurses on its native stack past the unrolled levels, so
    # the model must destroy deep chains without RecursionError,
    # innermost first.
    depth = 5000
    head = Node("d0")
    cursor = head
    for i in range(1, depth):
        child = Node("d%d" % i)
        cursor.child = child
        cursor = child
    check(node_order(head) == ["d%d" % i for i in range(depth - 1, -1, -1)],
          "5000-deep child chain destroys innermost first")

    # At 0x5d4d93d the successor is read after returning from
    # child teardown. A child disposal can therefore change it.
    root = Node("root", next_=Node("old"))

    class Redirect(StringField):
        def dispose_size(self):
            root.next = Node("new")
            return super().dispose_size()

    root.child = Node("child", string=Redirect())
    check(node_order(root) == ["child", "root", "new"],
          "successor observed after child disposal")

    # Changing +0x10 during the current disposal is too late.
    root = Node("root", string=Redirect(), next_=Node("saved"))
    check(node_order(root) == ["root", "saved"],
          "successor saved before current node disposal")

    # A shared subtree under two parents is not a well-formed tree;
    # the model must refuse the second visit, not double-delete.
    inner = Node("x", child=Node("y"))
    shared = Node("a", child=inner, next_=Node("b", child=inner))
    expect_raises(lambda: destroy_chain(shared), "shared subtree rejected")

    # Sibling cycle back to a chain head.
    a = Node("a")
    b = Node("b")
    a.child = b
    b.next = a
    expect_raises(lambda: destroy_chain(a), "sibling cycle rejected")

    # Self sibling cycle.
    a = Node("a")
    a.next = a
    expect_raises(lambda: destroy_chain(a), "self-cycle rejected")

    # Capacity is a qword read at dispose time on the heap arm only.
    wide = Node("w", string=StringField(b"x", inline=False,
                                        capacity=(1 << 64) + 7))
    check(destroy_chain(wide) == [("string", "w", 8), ("node", "w", 0x48)],
          "wide capacity frees at qword width")
    neg = Node("n", string=StringField(b"x", inline=False, capacity=-1))
    check(destroy_chain(neg) == [("string", "n", 0), ("node", "n", 0x48)],
          "negative capacity wraps at qword width")
    expect_raises(
        lambda: destroy_chain(Node(
            "b", string=StringField(b"x", inline=False, capacity=True))),
        "bool capacity refused")
    # Exact inline/data/node/string shapes: truthiness cannot
    # select the inline arm, and fake shapes refuse cleanly.
    for bad in ("false", 1, 0, None):
        expect_raises(lambda b=bad: StringField(b"x", inline=b),
                      "non-bool inline refused")
    field = StringField(b"x", inline=False, capacity=7)
    field.inline = "false"
    expect_raises(lambda: destroy_chain(Node("m", string=field)),
                  "replaced inline refused at dispose")
    for bad_data in ([120], 5, "x", None, {120: 1}):
        expect_raises(lambda d=bad_data: StringField(d),
                      "non-bytes data refused")
    check(destroy_chain(Node(
        "ba", string=StringField(bytearray(b"hi"), inline=False,
                                 capacity=15)))[0]
        == ("string", "ba", 16), "exact bytearray data still reads")

    class Fake:
        name = "fake"
        string = StringField()
        child = None
        next = None

    expect_raises(lambda: destroy_chain(Fake()),
                  "fake node refused")
    fake_string = Node("fs")
    fake_string.string = Fake()
    expect_raises(lambda: destroy_chain(fake_string),
                  "fake string refused")
    # A strided or multi-dimensional memoryview is not the
    # string's bytes: bytes() compacts a strided view (every
    # other byte) and flattens a multi-dimensional one, so the
    # modelled string would hold bytes at offsets the binary
    # never reads as the string.
    expect_raises(
        lambda: StringField(memoryview(b"aXbXcXdX")[::2]),
        "strided string data refused")
    expect_raises(
        lambda: StringField(memoryview(b"abcd")[::-1]),
        "reversed string data refused")
    expect_raises(
        lambda: StringField(memoryview(b"abcd").cast("B", [2, 2])),
        "multi-dimensional string data refused")

    # Deleted modelled fields refuse with ValueError instead of
    # crashing the teardown with AttributeError; a deleted
    # unread capacity on the inline arm stays unread.
    for slot in ("name", "string", "child", "next"):
        node = Node("d")
        delattr(node, slot)
        expect_raises(lambda n=node: destroy_chain(n),
                      "deleted node %s refused" % slot)
    heap_node = Node("h", string=StringField(b"hi", inline=False,
                                        capacity=10))
    del heap_node.string.capacity
    expect_raises(lambda: destroy_chain(heap_node),
                  "deleted heap capacity refused")
    inline_node = Node("i")
    del inline_node.string.inline
    expect_raises(lambda: destroy_chain(inline_node),
                  "deleted inline refused")
    unread = Node("u")
    del unread.string.capacity
    check(destroy_chain(unread) == [("string", "u", None),
                                    ("node", "u", 0x48)],
          "deleted unread inline capacity stays unread")

    # A str-subclass key hash-equal to a modelled field is not
    # that field: respelling child/next/name (or the string's
    # inline/capacity) must refuse like a deleted field, not
    # walk the respelled slot or size the delete from it.
    class Respelled(str):
        pass

    def respell(obj, slot, value):
        del obj.__dict__[slot]
        obj.__dict__[Respelled(slot)] = value

    for slot, value in (("child", Node("evil-child")),
                        ("next", Node("evil-next")),
                        ("name", "evil-name"),
                        ("string", StringField())):
        node = Node("r")
        respell(node, slot, value)
        expect_raises(lambda n=node: destroy_chain(n),
                      "respelled node %s refused" % slot)
    for slot, value in (("inline", True), ("capacity", 999)):
        field = StringField(b"hi", inline=False, capacity=10)
        respell(field, slot, value)
        expect_raises(
            lambda f=field: destroy_chain(Node("h", string=f)),
            "respelled string %s refused" % slot)
    check(destroy_chain(Node("ok", child=Node("c")))
          == [("string", "c", None), ("node", "c", 0x48),
              ("string", "ok", None), ("node", "ok", 0x48)],
          "exact-key control still tears down")

    print("%d checks pass" % CHECKS[0])


if __name__ == "__main__":
    main()
