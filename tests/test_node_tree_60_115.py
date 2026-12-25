"""Tests for tools/node_tree_60_115.py (node #115 0x60-byte trees)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from node_tree_60_115 import (  # noqa: E402
    Node, construct_string, copy_tree, teardown)

CHECKS = []


def check(name, condition):
    CHECKS.append((name, bool(condition)))
    if not condition:
        raise AssertionError("FAILED: %s" % name)


def main():
    # String construct: SSO threshold and heap path.
    buf, size, inline, cap = construct_string(b"")
    check("empty string inline, size 0", (buf, size, inline, cap) == (b"", 0, True, None))
    buf, size, inline, cap = construct_string(b"x")
    check("1-byte string inline", (buf, size, inline) == (b"x", 1, True))
    buf, size, inline, cap = construct_string(b"0123456789abcde")
    check("15-byte string inline", (size, inline) == (15, True))
    buf, size, inline, cap = construct_string(b"0123456789abcdef")
    check("16-byte string heap, cap == len", (size, inline, cap) == (16, False, 16))
    buf, size, inline, cap = construct_string(b"hello world, this is long")
    check("long string round-trips bytes", buf == b"hello world, this is long" and size == 25)
    try:
        construct_string("not bytes")
        check("non-bytes input raises", False)
    except ValueError:
        check("non-bytes input raises", True)

    # Teardown: null head frees nothing.
    check("null teardown frees nothing", teardown(None) == [])

    # Teardown: single node, both strings heap.
    node = Node("A", tag=7, s20=b"0123456789abcdef", s40=b"0123456789abcdefg")
    freed = teardown(node)
    check("single-node teardown order B string, A string, node",
          freed == [("string", "A", "B", 18), ("string", "A", "A", 17),
                    ("node", "A", 0x60)])

    # Teardown: single node, both strings inline frees only the node.
    node = Node("A", s20=b"short", s40=b"tiny")
    check("inline strings free nothing but the node",
          teardown(node) == [("node", "A", 0x60)])

    # Teardown: worked tree A(child C -> D, D child E; sibling B).
    e = Node("E", s20=b"e" * 20, s40=b"e" * 5)
    d = Node("D", child=e, s20=b"d" * 3, s40=b"d" * 30)
    c = Node("C", next_node=d, s20=b"c" * 16, s40=b"c" * 2)
    b = Node("B", s20=b"b" * 1, s40=b"b" * 40)
    a = Node("A", child=c, next_node=b, s20=b"a" * 7, s40=b"a" * 8)
    freed = teardown(a)
    names = [(kind, name) for kind, name, *_rest in freed]
    check("worked tree teardown order C,E,D,A,B",
          names == [("string", "C"), ("node", "C"),
                    ("string", "E"), ("node", "E"),
                    ("string", "D"), ("node", "D"),
                    ("node", "A"),
                    ("string", "B"), ("node", "B")])
    check("worked tree heap sizes use cap+1",
          ("string", "C", "A", 17) in freed and ("string", "D", "B", 31) in freed)

    # Teardown: cycle raises instead of recursing forever.
    cyc = Node("X")
    cyc.next = cyc
    try:
        teardown(cyc)
        check("cyclic teardown raises", False)
    except ValueError:
        check("cyclic teardown raises", True)
    try:
        teardown(Node("Y", child=Node("Z", child=None)))
        check("acyclic deep teardown ok", True)
    except ValueError:
        check("acyclic deep teardown ok", False)

    # Copy: single node fields, link rule, string normalization.
    src = Node("A", tag=0x12345678, s20=b"0123456789abcdef",
               s40=b"short")
    made, order = copy_tree(src, "LINK")
    check("copy head link is incoming link", made.link == "LINK")
    check("copy tag copied", made.tag == 0x12345678)
    check("copy strings byte-equal", made.s20 == src.s20 and made.s40 == src.s40)
    check("copy string normalization is length-based",
          construct_string(made.s20)[2] is False and
          construct_string(made.s40)[2] is True)
    check("single copy allocation order", order == ["A'"])
    check("single copy has no next/child", made.next is None and made.child is None)

    # Copy: worked tree structure, links, allocation order.
    e = Node("E", s20=b"e", s40=b"e")
    d = Node("D", child=e, s20=b"d", s40=b"d")
    c = Node("C", next_node=d, s20=b"c", s40=b"c")
    b = Node("B", s20=b"b", s40=b"b")
    a = Node("A", child=c, next_node=b, s20=b"a", s40=b"a")
    made, order = copy_tree(a, "ROOT")
    check("worked copy allocation order head, child subtree, sibling",
          order == ["A'", "C'", "D'", "E'", "B'"])
    check("head child is C copy", made.child.name == "C'")
    check("C copy next is D copy", made.child.next.name == "D'")
    check("D copy child is E copy", made.child.next.child.name == "E'")
    check("head next is B copy", made.next.name == "B'")
    check("head copy link is incoming", made.link == "ROOT")
    check("child copy link is head copy", made.child.link is made)
    check("sibling copy link is previous copy", made.next.link is made)
    check("sibling child copy link is sibling copy",
          made.child.next.child.link is made.child.next)
    check("source untouched by copy",
          a.child.name == "C" and a.next.name == "B" and
          a.child.next.child.name == "E")

    # Copy: null source and cyclic source raise.
    try:
        copy_tree(None, "X")
        check("null copy source raises", False)
    except ValueError:
        check("null copy source raises", True)
    cyc = Node("X")
    cyc.child = cyc
    try:
        copy_tree(cyc, "X")
        check("cyclic copy raises", False)
    except ValueError:
        check("cyclic copy raises", True)

    # Round trip: teardown of a copy frees exactly the copy's blocks.
    src = Node("A", child=Node("C", next_node=Node("D")),
               next_node=Node("B"), s20=b"0123456789abcdef", s40=b"z")
    made, _order = copy_tree(src, "R")
    freed = teardown(made)
    freed_nodes = [name for kind, name, *_r in freed if kind == "node"]
    check("round trip frees copy nodes in teardown order",
          freed_nodes == ["C'", "D'", "A'", "B'"])
    check("round trip frees copy heap strings",
          ("string", "A'", "A", 17) in freed)

    # Native-width exactness: bool/float tag spellings refuse at
    # construction and when mutated before a copy; string fields
    # are raw byte buffers measured in bytes, not elements.
    from array import array
    for bad in (True, 1.0):
        try:
            Node("Z", tag=bad)
            check("tag spelling refused", False)
        except ValueError:
            check("tag spelling refused", True)
    src = Node("Z", tag=7)
    src.tag = True
    try:
        copy_tree(src, "R")
        check("mutated tag refused", False)
    except ValueError:
        check("mutated tag refused", True)
    try:
        Node("Z", s20=[1, 2, 3])
        check("list string refused", False)
    except ValueError:
        check("list string refused", True)
    words = array("H")
    words.frombytes(b"0123456789abcdef")
    made, _order = copy_tree(Node("Z", s20=memoryview(words)), "R")
    check("memoryview string measured in bytes",
          made.s20 == b"0123456789abcdef")
    check("memoryview heap string frees capacity + 1",
          ("string", "Z'", "A", 17) in teardown(made))

    # Exact node/string shapes: a Node subclass or duck object
    # spells the fields the walk frees/copies, a bytes subclass
    # spells a string, and a non-string name crashes raw.
    class LyingNode(Node):
        pass

    class LyingBytes(bytes):
        pass

    for bad_name in (7, b"A", None):
        try:
            Node(bad_name)
            check("non-string name refused", False)
        except ValueError:
            check("non-string name refused", True)
    for bad in (LyingNode("A"), "node", {"name": "A"}):
        for fn in (lambda b=bad: teardown(b),
                   lambda b=bad: copy_tree(b, "R")):
            try:
                fn()
                check("malformed node refused", False)
            except ValueError:
                check("malformed node refused", True)
    try:
        teardown(Node("A", child=LyingNode("C")))
        check("subclass child refused", False)
    except ValueError:
        check("subclass child refused", True)
    try:
        copy_tree(Node("A", next_node=LyingNode("B")), "R")
        check("subclass sibling refused", False)
    except ValueError:
        check("subclass sibling refused", True)
    try:
        construct_string(LyingBytes(b"0123456789abcdef"))
        check("bytes subclass string refused", False)
    except ValueError:
        check("bytes subclass string refused", True)
    # A strided view is compacted by bytes() into a string the
    # caller never supplied contiguously: refuse on both arms.
    for make in (lambda: construct_string(memoryview(b"aXbX")[::2]),
                 lambda: Node("Z", s20=memoryview(b"aXbX")[::2]),
                 lambda: Node("Z", s40=memoryview(b"aXbX")[::2])):
        try:
            make()
            check("strided string view refused", False)
        except ValueError:
            check("strided string view refused", True)
    # A 2-D cast view is C-contiguous, so it slipped past the
    # strided check and bytes() flattened it into a string nobody
    # supplied flat; a 0-d view likewise. Refuse on both arms.
    for view in (memoryview(b"ab\x00\x00").cast("B", [2, 2]),
                 memoryview(b"a").cast("B", [])):
        for make in (lambda: construct_string(view),
                     lambda: Node("Z", s20=view),
                     lambda: Node("Z", s40=view)):
            try:
                make()
                check("multi-dimensional string view refused", False)
            except ValueError:
                check("multi-dimensional string view refused", True)
    check("contiguous memoryview string reads",
          construct_string(memoryview(b"ab"))[0] == b"ab")
    mutated = Node("A")
    mutated.name = 7
    try:
        teardown(mutated)
        check("mutated name refused", False)
    except ValueError:
        check("mutated name refused", True)

    # A field deleted after construction must refuse with
    # ValueError, not crash raw with AttributeError, on every
    # field the teardown/copy paths actually read.
    for field in ("child", "next", "s20", "s40", "name"):
        broken = Node("A")
        delattr(broken, field)
        try:
            teardown(broken)
            check("deleted %s refused on teardown" % field, False)
        except ValueError:
            check("deleted %s refused on teardown" % field, True)
    for field in ("tag", "child", "next", "s20", "s40", "name"):
        broken = Node("A")
        delattr(broken, field)
        try:
            copy_tree(broken, "R")
            check("deleted %s refused on copy" % field, False)
        except ValueError:
            check("deleted %s refused on copy" % field, True)
    # Tag is never read by teardown, so a deleted tag stays
    # unread there and the node still frees normally.
    untagged = Node("A")
    del untagged.tag
    check("deleted tag unread on teardown",
          teardown(untagged) == [("node", "A", 0x60)])

    # Child chains far past the recursion limit tear down and
    # copy iteratively instead of raising RecursionError.
    deep = None
    for index in reversed(range(5000)):
        deep = Node(str(index), child=deep)
    freed = teardown(deep)
    check("deep child chain teardown deepest-first",
          len(freed) == 5000 and freed[0] == ("node", "4999", 0x60)
          and freed[-1] == ("node", "0", 0x60))
    deep_copy, deep_order = copy_tree(deep, None)
    depth = 0
    cursor = deep_copy
    while cursor is not None:
        depth += 1
        cursor = cursor.child
    check("deep child chain copy complete",
          depth == 5000 and len(deep_order) == 5000
          and deep_order[0] == "0'" and deep_order[-1] == "4999'")

    # Zero 64-bit pointer qwords (0 and 1<<64) are null per 0x5d4cfd0 / 0x5d4d0cb / 0x5d4d0e1.
    for zero in (0, 1 << 64):
        check("zero head qword teardown frees nothing", teardown(zero) == [])
        z = Node("Z", next_node=zero, child=zero)
        check("zero child/next qword teardown", teardown(z) == [("node", "Z", 0x60)])
        zc, zorder = copy_tree(z, None)
        check("zero child/next qword copy", zorder == ["Z'"] and zc.child is None and zc.next is None)
        try:
            copy_tree(zero, None)
            check("zero head qword copy raises", False)
        except ValueError as exc:
            check("zero head qword copy raises", "null copy source" in str(exc))
    for bad in (False, 1):
        try:
            teardown(bad)
            check("non-zero/bool head teardown raises", False)
        except ValueError:
            check("non-zero/bool head teardown raises", True)

    print("%d checks pass" % len(CHECKS))


if __name__ == "__main__":
    main()
