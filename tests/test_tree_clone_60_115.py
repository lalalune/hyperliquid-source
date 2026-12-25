"""Tests for the node #115 0x60-byte tree clone model
(tools/tree_clone_60_115.py, RE-001 work item
RE-001-tree-clone-60-115). Each check counts; the run prints
"<n> checks pass" on success.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from tree_clone_60_115 import (TreeNode, clone_tree, node_count,
                               preorder_tags)

CHECKS = [0]


def check(condition, label):
    assert condition, label
    CHECKS[0] += 1


def main():
    # Single node: fields, link argument, fresh identity.
    src = TreeNode(7, string_a="alpha", string_b="beta")
    out = clone_tree(src, link="owner")
    check(out is not src, "clone is a fresh node")
    check(out.tag == 7, "tag copied")
    check(out.string_a == "alpha" and out.string_b == "beta",
          "both strings copied")
    check(out.link == "owner", "root link is the link argument")
    check(out.next is None and out.child is None,
          "single node has no next or child")
    check(node_count(out) == 1, "single node count")

    # Root with one child: child link is the new parent.
    src = TreeNode(1, string_a="r", string_b="R")
    src.child = TreeNode(2, string_a="c", string_b="C")
    out = clone_tree(src)
    check(out.child is not None, "child cloned")
    check(out.child is not src.child, "child is fresh")
    check(out.child.link is out, "child link is the new parent")
    check(out.child.tag == 2, "child tag copied")
    check(out.child.string_a == "c", "child string A copied")
    check(out.next is None, "root next stays None without siblings")

    # Root with three siblings: chain order and link rules.
    root = TreeNode(10, string_a="a0", string_b="b0")
    s1 = TreeNode(11, string_a="a1", string_b="b1")
    s2 = TreeNode(12, string_a="a2", string_b="b2")
    root.next = s1
    s1.next = s2
    out = clone_tree(root)
    check(preorder_tags(out) == [10, 11, 12], "sibling order kept")
    check(out.next is not None and out.next.next is not None,
          "sibling chain cloned")
    check(out.next.link is out, "first sibling link is the root")
    check(out.next.next.link is out.next,
          "second sibling link is the previous new sibling")
    check(node_count(out) == 3, "sibling count kept")
    check(out.next.string_b == "b1", "sibling string B copied")

    # Mixed tree: child subtree with siblings, one with its own child.
    root = TreeNode(20)
    child = TreeNode(21)
    child_sib = TreeNode(22)
    grandchild = TreeNode(23)
    child.next = child_sib
    child_sib.child = grandchild
    root.child = child
    root.next = TreeNode(24)
    out = clone_tree(root)
    check(preorder_tags(out) == [20, 21, 22, 23, 24],
          "mixed tree pre-order kept")
    check(node_count(out) == 5, "mixed tree count kept")
    check(out.child.link is out, "child link is the new root")
    check(out.child.next.link is out.child,
          "child sibling link is the previous new sibling")
    check(out.child.next.child.link is out.child.next,
          "grandchild link is its new parent")
    check(out.next.link is out, "root sibling link is the root")

    # Strings: empty, one-byte, and long content all copy by value.
    src = TreeNode(30, string_a="", string_b="x" * 40)
    out = clone_tree(src)
    check(out.string_a == "" and out.string_b == "x" * 40,
          "empty and long strings copied")
    out.string_a = "changed"
    check(src.string_a == "", "no sharing with the source strings")

    # No sharing anywhere: mutating the clone leaves the source alone.
    src = TreeNode(40, string_a="s", string_b="t")
    src.child = TreeNode(41, string_a="u", string_b="v")
    out = clone_tree(src)
    out.child.string_b = "mutated"
    out.tag = 999
    check(src.child.string_b == "v", "source child string untouched")
    check(src.tag == 40, "source tag untouched")
    check(out.child is not src.child, "child nodes are distinct")

    # Guards: null source, child cycle, sibling cycle all raise.
    try:
        clone_tree(None)
    except ValueError:
        check(True, "null source raises")
    else:
        check(False, "null source raises")
    cyclic = TreeNode(50)
    cyclic.child = cyclic
    try:
        clone_tree(cyclic)
    except ValueError:
        check(True, "child cycle raises")
    else:
        check(False, "child cycle raises")
    loop = TreeNode(60)
    loop.next = loop
    try:
        clone_tree(loop)
    except ValueError:
        check(True, "sibling cycle raises")
    else:
        check(False, "sibling cycle raises")

    # Tag is a dword: wide/negative spellings wrap on clone.
    src = TreeNode((1 << 32) + 7)
    src.child = TreeNode(-1)
    cloned = clone_tree(src)
    check(preorder_tags(cloned) == [7, 0xFFFFFFFF],
          "tag read at dword width")
    try:
        clone_tree(TreeNode(True))
    except ValueError:
        check(True, "bool tag refused")
    else:
        check(False, "bool tag refused")

    # Exact shapes: an int-subclass tag masks through its own
    # __and__, a TreeNode subclass spells fields through
    # properties, non-string fields are not string objects,
    # and the walkers refuse cycles instead of recursing
    # forever (preorder also reads the tag at dword width).
    class Spelling(int):
        def __and__(self, other):
            return int.__and__(self, other) + 1

    class LyingNode(TreeNode):
        @property
        def string_a(self):
            return "spelled"

        @string_a.setter
        def string_a(self, value):
            pass

    for fn in (lambda: clone_tree(TreeNode(Spelling(7))),
               lambda: clone_tree(LyingNode(7, string_a="real")),
               lambda: clone_tree(TreeNode(7, string_a=b"bytes")),
               lambda: node_count(cyclic),
               lambda: preorder_tags(loop),
               lambda: preorder_tags(TreeNode(True))):
        try:
            fn()
        except ValueError:
            check(True, "non-exact tree shape refused")
        else:
            check(False, "non-exact tree shape refused")
    check(preorder_tags(TreeNode((1 << 32) + 7)) == [7],
          "preorder tag read at dword width")

    # Deleted modelled fields refuse with ValueError, not a raw
    # AttributeError, in clone and both walkers.
    for field in ("string_a", "string_b", "tag", "child", "next"):
        src = TreeNode(7, string_a="a", string_b="b")
        delattr(src, field)
        try:
            clone_tree(src)
        except ValueError:
            check(True, "deleted %s refused by clone" % field)
        else:
            check(False, "deleted %s refused by clone" % field)
    for field in ("child", "next"):
        src = TreeNode(7)
        delattr(src, field)
        try:
            node_count(src)
        except ValueError:
            check(True, "deleted %s refused by node_count" % field)
        else:
            check(False, "deleted %s refused by node_count" % field)
    for field in ("tag", "child", "next"):
        src = TreeNode(7)
        delattr(src, field)
        try:
            preorder_tags(src)
        except ValueError:
            check(True, "deleted %s refused by preorder_tags" % field)
        else:
            check(False, "deleted %s refused by preorder_tags" % field)
    check(clone_tree(TreeNode(7, string_a="a")).tag == 7,
          "intact node still clones")

    # A str-subclass key hash-equal to a field name is not that
    # field: respelled read fields refuse like deleted ones,
    # while the never-read source link stays unread.
    class Resp(str):
        pass

    def respell(obj, field):
        obj.__dict__[Resp(field)] = obj.__dict__.pop(field)
    for field in ("tag", "string_a", "string_b", "child", "next"):
        src = TreeNode(7, string_a="a", string_b="b")
        respell(src, field)
        try:
            clone_tree(src)
        except ValueError:
            check(True, "respelled %s refused by clone" % field)
        else:
            check(False, "respelled %s refused by clone" % field)
    for field in ("child", "next"):
        src = TreeNode(7)
        respell(src, field)
        try:
            node_count(src)
        except ValueError:
            check(True, "respelled %s refused by node_count" % field)
        else:
            check(False, "respelled %s refused by node_count" % field)
    for field in ("tag", "child", "next"):
        src = TreeNode(7)
        respell(src, field)
        try:
            preorder_tags(src)
        except ValueError:
            check(True, "respelled %s refused by preorder_tags" % field)
        else:
            check(False, "respelled %s refused by preorder_tags" % field)
    src = TreeNode(7, string_a="a")
    respell(src, "link")
    check(clone_tree(src).tag == 7, "respelled unread link stays unread")

    # Deep well-formed chains clone/count/tag iteratively: a
    # 5000-level child chain and a 5000-node sibling chain are
    # past the default recursion limit, where the recursive
    # walkers died with RecursionError instead of answering.
    depth = 5000
    deep = TreeNode(0)
    cursor = deep
    for tag in range(1, depth):
        cursor.child = TreeNode(tag)
        cursor = cursor.child
    cloned = clone_tree(deep)
    walked = 0
    cursor = cloned
    while cursor is not None:
        check(cursor.tag == walked, "deep clone tag in order")
        if cursor.child is not None:
            check(cursor.child.link is cursor,
                  "deep clone child link is the new parent")
        walked += 1
        cursor = cursor.child
    check(walked == depth, "deep child chain clones whole")
    check(node_count(deep) == depth, "deep child chain counts")
    check(preorder_tags(deep) == list(range(depth)),
          "deep child chain tags in pre-order")
    wide = TreeNode(0)
    cursor = wide
    for tag in range(1, depth):
        cursor.next = TreeNode(tag)
        cursor = cursor.next
    check(node_count(wide) == depth, "deep sibling chain counts")
    check(preorder_tags(wide) == list(range(depth)),
          "deep sibling chain tags in pre-order")
    check(node_count(clone_tree(wide)) == depth,
          "deep sibling chain clones whole")

    # Zero 64-bit pointer qwords (0 and 1<<64) are null per 0x5d4d0cb/0x5d4d0e1/0x5d4d159/0x5d4d16e.
    for zero in (0, 1 << 64):
        z = TreeNode(7, string_a="a", string_b="b")
        z.child = zero
        z.next = zero
        zc = clone_tree(z)
        check(zc.tag == 7 and zc.child is None and zc.next is None,
              "zero child/next qwords treated as null in clone_tree")
        check(node_count(z) == 1 and preorder_tags(z) == [7],
              "zero child/next qwords treated as null in walkers")
        check(node_count(zero) == 0 and preorder_tags(zero) == [],
              "zero root qword treated as null in walkers")
        try:
            clone_tree(zero)
            check(False, "zero root qword raises null source error")
        except ValueError as exc:
            check("null source" in str(exc), "zero root qword raises null source error")
    for bad in (False, 1):
        bnode = TreeNode(8)
        bnode.child = bad
        try:
            clone_tree(bnode)
            check(False, "non-zero/bool child qword refused")
        except ValueError:
            check(True, "non-zero/bool child qword refused")

    print("%d checks pass" % CHECKS[0])


if __name__ == "__main__":
    main()
