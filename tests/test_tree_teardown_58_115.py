"""Model tests for the node #115 0x58-byte tree teardown 0x5d4d250."""

import sys
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from tree_teardown_58_115 import Node58, destroy

CHECKS = []


def check(name, condition):
    CHECKS.append((name, bool(condition)))
    if not condition:
        raise AssertionError("failed: %s" % name)


def main():
    # Null head destroys nothing.
    check("null head", destroy(None) == [])

    # Single node, no child, no nested: one delete, size 0x58.
    check("single node",
          destroy(Node58("a")) == [("delete", "a", 0x58)])

    # Single node with a nested tree: nested torn down first.
    check("nested before delete",
          destroy(Node58("a", nested=object())) ==
          [("nested", "a"), ("delete", "a", 0x58)])

    # Sibling chain in order, no children.
    a = Node58("a", next=Node58("b", next=Node58("c")))
    check("sibling order",
          destroy(a) == [("delete", "a", 0x58),
                         ("delete", "b", 0x58),
                         ("delete", "c", 0x58)])

    # Child chain before the parent, then the parent's sibling.
    # Tree: a -> child b -> child d; a's sibling c.
    d = Node58("d")
    b = Node58("b", child=d)
    c = Node58("c")
    a = Node58("a", child=b, next=c)
    check("child before parent, sibling last",
          destroy(a) == [("delete", "d", 0x58),
                         ("delete", "b", 0x58),
                         ("delete", "a", 0x58),
                         ("delete", "c", 0x58)])

    # Worked tree mixing children, siblings and nested trees.
    # Root r has child chain x -> y; x has child z; y has a
    # nested tree; r has sibling s with a child t.
    z = Node58("z")
    x = Node58("x", child=z, next=Node58("y", nested=object()))
    t = Node58("t")
    s = Node58("s", child=t)
    r = Node58("r", child=x, next=s)
    check("worked tree order",
          destroy(r) == [("delete", "z", 0x58),
                         ("delete", "x", 0x58),
                         ("nested", "y"),
                         ("delete", "y", 0x58),
                         ("delete", "r", 0x58),
                         ("delete", "t", 0x58),
                         ("delete", "s", 0x58)])

    # Deep child chain (10 levels) exercises the same order the
    # binary reaches through its self-recursion past the six
    # unrolled levels: deepest first, then back up the chain.
    head = None
    for i in range(10):
        head = Node58("n%d" % i, child=head)
    events = destroy(head)
    check("deep chain order",
          events == [("delete", "n%d" % i, 0x58)
                     for i in range(10)])

    # Deep sibling chain with a child on every node.
    head = None
    for i in range(8):
        head = Node58("s%d" % i, child=Node58("c%d" % i),
                      next=head)
    events = destroy(head)
    want = []
    for i in reversed(range(8)):
        want.append(("delete", "c%d" % i, 0x58))
        want.append(("delete", "s%d" % i, 0x58))
    check("sibling-with-child order", events == want)

    # Every node deleted exactly once in a mixed tree.
    events = destroy(r)
    names = [e[1] for e in events if e[0] == "delete"]
    check("exact once", sorted(names) == ["r", "s", "t", "x", "y", "z"])

    # Cycle guard: a child pointing back at an ancestor raises
    # instead of looping (binary behavior on cycles not claimed).
    loop = Node58("loop")
    loop.child = loop
    try:
        destroy(loop)
        check("cycle raises", False)
    except ValueError:
        check("cycle raises", True)

    # Sibling cycle raises too.
    s1 = Node58("s1")
    s2 = Node58("s2", next=s1)
    s1.next = s2
    try:
        destroy(s1)
        check("sibling cycle raises", False)
    except ValueError:
        check("sibling cycle raises", True)

    # Native-width pointer spellings: qword-zero head/child/
    # nested/next are null pointers and destroy nothing extra.
    check("zero head", destroy(0) == [] and destroy(1 << 64) == [])
    check("wide-zero child/nested/next",
          destroy(Node58("z", child=1 << 64, next=0, nested=1 << 64))
          == [("delete", "z", 0x58)])
    try:
        destroy(Node58("b", nested=True))
        check("bool nested pointer refused", False)
    except ValueError:
        check("bool nested pointer refused", True)

    # Exact shapes: pointer spellings are None or exact ints.
    # An int subclass must not spell a dangling pointer as null
    # (or a null as dangling) through __and__, and nodes are
    # exact Node58 objects with all slots present. Every refusal
    # appends nothing, even after a valid prefix.
    class EvilAnd(int):
        def __new__(cls, value):
            return super().__new__(cls, value)

        def __and__(self, mask):
            return 0

    class NodeSub(Node58):
        pass

    class Duck:
        name = "duck"
        child = None
        next = None
        nested = None

    def refused(label, head):
        events = [("prior",)]
        try:
            destroy(head, events)
        except ValueError:
            check(label, events == [("prior",)])
        else:
            check(label, False)

    refused("subclass head pointer refused", EvilAnd(0x1234))
    refused("bool head pointer refused", True)
    refused("subclass child pointer refused",
            Node58("a", child=EvilAnd(0x1234)))
    refused("subclass next pointer after valid prefix refused",
            Node58("a", next=EvilAnd(0x1234)))
    refused("subclass nested pointer refused",
            Node58("a", nested=EvilAnd(1 << 64)))
    # Float/Decimal/Fraction/complex spellings equal or
    # hash-equal the null qword yet read as a live nested
    # tree (nested event emitted), unlike a refused bool.
    for bad in (0.0, Decimal(0), Fraction(0), 0j, Decimal(0x1234)):
        refused("numeric nested pointer refused %r" % (bad,),
                Node58("a", nested=bad))
        refused("numeric head pointer refused %r" % (bad,), bad)
    refused("node subclass refused", NodeSub("a"))
    refused("duck-typed node refused", Duck())
    refused("duck-typed child after valid prefix refused",
            Node58("a", child=Duck(), next=Node58("b")))
    missing = Node58("a")
    del missing.next
    refused("missing slot refused", missing)
    class EventsSub(list):
        pass

    try:
        destroy(Node58("a"), EventsSub())
        check("events subclass refused", False)
    except ValueError:
        check("events subclass refused", True)

    # Valid spellings unchanged: exact wide-zero pointers are
    # null, a nonzero exact nested pointer still tears down,
    # and a nested identity object still counts as non-null.
    check("exact nested pointer",
          destroy(Node58("a", nested=0x1234)) ==
          [("nested", "a"), ("delete", "a", 0x58)])

    # An extra slot beside the documented shape refuses, with
    # nothing appended, even after a valid prefix.
    extra = Node58("extra")
    extra.surprise = 1
    refused("extra slot refused", extra)
    refused("extra slot after valid prefix refused",
            Node58("a", next=extra))
    check("exact slots unchanged",
          destroy(Node58("a", next=Node58("b"))) ==
          [("delete", "a", 0x58), ("delete", "b", 0x58)])

    # A child chain far past the recursion limit still destroys
    # deepest-first instead of raising RecursionError.
    deep = None
    for index in reversed(range(5000)):
        deep = Node58(str(index), child=deep)
    deep_events = destroy(deep)
    check("deep child chain destroys deepest-first",
          len(deep_events) == 5000
          and deep_events[0] == ("delete", "4999", 0x58)
          and deep_events[-1] == ("delete", "0", 0x58))

    print("%d checks pass" % len(CHECKS))


if __name__ == "__main__":
    main()
