"""Model tests for the node #115 vector destructor at 0x5d5e220.

Run from the repository root:
    python3 tests/test_vector_destructor_115.py
Prints "checks pass" with the count on success, else raises.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from vector_destructor_115 import (Node, StringField, destroy_vector,
                                   ELEMENT_STRIDE)

CHECKS = [0]


def check(condition, label):
    CHECKS[0] += 1
    if not condition:
        raise AssertionError("check failed: %s" % label)


def inline_strings():
    return {off: StringField("inline") for off in
            (0x3B8, 0x398, 0x368, 0x2B8, 0x298, 0x278, 0x258, 0x238,
             0x218, 0x1F8, 0x1D8, 0x1B8, 0x198, 0x178, 0x158,
             0x40, 0x20, 0x00)}


def element(trees=None, strings=None):
    return {"trees": trees if trees is not None else {0x318: None, 0x2E8: None},
            "strings": strings if strings is not None else inline_strings()}


def main():
    # Empty vector, no storage: nothing happens.
    check(destroy_vector({"begin_present": False, "elements": [],
                          "capacity_bytes": None}) == [],
          "null begin destroys nothing")
    # Empty vector, storage present: only the storage is freed.
    check(destroy_vector({"begin_present": True, "elements": [],
                          "capacity_bytes": 0x7E0})
          == [("delete-storage", 0x7E0)], "empty allocated vector frees storage")
    # One element, all inline strings, empty trees: storage only.
    check(destroy_vector({"begin_present": True, "elements": [element()],
                          "capacity_bytes": ELEMENT_STRIDE})
          == [("delete-storage", ELEMENT_STRIDE)],
          "single inline element leaves storage only")
    # Heap strings use cap + 1, in field order, storage last.
    strings = inline_strings()
    strings[0x3B8] = StringField("heap", 5)
    strings[0x368] = StringField("heap", 0)
    strings[0x00] = StringField("heap", 15)
    out = destroy_vector({"begin_present": True, "elements": [element(strings=strings)],
                          "capacity_bytes": ELEMENT_STRIDE})
    check(out == [("delete-string", "0x3b8", 6),
                  ("delete-string", "0x368", 1),
                  ("delete-string", "0x0", 16),
                  ("delete-storage", ELEMENT_STRIDE)],
          "heap string order and cap+1 sizes: %r" % (out,))
    # Worked tree: head A with child chain C -> D (D child E) and
    # sibling B, in the first list; second list empty.
    e = Node("E")
    d = Node("D", child=e)
    c = Node("C", nxt=d)
    b = Node("B")
    a = Node("A", child=c, nxt=b,
             str_a=StringField("heap", 3), str_b=StringField("heap", 7))
    out = destroy_vector({"begin_present": True,
                          "elements": [element(trees={0x318: a, 0x2E8: None})],
                          "capacity_bytes": ELEMENT_STRIDE})
    check(out == [("delete-node", "C", 0x60),
                  ("delete-node", "E", 0x60),
                  ("delete-node", "D", 0x60),
                  ("delete-string-B", "A", 8),
                  ("delete-string-A", "A", 4),
                  ("delete-node", "A", 0x60),
                  ("delete-node", "B", 0x60),
                  ("delete-storage", ELEMENT_STRIDE)],
          "worked tree order: %r" % (out,))
    # Both lists, in order: first list before second list.
    first = Node("F1")
    second = Node("S1", str_b=StringField("heap", 1))
    out = destroy_vector({"begin_present": True,
                          "elements": [element(trees={0x318: first, 0x2E8: second})],
                          "capacity_bytes": ELEMENT_STRIDE})
    check(out == [("delete-node", "F1", 0x60),
                  ("delete-string-B", "S1", 2),
                  ("delete-node", "S1", 0x60),
                  ("delete-storage", ELEMENT_STRIDE)],
          "two-list order: %r" % (out,))
    # Two elements: first element fully before the second, one storage delete.
    s1 = inline_strings()
    s1[0x3B8] = StringField("heap", 0)
    s2 = inline_strings()
    s2[0x00] = StringField("heap", 0)
    out = destroy_vector({"begin_present": True,
                          "elements": [element(strings=s1), element(strings=s2)],
                          "capacity_bytes": 2 * ELEMENT_STRIDE})
    check(out == [("delete-string", "0x3b8", 1),
                  ("delete-string", "0x0", 1),
                  ("delete-storage", 2 * ELEMENT_STRIDE)],
          "two-element order: %r" % (out,))
    # Storage size is the capacity count, not the element count.
    out = destroy_vector({"begin_present": True, "elements": [element()],
                          "capacity_bytes": 4 * ELEMENT_STRIDE})
    check(out == [("delete-storage", 4 * ELEMENT_STRIDE)],
          "storage size uses capacity")
    # Input is not mutated.
    vec = {"begin_present": True, "elements": [element()],
           "capacity_bytes": ELEMENT_STRIDE}
    destroy_vector(vec)
    check(len(vec["elements"]) == 1 and vec["capacity_bytes"] == ELEMENT_STRIDE,
          "input unmutated")
    # Guards: null begin with elements, bad capacity, missing fields,
    # cyclic tree, dangling node.
    for bad, label in [
            ({"begin_present": False, "elements": [element()],
              "capacity_bytes": None}, "null begin with elements"),
            ({"begin_present": True, "elements": [element()],
              "capacity_bytes": 1}, "capacity below element bytes"),
            ({"begin_present": True,
              "elements": [{"trees": {0x318: None}}],
              "capacity_bytes": ELEMENT_STRIDE}, "missing fields"),
    ]:
        try:
            destroy_vector(bad)
        except ValueError:
            pass
        else:
            raise AssertionError("no raise: %s" % label)
        CHECKS[0] += 1
    cyclic = Node("X")
    cyclic.next = cyclic
    try:
        destroy_vector({"begin_present": True,
                        "elements": [element(trees={0x318: cyclic, 0x2E8: None})],
                        "capacity_bytes": ELEMENT_STRIDE})
    except ValueError:
        CHECKS[0] += 1
    else:
        raise AssertionError("no raise: cyclic tree")
    try:
        destroy_vector({"begin_present": True,
                        "elements": [element(trees={0x318: "nope", 0x2E8: None})],
                        "capacity_bytes": ELEMENT_STRIDE})
    except ValueError:
        CHECKS[0] += 1
    else:
        raise AssertionError("no raise: dangling node")

    # Native width: heap capacity and capacity_bytes are qwords;
    # inline capacity and null-begin capacity_bytes stay unread.
    strings = inline_strings()
    strings[0x3B8] = StringField("heap", (1 << 64) + 7)
    strings[0x368] = StringField("heap", -1)
    strings[0x00] = StringField("inline", True)
    check(destroy_vector({"begin_present": True,
                          "elements": [element(strings=strings)],
                          "capacity_bytes": (1 << 64) + ELEMENT_STRIDE})
          == [("delete-string", "0x3b8", 8),
              ("delete-string", "0x368", 0),
              ("delete-storage", ELEMENT_STRIDE)],
          "capacity and capacity_bytes read at qword width")
    check(destroy_vector({"begin_present": False, "elements": [],
                          "capacity_bytes": True}) == [],
          "null begin leaves capacity_bytes unread")
    try:
        destroy_vector({"begin_present": True, "elements": [],
                        "capacity_bytes": True})
    except ValueError:
        CHECKS[0] += 1
    else:
        raise AssertionError("no raise: bool capacity_bytes")
    for bad, label in [
            ({"begin_present": True,
              "elements": [element(trees={
                  0x318: Node("N", str_b="oops"), 0x2E8: None})],
              "capacity_bytes": ELEMENT_STRIDE}, "node string shape guard"),
            ({"begin_present": "false", "elements": [],
              "capacity_bytes": 0}, "begin presence exact bool guard")]:
        try:
            destroy_vector(bad)
        except ValueError:
            check(True, label)
        else:
            check(False, "guard missed: %s" % label)
    bad_kind = StringField("heap", 3)
    bad_kind.kind = "bogus"
    strings = inline_strings()
    strings[0x00] = bad_kind
    try:
        destroy_vector({"begin_present": True,
                        "elements": [element(strings=strings)],
                        "capacity_bytes": ELEMENT_STRIDE})
        check(False, "mutated kind must raise")
    except ValueError:
        check(True, "mutated kind raises")
    strings = inline_strings()
    strings[False] = strings.pop(0x00)
    try:
        destroy_vector({"begin_present": True,
                        "elements": [element(strings=strings)],
                        "capacity_bytes": ELEMENT_STRIDE})
        check(False, "bool offset key must raise")
    except ValueError:
        check(True, "bool offset key raises")
    class Alias(str):
        pass

    for key in ("begin_present", "elements", "capacity_bytes", "trees", "strings"):
        item = element()
        vector = {"begin_present": True, "elements": [item],
                  "capacity_bytes": ELEMENT_STRIDE}
        owner = vector if key in vector else item
        owner[Alias(key)] = owner.pop(key)
        try:
            destroy_vector(vector)
        except ValueError:
            check(True, "refused aliased field " + key)
        else:
            check(False, "accepted aliased field " + key)

    # One heap StringField object is one owned buffer: aliasing
    # it into a second slot would sized-delete that buffer twice,
    # so validation refuses it before any delete is emitted --
    # across offsets, across elements, and across a node's two
    # strings. Distinct heap fields of equal capacity are two
    # buffers and still delete twice.
    shared = StringField("heap", 5)
    strings = inline_strings()
    strings[0x3B8] = shared
    strings[0x00] = shared
    try:
        destroy_vector({"begin_present": True,
                        "elements": [element(strings=strings)],
                        "capacity_bytes": ELEMENT_STRIDE})
        check(False, "heap field aliased across offsets must raise")
    except ValueError:
        check(True, "heap field aliased across offsets raises")
    s1 = inline_strings()
    s1[0x3B8] = shared
    s2 = inline_strings()
    s2[0x00] = shared
    try:
        destroy_vector({"begin_present": True,
                        "elements": [element(strings=s1),
                                     element(strings=s2)],
                        "capacity_bytes": 2 * ELEMENT_STRIDE})
        check(False, "heap field aliased across elements must raise")
    except ValueError:
        check(True, "heap field aliased across elements raises")
    try:
        destroy_vector({"begin_present": True,
                        "elements": [element(trees={
                            0x318: Node("N", str_a=shared, str_b=shared),
                            0x2E8: None})],
                        "capacity_bytes": ELEMENT_STRIDE})
        check(False, "heap field aliased across node strings must raise")
    except ValueError:
        check(True, "heap field aliased across node strings raises")
    strings = inline_strings()
    strings[0x3B8] = StringField("heap", 5)
    strings[0x00] = StringField("heap", 5)
    check(destroy_vector({"begin_present": True,
                          "elements": [element(strings=strings)],
                          "capacity_bytes": ELEMENT_STRIDE})
          == [("delete-string", "0x3b8", 6),
              ("delete-string", "0x0", 6),
              ("delete-storage", ELEMENT_STRIDE)],
          "distinct equal-capacity heap fields delete twice")

    # A str-subclass key hash-equal to a modelled field name is
    # not the stored field: respelled Node/StringField fields
    # refuse in the check phase, before any delete is emitted.
    # Capacity is read only on the heap arm, so a respelled
    # capacity on an inline field stays unread.
    class Resp(str):
        pass

    def respell(obj, name):
        obj.__dict__[Resp(name)] = obj.__dict__.pop(name)
        return obj

    def refused(vec, label):
        try:
            destroy_vector(vec)
        except ValueError:
            check(True, label)
        else:
            check(False, label)

    for name in ("label", "child", "next", "str_a", "str_b"):
        node = respell(Node("N"), name)
        refused({"begin_present": True,
                 "elements": [element(trees={0x318: node, 0x2E8: None})],
                 "capacity_bytes": ELEMENT_STRIDE},
                "respelled node %s refused" % name)
    strings = inline_strings()
    strings[0x3B8] = respell(StringField("heap", 5), "kind")
    refused({"begin_present": True,
             "elements": [element(strings=strings)],
             "capacity_bytes": ELEMENT_STRIDE},
            "respelled string kind refused")
    strings = inline_strings()
    strings[0x3B8] = respell(StringField("heap", 5), "capacity")
    refused({"begin_present": True,
             "elements": [element(strings=strings)],
             "capacity_bytes": ELEMENT_STRIDE},
            "respelled heap capacity refused")
    strings = inline_strings()
    strings[0x3B8] = respell(StringField("inline", 5), "capacity")
    check(destroy_vector({"begin_present": True,
                          "elements": [element(strings=strings)],
                          "capacity_bytes": ELEMENT_STRIDE})
          == [("delete-storage", ELEMENT_STRIDE)],
          "respelled inline capacity unread")
    # A child chain far deeper than the recursion limit
    # destroys in full, innermost first; both the validation
    # walk and the destroy walk recursed on the child chain
    # and raised RecursionError a few hundred nodes in.
    deep = None
    for i in range(2000):
        deep = Node(str(i), child=deep)
    out = destroy_vector({"begin_present": True,
                          "elements": [element(
                              trees={0x318: deep, 0x2E8: None})],
                          "capacity_bytes": ELEMENT_STRIDE})
    check([d[1] for d in out if d[0] == "delete-node"]
          == [str(i) for i in range(2000)],
          "deep child chain deletes innermost first, in full")
    check(out[-1] == ("delete-storage", ELEMENT_STRIDE),
          "deep child chain still frees storage last")
    # List heads and the +0x18/+0x10 links are pointer qwords: the
    # `test reg,reg` at 0x5d5e2b0/0x5d5e317 (heads), 0x5d5e303/
    # 0x5d5e36a (+0x10) and 0x5d4cfd0 (+0x18) take any zero qword as
    # null, so 0 and a wide zero end a list exactly like None.
    def one(trees):
        return {"begin_present": True, "elements": [element(trees=trees)],
                "capacity_bytes": ELEMENT_STRIDE}

    for null in (0, 1 << 64):
        check(destroy_vector(one({0x318: null, 0x2E8: null}))
              == [("delete-storage", ELEMENT_STRIDE)],
              "zero-qword heads %#x are null" % null)
        node = Node("a", child=Node("c", child=null, nxt=null), nxt=null)
        check(destroy_vector(one({0x318: null, 0x2E8: node}))
              == [("delete-node", "c", 0x60), ("delete-node", "a", 0x60),
                  ("delete-storage", ELEMENT_STRIDE)],
              "zero-qword links %#x are null" % null)
    # A nonzero qword is not null, and False is not a qword.
    for bad in (1, (1 << 64) + 1, False):
        refused(one({0x318: bad, 0x2E8: None}), "head %r refused" % bad)
        refused(one({0x318: Node("a", child=bad), 0x2E8: None}),
                "child %r refused" % bad)
        refused(one({0x318: Node("a", nxt=bad), 0x2E8: None}),
                "next %r refused" % bad)
    print("checks pass (%d)" % CHECKS[0])


if __name__ == "__main__":
    main()
