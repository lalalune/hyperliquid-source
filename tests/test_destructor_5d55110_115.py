"""Model tests for the node #115 object destructor at 0x5d55110.

Run from the repository root:
    python3 tests/test_destructor_5d55110_115.py
Prints "checks pass" with the count on success, else raises.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from destructor_5d55110_115 import Node, StringField, destroy_object
import destructor_5d55110_115 as _mod0645

CHECKS = [0]


def check(condition, label):
    CHECKS[0] += 1
    if not condition:
        raise AssertionError("check failed: %s" % label)


def inline_strings():
    return {off: StringField("inline") for off in
            (0x290, 0x270, 0x250, 0x230, 0x210, 0x1F0, 0x1D0, 0x1B0,
             0x190, 0x170, 0x150, 0x130, 0x40, 0x20, 0x00)}


def obj(teardown=None, inline=None, strings=None):
    return {"teardown_list": teardown, "inline_list": inline,
            "strings": strings if strings is not None else inline_strings()}


def expect_raises(fn, label):
    CHECKS[0] += 1
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("check failed (no raise): %s" % label)


def main():
    # Empty object: nothing happens, and the object is not deleted.
    check(destroy_object(obj()) == [], "empty object destroys nothing")
    # Single node in the teardown list, heap strings: B, A, node.
    node = Node("T", str_a=StringField("heap", 3), str_b=StringField("heap", 0))
    check(destroy_object(obj(teardown=node)) ==
          [("delete-string-B", "T", 1), ("delete-string-A", "T", 4),
           ("delete-node", "T", 0x60)],
          "teardown list single node order and cap+1 sizes")
    # Single node in the inline list: same per-node sequence.
    node = Node("I", str_a=StringField("heap", 15), str_b=StringField("inline"))
    check(destroy_object(obj(inline=node)) ==
          [("delete-string-A", "I", 16), ("delete-node", "I", 0x60)],
          "inline list single node")
    # Teardown list runs before the inline list.
    check(destroy_object(obj(teardown=Node("T"), inline=Node("I"))) ==
          [("delete-node", "T", 0x60), ("delete-node", "I", 0x60)],
          "teardown list before inline list")
    # Worked tree in the inline list: head A, child chain C -> D
    # (D having child E), sibling B -> C, E, D, A, B.
    e = Node("E")
    d = Node("D", child=e)
    c = Node("C", nxt=d)
    b = Node("B")
    a = Node("A", child=c, nxt=b)
    check([row[1] for row in destroy_object(obj(inline=a))
           if row[0] == "delete-node"] == ["C", "E", "D", "A", "B"],
          "worked tree order")
    # Strings descend, cap + 1, last field included, no object delete.
    strings = inline_strings()
    strings[0x290] = StringField("heap", 5)
    strings[0x130] = StringField("heap", 0)
    strings[0x00] = StringField("heap", 15)
    check(destroy_object(obj(strings=strings)) ==
          [("delete-string", "0x290", 6), ("delete-string", "0x130", 1),
           ("delete-string", "0x0", 16)],
          "strings descending with cap+1, last field via tail jump")
    # Full order: teardown list, inline list, then strings.
    strings = inline_strings()
    strings[0x270] = StringField("heap", 2)
    out = destroy_object(obj(teardown=Node("T"), inline=Node("I"),
                             strings=strings))
    check(out == [("delete-node", "T", 0x60), ("delete-node", "I", 0x60),
                  ("delete-string", "0x270", 3)],
          "full order teardown, inline, strings")
    # Inline strings free nothing; heap node strings in a tree do.
    deep = Node("P", child=Node("K", str_b=StringField("heap", 7)))
    check(destroy_object(obj(teardown=deep)) ==
          [("delete-string-B", "K", 8), ("delete-node", "K", 0x60),
           ("delete-node", "P", 0x60)],
          "child subtree before parent")
    # Input is not mutated: a second run gives the same result.
    first = destroy_object(obj(teardown=Node("T"), inline=Node("I")))
    second = destroy_object(obj(teardown=Node("T"), inline=Node("I")))
    check(first == second, "repeat run agrees")
    # Guards.
    cyc = Node("C")
    cyc.next = cyc
    expect_raises(lambda: destroy_object(obj(inline=cyc)), "cycle guard")
    expect_raises(lambda: destroy_object(obj(inline="nope")), "dangling guard")
    bad = obj()
    del bad["strings"][0x20]
    expect_raises(lambda: destroy_object(bad), "missing field guard")
    expect_raises(lambda: destroy_object({"teardown_list": None}),
                  "missing keys guard")

    # Native width: heap capacity is a qword; inline capacity unread.
    strings = inline_strings()
    strings[0x290] = StringField("heap", (1 << 64) + 7)
    strings[0x270] = StringField("heap", -1)
    strings[0x250] = StringField("inline", True)
    check(destroy_object(obj(strings=strings)) ==
          [("delete-string", "0x290", 8), ("delete-string", "0x270", 0)],
          "capacity reads at qword width, inline unread")
    strings = inline_strings()
    strings[0x00] = StringField("heap", True)
    expect_raises(lambda: destroy_object(obj(strings=strings)),
                  "bool heap capacity refused")
    # Exact shapes, validated before any delete is emitted.
    expect_raises(lambda: destroy_object(obj(inline=Node("N", str_b="oops"))),
                  "node string shape guard")
    bad_kind = StringField("heap", 3)
    bad_kind.kind = "bogus"
    strings = inline_strings()
    strings[0x00] = bad_kind
    expect_raises(lambda: destroy_object(obj(strings=strings)),
                  "mutated kind guard")
    strings = inline_strings()
    strings[0x999] = StringField("heap", 1)
    expect_raises(lambda: destroy_object(obj(strings=strings)),
                  "extra string field guard")
    strings = inline_strings()
    strings[False] = strings.pop(0x00)
    expect_raises(lambda: destroy_object(obj(strings=strings)),
                  "bool offset key guard")

    class MyKey(str):
        pass

    for key in ("teardown_list", "inline_list", "strings"):
        record = obj()
        record[MyKey(key)] = record.pop(key)
        expect_raises(lambda: destroy_object(record), "subclass key " + key)

    class MyInt(int):
        pass

    strings = inline_strings()
    strings[0x00] = StringField("heap", MyInt(3))
    expect_raises(lambda: destroy_object(obj(strings=strings)),
                  "subclass capacity guard")
    strings = inline_strings()
    strings[0x00] = StringField("inline", MyInt(3))
    check(destroy_object(obj(strings=strings)) == [],
          "inline capacity stays unread")
    # A modelled field deleted after construction is a missing
    # field: ValueError, not a raw AttributeError. The inline
    # capacity stays unread, as on the intact path.
    for field in ("label", "child", "next", "str_a", "str_b"):
        node = Node("D")
        delattr(node, field)
        expect_raises(lambda node=node: destroy_object(obj(teardown=node)),
                      "deleted node field " + field)
    for field in ("kind", "capacity"):
        strings = inline_strings()
        strings[0x00] = StringField("heap", 3)
        delattr(strings[0x00], field)
        expect_raises(lambda strings=strings:
                      destroy_object(obj(strings=strings)),
                      "deleted heap string field " + field)
    strings = inline_strings()
    del strings[0x00].capacity
    check(destroy_object(obj(strings=strings)) == [],
          "deleted inline capacity stays unread")
    # A str-subclass key in the instance dict hash-equals the
    # documented slot name, so subscripting spelled node/string
    # fields from slots nobody stored under those names.
    class SubStr(str):
        pass

    def respell(record, name):
        state = record.__dict__
        state[SubStr(name)] = state.pop(name)
        return record

    for field in ("label", "child", "next", "str_a", "str_b"):
        expect_raises(
            lambda field=field: destroy_object(
                obj(teardown=respell(Node("D"), field))),
            "respelled node slot " + field)
    for field in ("kind", "capacity"):
        strings = inline_strings()
        strings[0x00] = respell(StringField("heap", 3), field)
        expect_raises(lambda strings=strings:
                      destroy_object(obj(strings=strings)),
                      "respelled heap string slot " + field)
    strings = inline_strings()
    respell(strings[0x00], "capacity")
    check(destroy_object(obj(strings=strings)) == [],
          "respelled inline capacity stays unread")

    # A child chain far deeper than the recursion limit still
    # destroys, deepest child first.
    deep = None
    for index in range(4999, -1, -1):
        deep = Node("n%d" % index, child=deep)
    deletes = destroy_object(obj(teardown=deep))
    check(len(deletes) == 5000
          and deletes[0] == ("delete-node", "n4999", 0x60)
          and deletes[-1] == ("delete-node", "n0", 0x60),
          "deep child chain destroys without recursion")
    # Pinned constants: STRING_OFFSETS rebound
    # disposed fields in another order or dropped
    # them from the shape check entirely, NODE_SIZE
    # rebound sized the node delete another way, and
    # a narrowed MASK64 wrapped a heap capacity at
    # another width before capacity + 1.
    _names0645 = ('MASK64', 'STRING_OFFSETS', 'NODE_SIZE')
    _saved0645 = {name: getattr(_mod0645, name)
                  for name in _names0645}
    try:
        for _field0645 in _names0645:
            setattr(_mod0645, _field0645, object())
            try:
                expect_raises(lambda: destroy_object(obj()),
                              "tampered " + _field0645)
            finally:
                setattr(_mod0645, _field0645,
                        _saved0645[_field0645])
        _mod0645.STRING_OFFSETS = (0x00,)
        try:
            expect_raises(
                lambda: destroy_object(
                    {"teardown_list": None, "inline_list": None,
                     "strings": {0x00: StringField("heap", 3)}}),
                "dropped string offsets")
        finally:
            _mod0645.STRING_OFFSETS = _saved0645['STRING_OFFSETS']
        del _mod0645.NODE_SIZE
        try:
            expect_raises(
                lambda: destroy_object(obj(teardown=Node("T"))),
                "deleted NODE_SIZE")
        finally:
            _mod0645.NODE_SIZE = _saved0645['NODE_SIZE']
    finally:
        for _name0645, _value0645 in _saved0645.items():
            setattr(_mod0645, _name0645, _value0645)
    _strings0645 = inline_strings()
    _strings0645[0x290] = StringField("heap", 0x100)
    _strings0645[0x00] = StringField("heap", 3)
    check(destroy_object(obj(teardown=Node("T"),
                             strings=_strings0645)) ==
          [("delete-node", "T", 0x60),
           ("delete-string", "0x290", 0x101),
           ("delete-string", "0x0", 4)],
          "intact constants keep order and sizes")
    print("checks pass: %d" % CHECKS[0])


if __name__ == "__main__":
    main()
