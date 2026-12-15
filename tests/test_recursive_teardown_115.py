"""Tests for tools/recursive_teardown_115.py (node #115 tree teardown).

Runs under pytest when available, and under plain python3 via the
``__main__`` runner below (this VM has no pytest installed).
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from recursive_teardown_115 import teardown  # noqa: E402

PACKET = Path(__file__).resolve().parents[1] / "research" / "work-items" / "RE-001-recursive-teardown-115"


def test_null_head_deletes_nothing():
    assert teardown(None, {}) == []


def test_single_node_no_child_no_next():
    nodes = {"a": {"next": None, "child": None}}
    assert teardown("a", nodes) == ["a"]


def test_sibling_chain_in_order():
    nodes = {
        "a": {"next": "b", "child": None},
        "b": {"next": "c", "child": None},
        "c": {"next": None, "child": None},
    }
    assert teardown("a", nodes) == ["a", "b", "c"]


def test_child_before_parent():
    nodes = {
        "a": {"next": None, "child": "c"},
        "c": {"next": None, "child": None},
    }
    assert teardown("a", nodes) == ["c", "a"]


def test_worked_order_from_readme():
    # A -> B siblings; A child chain C -> D; C child E.
    nodes = {
        "A": {"next": "B", "child": "C"},
        "B": {"next": None, "child": None},
        "C": {"next": "D", "child": "E"},
        "D": {"next": None, "child": None},
        "E": {"next": None, "child": None},
    }
    assert teardown("A", nodes) == ["E", "C", "D", "A", "B"]


def test_deep_first_child_chain_beyond_unrolling():
    # Ten first-child levels: deeper than the binary's eight-level
    # unrolling, so the binary recurses here; the order must still be
    # deepest-first, then back up the chain.
    nodes = {}
    depth = 10
    for i in range(depth):
        nodes["n%d" % i] = {
            "next": None,
            "child": ("n%d" % (i + 1)) if i + 1 < depth else None,
        }
    assert teardown("n0", nodes) == ["n%d" % i for i in range(depth - 1, -1, -1)]


def test_child_chain_with_siblings_at_every_level():
    nodes = {
        "a": {"next": "b", "child": "c"},
        "b": {"next": None, "child": "e"},
        "c": {"next": "d", "child": None},
        "d": {"next": None, "child": None},
        "e": {"next": "f", "child": None},
        "f": {"next": None, "child": None},
    }
    assert teardown("a", nodes) == ["c", "d", "a", "e", "f", "b"]


def test_cycle_raises():
    nodes = {
        "a": {"next": "b", "child": None},
        "b": {"next": "a", "child": None},
    }
    try:
        teardown("a", nodes)
    except ValueError:
        return
    raise AssertionError("cyclic chain did not raise")


def test_unknown_node_raises():
    nodes = {"a": {"next": "missing", "child": None}}
    try:
        teardown("a", nodes)
    except ValueError:
        return
    raise AssertionError("unknown node did not raise")


def test_packet_records():
    records = json.loads((PACKET / "records.json").read_text())
    assert records["window"]["start"] == "0x5f53f50"
    assert records["window"]["end_exclusive"] == "0x5f54119"
    assert records["window"]["size_bytes"] == 457
    assert records["census"]["direct_calls"] == ["0x5f53fe1", "0x5f54f8e"]
    assert len(records["delete_sites"]) == 9
    excerpt = (PACKET / "function_0x5f53f50.txt").read_text()
    assert "5f53fe1" in excerpt and "5f54118" in excerpt



def test_node_pointers_read_at_qword_width():
    # Wide spellings of the head/child/next pointers match the
    # masked node addresses; a wide-zero child/next is null.
    nodes = {
        0x1000: {"next": (1 << 64) + 0x2000, "child": (1 << 64) + 0x3000},
        0x2000: {"next": 1 << 64, "child": None},
        0x3000: {"next": None, "child": 1 << 64},
    }
    assert teardown((1 << 64) + 0x1000, nodes) == [0x3000, 0x1000, 0x2000]
    assert teardown(1 << 64, {}) == []
    try:
        teardown(0x1000, {0x1000: {"next": None, "child": None},
                          (1 << 64) + 0x1000: {"next": None,
                                               "child": None}})
        raise AssertionError("masked node collision did not raise")
    except ValueError:
        pass


def test_exact_pointer_and_node_shapes():
    class Addr(int):
        def __and__(self, other):
            return 0

    class Token(str):
        pass

    class Bag(dict):
        pass

    leaf = {"next": None, "child": None}
    bad = [
        # A float spelling aliases the integer address it equals.
        lambda: teardown(4096.0, {0x1000: leaf}),
        lambda: teardown(0x1000, {4096.0: leaf}),
        # An int subclass is masked through its own __and__: a
        # dangling pointer reporting qword zero must not read null.
        lambda: teardown(Addr(0x1000), {0x1000: leaf}),
        lambda: teardown("a", {"a": {"next": None, "child": Addr(0x1000)},
                               0x1000: leaf}),
        lambda: teardown(0x1000, {Addr(0x1000): leaf}),
        # String tokens and node keys are exact strings.
        lambda: teardown(Token("a"), {"a": leaf}),
        lambda: teardown("a", {Token("a"): leaf}),
        lambda: teardown("a", {"a": {Token("next"): None,
                                     "child": None}}),
        # Unhashable / non-pointer spellings refuse cleanly.
        lambda: teardown(["a"], {"a": leaf}),
        lambda: teardown("a", {"a": {"next": ["b"], "child": None},
                               "b": leaf}),
        # The node map and each visited entry are plain dicts
        # carrying exactly the next/child slots.
        lambda: teardown("a", Bag(a=leaf)),
        lambda: teardown("a", {"a": Bag(next=None, child=None)}),
        lambda: teardown("a", {"a": {"next": None}}),
        lambda: teardown("a", {"a": {"next": None, "child": None,
                                     "extra": 1}}),
        lambda: teardown("a", {"a": "leaf"}),
    ]
    for fn in bad:
        try:
            fn()
        except ValueError:
            continue
        raise AssertionError("malformed shape accepted: %r" % (fn,))


def test_unvisited_node_map_entries_stay_unread():
    class Token(str):
        pass

    leaf = {"next": None, "child": None}
    # The entry null check deletes nothing without reading the map:
    # a malformed key, or a map that is not a plain dict at all,
    # cannot refuse a null-head teardown.
    assert teardown(None, {4096.0: leaf}) == []
    assert teardown(1 << 64, {4096.0: leaf}) == []
    assert teardown(None, "not a map") == []
    # Entries for nodes the walk never visits are likewise unread:
    # float/bool/string-subclass keys naming other nodes do not
    # refuse the teardown of the visited chain.
    nodes = {"a": {"next": "b", "child": None},
             "b": leaf,
             4096.0: leaf,
             True: leaf,
             Token("c"): leaf}
    assert teardown("a", nodes) == ["a", "b"]
    # A visited pointer whose only entry sits under a malformed
    # key is still refused, as an unknown node.
    try:
        teardown(0x1000, {4096.0: leaf})
    except ValueError:
        pass
    else:
        raise AssertionError("float-keyed visited node accepted")

TESTS = [
    test_null_head_deletes_nothing,
    test_single_node_no_child_no_next,
    test_sibling_chain_in_order,
    test_child_before_parent,
    test_worked_order_from_readme,
    test_deep_first_child_chain_beyond_unrolling,
    test_child_chain_with_siblings_at_every_level,
    test_cycle_raises,
    test_unknown_node_raises,
    test_packet_records,
    test_node_pointers_read_at_qword_width,
    test_exact_pointer_and_node_shapes,
    test_unvisited_node_map_entries_stay_unread,
]


if __name__ == "__main__":
    for test in TESTS:
        test()
        print("ok - %s" % test.__name__)
    print("%d tests passed" % len(TESTS))
