"""Tests for tools/recursive_teardown_115.py (node #115 tree teardown).

Runs under pytest when available, and under plain python3 via the
``__main__`` runner below (this VM has no pytest installed).
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from recursive_teardown_115 import teardown as run_teardown  # noqa: E402

PACKET = Path(__file__).resolve().parents[1] / "research" / "work-items" / "RE-001-recursive-teardown-115"


def test_null_head_deletes_nothing():
    assert run_teardown(None, {}) == []


def test_single_node_no_child_no_next():
    nodes = {"a": {"next": None, "child": None}}
    assert run_teardown("a", nodes) == ["a"]


def test_sibling_chain_in_order():
    nodes = {
        "a": {"next": "b", "child": None},
        "b": {"next": "c", "child": None},
        "c": {"next": None, "child": None},
    }
    assert run_teardown("a", nodes) == ["a", "b", "c"]


def test_child_before_parent():
    nodes = {
        "a": {"next": None, "child": "c"},
        "c": {"next": None, "child": None},
    }
    assert run_teardown("a", nodes) == ["c", "a"]


def test_worked_order_from_readme():
    # A -> B siblings; A child chain C -> D; C child E.
    nodes = {
        "A": {"next": "B", "child": "C"},
        "B": {"next": None, "child": None},
        "C": {"next": "D", "child": "E"},
        "D": {"next": None, "child": None},
        "E": {"next": None, "child": None},
    }
    assert run_teardown("A", nodes) == ["E", "C", "D", "A", "B"]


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
    assert run_teardown("n0", nodes) == ["n%d" % i for i in range(depth - 1, -1, -1)]


def test_child_chain_with_siblings_at_every_level():
    nodes = {
        "a": {"next": "b", "child": "c"},
        "b": {"next": None, "child": "e"},
        "c": {"next": "d", "child": None},
        "d": {"next": None, "child": None},
        "e": {"next": "f", "child": None},
        "f": {"next": None, "child": None},
    }
    assert run_teardown("a", nodes) == ["c", "d", "a", "e", "f", "b"]


def test_cycle_raises():
    nodes = {
        "a": {"next": "b", "child": None},
        "b": {"next": "a", "child": None},
    }
    try:
        run_teardown("a", nodes)
    except ValueError:
        return
    raise AssertionError("cyclic chain did not raise")


def test_unknown_node_raises():
    nodes = {"a": {"next": "missing", "child": None}}
    try:
        run_teardown("a", nodes)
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
    assert run_teardown((1 << 64) + 0x1000, nodes) == [0x3000, 0x1000, 0x2000]
    assert run_teardown(1 << 64, {}) == []
    try:
        run_teardown(0x1000, {0x1000: {"next": None, "child": None},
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
        lambda: run_teardown(4096.0, {0x1000: leaf}),
        lambda: run_teardown(0x1000, {4096.0: leaf}),
        # An int subclass is masked through its own __and__: a
        # dangling pointer reporting qword zero must not read null.
        lambda: run_teardown(Addr(0x1000), {0x1000: leaf}),
        lambda: run_teardown("a", {"a": {"next": None, "child": Addr(0x1000)},
                               0x1000: leaf}),
        lambda: run_teardown(0x1000, {Addr(0x1000): leaf}),
        # String tokens and node keys are exact strings.
        lambda: run_teardown(Token("a"), {"a": leaf}),
        lambda: run_teardown("a", {Token("a"): leaf}),
        lambda: run_teardown("a", {"a": {Token("next"): None,
                                     "child": None}}),
        # Unhashable / non-pointer spellings refuse cleanly.
        lambda: run_teardown(["a"], {"a": leaf}),
        lambda: run_teardown("a", {"a": {"next": ["b"], "child": None},
                               "b": leaf}),
        # The node map and each visited entry are plain dicts
        # carrying exactly the next/child slots.
        lambda: run_teardown("a", Bag(a=leaf)),
        lambda: run_teardown("a", {"a": Bag(next=None, child=None)}),
        lambda: run_teardown("a", {"a": {"next": None}}),
        lambda: run_teardown("a", {"a": {"next": None, "child": None,
                                     "extra": 1}}),
        lambda: run_teardown("a", {"a": "leaf"}),
    ]
    for fn in bad:
        try:
            fn()
        except ValueError:
            continue
        raise AssertionError("malformed shape accepted: %r" % (fn,))


def test_deep_child_chain_beyond_python_recursion():
    # The binary descends on its native stack, so a child chain far
    # deeper than Python's recursion limit still tears down,
    # deepest-first. (Id 0 is the null qword, so ids start at 1.)
    depth = 5000
    nodes = {
        i: {"next": None, "child": i + 1 if i < depth else None}
        for i in range(1, depth + 1)
    }
    assert run_teardown(1, nodes) == list(range(depth, 0, -1))


def test_pointer_tokens_refuse_lone_surrogates():
    # String tokens are emitted verbatim in the delete order, so a
    # lone-surrogate token would yield an unencodable order. Refuse
    # it on the head, node-key, child, and next spellings alike.
    leaf = {"next": None, "child": None}
    bad = [
        lambda: run_teardown("\ud800", {"\ud800": leaf}),
        lambda: run_teardown("a", {"a": leaf, "\udfff": leaf}),
        lambda: run_teardown(
            "a", {"a": {"next": None, "child": "\ud800"},
                  "\ud800": leaf}),
        lambda: run_teardown(
            "a", {"a": {"next": "\udfff", "child": None},
                  "\udfff": leaf}),
    ]
    for fn in bad:
        try:
            fn()
        except ValueError:
            continue
        raise AssertionError("lone-surrogate token accepted: %r" % (fn,))
    # Renderable non-ASCII tokens still pass through unchanged.
    nodes = {"caf\u00e9": {"next": None, "child": None}}
    assert run_teardown("caf\u00e9", nodes) == ["caf\u00e9"]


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
    test_deep_child_chain_beyond_python_recursion,
    test_pointer_tokens_refuse_lone_surrogates,
]


if __name__ == "__main__":
    for test in TESTS:
        test()
        print("ok - %s" % test.__name__)
    print("%d tests passed" % len(TESTS))
