"""Tests for the node #115 list scaled-pair sum 0x5f13090 model.

Run under plain python3 (pytest is not installed on this VM):
    python3 tests/test_list_scaled_pair_sum_115.py
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "tools"))

from list_scaled_pair_sum_115 import (
    CALLEE,
    ListHeader,
    ListNode,
    list_scaled_pair_sum,
)

MASK = (1 << 64) - 1


def _chain(payloads):
    """Build a header-terminated chain from a payload list."""
    header = ListHeader()
    node = None
    for payload in reversed(payloads):
        node = ListNode(payload, node if node is not None else header)
    header.first = node if node is not None else header
    return header


def _by_payload(table):
    def pair_total(payload, arg1, arg2):
        return table[payload]
    return pair_total


def test_empty_list_returns_zero():
    header = ListHeader()
    assert list_scaled_pair_sum(header, _by_payload({}), 1, 2) == (0, 0)


def test_single_node():
    header = _chain(["a"])
    table = {"a": (60, 20)}
    assert list_scaled_pair_sum(header, _by_payload(table), 7, 9) == (60, 20)


def test_multiple_nodes_sum_both_components():
    header = _chain(["a", "b", "c"])
    table = {"a": (60, 20), "b": (90, 30), "c": (5, 5)}
    assert list_scaled_pair_sum(header, _by_payload(table), 0, 0) == (155, 55)


def test_pass_through_args_forwarded_unchanged():
    seen = []

    def pair_total(payload, arg1, arg2):
        seen.append((payload, arg1, arg2))
        return (1, 1)

    header = _chain(["x", "y"])
    assert list_scaled_pair_sum(header, pair_total, 123, 456) == (2, 2)
    assert seen == [("x", 123, 456), ("y", 123, 456)]


def test_calls_follow_list_order():
    order = []

    def pair_total(payload, arg1, arg2):
        order.append(payload)
        return (0, 0)

    header = _chain(["first", "second", "third"])
    list_scaled_pair_sum(header, pair_total, 0, 0)
    assert order == ["first", "second", "third"]


def test_zero_contributions_add_nothing():
    header = _chain(["a", "b"])
    table = {"a": (0, 0), "b": (10, 4)}
    assert list_scaled_pair_sum(header, _by_payload(table), 0, 0) == (10, 4)


def test_wrapping_sums_on_both_components():
    header = _chain(["a", "b"])
    table = {"a": (MASK, MASK - 1), "b": (5, 7)}
    assert list_scaled_pair_sum(header, _by_payload(table), 0, 0) == (4, 5)


def test_missing_terminator_raises():
    header = ListHeader()
    dangling = ListNode("a", None)
    header.first = dangling
    try:
        list_scaled_pair_sum(header, _by_payload({"a": (1, 1)}), 0, 0)
    except ValueError:
        return
    raise AssertionError("expected ValueError for a non-terminating chain")


def test_callee_address():
    assert CALLEE == 0x5F09A50


def test_packet_records_present():
    import json

    here = os.path.dirname(os.path.abspath(__file__))
    packet = os.path.join(here, "..", "research", "work-items",
                          "RE-001-list-scaled-pair-sum-115")
    with open(os.path.join(packet, "records.json")) as fh:
        records = json.load(fh)
    assert records["window"] == "0x5f13090"
    assert records["callee"]["address"] == "0x5f09a50"
    assert records["census"]["main"]["direct_calls"] == [
        "0x5d64291", "0x5d646f2", "0x5d64a7c"]
    with open(os.path.join(packet, "main-5f13090.objdump.txt")) as fh:
        excerpt = fh.read()
    assert "5f13090" in excerpt and "5f130fd" in excerpt
    assert "5f09a50" in excerpt



def test_bool_and_float_callee_components_refuse():
    for bad in (True, 1.5):
        for pair in ((bad, 1), (1, bad)):
            header = _chain(["a"])
            try:
                list_scaled_pair_sum(header, lambda *a: pair, 0, 0)
                raise AssertionError("malformed component did not raise")
            except ValueError:
                pass


def test_exact_header_node_and_callee_shapes_refuse():
    class Header(ListHeader):
        pass

    class Node(ListNode):
        pass

    class Pair(tuple):
        pass

    good = _chain(["a"])
    cases = [
        # Duck-typed / subclass header, and a non-callable callee that
        # an empty list previously never touched.
        (object(), lambda *a: (1, 1)),
        (Header(), lambda *a: (1, 1)),
        (ListHeader(), None),
        (good, "not-callable"),
    ]
    # A subclass node in an otherwise genuine chain.
    header = ListHeader()
    header.first = Node("a", header)
    cases.append((header, lambda *a: (1, 1)))
    # Callee results that are not an exact pair: a two-character
    # string previously unpacked into characters, a list/generator
    # unpacked by iteration, and wrong lengths crashed on unpack.
    for result in ("ab", [1, 2], Pair((1, 2)), (1,), (1, 2, 3), None):
        cases.append((_chain(["a"]), lambda *a, r=result: r))
    for header, callee in cases:
        try:
            list_scaled_pair_sum(header, callee, 0, 0)
        except ValueError:
            continue
        raise AssertionError("accepted %r / %r" % (header, callee))

def _run():
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_")]
    for test in tests:
        test()
        print("ok", test.__name__)
    print("all", len(tests), "tests passed")


if __name__ == "__main__":
    _run()
