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


def test_non_tuple_callee_result_refuses():
    # A dict result would unpack to its keys and be summed as if
    # they were the (scaled, clamped) registers.
    for bad in ({5: "x", 7: "y"}, [5, 7], "ab"):
        header = _chain(["a"])
        try:
            list_scaled_pair_sum(header, lambda *a: bad, 0, 0)
            raise AssertionError("non-tuple callee result did not raise")
        except ValueError:
            pass
    header = _chain(["a"])
    assert list_scaled_pair_sum(header, lambda *a: (5, 7), 0, 0) == (5, 7)

def test_exact_header_and_node_types_refuse():
    # A non-header raised a raw AttributeError on .first, and an
    # object merely spelling first/payload/next_node was summed
    # as a chain nobody modelled.
    for bad_header in (None, 5, "x"):
        try:
            list_scaled_pair_sum(bad_header, lambda *a: (5, 7), 0, 0)
            raise AssertionError("malformed header did not raise")
        except ValueError:
            pass

    class FakeHeader:
        def __init__(self):
            self.first = self

    try:
        list_scaled_pair_sum(FakeHeader(), lambda *a: (5, 7), 0, 0)
        raise AssertionError("fake header did not raise")
    except ValueError:
        pass

    class FakeNode:
        def __init__(self, payload, next_node):
            self.payload = payload
            self.next_node = next_node

    header = ListHeader()
    header.first = FakeNode("a", header)
    try:
        list_scaled_pair_sum(header, lambda *a: (5, 7), 0, 0)
        raise AssertionError("fake node did not raise")
    except ValueError:
        pass
    header = ListHeader()
    header.first = 5
    try:
        list_scaled_pair_sum(header, lambda *a: (5, 7), 0, 0)
        raise AssertionError("non-node chain entry did not raise")
    except ValueError:
        pass
    # A non-callable callee refuses on the arm that calls it; the
    # empty list never calls it and still returns (0, 0).
    header = _chain(["a"])
    try:
        list_scaled_pair_sum(header, 5, 0, 0)
        raise AssertionError("non-callable callee did not raise")
    except ValueError:
        pass
    assert list_scaled_pair_sum(ListHeader(), None, 0, 0) == (0, 0)
    assert list_scaled_pair_sum(_chain(["a"]), lambda *a: (5, 7), 0, 0) == (5, 7)

def test_long_valid_chain_past_former_guard_cap():
    # A header-terminated chain longer than the old 1 << 20 guard
    # cap is valid and must be summed in full, not refused as
    # non-terminating.
    count = (1 << 20) + 1
    header = ListHeader()
    node = header
    for _ in range(count):
        node = ListNode(1, node)
    header.first = node
    assert list_scaled_pair_sum(
        header, lambda *a: (1, 2), 0, 0) == (count, 2 * count)


def test_cycle_refuses_without_recalling_callee():
    header = ListHeader()
    first = ListNode("a")
    second = ListNode("b", first)
    first.next_node = second
    header.first = first
    calls = []

    def pair_total(payload, arg1, arg2):
        calls.append(payload)
        return (1, 1)

    try:
        list_scaled_pair_sum(header, pair_total, 0, 0)
        raise AssertionError("cyclic chain did not raise")
    except ValueError:
        pass
    assert calls == ["a", "b"]


def test_deleted_modelled_fields_refuse():
    # A field deleted after construction refuses with ValueError
    # like every other malformed spelling, not a raw AttributeError
    # part-way through the walk.
    header = ListHeader()
    del header.first
    try:
        list_scaled_pair_sum(header, lambda *a: (1, 2), 0, 0)
        raise AssertionError("deleted header.first did not raise")
    except ValueError:
        pass
    for field in ("payload", "next_node"):
        header = _chain(["a", "b"])
        delattr(header.first, field)
        calls = []
        try:
            list_scaled_pair_sum(
                header,
                lambda p, a1, a2: calls.append(p) or (1, 2), 0, 0)
            raise AssertionError("deleted node field did not raise")
        except ValueError:
            pass
        # Both fields snapshot before the callee runs.
        assert calls == []
    assert list_scaled_pair_sum(
        _chain(["a"]), lambda *a: (3, 4), 0, 0) == (3, 4)



def test_respelled_header_node_field_keys_refuse():
    # A str-subclass key hash-equal to a field name is not the
    # stored field: respelled first/payload/next_node refuse
    # before the element reaches the callee.
    class Resp(str):
        pass

    def respell(obj, name):
        obj.__dict__[Resp(name)] = obj.__dict__.pop(name)
        return obj

    for target, field in (("header", "first"), ("node", "payload"),
                          ("node", "next_node")):
        header = _chain(["a"])
        respell(header if target == "header" else header.first, field)
        calls = []
        try:
            list_scaled_pair_sum(
                header,
                lambda p, a1, a2: calls.append(p) or (1, 2), 0, 0)
            raise AssertionError("respelled %s did not raise" % field)
        except ValueError:
            pass
        assert calls == []
    assert list_scaled_pair_sum(
        _chain(["a"]), lambda *a: (3, 4), 0, 0) == (3, 4)


def test_exploding_repr_callee_components_refuse():
    # A non-integer scaled/clamped component whose __repr__ raises
    # must still refuse with ValueError, not leak the repr error.
    class Boom:
        def __repr__(self):
            raise RuntimeError("boom")

    for pair in ((Boom(), 1), (1, Boom())):
        try:
            list_scaled_pair_sum(_chain(["a"]), lambda *a: pair, 0, 0)
            raise AssertionError("exploding-repr component did not raise")
        except ValueError:
            pass
    assert list_scaled_pair_sum(
        _chain(["a"]), lambda *a: (5, 7), 0, 0) == (5, 7)


def _run():
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_")]
    for test in tests:
        test()
        print("ok", test.__name__)
    print("all", len(tests), "tests passed")



def test_reloads_next_node_after_callee_call():
    # 0x5f130cf (`mov (%rbx),%rbx`) executes AFTER `call 5f09a50` (0x5f130ca),
    # so a callee mutating node.next_node redirects the next iteration.
    header = ListHeader()
    n3 = ListNode("c", header)
    n2 = ListNode("b", n3)
    n1 = ListNode("a", n2)
    header.first = n1
    visited = []

    def pair_total(payload, arg1, arg2):
        visited.append(payload)
        if payload == "a":
            n1.next_node = n3
            return (10, 2)
        return (5, 3)

    assert list_scaled_pair_sum(header, pair_total, 0, 0) == (15, 5)
    assert visited == ["a", "c"]




import unittest as _unittest_1515
def _pinned_constants_refused_1515():
    # MASK rebound moved the qword width of both callee components and
    # both running sums; the name deleted crashed raw.
    import list_scaled_pair_sum_115 as mod
    names = ('MASK')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            (lambda h: (setattr(h, 'first', mod.ListNode('a', h)), mod.list_scaled_pair_sum(h, lambda p, a, b: (60, 20), 1, 2))[1])(mod.ListHeader())
        except ValueError as exc:
            assert 'not the pinned value' in str(exc), exc
        else:
            raise AssertionError('tampered constant accepted')
    try:
        for field in names:
            setattr(mod, field, object())
            try:
                refused()
            finally:
                setattr(mod, field, saved[field])
        mod.MASK = 0
        try:
            refused()
        finally:
            mod.MASK = saved['MASK']
        del mod.MASK
        try:
            refused()
        finally:
            mod.MASK = saved['MASK']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    header = mod.ListHeader()
    header.first = mod.ListNode('a', header)
    assert mod.list_scaled_pair_sum(
        header, lambda p, a, b: (60, 20), 1, 2) == (60, 20)
    assert mod.list_scaled_pair_sum(
        mod.ListHeader(), lambda p, a, b: (60, 20),
        1, 2) == (0, 0)


class PinnedConstantsRefused1515(_unittest_1515.TestCase):
    def test_pinned_constants_refused_1515(self):
        _pinned_constants_refused_1515()

if __name__ == "__main__":
    _run()

