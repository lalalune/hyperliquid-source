"""Tests for tools/sibling_getters_115.py (node #115 sibling getters).

Runs under pytest when available, and under plain python3 via the
``__main__`` runner below (this VM has no pytest installed).
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from sibling_getters_115 import (  # noqa: E402
    HEADER,
    field_load,
    getter_field,
    getter_list_sum,
    list_sum,
)

PACKET = Path(__file__).resolve().parents[1] / "research" / "work-items" / "RE-001-sibling-getters-115"
MASK64 = (1 << 64) - 1


def make_list(payloads):
    """A header-terminated list over payloads in walk order."""
    header = {"first": HEADER}
    nodes = {}
    prev = None
    for i, payload in enumerate(payloads):
        node_id = "n%d" % i
        nodes[node_id] = {"payload": payload, "next": HEADER}
        if prev is None:
            header["first"] = node_id
        else:
            nodes[prev]["next"] = node_id
        prev = node_id
    return header, nodes


def test_empty_list_returns_zero():
    header, nodes = make_list([])
    assert list_sum(header, nodes, lambda p: p) == 0


def test_single_and_multiple_nodes_sum_in_order():
    seen = []
    def per_element(payload):
        seen.append(payload)
        return payload
    header, nodes = make_list([5, 7, 11])
    assert list_sum(header, nodes, per_element) == 23
    assert seen == [5, 7, 11]


def test_list_sum_wraps_64_bit():
    header, nodes = make_list([MASK64, 2])
    assert list_sum(header, nodes, lambda p: p) == 1


def test_per_element_return_added_not_payload():
    header, nodes = make_list(["a", "b"])
    values = {"a": 100, "b": 23}
    assert list_sum(header, nodes, lambda p: values[p]) == 123


def test_non_terminating_chain_raises():
    header = {"first": "n0"}
    nodes = {"n0": {"payload": 1, "next": "n0"}}
    try:
        list_sum(header, nodes, lambda p: p)
    except ValueError:
        pass
    else:
        raise AssertionError("cyclic chain did not raise")


def test_missing_node_refuses_instead_of_key_error():
    # A link naming no stored node never reaches the header:
    # it refuses with ValueError like the null and cyclic
    # walks, not a raw KeyError.
    for header, nodes in (
            ({"first": "ghost"}, {}),
            ({"first": "n0"},
             {"n0": {"payload": 1, "next": "ghost"}})):
        try:
            list_sum(header, nodes, lambda p: p)
        except ValueError:
            pass
        else:
            raise AssertionError("missing node did not refuse")


def test_field_load_returns_plus_0x18_qword():
    assert field_load({"field_0x18": 0x123456789ABCDEF0}) == 0x123456789ABCDEF0
    assert field_load({"field_0x18": MASK64 + 5}) == 4


def test_list_sum_getter_adds_base_and_returns_one():
    header, nodes = make_list([10, 20])
    stored, ret = getter_list_sum(5, header, nodes, lambda p: p)
    assert (stored, ret) == (35, 1)


def test_list_sum_getter_empty_list_stores_base_only():
    header, nodes = make_list([])
    stored, ret = getter_list_sum(42, header, nodes, lambda p: p)
    assert (stored, ret) == (42, 1)


def test_list_sum_getter_addition_wraps():
    header, nodes = make_list([1])
    stored, ret = getter_list_sum(MASK64, header, nodes, lambda p: p)
    assert (stored, ret) == (0, 1)


def test_field_getter_adds_base_and_returns_one():
    stored, ret = getter_field(7, {"field_0x18": 3})
    assert (stored, ret) == (10, 1)


def test_field_getter_addition_wraps():
    stored, ret = getter_field(MASK64, {"field_0x18": 9})
    assert (stored, ret) == (8, 1)


def test_packet_records():
    records = json.loads((PACKET / "records.json").read_text())
    assert records["task"] == "RE-001"
    assert records["artifact"]["sha256"] == (
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    assert records["census"]["direct_calls_to_0x5f133e0"] == 1
    assert records["census"]["direct_calls_to_0x5f13420"] == 1
    assert records["census"]["direct_calls_to_0x5f0e2d0"] == 11
    assert [w["start"] for w in records["windows"]] == [
        "0x5eeb490", "0x5eeb4d0", "0x5f133e0", "0x5f13420"]
    assert records["per_element_callee"]["function"] == "0x5f0e2d0"
    for name in ("function_0x5eeb490.txt", "function_0x5eeb4d0.txt",
                 "function_0x5f133e0.txt", "function_0x5f13420.txt"):
        text = (PACKET / name).read_text()
        assert "endbr64" in text
        assert "placeholder" not in text



def test_pointers_and_fields_at_qword_width():
    header = {"first": (1 << 64) + 0x1000}
    nodes = {0x1000: {"payload": (1 << 64) + 0x5000, "next": HEADER}}
    seen = []
    total = list_sum(header, nodes,
                     lambda payload: seen.append(payload) or 7)
    assert total == 7 and seen == [0x5000]
    # Wide-zero payload is the null payload pointer: the
    # callback sees None, exactly like a None payload.
    for payload in (1 << 64, None):
        seen = []
        nodes = {0x1000: {"payload": payload, "next": HEADER}}
        total = list_sum(header, nodes,
                         lambda p: seen.append(p) or 7)
        assert total == 7 and seen == [None]
    for make in (lambda: field_load({"field_0x18": True}),
                 lambda: getter_field(True, {"field_0x18": 1}),
                 lambda: getter_list_sum(
                     True, {"first": HEADER}, {}, lambda p: 0)):
        try:
            make()
            raise AssertionError("bool field did not raise")
        except ValueError:
            pass
    # Bool per-element result refuses.
    try:
        list_sum(header, nodes, lambda payload: True)
        raise AssertionError("bool result did not raise")
    except ValueError:
        pass

def test_header_token_cannot_be_spoofed():
    class Spoof:
        def __eq__(self, other):
            return True

        def __hash__(self):
            return 0

    class FakeStr(str):
        def __eq__(self, other):
            return True

    nodes = {"n0": {"payload": 5, "next": HEADER}}
    for bad_first in (Spoof(), FakeStr("nope"), b"n0", 1.0):
        try:
            list_sum({"first": bad_first}, nodes, lambda p: p)
            raise AssertionError("spoofed first did not raise")
        except ValueError:
            pass
    # A spoofed next must not silently truncate the walk either.
    bad_nodes = {"n0": {"payload": 5, "next": Spoof()}}
    try:
        list_sum({"first": "n0"}, bad_nodes, lambda p: p)
        raise AssertionError("spoofed next did not raise")
    except ValueError:
        pass
    assert list_sum({"first": "n0"}, nodes, lambda p: p) == 5


def test_exact_dicts_and_callable_per_element():
    # A lying dict subclass is not the plain header/nodes/entry/
    # record the walk reads.
    class Lying(dict):
        def __getitem__(self, key):
            return "HEADER"

    header = {"first": "n1"}
    nodes = {"n1": {"payload": 7, "next": "HEADER"}}
    for fn in (lambda: list_sum(Lying(header), nodes, lambda p: 1),
               lambda: list_sum(header, Lying(nodes), lambda p: 1),
               lambda: list_sum(header, {"n1": Lying(nodes["n1"])},
                                lambda p: 1),
               lambda: field_load(Lying({"field_0x18": 3}))):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("lying dict subclass accepted")
    # The per-element callee (0x5f0e2d0 stand-in) is checked when a
    # node is actually visited; an empty list never calls it.
    try:
        list_sum(header, nodes, 123)
    except ValueError:
        pass
    else:
        raise AssertionError("non-callable per_element accepted")
    assert list_sum({"first": "HEADER"}, {}, 123) == 0
    assert list_sum(header, nodes, lambda p: p) == 7


def test_exact_documented_key_sets():
    header, nodes = make_list([1])
    assert list_sum(header, nodes, lambda p: p) == 1
    assert field_load({"field_0x18": 3}) == 3
    bad_header = dict(header, extra=1)
    bad_nodes = {k: dict(v, extra=1) for k, v in nodes.items()}
    for fn, args in ((field_load, ({"field_0x18": 3, "extra": 1},)),
                     (list_sum, (bad_header, nodes, lambda p: p)),
                     (list_sum, (header, bad_nodes, lambda p: p))):
        try:
            fn(*args)
        except ValueError:
            pass
        else:
            raise AssertionError("undocumented key accepted")


def test_missing_fields_refuse_instead_of_key_error():
    # A missing documented field is a modelling gap: it
    # refuses with ValueError like a link naming no stored
    # node, not a raw KeyError. An entry missing "next" must
    # refuse before the per-element callee is invoked.
    calls = []

    def per_element(payload):
        calls.append(payload)
        return payload

    for fn in (lambda: field_load({}),
               lambda: getter_field(7, {}),
               lambda: list_sum({}, {}, per_element),
               lambda: list_sum({"first": "n0"},
                                {"n0": {"next": HEADER}},
                                per_element),
               lambda: list_sum({"first": "n0"},
                                {"n0": {"payload": 5}},
                                per_element)):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("missing field did not refuse")
    assert calls == []
    assert field_load({"field_0x18": 3}) == 3
    header, nodes = make_list([5])
    assert list_sum(header, nodes, per_element) == 5
    assert calls == [5]


TESTS = [
    test_empty_list_returns_zero,
    test_single_and_multiple_nodes_sum_in_order,
    test_list_sum_wraps_64_bit,
    test_per_element_return_added_not_payload,
    test_non_terminating_chain_raises,
    test_missing_node_refuses_instead_of_key_error,
    test_field_load_returns_plus_0x18_qword,
    test_list_sum_getter_adds_base_and_returns_one,
    test_list_sum_getter_empty_list_stores_base_only,
    test_list_sum_getter_addition_wraps,
    test_field_getter_adds_base_and_returns_one,
    test_field_getter_addition_wraps,
    test_packet_records,
    test_pointers_and_fields_at_qword_width,
    test_header_token_cannot_be_spoofed,
    test_exact_dicts_and_callable_per_element,
    test_missing_fields_refuse_instead_of_key_error,
    test_exact_documented_key_sets,
]


def main():
    for test in TESTS:
        test()
        print("ok", test.__name__)
    print("all %d tests passed" % len(TESTS))
    return 0




import unittest as _unittest_2245
def _pinned_constants_refused_2245():
    # MASK64 rebound to 0 loaded field 5 as 0; HEADER deleted was never
    # read by the field window.
    import sibling_getters_115 as mod
    names = ('MASK64', 'HEADER',)
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.field_load({'field_0x18': 5})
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
        mod.MASK64 = 0
        try:
            refused()
        finally:
            mod.MASK64 = saved['MASK64']
        del mod.HEADER
        try:
            refused()
        finally:
            mod.HEADER = saved['HEADER']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.field_load({'field_0x18': 5}) == 5
    assert mod.getter_field(10, {'field_0x18': 5}) == (15, 1)
    assert mod.list_sum({'first': 'HEADER'}, {}, lambda p: 1) == 0



class PinnedConstantsRefused2245(_unittest_2245.TestCase):
    def test_pinned_constants_refused_2245(self):
        _pinned_constants_refused_2245()

if __name__ == "__main__":
    raise SystemExit(main())
