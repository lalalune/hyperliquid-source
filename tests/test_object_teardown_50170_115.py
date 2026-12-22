"""Tests for the node #115 routine 0x5d50170 model (RE-001 object teardown).

Run directly (pytest is not installed on this VM):
    python3 -c "import importlib.util; ..."
or through the packet's verify.py, which runs every test_* function here.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from object_teardown_50170_115 import (  # noqa: E402
    Node, String, empty_obj, object_teardown)


def heap(pointer, capacity):
    return String(pointer, capacity, True)


def short():
    return String(None, 0, False)


def test_empty_object_frees_nothing():
    assert object_teardown(empty_obj()) == []


def test_heap_strings_use_capacity_plus_one():
    obj = empty_obj()
    obj["str_228"] = heap(0x1000, 15)
    obj["str_1e8"] = heap(0x2000, 0)
    obj["str_c8"] = heap(0x3000, 31)
    assert object_teardown(obj) == [
        ("delete", 0x1000, 16),
        ("delete", 0x2000, 1),
        ("delete", 0x3000, 32),
    ]


def test_single_strings_run_in_descending_offset_order():
    obj = empty_obj()
    for key, ptr in (("str_c8", 0xC00), ("str_228", 0x100),
                     ("str_108", 0x800), ("str_1a8", 0x500)):
        obj[key] = heap(ptr, 0)
    assert object_teardown(obj) == [
        ("delete", 0x100, 1),
        ("delete", 0x500, 1),
        ("delete", 0x800, 1),
        ("delete", 0xC00, 1),
    ]


def test_chain_node_order_call_then_strings_then_node():
    obj = empty_obj()
    obj["chain_288"] = Node(0x8000, "arg-a", heap(0x8100, 7), short(),
                            Node(0x9000, "arg-b", short(), heap(0x9100, 3)))
    assert object_teardown(obj) == [
        ("call", "arg-a"),
        ("delete", 0x8100, 8),
        ("delete", 0x8000, 0x60),
        ("call", "arg-b"),
        ("delete", 0x9100, 4),
        ("delete", 0x9000, 0x60),
    ]


def test_second_chain_runs_after_first_and_before_strings():
    obj = empty_obj()
    obj["chain_288"] = Node(0x1000, "first", short(), short())
    obj["chain_258"] = Node(0x2000, "second", short(), short())
    obj["str_228"] = heap(0x3000, 0)
    assert object_teardown(obj) == [
        ("call", "first"),
        ("delete", 0x1000, 0x60),
        ("call", "second"),
        ("delete", 0x2000, 0x60),
        ("delete", 0x3000, 1),
    ]


def test_short_form_strings_and_null_chains_free_nothing():
    obj = empty_obj()
    obj["chain_288"] = Node(0x1000, "arg", short(), short())
    # Node itself is still freed even when both its strings are short.
    assert object_teardown(obj) == [
        ("call", "arg"),
        ("delete", 0x1000, 0x60),
    ]


def test_capacity_read_at_qword_width():
    obj = empty_obj()
    obj["str_228"] = heap(0x1000, (1 << 64) + 7)
    obj["str_208"] = String(None, True, False)  # short: unread
    obj["str_c8"] = heap(0x3000, -1)
    assert object_teardown(obj) == [
        ("delete", 0x1000, 8),
        ("delete", 0x3000, 0),
    ]


def test_middle_capacity_and_malformed_heap():
    obj = empty_obj()
    obj["str_228"] = heap(0x1000, (1 << 64) + 7)
    obj["str_1e8"] = heap(0x2000, -1)
    obj["str_c8"] = String(None, True, False)  # short: unread
    assert object_teardown(obj) == [("delete", 0x1000, 8),
                                    ("delete", 0x2000, 0)]
    obj["str_228"] = heap(0x1000, True)
    try:
        object_teardown(obj)
    except ValueError:
        pass
    else:
        raise AssertionError("bool capacity accepted")


def test_exact_shapes_refused_and_unread_slots_stay_unread():
    class EvilAnd(int):
        def __and__(self, other):
            return 0

    class StringSub(String):
        pass

    class NodeSub(Node):
        pass

    class KeySub(str):
        pass

    class DictSub(dict):
        pass

    def refused(obj):
        try:
            object_teardown(obj)
        except ValueError:
            return
        raise AssertionError("malformed shape accepted: %r" % (obj,))

    # An int subclass must not mask the capacity to zero.
    obj = empty_obj()
    obj["str_228"] = heap(0x1000, EvilAnd(15))
    refused(obj)
    # Truthy non-bool is_heap, subclass/duck strings, junk pointers.
    for bad in (String(0x1000, 0, 1), String(0x1000, 0, "yes"),
                StringSub(0x1000, 0, True), (0x1000, 0, True),
                heap(None, 0), heap("0x1000", 0)):
        obj = empty_obj()
        obj["str_c8"] = bad
        refused(obj)
    # Chain shapes: subclass node, junk node pointer, junk successor,
    # a cycle, and a node shared between the two chains.
    obj = empty_obj()
    obj["chain_288"] = NodeSub(0x1000, "arg", short(), short())
    refused(obj)
    obj = empty_obj()
    obj["chain_288"] = Node("0x1000", "arg", short(), short())
    refused(obj)
    obj = empty_obj()
    obj["chain_258"] = Node(0x1000, "arg", short(), short(), nxt=[])
    refused(obj)
    obj = empty_obj()
    node = Node(0x1000, "arg", short(), short())
    node.next = node
    obj["chain_288"] = node
    refused(obj)
    obj = empty_obj()
    node = Node(0x1000, "arg", short(), short())
    obj["chain_288"] = node
    obj["chain_258"] = node
    refused(obj)
    # Object shape: non-dict, dict subclass, missing member, and a
    # str-subclass alias of a member key are refused, not KeyError.
    refused([])
    refused(DictSub(empty_obj()))
    obj = empty_obj()
    del obj["str_c8"]
    refused(obj)
    obj = empty_obj()
    obj[KeySub("str_c8")] = obj.pop("str_c8")
    refused(obj)
    # Unread slots stay unread: a short string's pointer/capacity and
    # extra object members are never inspected.
    obj = empty_obj()
    obj["str_228"] = String("junk", True, False)
    obj["extra"] = object()
    assert object_teardown(obj) == []


def test_pointers_read_at_qword_width():
    # Capacity already wraps at qword width; the pointers the sized
    # deletes receive are qword fields too, so a pointer spelled past
    # 2**64 (or below zero) is the wrapped address, not a wider one.
    obj = empty_obj()
    obj["chain_288"] = Node((1 << 64) + 0x8000, "arg",
                            heap((1 << 64) + 0x8100, 7), short())
    obj["str_228"] = heap(-0x1000, 15)
    assert object_teardown(obj) == [
        ("call", "arg"),
        ("delete", 0x8100, 8),
        ("delete", 0x8000, 0x60),
        ("delete", (1 << 64) - 0x1000, 16),
    ]
    # A bool pointer is still refused, like a bool capacity.
    obj = empty_obj()
    obj["str_228"] = heap(True, 0)
    try:
        object_teardown(obj)
    except ValueError:
        pass
    else:
        raise AssertionError("bool pointer accepted")


def test_deleted_modelled_fields_refused():
    # A deleted String/Node field crashed raw with AttributeError
    # instead of refusing; a short string's pointer/capacity stay
    # unread, deleted or not.
    def refused(obj):
        try:
            object_teardown(obj)
        except ValueError:
            pass
        else:
            raise AssertionError("deleted field not refused")

    for field in ("is_heap", "pointer", "capacity"):
        obj = empty_obj()
        string = heap(0x1000, 3)
        delattr(string, field)
        obj["str_c8"] = string
        refused(obj)
    for field in ("pointer", "capacity"):
        obj = empty_obj()
        string = short()
        delattr(string, field)
        obj["str_c8"] = string
        assert object_teardown(obj) == []
    for field in ("pointer", "field_18", "str_40", "str_20", "next"):
        obj = empty_obj()
        node = Node(0x2000, "arg", short(), short())
        delattr(node, field)
        obj["chain_288"] = node
        refused(obj)


def test_exact_stored_fields_required():
    # getattr spelled a deleted field through a class attribute
    # and found a str-subclass instance-dict key through hash
    # equality, so teardown freed a member nobody stored.
    class SubStr(str):
        pass

    def refused(obj):
        try:
            object_teardown(obj)
        except ValueError:
            pass
        else:
            raise AssertionError("respelled field accepted")

    obj = empty_obj()
    string = heap(0x1000, 3)
    state = string.__dict__
    state[SubStr("is_heap")] = state.pop("is_heap")
    obj["str_c8"] = string
    refused(obj)

    obj = empty_obj()
    string = heap(0x1000, 3)
    del string.pointer
    String.pointer = 0x1000
    try:
        obj["str_c8"] = string
        refused(obj)
    finally:
        del String.pointer

    # Exact stored fields still tear down as before.
    obj = empty_obj()
    obj["str_c8"] = heap(0x1000, 3)
    assert object_teardown(obj) == [("delete", 0x1000, 4)]


def test_aliased_delete_pointers_refuse():
    # Distinct members carrying the same nonzero pointer token
    # (including a spelling that wraps to it) would sized-delete
    # one address twice; identity sharing checks missed this.
    def refused(obj):
        try:
            object_teardown(obj)
        except ValueError:
            return
        raise AssertionError("aliased delete pointer accepted")

    obj = empty_obj()
    obj["str_228"] = heap(0x1000, 3)
    obj["str_c8"] = heap((1 << 64) + 0x1000, 3)
    refused(obj)

    obj = empty_obj()
    obj["chain_288"] = Node(0x2000, "arg", heap(0x2000, 3), short())
    refused(obj)

    obj = empty_obj()
    obj["chain_288"] = Node(0x3000, "arg", short(), short(),
                            Node(0x3000, "arg2", short(), short()))
    refused(obj)


    # Partially overlapping ranges double-delete the shared bytes
    # even when start pointers differ (string-in-string and
    # string-inside-node 0x60 range).
    obj = empty_obj()
    obj["str_228"] = heap(0x1000, 0xFF)
    obj["str_c8"] = heap(0x1080, 3)
    refused(obj)

    obj = empty_obj()
    obj["chain_288"] = Node(0x2000, "arg", short(), short())
    obj["str_c8"] = heap(0x2020, 3)
    refused(obj)

    # A range wrapping past 2**64 claims the low addresses it
    # wraps onto, so a second delete there is refused too.
    obj = empty_obj()
    obj["str_228"] = heap((1 << 64) - 2, 3)
    obj["str_c8"] = heap(0, 3)
    refused(obj)

    # Adjacent (touching, not overlapping) ranges still pass.
    obj = empty_obj()
    obj["str_228"] = heap(0x1000, 3)
    obj["str_c8"] = heap(0x1004, 3)
    assert object_teardown(obj) == [("delete", 0x1000, 4),
                                    ("delete", 0x1004, 4)]

    # Distinct pointers still tear down as before.
    obj = empty_obj()
    obj["str_228"] = heap(0x1000, 3)
    obj["str_c8"] = heap(0x2000, 3)
    assert object_teardown(obj) == [("delete", 0x1000, 4),
                                    ("delete", 0x2000, 4)]
