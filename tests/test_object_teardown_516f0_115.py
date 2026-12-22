"""Tests for the node #115 routine 0x5d516f0 model (RE-001 object teardown).

Run directly (pytest is not installed on this VM):
    python3 -c "import importlib.util; ..."
or through the packet's verify.py, which runs every test_* function here.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from object_teardown_516f0_115 import (  # noqa: E402
    Node, String, empty_obj, object_teardown)


def heap(pointer, capacity):
    return String(pointer, capacity, True)


def short():
    return String(None, 0, False)


def test_empty_object_frees_nothing():
    assert object_teardown(empty_obj()) == []


def test_heap_strings_use_capacity_plus_one():
    obj = empty_obj()
    obj["str_160"] = heap(0x1000, 15)
    obj["str_138"] = heap(0x2000, 0)
    obj["str_28"] = heap(0x3000, 31)
    obj["str_08"] = heap(0x4000, 7)
    assert object_teardown(obj) == [
        ("delete", 0x1000, 16),
        ("delete", 0x2000, 1),
        ("delete", 0x3000, 32),
        ("delete", 0x4000, 8),
    ]


def test_buffers_use_end_minus_begin_and_null_skips():
    obj = empty_obj()
    obj["buf_110"] = (0x5000, 0x5040)
    obj["buf_f8"] = (None, 0x9999)
    obj["buf_e0"] = (0x6000, 0x6000)
    assert object_teardown(obj) == [
        ("delete", 0x5000, 0x40),
        ("delete", 0x6000, 0),
    ]


def test_phase_order_and_loop_strides():
    obj = empty_obj()
    obj["str_160"] = heap(0x100, 1)
    obj["elems_e0"] = [
        {"str_38": heap(0x200, 2), "str_18": short()},
        {"str_38": short(), "str_18": heap(0x300, 3)},
    ]
    obj["buf_e0"] = (0x400, 0x410)
    obj["records_c8"] = [
        {"str_100": heap(0x500, 4), "str_e0": short(),
         "str_50": heap(0x600, 5), "str_30": short()},
    ]
    obj["buf_c8"] = (0x700, 0x720)
    obj["list_a8"] = Node(0x800, "arg-a", Node(0x900, "arg-b"))
    obj["elems_80"] = [{"str_08": heap(0xA00, 6)}]
    obj["buf_80"] = (0xB00, 0xB08)
    assert object_teardown(obj) == [
        ("delete", 0x100, 2),
        ("delete", 0x200, 3),
        ("delete", 0x300, 4),
        ("delete", 0x400, 0x10),
        ("delete", 0x500, 5),
        ("delete", 0x600, 6),
        ("delete", 0x700, 0x20),
        ("teardown_call", "arg-a"),
        ("delete", 0x800, 0x30),
        ("teardown_call", "arg-b"),
        ("delete", 0x900, 0x30),
        ("delete", 0xA00, 7),
        ("delete", 0xB00, 0x08),
    ]


def test_list_walk_ends_at_null_and_keeps_node_size():
    obj = empty_obj()
    obj["list_a8"] = Node(0x111, "only", None)
    assert object_teardown(obj) == [
        ("teardown_call", "only"),
        ("delete", 0x111, 0x30),
    ]


def test_short_form_strings_never_delete():
    obj = empty_obj()
    obj["elems_e0"] = [{"str_38": short(), "str_18": short()}]
    obj["records_c8"] = [{"str_100": short(), "str_e0": short(),
                          "str_50": short(), "str_30": short()}]
    obj["elems_80"] = [{"str_08": short()}]
    assert object_teardown(obj) == []


def test_object_itself_is_never_freed():
    obj = empty_obj()
    obj["str_160"] = heap(0xC00, 9)
    ops = object_teardown(obj)
    assert ops == [("delete", 0xC00, 10)]
    assert all(op[1] != "object" for op in ops)


def test_fields_read_at_qword_width():
    obj = empty_obj()
    obj["str_160"] = heap((1 << 64) + 0x1000, (1 << 64) + 7)
    obj["str_138"] = heap(0x2000, -1)
    obj["str_28"] = String(None, True, False)  # short: unread
    obj["buf_110"] = ((1 << 64) + 0x5000, (1 << 64) + 0x5040)
    obj["buf_f8"] = (0x6000, 0x5000)  # wrapping subtraction
    obj["buf_e0"] = (1 << 64, True)  # begin reads null, end unread
    ops = object_teardown(obj)
    assert ("delete", 0x1000, 8) in ops
    assert ("delete", 0x2000, 0) in ops
    assert ("delete", 0x5000, 0x40) in ops
    assert ("delete", 0x6000, (1 << 64) - 0x1000) in ops
    assert all(op[1] != 0 for op in ops)
    obj["list_a8"] = Node((1 << 64) + 0x800, "arg")
    assert ("delete", 0x800, 0x30) in object_teardown(obj)
    obj = empty_obj()
    obj["str_160"] = heap(0x1000, True)
    try:
        object_teardown(obj)
    except ValueError:
        pass
    else:
        raise AssertionError("bool heap capacity accepted")


def test_exact_shapes_refused_and_unread_slots_stay_unread():
    class EvilAnd(int):
        def __and__(self, other):
            return 0

    class SubString(String):
        pass

    class SubNode(Node):
        pass

    class SubDict(dict):
        pass

    class SubStr(str):
        pass

    def refused(mutate):
        obj = empty_obj()
        mutate(obj)
        try:
            object_teardown(obj)
        except ValueError:
            return
        raise AssertionError("malformed shape accepted: %r" % (obj,))

    # An int subclass with a lying __and__ must not mask a qword to 0.
    refused(lambda o: o.update(str_160=String(0x1000, EvilAnd(15), True)))
    refused(lambda o: o.update(str_160=String(EvilAnd(0x1000), 15, True)))
    refused(lambda o: o.update(buf_110=(EvilAnd(0x5000), 0x5040)))
    refused(lambda o: o.update(buf_110=(0x5000, EvilAnd(0x5040))))
    refused(lambda o: o.update(list_a8=Node(EvilAnd(0x800), "arg")))
    # is_heap is a plain bool; strings/nodes are plain instances.
    refused(lambda o: o.update(str_160=String(0x1000, 15, 1)))
    refused(lambda o: o.update(str_160=String(0x1000, 15, "yes")))
    refused(lambda o: o.update(str_160=SubString(0x1000, 15, True)))
    refused(lambda o: o.update(str_160=(0x1000, 15, True)))
    refused(lambda o: o.update(list_a8=SubNode(0x800, "arg")))
    refused(lambda o: o.update(list_a8=Node(0x800, "arg", "next")))
    # Buffers are plain 2-tuples; element vectors are plain lists of
    # plain dicts carrying every read member under a plain-str key.
    refused(lambda o: o.update(buf_110=[0x5000, 0x5040]))
    refused(lambda o: o.update(buf_110={0x5000: 1, 0x5040: 2}))
    refused(lambda o: o.update(
        elems_e0=({"str_38": short(), "str_18": short()},)))
    refused(lambda o: o.update(elems_80=[SubDict(str_08=short())]))
    refused(lambda o: o.update(elems_e0=[{"str_38": short()}]))
    refused(lambda o: o.update(elems_80=[{SubStr("str_08"): short()}]))
    refused(lambda o: o.pop("str_08"))
    refused(lambda o: o.update({SubStr("str_08"): o.pop("str_08")}))
    obj = empty_obj()
    node = Node(0x800, "arg")
    node.next = node  # cycle: refused, not a hang
    obj["list_a8"] = node
    try:
        object_teardown(obj)
    except ValueError:
        pass
    else:
        raise AssertionError("cyclic list accepted")
    try:
        object_teardown(SubDict(empty_obj()))
    except ValueError:
        pass
    else:
        raise AssertionError("dict-subclass object accepted")
    # Slots the routine never reads stay unread.
    obj = empty_obj()
    obj["str_160"] = String("junk", True, False)  # short: unread
    obj["buf_110"] = (None, "junk")  # null begin: end unread
    obj["buf_f8"] = (1 << 64, True)  # begin reads null: end unread
    obj["extra"] = object()
    obj["elems_80"] = [{"str_08": short(), "extra": object()}]
    obj["list_a8"] = Node(0x800, object())  # field_18 as-is
    ops = object_teardown(obj)
    assert len(ops) == 2 and ops[1] == ("delete", 0x800, 0x30)


def test_null_delete_pointers_refused():
    # A heap string owns a buffer and a chained node exists:
    # neither delete may target a pointer reading as null at
    # qword width (0 or a wide zero).
    for pointer in (0, 1 << 64):
        obj = empty_obj()
        obj["str_160"] = String(pointer, 15, True)
        try:
            object_teardown(obj)
        except ValueError:
            pass
        else:
            raise AssertionError("heap null pointer accepted")
        obj = empty_obj()
        obj["list_a8"] = Node(pointer, "arg")
        try:
            object_teardown(obj)
        except ValueError:
            pass
        else:
            raise AssertionError("node null pointer accepted")
    # Short strings keep their pointer unread, null included.
    obj = empty_obj()
    obj["str_160"] = String(0, 0, False)
    assert object_teardown(obj) == []


def test_deleted_modelled_fields_refused():
    # A modelled field deleted after construction refuses with
    # ValueError, not a raw AttributeError.
    for field in ("is_heap", "pointer", "capacity"):
        obj = empty_obj()
        string = heap(0x1000, 15)
        delattr(string, field)
        obj["str_160"] = string
        try:
            object_teardown(obj)
        except ValueError:
            pass
        else:
            raise AssertionError("deleted String.%s accepted" % field)
    for field in ("pointer", "field_18", "next"):
        obj = empty_obj()
        node = Node(0x2000, "arg")
        delattr(node, field)
        obj["list_a8"] = node
        try:
            object_teardown(obj)
        except ValueError:
            pass
        else:
            raise AssertionError("deleted Node.%s accepted" % field)
    # A short string's pointer/capacity stay unread, deleted too.
    obj = empty_obj()
    string = short()
    del string.pointer
    del string.capacity
    obj["str_160"] = string
    assert object_teardown(obj) == []

def test_respelled_modelled_fields_refused():
    # A str-subclass key hash-equal to a field name is not that
    # field: respelled read fields refuse like deleted ones,
    # while a short string's pointer/capacity stay unread.
    class _Resp(str):
        pass

    def _respell(obj, field):
        obj.__dict__[_Resp(field)] = obj.__dict__.pop(field)

    for field in ("is_heap", "pointer", "capacity"):
        obj = empty_obj()
        string = heap(0x1000, 15)
        _respell(string, field)
        obj["str_160"] = string
        try:
            object_teardown(obj)
        except ValueError:
            pass
        else:
            raise AssertionError("respelled String.%s accepted" % field)
    for field in ("pointer", "field_18", "next"):
        obj = empty_obj()
        node = Node(0x2000, "arg")
        _respell(node, field)
        obj["list_a8"] = node
        try:
            object_teardown(obj)
        except ValueError:
            pass
        else:
            raise AssertionError("respelled Node.%s accepted" % field)
    obj = empty_obj()
    string = short()
    _respell(string, "pointer")
    _respell(string, "capacity")
    obj["str_160"] = string
    assert object_teardown(obj) == []
    obj = empty_obj()
    obj["str_160"] = heap(0x1000, 15)
    assert object_teardown(obj) == [("delete", 0x1000, 16)]


def test_duplicate_delete_pointers_refused():
    # Two members spelling one allocation (including a wide
    # spelling wrapping to it, a member aliasing a buffer, and
    # distinct chain nodes sharing a pointer token) would emit
    # a double sized-delete; distinct pointers still pass.
    cases = []
    obj = empty_obj()
    obj["str_160"] = heap(0x1000, 15)
    obj["str_138"] = heap(0x1000 + (1 << 64), 15)
    cases.append(obj)
    obj = empty_obj()
    obj["str_160"] = heap(0x1000, 15)
    obj["buf_110"] = (0x1000, 0x1010)
    cases.append(obj)
    obj = empty_obj()
    obj["list_a8"] = Node(0x2000, "a", Node(0x2000, "b"))
    cases.append(obj)
    for obj in cases:
        try:
            object_teardown(obj)
        except ValueError:
            pass
        else:
            raise AssertionError("duplicate delete accepted")
    obj = empty_obj()
    obj["str_160"] = heap(0x1000, 15)
    obj["buf_110"] = (0x2000, 0x2010)
    obj["list_a8"] = Node(0x3000, "a")
    assert object_teardown(obj) == [
        ("delete", 0x1000, 16), ("delete", 0x2000, 16),
        ("teardown_call", "a"), ("delete", 0x3000, 0x30)]
