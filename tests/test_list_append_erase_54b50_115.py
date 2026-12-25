"""Tests for the node #115 list append/erase model
(tools/list_append_erase_54b50_115.py).

Runnable with pytest, or by invoking each test_* function directly.
"""

from tools.list_append_erase_54b50_115 import (
    CELL_SIZE,
    NODE_SIZE,
    Holder,
    Node,
    Slot,
    append,
    erase,
    install_handle,
)


def test_append_to_empty_returns_node_and_links():
    holder = Holder("v1")
    node = append(holder)
    assert holder.size == 1
    assert holder.values() == ["v1"]
    assert holder.sentinel.prev is node
    assert holder.sentinel.next is node
    assert node.prev is holder.sentinel
    assert node.next is holder.sentinel
    holder.check_links()


def test_append_twice_preserves_order_at_back():
    holder = Holder("a")
    first = append(holder)
    holder.source_value = "b"
    second = append(holder)
    assert holder.values() == ["a", "b"]
    assert holder.size == 2
    assert holder.sentinel.prev is second
    assert first.next is second
    assert second.prev is first
    holder.check_links()


def test_append_copies_source_value_by_value():
    holder = Holder("x")
    node = append(holder)
    holder.source_value = "y"
    assert node.value == "x"
    assert holder.values() == ["x"]


def test_erase_null_slot_is_noop():
    holder = Holder("a")
    append(holder)
    slot = Slot()
    assert erase(holder, slot) == []
    assert holder.size == 1
    assert holder.values() == ["a"]
    holder.check_links()


def test_erase_middle_node_relinks_and_frees():
    holder = Holder("a")
    n1 = append(holder)
    holder.source_value = "b"
    n2 = append(holder)
    holder.source_value = "c"
    n3 = append(holder)
    slot = Slot()
    install_handle(slot, n2)
    frees = erase(holder, slot)
    assert frees == [("node", NODE_SIZE), ("cell", CELL_SIZE)]
    assert holder.size == 2
    assert holder.values() == ["a", "c"]
    assert n1.next is n3
    assert n3.prev is n1
    assert n2.freed
    assert slot.cell is None
    holder.check_links()


def test_erase_only_node_empties_list():
    holder = Holder("solo")
    node = append(holder)
    slot = Slot()
    install_handle(slot, node)
    assert erase(holder, slot) == [("node", 0x18), ("cell", 8)]
    assert holder.size == 0
    assert holder.values() == []
    assert holder.sentinel.next is holder.sentinel
    assert holder.sentinel.prev is holder.sentinel
    holder.check_links()


def test_append_erase_append_cycle():
    holder = Holder("a")
    node = append(holder)
    slot = Slot()
    install_handle(slot, node)
    erase(holder, slot)
    holder.source_value = "b"
    node2 = append(holder)
    assert holder.values() == ["b"]
    assert holder.size == 1
    assert node2 is not node
    holder.check_links()


def test_install_handle_replaces_and_frees_old_cell():
    holder = Holder("a")
    n1 = append(holder)
    holder.source_value = "b"
    n2 = append(holder)
    slot = Slot()
    assert install_handle(slot, n1) == []
    old = slot.cell
    assert install_handle(slot, n2) == [("cell", CELL_SIZE)]
    assert old.freed
    assert slot.cell.node is n2


def test_node_and_cell_sizes():
    assert NODE_SIZE == 0x18
    assert CELL_SIZE == 8


def test_erase_leaves_other_values_untouched():
    holder = Holder(10)
    append(holder)
    holder.source_value = 20
    n2 = append(holder)
    holder.source_value = 30
    append(holder)
    slot = Slot()
    install_handle(slot, n2)
    erase(holder, slot)
    assert holder.values() == [10, 30]
    holder.check_links()


def test_size_wraps_at_qword_width():
    holder = Holder("v")
    holder.size = (1 << 64) - 1
    append(holder)
    assert holder.size == 0
    holder = Holder("v")
    holder.size = (1 << 64) + 5
    append(holder)
    assert holder.size == 6
    holder = Holder("v")
    node = append(holder)
    holder.size = 0
    slot = Slot()
    install_handle(slot, node)
    assert erase(holder, slot) == [("node", NODE_SIZE), ("cell", CELL_SIZE)]
    assert holder.size == (1 << 64) - 1


def test_bool_size_refused_but_unread_on_null_erase():
    holder = Holder("v")
    holder.size = True
    try:
        append(holder)
    except ValueError:
        pass
    else:
        raise AssertionError("bool size accepted")
    assert holder.values() == []
    assert holder.sentinel.next is holder.sentinel
    assert holder.sentinel.prev is holder.sentinel
    # A null slot is a no-op: the size field is never read.
    assert erase(holder, Slot()) == []


def test_erase_refuses_unlinked_handle_without_mutating():
    # A cell holding None / an unlinked node / the sentinel must
    # refuse before the size decrement, leaving size and slot as
    # they were; an int-subclass size is not a qword.
    from tools.list_append_erase_54b50_115 import Cell, Node

    class WideInt(int):
        def __and__(self, other):
            return 0

    holder = Holder("v")
    node = append(holder)
    for bad_node in (None, Node("orphan"), holder.sentinel):
        slot = Slot()
        slot.cell = Cell(bad_node)
        try:
            erase(holder, slot)
        except ValueError:
            pass
        else:
            raise AssertionError("unlinked handle not refused")
        assert holder.size == 1
        assert slot.cell is not None
        assert holder.values() == ["v"]
    holder.check_links()
    holder.size = WideInt(1)
    try:
        append(holder)
    except ValueError:
        pass
    else:
        raise AssertionError("int-subclass size accepted")
    assert holder.values() == ["v"]


def test_exact_holder_slot_cell_node_shapes_refused():
    from tools.list_append_erase_54b50_115 import Cell, Node

    class SubHolder(Holder):
        pass

    class SubSlot(Slot):
        pass

    class SubCell(Cell):
        pass

    class SubNode(Node):
        pass

    def refused(fn, label):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError(label)

    refused(lambda: append(SubHolder("v")), "holder subclass accepted")
    holder = Holder("v")
    node = append(holder)
    refused(lambda: install_handle(SubSlot(), node), "slot subclass accepted")
    refused(lambda: install_handle(Slot(), SubNode("v")),
            "node subclass accepted")
    slot = Slot()
    slot.cell = SubCell(node)
    refused(lambda: erase(holder, slot), "cell subclass accepted")
    assert holder.size == 1 and holder.values() == ["v"]
    slot = Slot()
    slot.cell = Cell(SubNode("v"))
    refused(lambda: erase(holder, slot), "erased node subclass accepted")
    assert holder.size == 1 and holder.values() == ["v"]
    # The null-slot no-op still never reads the holder.
    assert erase(object(), Slot()) == []
    holder.check_links()


def test_deleted_modelled_fields_refuse():
    # A field deleted after construction refuses with ValueError
    # like every other malformed spelling, not a raw AttributeError,
    # and a refused append/erase leaves the list untouched.
    def refused(fn, label):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError(label)

    for field in ("sentinel", "size", "source_value"):
        holder = Holder("v")
        delattr(holder, field)
        refused(lambda h=holder: append(h),
                "deleted holder %s accepted" % field)
    holder = Holder("v")
    del holder.sentinel.prev
    refused(lambda: append(holder), "deleted sentinel prev accepted")
    assert holder.size == 0

    holder = Holder("v")
    node = append(holder)
    slot = Slot()
    del slot.cell
    refused(lambda: install_handle(slot, node),
            "deleted slot cell accepted by install")
    refused(lambda: erase(holder, slot),
            "deleted slot cell accepted by erase")
    slot = Slot()
    install_handle(slot, node)
    del slot.cell.node
    refused(lambda: erase(holder, slot), "deleted cell node accepted")
    assert holder.size == 1 and holder.values() == ["v"]

    for field in ("prev", "next"):
        holder = Holder("v")
        node = append(holder)
        slot = Slot()
        install_handle(slot, node)
        delattr(node, field)
        refused(lambda h=holder, s=slot: erase(h, s),
                "deleted node %s accepted" % field)
        assert holder.size == 1
    holder = Holder("v")
    node = append(holder)
    slot = Slot()
    install_handle(slot, node)
    del holder.size
    refused(lambda: erase(holder, slot), "deleted holder size accepted")
    # The null-slot no-op still never reads the holder.
    assert erase(object(), Slot()) == []
    holder = Holder("v")
    node = append(holder)
    slot = Slot()
    install_handle(slot, node)
    assert erase(holder, slot) == [("node", NODE_SIZE),
                                   ("cell", CELL_SIZE)]
    holder.check_links()

def test_respelled_field_keys_refuse():
    # A str-subclass key hash-equal to a field name is not the
    # stored field: respelled holder/node/handle fields refuse
    # with the list untouched, and the null-slot erase still
    # never reads the holder.
    class Resp(str):
        pass

    def respell(obj, name):
        obj.__dict__[Resp(name)] = obj.__dict__.pop(name)
        return obj

    def refused(fn, label):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError(label)

    for field in ("sentinel", "size", "source_value"):
        holder = respell(Holder("v"), field)
        refused(lambda h=holder: append(h),
                "respelled holder %s accepted" % field)
    holder = Holder("v")
    respell(holder.sentinel, "prev")
    refused(lambda: append(holder), "respelled sentinel prev accepted")
    assert holder.size == 0

    holder = Holder("v")
    node = append(holder)
    slot = Slot()
    install_handle(slot, node)
    respell(slot, "cell")
    refused(lambda: install_handle(slot, node),
            "respelled slot cell accepted by install")
    refused(lambda: erase(holder, slot),
            "respelled slot cell accepted by erase")
    assert holder.size == 1 and holder.values() == ["v"]

    holder = Holder("v")
    node = append(holder)
    slot = Slot()
    install_handle(slot, node)
    respell(slot.cell, "node")
    refused(lambda: erase(holder, slot), "respelled cell node accepted")
    assert holder.size == 1 and holder.values() == ["v"]

    for field in ("prev", "next"):
        holder = Holder("v")
        node = append(holder)
        slot = Slot()
        install_handle(slot, node)
        respell(node, field)
        refused(lambda h=holder, s=slot: erase(h, s),
                "respelled node %s accepted" % field)
        assert holder.size == 1
    holder = Holder("v")
    node = append(holder)
    slot = Slot()
    install_handle(slot, node)
    respell(holder, "size")
    refused(lambda: erase(holder, slot), "respelled holder size accepted")
    assert erase(object(), Slot()) == []
    holder = Holder("v")
    node = append(holder)
    slot = Slot()
    install_handle(slot, node)
    assert erase(holder, slot) == [("node", NODE_SIZE),
                                   ("cell", CELL_SIZE)]
    holder.check_links()


def test_erase_refuses_node_from_another_holder_without_mutating():
    # A node linked into another holder's list has reciprocal
    # prev/next links, so only membership in this holder's own
    # chain separates it from a genuine handle. Erasing it
    # through the wrong holder used to empty the other list
    # (its size left at 1) and wrap this holder's size from 0
    # to 2**64 - 1; it must refuse with nothing mutated, and
    # the rightful holder can still erase it afterwards.
    owner = Holder("a")
    node = append(owner)
    other = Holder("b")
    slot = Slot()
    install_handle(slot, node)
    try:
        erase(other, slot)
    except ValueError:
        pass
    else:
        raise AssertionError("cross-holder erase accepted")
    assert owner.size == 1 and owner.values() == ["a"]
    assert other.size == 0 and other.values() == []
    assert slot.cell is not None and not node.freed
    owner.check_links()
    other.check_links()
    assert erase(owner, slot) == [("node", NODE_SIZE),
                                   ("cell", CELL_SIZE)]
    assert owner.size == 0 and owner.values() == []
    owner.check_links()
    # A chain that cycles without reaching its sentinel refuses
    # the membership walk instead of hanging it.
    cyclic = Holder("c")
    first = append(cyclic)
    cyclic.source_value = "d"
    second = append(cyclic)
    second.next = first
    foreign = Holder("e")
    foreign_node = append(foreign)
    slot = Slot()
    install_handle(slot, foreign_node)
    try:
        erase(cyclic, slot)
    except ValueError:
        pass
    else:
        raise AssertionError("cyclic-chain erase accepted")
    assert cyclic.size == 2
    assert foreign.size == 1 and foreign.values() == ["e"]
    assert slot.cell is not None and not foreign_node.freed


def test_append_refuses_tail_that_is_not_the_back():
    # sentinel.prev is trusted as the back of the list: a
    # rewound prev orphans the nodes after it and a foreign
    # tail hooks a node the sentinel.next walk never reaches,
    # while the size still increments. Refuse before any link
    # or the size moves; an intact back still appends.
    def refused(holder):
        try:
            append(holder)
        except ValueError:
            return
        raise AssertionError("append past a non-back tail accepted")

    holder = Holder("a")
    first = append(holder)
    holder.source_value = "b"
    second = append(holder)
    holder.sentinel.prev = first  # rewound: second would orphan
    refused(holder)
    assert holder.size == 2
    assert holder.values() == ["a", "b"]
    assert first.next is second and second.next is holder.sentinel
    holder.sentinel.prev = second
    holder.source_value = "c"
    third = append(holder)
    assert holder.values() == ["a", "b", "c"]
    assert holder.sentinel.prev is third

    empty = Holder("x")
    foreign = Node("foreign")
    foreign.next = empty.sentinel
    empty.sentinel.prev = foreign
    refused(empty)
    assert empty.size == 0
    assert empty.values() == []
    assert foreign.next is empty.sentinel

    broken = Holder("a")
    append(broken)
    broken.source_value = "b"
    tail = append(broken)
    tail.prev = broken.sentinel  # prev link no longer reciprocal
    refused(broken)
    assert broken.size == 2
    assert broken.values() == ["a", "b"]
