"""Tests for the node #115 holder teardown model 0x5d511b0 (RE-001).

pytest is not installed on this VM, so these test_* functions are also
invoked directly by the work-item verify.py.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from holder_teardown_511b0_115 import (  # noqa: E402
    NOOP_SLOT, PHASE2_DTOR, PHASE3_DTOR, REC_DTOR, TAIL_DTOR,
    _item, empty_holder, teardown_holder)


def _record(inline_items, heap_items, ptrs_inline, ptrs_heap,
            ptr_count=0):
    return {"inline_items": inline_items, "heap_items": heap_items,
            "inline_count": 8, "ptrs_inline": ptrs_inline,
            "ptrs_heap": ptrs_heap, "ptr_count": ptr_count}


def test_empty_holder_is_silent():
    holder = empty_holder()
    assert teardown_holder(holder) == []
    assert holder["tail_scalar"] is None


def test_notify_skips_noop_slot_and_calls_others():
    item = _item(0x1000, 5, 0x2000, [NOOP_SLOT, 0x5D40000, NOOP_SLOT])
    holder = empty_holder()
    holder["records"] = [_record([item] + [_item(0, 0, 0x3000 + i * 0x30, [])
                                          for i in range(7)], [], [], [])]
    events = teardown_holder(holder)
    assert ("notify", 0x5D40000, 0) in events
    assert not [e for e in events if e[0] == "notify" and e[1] == NOOP_SLOT]


def test_pop_order_is_reverse_and_inline_skip_rule():
    items = []
    for i in range(8):
        # item i: ptr != addr + 0x10 except item 3, which is inline.
        addr = 0x4000 + i * 0x30
        ptr = addr + 0x10 if i == 3 else 0x9000 + i
        items.append(_item(ptr, i, addr, []))
    holder = empty_holder()
    holder["records"] = [_record(items, [], [], [])]
    events = teardown_holder(holder)
    deletes = [e for e in events if e[0] == "delete"]
    # Reverse order, item 3 skipped, sizes are field10 + 1.
    assert deletes == [("delete", 0x9000 + i, i + 1)
                       for i in (7, 6, 5, 4, 2, 1, 0)]
    assert holder["records"][0]["inline_count"] == 0


def test_heap_items_forward_and_same_skip_rule():
    heap = [_item(0xA000, 10, 0xB000, []),
            _item(0xB010, 20, 0xB000, [])]  # second is inline: ptr == addr+0x10
    holder = empty_holder()
    holder["records"] = [_record(
        [_item(0, 0, 0xC000 + i * 0x30, []) for i in range(8)], heap, [], [])]
    events = teardown_holder(holder)
    assert ("delete", 0xA000, 11) in events
    assert ("delete", 0xB010, 21) not in events
    assert holder["records"][0]["heap_items_cleared"] is True


def test_record_pointer_array_calls_dtor_and_deletes():
    holder = empty_holder()
    holder["records"] = [_record(
        [_item(0, 0, 0xD000 + i * 0x30, []) for i in range(8)], [],
        [0x1111, None, 0x2222] + [None] * 5, [0x3333], ptr_count=8)]
    events = teardown_holder(holder)
    calls = [e for e in events if e[0] == "call" and e[1] == REC_DTOR]
    assert [e[2] for e in calls] == [0x1111, 0x2222, 0x3333]
    assert ("delete", 0x2222, 0x290) in events
    assert holder["records"][0]["ptr_count"] == 0


def test_heap_tail_of_pointer_array_uses_heap_segment():
    # inline_count 8 + one heap pointer: the 9th element comes from heap.
    holder = empty_holder()
    holder["records"] = [_record(
        [_item(0, 0, 0xE000 + i * 0x30, []) for i in range(8)], [],
        [None] * 8, [0x4444], ptr_count=8)]
    events = teardown_holder(holder)
    assert ("call", REC_DTOR, 0x4444) in events


def test_phase_lists_and_tail_in_order():
    holder = empty_holder()
    holder["phase2_inline"] = [0x5001, None] + [None] * 6
    holder["phase2_heap"] = [0x5002]
    holder["phase2_count"] = 8
    holder["phase3_inline"] = [None] * 8
    holder["phase3_heap"] = [0x6001]
    holder["phase3_count"] = 8
    holder["tail_scalar"] = 0x7001
    events = teardown_holder(holder)
    assert events == [("call", PHASE2_DTOR, 0x5001),
                      ("delete", 0x5001, 0xD20),
                      ("call", PHASE2_DTOR, 0x5002),
                      ("delete", 0x5002, 0xD20),
                      ("call", PHASE3_DTOR, 0x6001),
                      ("delete", 0x6001, 0x58),
                      ("call", TAIL_DTOR, 0x7001),
                      ("delete", 0x7001, 0x10)]
    assert holder["phase2_count"] == 0 and holder["phase3_count"] == 0
    assert holder["tail_scalar"] is None


def test_null_tail_scalar_is_silent():
    holder = empty_holder()
    holder["tail_scalar"] = None
    assert teardown_holder(holder) == []


def test_full_holder_end_to_end():
    item = _item(0x8000, 3, 0x8100, [0x5D41111])
    holder = empty_holder()
    holder["records"] = [_record(
        [item] + [_item(0, 0, 0x8200 + i * 0x30, []) for i in range(7)],
        [_item(0x8300, 7, 0x8400, [])],
        [0x9100] + [None] * 7, [], ptr_count=8)]
    holder["phase2_inline"] = [0x9200] + [None] * 7
    holder["phase2_count"] = 8
    holder["tail_scalar"] = 0x9300
    events = teardown_holder(holder)
    assert events[0] == ("notify", 0x5D41111, 0)
    assert ("delete", 0x8000, 4) in events  # pop: item 0, field10 3 + 1
    assert ("delete", 0x8300, 8) in events  # heap item, field10 7 + 1
    assert ("call", REC_DTOR, 0x9100) in events
    assert ("call", PHASE2_DTOR, 0x9200) in events
    assert events[-2:] == [("call", TAIL_DTOR, 0x9300),
                           ("delete", 0x9300, 0x10)]


def test_fields_read_at_qword_width():
    # Slot compares at qword width; counts read low; field10 wraps
    # on the heap arm and is unread for an inline item; pointers
    # reading as null are skipped.
    items = [_item((1 << 64) + 0x9000, (1 << 64) + 7, 0x4000,
                   [(1 << 64) + NOOP_SLOT, (1 << 64) + 0x5D40000])]
    items += [_item(0x4010 + i * 0x30, True, 0x4000 + i * 0x30, [])
              for i in range(1, 8)]
    holder = empty_holder()
    record = _record(items, [], [1 << 64] + [None] * 7, [],
                     ptr_count=(1 << 64) + 8)
    record["inline_count"] = (1 << 64) + 8
    holder["records"] = [record]
    holder["tail_scalar"] = 1 << 64
    events = teardown_holder(holder)
    assert ("notify", 0x5D40000, 0) in events
    assert not [e for e in events
                if e[0] == "notify" and e[1] == NOOP_SLOT]
    assert ("delete", 0x9000, 8) in events
    assert not [e for e in events if e[0] == "call"]
    holder = empty_holder()
    holder["phase2_count"] = True
    try:
        teardown_holder(holder)
    except ValueError:
        pass
    else:
        raise AssertionError("bool count accepted")


def test_bool_phase2_count_refusal_is_side_effect_free():
    items = [_item(0x9000, 3, 0x4000, [])]
    items += [_item(0x4010 + i * 0x30, True,
                    0x4000 + i * 0x30, []) for i in range(1, 8)]
    record = _record(items, [], [None] * 8, [])
    holder = empty_holder()
    holder["records"] = [record]
    holder["phase2_count"] = True
    try:
        teardown_holder(holder)
    except ValueError:
        pass
    else:
        raise AssertionError("bool phase2_count accepted")
    assert record["inline_count"] == 8
    assert "heap_items_cleared" not in record
    assert "ptrs_heap_cleared" not in record
    holder["phase2_count"] = 0
    events = teardown_holder(holder)
    assert events.count(("delete", 0x9000, 4)) == 1


def test_exact_shapes_refused_before_mutation():
    class EvilAnd(int):
        def __and__(self, other):
            return 0

    class SubDict(dict):
        pass

    class SubList(list):
        pass

    class LyingMeta(type):
        def __eq__(cls, other):
            return True

    class SneakyList(list, metaclass=LyingMeta):
        pass

    class SubStr(str):
        pass

    def base():
        item = _item(0x9000, 3, 0x4000, [0x5D41111])
        items = [item] + [_item(0x4010 + i * 0x30, True,
                                0x4000 + i * 0x30, [])
                          for i in range(1, 8)]
        record = _record(items, [_item(0xA000, 10, 0xB000, [])],
                         [0x1111] + [None] * 7, [0x3333], ptr_count=8)
        holder = empty_holder()
        holder["records"] = [record]
        holder["phase2_inline"] = [0x5001] + [None] * 7
        holder["phase2_count"] = 8
        holder["tail_scalar"] = 0x7001
        return holder

    def refused(holder):
        records = holder["records"]
        record = records[0] if type(records) in (list, tuple) \
            and records else None
        try:
            teardown_holder(holder)
        except ValueError:
            pass
        else:
            raise AssertionError("junk shape accepted: %r" % (holder,))
        # Refusal is side-effect-free: nothing cleared, tail intact.
        if record is not None and type(record) is dict:
            assert record["inline_count"] in (8, 9, EvilAnd(8)) \
                or record["inline_count"] == 8
            assert "heap_items_cleared" not in record
            assert "ptrs_heap_cleared" not in record
        assert "phase2_heap_cleared" not in holder
        assert "phase3_heap_cleared" not in holder

    # Evil-__and__ qwords must not mask to zero.
    for mutate in (
            lambda h: h["records"][0]["inline_items"][0]
            .__setitem__("ptr", EvilAnd(0x9000)),
            lambda h: h["records"][0]["inline_items"][0]
            .__setitem__("target_pairs", [EvilAnd(0x5D41111)]),
            lambda h: h["records"][0]
            .__setitem__("inline_count", EvilAnd(8)),
            lambda h: h["records"][0]["ptrs_inline"]
            .__setitem__(0, EvilAnd(0x1111)),
            lambda h: h.__setitem__("phase2_count", EvilAnd(8)),
            lambda h: h.__setitem__("tail_scalar", EvilAnd(0x7001))):
        holder = base()
        mutate(holder)
        refused(holder)

    # Container aliasing / subclass shapes.
    for mutate in (
            lambda h: h.__setitem__("records", {"r": h["records"][0]}),
            lambda h: h.__setitem__("records", SubList(h["records"])),
            lambda h: h["records"].__setitem__(
                0, SubDict(h["records"][0])),
            lambda h: h["records"][0].__setitem__(
                "inline_items", "12345678"),
            lambda h: h["records"][0].__setitem__(
                "heap_items", {0: _item(0xA000, 10, 0xB000, [])}),
            lambda h: h["records"][0]["inline_items"][0].__setitem__(
                "target_pairs", {0x5D41111}),
            lambda h: h["records"][0].__setitem__(
                "ptrs_heap", (p for p in [0x3333])),
            lambda h: h.__setitem__("phase2_inline", "12345678"),
            lambda h: h.__setitem__("records", SneakyList(h["records"])),
            lambda h: h.__setitem__(SubStr("extra"), 1)):
        holder = base()
        mutate(holder)
        refused(holder)

    # Junk elements / scalars in read slots.
    for mutate in (
            lambda h: h["records"][0]["inline_items"]
            .__setitem__(0, 42),
            lambda h: h["records"][0]["heap_items"]
            .__setitem__(0, None),
            lambda h: h["records"][0]["ptrs_inline"]
            .__setitem__(0, "0x1111"),
            lambda h: h["records"][0]["ptrs_heap"]
            .__setitem__(0, True),
            lambda h: h.__setitem__("tail_scalar", 1.5),
            lambda h: h["records"][0].pop("ptr_count"),
            lambda h: h["records"][0].__setitem__("inline_count", 9),
            lambda h: h["records"][0].__setitem__(
                "inline_items", h["records"][0]["inline_items"][:4])):
        holder = base()
        mutate(holder)
        refused(holder)

    # A refused holder can be corrected and retried exactly once.
    holder = base()
    holder["tail_scalar"] = "junk"
    refused(holder)
    holder["tail_scalar"] = 0x7001
    events = teardown_holder(holder)
    assert events.count(("delete", 0x9000, 4)) == 1
    assert events[-2:] == [("call", TAIL_DTOR, 0x7001),
                           ("delete", 0x7001, 0x10)]

    # Tuple arrays are exact shapes too.
    holder = base()
    record = holder["records"][0]
    record["inline_items"] = tuple(record["inline_items"])
    record["inline_items"][0]["target_pairs"] = (0x5D41111,)
    holder["records"] = (record,)
    assert ("notify", 0x5D41111, 0) in teardown_holder(holder)

    # Unread slots stay unread: items/pointers past the visited
    # prefix and field10 of an inline-skipped heap item.
    holder = empty_holder()
    # inline[1] is visited for notify (pairs only); its ptr/addr/
    # field10 are never disposed, and inline[2:] are never visited.
    record = _record([_item(0x9000, 3, 0x4000, []),
                      _item("junk", "junk", "junk", [])] + [42] * 6,
                     [_item(0xB010, "junk", 0xB000, [])],
                     ["junk"] * 8, [], ptr_count=0)
    record["inline_count"] = 1
    holder["records"] = [record]
    holder["phase2_inline"] = ["junk"] * 8
    holder["phase2_count"] = 0
    events = teardown_holder(holder)
    assert ("delete", 0x9000, 4) in events
    assert not [e for e in events if e[0] == "call"]


def test_exact_documented_key_sets():
    # Extra keys beside the documented holder/record/item shapes
    # refuse before any mutation; unread slots stay unread.
    holder = empty_holder()
    holder["extra"] = 1
    try:
        teardown_holder(holder)
    except ValueError:
        pass
    else:
        raise AssertionError("holder extra key accepted")

    def base():
        items = [_item(0x9000, 3, 0x4000, [])]
        items += [_item(0x4010 + i * 0x30, True,
                        0x4000 + i * 0x30, []) for i in range(1, 8)]
        holder = empty_holder()
        holder["records"] = [_record(items, [], [None] * 8, [])]
        return holder

    holder = base()
    holder["records"][0]["extra"] = 1
    try:
        teardown_holder(holder)
    except ValueError:
        pass
    else:
        raise AssertionError("record extra key accepted")
    assert "heap_items_cleared" not in holder["records"][0]

    holder = base()
    holder["records"][0]["inline_items"][0]["extra"] = 1
    try:
        teardown_holder(holder)
    except ValueError:
        pass
    else:
        raise AssertionError("item extra key accepted")
    assert "heap_items_cleared" not in holder["records"][0]

    # An inline-skipped item's field10 stays unread and may be
    # absent; an unvisited item past the prefix stays unread.
    holder = empty_holder()
    record = _record(
        [{"ptr": 0x4010, "addr": 0x4000, "target_pairs": []},
         {"extra": 1}], [], [None] * 8, [])
    record["inline_count"] = 1
    holder["records"] = [record]
    assert teardown_holder(holder) == []


import unittest as _unittest_2115
def _pinned_constants_refused_2115():
    # PHASE2_DTOR rebound to 0x1234 called a destructor the binary never
    # calls; NOOP_SLOT deleted was never read without records.
    import holder_teardown_511b0_115 as mod
    def _holder2115():
        return {'records': [],
                'phase2_inline': [0x1111],
                'phase2_heap': [], 'phase2_count': 1,
                'phase3_inline': [], 'phase3_heap': [],
                'phase3_count': 0, 'tail_scalar': None}
    names = ('NOOP_SLOT', 'REC_DTOR', 'PHASE2_DTOR', 'PHASE3_DTOR',
             'TAIL_DTOR', 'MASK64',)
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.teardown_holder(_holder2115())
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
        mod.PHASE2_DTOR = 0x1234
        try:
            refused()
        finally:
            mod.PHASE2_DTOR = saved['PHASE2_DTOR']
        del mod.NOOP_SLOT
        try:
            refused()
        finally:
            mod.NOOP_SLOT = saved['NOOP_SLOT']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.teardown_holder(_holder2115()) == [
        ('call', 0x5F10D40, 0x1111),
        ('delete', 0x1111, 0xD20)]
    assert mod.teardown_holder(mod.empty_holder()) == []
    holder = _holder2115()
    holder['phase2_inline'] = []
    holder['phase2_count'] = 0
    holder['tail_scalar'] = 0x2222
    assert mod.teardown_holder(holder) == [
        ('call', 0x5F3C850, 0x2222),
        ('delete', 0x2222, 0x10)]



class PinnedConstantsRefused2115(_unittest_2115.TestCase):
    def test_pinned_constants_refused_2115(self):
        _pinned_constants_refused_2115()
