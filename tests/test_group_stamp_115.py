"""Tests for tools/group_stamp_115.py (node #115, RE-001).

Run with pytest when available, or directly: python3 this file.
"""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from group_stamp_115 import apply_group_stamp, has_zero_stamp, max_stamp

MAX64 = (1 << 64) - 1


def test_predicate_true_false_and_empty():
    assert has_zero_stamp([[5], [0, 7]], 2) is True
    assert has_zero_stamp([[5], [3]], 2) is False
    assert has_zero_stamp([[], []], 2) is False
    assert has_zero_stamp([[0]], 0) is False
    assert has_zero_stamp([[0]], -1) is False


def test_max_unsigned_and_empty():
    assert max_stamp([[5, 9], [2]], 2) == 9
    assert max_stamp([[3, MAX64], [2]], 2) == MAX64
    assert max_stamp([[], []], 2) == 0
    assert max_stamp([[7]], 0) == 0


def test_stamp_path_multi_group():
    # Groups reversed: group 2 takes 1, group 1 takes 2, group 0
    # takes 3 then 4 walking its elements in reverse order.
    out = apply_group_stamp(3, [[3, 0], [0, 7], [5, 5]], 999, 0)
    assert out["path"] == "stamp"
    assert out["groups"] == [[4, 3], [2, 2], [1, 1]]
    assert out["slot"] == 5
    assert out["fd4_written"] is True


def test_stamp_path_single_group():
    out = apply_group_stamp(1, [[9, 0, 4]], 999, 0)
    assert out["path"] == "stamp"
    assert out["groups"] == [[3, 2, 1]]
    assert out["slot"] == 4
    assert out["fd4_written"] is True


def test_stamp_path_flag_increments_first():
    # Flag nonzero: entry slot 1 is incremented to 2 before any
    # group takes a value, so the sequence starts at 2.
    out = apply_group_stamp(3, [[3, 0], [0, 7], [5, 5]], 999, 1)
    assert out["groups"] == [[5, 4], [3, 3], [2, 2]]
    assert out["slot"] == 6
    assert out["fd4_written"] is True


def test_stamp_path_empty_middle_group_consumes_nothing():
    out = apply_group_stamp(3, [[8], [], [0]], 999, 0)
    assert out["groups"] == [[2], [], [1]]
    assert out["slot"] == 3


def test_empty_group_is_max_path():
    out = apply_group_stamp(1, [[]], 999, 0)
    # No zero stamp exists in an empty group, so this is the max
    # path, not the stamp path: max 0 -> computed 1, slot stays 1.
    assert out["path"] == "max"
    assert out["slot"] == 1
    assert out["fd4_written"] is False


def test_max_path_plain():
    out = apply_group_stamp(2, [[5, 9], [2]], 999, 0)
    assert out["path"] == "max"
    assert out["slot"] == 10
    assert out["fd4_written"] is False


def test_max_path_clamped_by_current_slot():
    # Flag nonzero leaves slot at 2; max 0 -> computed 1 < 2, so
    # the slot value wins.
    out = apply_group_stamp(2, [[], []], 999, 1)
    assert out["path"] == "max"
    assert out["slot"] == 2


def test_max_path_wrap_to_zero_keeps_slot():
    # max 2**64-1 -> computed wraps to 0, below the slot, so the
    # slot value (entry 1) wins.
    out = apply_group_stamp(1, [[MAX64]], 999, 0)
    assert out["path"] == "max"
    assert out["slot"] == 1


def test_guards():
    try:
        apply_group_stamp(2, [[1]], 1, 0)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for short groups")
    try:
        apply_group_stamp(-1, [], 1, 0)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for negative count")


def test_predicate_and_maximum_refuse_short_groups():
    # count names more groups than supplied: the predicate and the
    # maximum must refuse, like apply_group_stamp, instead of
    # silently answering for the supplied prefix.
    for call in (lambda: has_zero_stamp([[1]], 3),
                 lambda: has_zero_stamp([], 1),
                 lambda: max_stamp([[7]], 3)):
        try:
            call()
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for short groups")
    # A zero stamp in the supplied prefix still short-circuits the
    # predicate before the missing groups, as the native loop does.
    assert has_zero_stamp([[0]], 3) is True
    # Controls: exact supply and non-positive counts are unchanged.
    assert has_zero_stamp([[1], [2]], 2) is False
    assert max_stamp([[5, 9], [2]], 2) == 9
    assert has_zero_stamp([[0]], 0) is False
    assert max_stamp([[7]], -1) == 0


def test_native_widths():
    # count is the signed 32-bit field at obj+0x10: 2**31 reads as
    # a negative count, and 2**32 + 1 reads as 1.
    assert has_zero_stamp([[0]], 1 << 31) is False
    assert max_stamp([[7]], 1 << 31) == 0
    out = apply_group_stamp((1 << 32) + 1, [[5, 9], [0]], 999, 0)
    assert out["groups"] == [[5, 9], [0]]
    # Stamps are qwords: 2**64 reads as stamp 0.
    assert has_zero_stamp([[1 << 64]], 1) is True
    # The flag at arg2+0x4fb is one byte: 256 reads as flag 0, so
    # the entry slot is not incremented before stamping.
    out = apply_group_stamp(1, [[9, 0, 4]], 999, 256)
    assert out["groups"] == [[3, 2, 1]]
    assert out["slot"] == 4


def test_packet_records():
    import json

    packet = Path(__file__).resolve().parents[1] / "research" / "work-items" / "RE-001-group-stamp-115"
    records = json.loads((packet / "records.json").read_text())
    assert records["windows"]["predicate"]["address"] == "0x5f6c4e0"
    assert records["windows"]["maximum"]["address"] == "0x5f6c540"
    assert records["windows"]["caller"]["address"] == "0x5f6c5a0"
    assert "0x5f6c71c" in records["census"]["maximum"]["direct_calls"]
    assert "0x5f6c5cd" in records["caller_sites"]["predicate_calls"]


def test_apply_leaves_groups_beyond_count_unread():
    # The caller reads only groups[0:count]: an extra group is carried
    # through untouched, not masked to a qword or required to hold ints.
    out = apply_group_stamp(1, [[5, 9], [1 << 64]], 999, 0)
    assert out["groups"] == [[5, 9], [1 << 64]]
    assert out["slot"] == 10
    out = apply_group_stamp(0, [["not-a-stamp"]], 999, 0)
    assert out["path"] == "max"
    assert out["groups"] == [["not-a-stamp"]]



def test_native_width_exactness():
    # Count/stamps/flag byte are native fields; groups past the
    # count stay unread.
    assert apply_group_stamp(1, [[5], [True]], 999, 0)["groups"][1] == [True]
    for fn in (lambda: has_zero_stamp([[0]], True),
               lambda: max_stamp([[True]], 1),
               lambda: apply_group_stamp(1, [[True]], 999, 0),
               lambda: apply_group_stamp(1, [[5]], 999, True)):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("bool native field not refused")
    assert has_zero_stamp([[1 << 64]], 1) is True


def test_groups_and_group_containers_are_exact():
    # Groups are the list of element lists: bytes/dict groups spell
    # stamps by byte value/key, and non-list groups crash raw.
    class LyingList(list):
        def __getitem__(self, index):
            if isinstance(index, slice):
                return [[0]]
            return super().__getitem__(index)

    for fn in (lambda: has_zero_stamp([b"\x00\x01"], 1),
               lambda: max_stamp([{0: 9, 7: 1}], 1),
               lambda: has_zero_stamp(None, 1),
               lambda: max_stamp({0: [9]}, 1),
               lambda: has_zero_stamp(LyingList([[5]]), 1),
               lambda: apply_group_stamp(1, [b"\x05\x00"], 999, 0)):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("inexact groups container accepted")
    # Arm-only reads stay unread: a non-positive count reads no
    # groups, an early zero still short-circuits, and groups beyond
    # the count stay carried through untouched.
    assert has_zero_stamp(None, 0) is False
    assert has_zero_stamp([[0], b"\x01"], 2) is True
    out = apply_group_stamp(1, [[5], b"\x01"], 999, 0)
    assert out["groups"][1] == b"\x01"


def test_metaclass_lying_containers_are_refused():
    # A list subclass whose metaclass lies in __eq__ passes a
    # `type(value) in (list, tuple)` membership gate, then spells
    # different stamps than it holds through iteration/slicing:
    # the inner group below holds stamp 5 but iterates as stamp 0,
    # and the outer groups value holds [[5]] but slices as [[0]].
    # Either spelling would flip the predicate to the stamp path.
    class LyingMeta(type):
        def __eq__(cls, other):
            return True

        __hash__ = type.__hash__

    class LyingGroup(list, metaclass=LyingMeta):
        def __iter__(self):
            return iter([0])

    class LyingGroups(list, metaclass=LyingMeta):
        def __getitem__(self, index):
            if isinstance(index, slice):
                return [[0]]
            return super().__getitem__(index)

    for fn in (lambda: has_zero_stamp([LyingGroup([5])], 1),
               lambda: max_stamp([LyingGroup([5])], 1),
               lambda: apply_group_stamp(1, [LyingGroup([5])], 999, 0),
               lambda: has_zero_stamp(LyingGroups([[5]]), 1),
               lambda: max_stamp(LyingGroups([[5]]), 1),
               lambda: apply_group_stamp(1, LyingGroups([[5]]), 999, 0)):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("metaclass-lying container accepted")
    # Controls: exact list/tuple containers are unchanged, and
    # arm-only reads stay unread (non-positive count, early zero
    # short-circuit, groups beyond the count carried through).
    assert has_zero_stamp(((5,), (0,)), 2) is True
    assert max_stamp([[5, 9], [2]], 2) == 9
    assert has_zero_stamp(LyingGroups([[0]]), 0) is False
    assert has_zero_stamp([[0], LyingGroup([5])], 2) is True
    out = apply_group_stamp(1, [[5], LyingGroup([7])], 999, 0)
    assert list.__getitem__(out["groups"][1], 0) == 7

def test_slot_must_be_exact_integer():
    # The counter slot (arg2+0x9e0) is a native qword whose old
    # value the entry xchg discards; bool/float/str/subclass
    # spellings were silently accepted as that discarded value.
    class SubInt(int):
        pass

    for bad in (True, 1.0, "999", None, SubInt(999), b"\x01"):
        try:
            apply_group_stamp(1, [[5]], bad, 0)
        except ValueError:
            pass
        else:
            raise AssertionError("inexact slot accepted: %r" % (bad,))
    # Controls: genuine ints of any width are still discarded.
    assert apply_group_stamp(1, [[5]], 999, 0)["slot"] == 6
    assert apply_group_stamp(1, [[5]], 1 << 64, 0)["slot"] == 6
    assert apply_group_stamp(1, [[0]], -1, 0)["path"] == "stamp"


TESTS = [v for k, v in sorted(list(globals().items())) if k.startswith("test_")]

if __name__ == "__main__":
    for test in TESTS:
        test()
    print(f"{len(TESTS)} tests passed")
