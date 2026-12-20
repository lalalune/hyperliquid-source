#!/usr/bin/env python3
"""Exact-type tests for the InternalIterator vtable tail model.

The modelled fields are native bytes (Status code/subcode, the
pinning/construction/sentinel bool bytes, the compaction child
flag byte) and the vtable slot is a fixed indirect-call index.
Non-exact spellings -- bool/float/int-subclass for a byte, 2 or
"yes" for a bool byte, 14.0 for a slot -- must refuse instead of
aliasing or leaking out of a bool slot.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from iterator_vtable_tail import (
    BlockBasedTableIterator,
    BlockIter,
    CompactionMergingIterator,
    InternalIteratorBase,
    IterBoundCheck,
    LevelIterator,
    MemTableIterator,
    PinnedIteratorsManager,
    Status,
    call_slot,
)


class _IntSubclass(int):
    pass


def _refuses(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_slot_must_be_exact_int():
    assert call_slot(InternalIteratorBase(), 14) is True
    for bad in (14.0, True, _IntSubclass(14), "14"):
        _refuses(lambda bad=bad: call_slot(InternalIteratorBase(), bad))
    # An exact but unknown slot is still a dispatch KeyError.
    try:
        call_slot(InternalIteratorBase(), 99)
    except KeyError:
        pass
    else:
        raise AssertionError("slot 99 should not dispatch")


def test_status_code_and_subcode_are_exact_bytes():
    assert Status().ok() is True
    assert Status(3).code == 3
    assert Status(255, 255).subcode == 255
    for bad in (False, True, 0.0, _IntSubclass(0), 256, -1, "0"):
        _refuses(lambda bad=bad: Status(bad))
        _refuses(lambda bad=bad: Status(0, bad))


def test_bool_byte_fields_must_be_exact_bool():
    assert call_slot(BlockIter(key_pinned=True, value_pinned=True),
                     18) is True
    assert call_slot(BlockIter(value_pinned=True), 19) is True
    assert call_slot(MemTableIterator(construction_flag=True), 19) is True
    for bad in (2, 1, 0, "yes", 1.0, None):
        _refuses(lambda bad=bad: BlockIter(key_pinned=bad))
        _refuses(lambda bad=bad: BlockIter(value_pinned=bad))
        _refuses(lambda bad=bad: MemTableIterator(construction_flag=bad))
        _refuses(lambda bad=bad: PinnedIteratorsManager(
            pinning_enabled=bad))


def test_mutated_flag_bytes_refuse_on_read():
    level = LevelIterator()
    level.is_delete_range_sentinel = True
    assert call_slot(level, 23) is True
    level.is_delete_range_sentinel = 2
    _refuses(lambda: call_slot(level, 23))

    bbti = BlockBasedTableIterator(BlockIter())
    bbti.set_pinned_iters_mgr(PinnedIteratorsManager(True))
    bbti.block_iter_points_to_real_block = True
    assert call_slot(bbti, 19) is True
    bbti.block_iter_points_to_real_block = 2
    _refuses(lambda: call_slot(bbti, 19))

    bbti.block_upper_bound_check = 1
    assert call_slot(bbti, 16) is IterBoundCheck.kInbound
    for bad in (True, 1.0, _IntSubclass(1), 256):
        bbti.block_upper_bound_check = bad
        _refuses(lambda: call_slot(bbti, 16))

    mgr = PinnedIteratorsManager(True)
    bbti.set_pinned_iters_mgr(mgr)
    mgr.pinning_enabled = 2
    _refuses(lambda: call_slot(bbti, 19))


def test_child_flag_is_exact_byte():
    assert call_slot(CompactionMergingIterator([], child_flag=1),
                     23) is True
    assert call_slot(CompactionMergingIterator([], child_flag=0),
                     23) is False
    for bad in (True, 1.0, _IntSubclass(1), 256, -1):
        _refuses(lambda bad=bad: CompactionMergingIterator(
            [], child_flag=bad))


if __name__ == "__main__":
    for _name, _fn in sorted(list(globals().items())):
        if _name.startswith("test_"):
            _fn()
            print(f"PASS {_name}")
