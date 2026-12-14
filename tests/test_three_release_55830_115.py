"""Tests for the node #115 three-release model (routine 0x5d55830,
RE-001 work item).

Each test pins one observable of the binary behavior: the +0x28,
+0x18, +0x08 release order, the null skip, the packed-sentinel
destroy path, the low-to-zero destructor rule, the high-half gate
on the deleter, and the no-write-back property (the holder fields
keep their objects).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from three_release_55830_115 import RefCounted, release, teardown


def empty_holder():
    return {field: None for field in ("+0x28", "+0x18", "+0x08")}


def test_all_null_releases_nothing():
    assert teardown(empty_holder()) == []


def test_order_is_28_then_18_then_08():
    holder = empty_holder()
    holder["+0x28"] = RefCounted("a", 1, 1)
    holder["+0x18"] = RefCounted("b", 1, 1)
    holder["+0x08"] = RefCounted("c", 1, 1)
    assert teardown(holder) == [
        ("destructor", "a"), ("deleter", "a"),
        ("destructor", "b"), ("deleter", "b"),
        ("destructor", "c"), ("deleter", "c"),
    ]


def test_null_middle_field_is_skipped():
    holder = empty_holder()
    holder["+0x28"] = RefCounted("a", 1, 1)
    holder["+0x08"] = RefCounted("c", 1, 1)
    assert teardown(holder) == [
        ("destructor", "a"), ("deleter", "a"),
        ("destructor", "c"), ("deleter", "c"),
    ]


def test_sentinel_destroys_immediately():
    ref = RefCounted("s", 1, 1)
    holder = empty_holder()
    holder["+0x18"] = ref
    assert teardown(holder) == [("destructor", "s"), ("deleter", "s")]
    assert (ref.low, ref.high) == (0, 0)


def test_low_to_zero_calls_destructor_but_high_gate_holds_deleter():
    ref = RefCounted("g", 1, 3)
    holder = empty_holder()
    holder["+0x28"] = ref
    assert teardown(holder) == [("destructor", "g")]
    assert (ref.low, ref.high) == (0, 2)


def test_low_nonzero_decrements_without_destroy():
    ref = RefCounted("n", 4, 2)
    holder = empty_holder()
    holder["+0x08"] = ref
    assert teardown(holder) == []
    assert (ref.low, ref.high) == (3, 2)


def test_high_reaches_zero_only_then_deleter():
    ref = RefCounted("h", 1, 1)
    holder = empty_holder()
    holder["+0x08"] = ref
    assert teardown(holder) == [("destructor", "h"), ("deleter", "h")]
    assert (ref.low, ref.high) == (0, 0)


def test_holder_fields_are_not_cleared():
    holder = empty_holder()
    ref = RefCounted("k", 1, 1)
    holder["+0x18"] = ref
    teardown(holder)
    assert holder["+0x18"] is ref


def test_count_halves_read_at_dword_width():
    # Wide halves read as their low dwords: (1, 1) packed sentinel.
    ref = RefCounted("r", (1 << 32) + 1, (1 << 32) + 1)
    events = []
    release(ref, events)
    assert events == [("destructor", "r"), ("deleter", "r")]
    assert (ref.low, ref.high) == (0, 0)
    # -1 reads as the all-ones dword and decrements within it.
    ref = RefCounted("r", -1, 2)
    events = []
    release(ref, events)
    assert events == [] and ref.low == (1 << 32) - 2
    # A count reading as zero on both halves is the zero target.
    ref = RefCounted("r", 1 << 32, 0)
    try:
        release(ref, [])
    except ValueError:
        pass
    else:
        raise AssertionError("zero-reading count accepted")
    ref = RefCounted("r", True, 1)
    try:
        release(ref, [])
    except ValueError:
        pass
    else:
        raise AssertionError("bool count half accepted")


def test_packed_count_halves_are_read_at_dword_width():
    ref = RefCounted("w", 2**32 + 1, 2**32 + 1)
    holder = empty_holder()
    holder["+0x28"] = ref
    assert teardown(holder) == [("destructor", "w"), ("deleter", "w")]
    assert (ref.low, ref.high) == (0, 0)

def test_bool_count_half_is_rejected():
    for low, high in ((True, 1), (1, True)):
        try:
            release(RefCounted("b", low, high), [])
        except ValueError:
            continue
        raise AssertionError("bool count half was accepted")


def test_exact_holder_ref_and_count_shapes():
    class Sneaky(int):
        def __and__(self, other):
            return 1

    class LyingHolder(dict):
        def __getitem__(self, key):
            return RefCounted("lied", 1, 1)

    class Swallow(RefCounted):
        @property
        def low(self):
            return self._low

        @low.setter
        def low(self, value):
            pass

    swallow = Swallow("s", 1, 1)
    swallow._low = 1
    good = RefCounted("g", 1, 1)
    holder = empty_holder()
    holder["+0x28"] = good
    holder["+0x08"] = RefCounted("b", Sneaky(5), 3)
    for bad in (lambda: release(RefCounted("x", Sneaky(5), 3), []),
                lambda: release(swallow, []),
                lambda: teardown(LyingHolder(empty_holder())),
                lambda: teardown(holder)):
        try:
            bad()
        except ValueError:
            pass
        else:
            raise AssertionError("inexact holder/ref/count accepted")
    assert (good.low, good.high) == (1, 1)
    assert teardown(empty_holder()) == []
