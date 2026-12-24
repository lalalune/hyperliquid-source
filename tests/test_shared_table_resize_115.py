"""Tests for the node #115 shared-pointer table replace model.

Run under plain python3 (pytest is not installed on this VM):
    python3 tests/test_shared_table_resize_115.py
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from shared_table_resize_115 import (  # noqa: E402
    AllocationError, Control, Obj, Table, _single_threaded_flag, allocation_bytes, dispose_helper,
    free_size, release_entry, release_table, replace, size_for_hw,
)


def test_sizing_small():
    assert size_for_hw(0) == (3, 8)  # 0 = hardware_concurrency unknown
    assert size_for_hw(1) == (3, 8)
    assert size_for_hw(8) == (3, 8)


def test_sizing_loop():
    assert size_for_hw(9) == (4, 16)
    assert size_for_hw(16) == (4, 16)
    assert size_for_hw(17) == (5, 32)
    assert size_for_hw(33) == (6, 64)
    assert size_for_hw(1 << 30) == (30, 1 << 30)
    # 0x5f0b447 cmp $0x8,%eax; jle 0x5f0b5a0: signed 32-bit compare treats
    # bit-31-set %eax values (0x80000000..0xffffffff) as <= 8 -> (3, 8),
    # and high bits above bit 31 are ignored at dword register width.
    assert size_for_hw(0x80000000) == (3, 8)
    assert size_for_hw((1 << 32) - 1) == (3, 8)
    assert size_for_hw((1 << 32) + 9) == (4, 16)
    # 0x5f0b450..0x5f0b45b: signed 32-bit `shl %cl,%esi; cmp %eax,%esi; jl`
    # wraps to -2**31 at cl=31 and 1 at cl=32, never terminating for
    # 0x40000001..0x7fffffff.
    for non_term in ((1 << 30) + 1, 0x7FFFFFFF):
        try:
            size_for_hw(non_term)
        except ValueError:
            pass
        else:
            raise AssertionError("non-terminating signed dword accepted: %#x" % non_term)


def test_allocation_bytes_and_guard():
    assert allocation_bytes(8) == 0x88
    assert allocation_bytes(16) == 16 * 16 + 8
    try:
        allocation_bytes(1 << 60)
    except AllocationError:
        pass
    else:
        raise AssertionError("overflow guard did not raise")


def test_replace_fresh_object():
    obj = Obj()
    result = replace(obj, 4)
    assert obj.log == 3
    assert obj.array is not None
    assert obj.array.header_count == 8
    assert obj.array.entries == [(None, None)] * 8
    assert result["dropped_old"] is None
    assert result["freed"] is None
    assert result["released"] is False


def test_replace_installs_and_leaks_old():
    # The key finding: a previous table is dropped, never released.
    live = Control(5, 2)
    old = Table(1, [(object(), live)])
    obj = Obj(array=old, log=3)
    result = replace(obj, 24)
    assert obj.log == 5  # 24 -> smallest k >= 4 with 2**k >= 24 is 5
    assert obj.array.header_count == 32
    assert obj.array.entries == [(None, None)] * 32
    assert result["dropped_old"] is old
    assert result["freed"] is None
    assert live.use == 5 and live.weak == 2  # untouched: no release ran
    assert live.dispose_calls == 0 and live.destroy_calls == 0


def test_replace_alloc_failure_state():
    import shared_table_resize_115 as mod
    obj = Obj(array=Table(1, [(None, None)]), log=3)
    orig = mod.allocation_bytes

    def fail_alloc(_n):
        raise AllocationError("simulated operator new failure")

    mod.allocation_bytes = fail_alloc
    try:
        try:
            replace(obj, 24)
        except AllocationError:
            pass
        else:
            raise AssertionError("expected AllocationError")
    finally:
        mod.allocation_bytes = orig
    assert obj.array is None  # zeroed at entry, never installed
    assert obj.log == 5  # log set before the allocation call


def test_release_backward_order():
    order = []

    class Tracking(Control):
        def dispose(self):
            super().dispose()
            order.append("dispose")

        def destroy(self):
            super().destroy()
            order.append("destroy")

    first, second, third = Tracking(1, 2), Tracking(1, 2), Tracking(1, 2)
    table = Table(3, [(None, first), (None, second), (None, third)])
    release_table(table, single_threaded=True)
    # Last entry first: third, second, first each disposed once.
    assert order == ["dispose", "dispose", "dispose"]
    assert (first.use, second.use, third.use) == (0, 0, 0)


def test_release_null_control_skipped():
    table = Table(2, [(None, None), (None, Control(3, 1))])
    release_table(table, single_threaded=False)
    assert table.entries[1][1].use == 2


def test_release_sentinel_path():
    control = Control(1, 1)  # combined qword 0x100000001
    release_entry(control, single_threaded=True)
    assert (control.use, control.weak) == (0, 0)
    assert control.dispose_calls == 1 and control.destroy_calls == 1
    assert control.call_order == ["dispose", "destroy"]


def test_release_plain_decrement():
    control = Control(3, 2)
    release_entry(control, single_threaded=True)
    assert (control.use, control.weak) == (2, 2)
    assert control.dispose_calls == 0 and control.destroy_calls == 0


def test_release_use_one_with_weak_left():
    control = Control(1, 2)
    release_entry(control, single_threaded=False)  # atomic arm
    assert (control.use, control.weak) == (0, 1)
    assert control.dispose_calls == 1 and control.destroy_calls == 0


def test_release_use_zero_wraps():
    control = Control(0, 4)
    release_entry(control, single_threaded=True)
    assert control.use == 0xFFFFFFFF
    assert control.dispose_calls == 0 and control.destroy_calls == 0


def test_dispose_helper_weak_paths():
    control = Control(9, 1)
    dispose_helper(control)
    assert (control.use, control.weak) == (9, 0)
    assert control.dispose_calls == 1 and control.destroy_calls == 1
    control = Control(9, 0)
    dispose_helper(control)
    assert control.weak == 0xFFFFFFFF  # wraps, no destroy
    assert control.dispose_calls == 1 and control.destroy_calls == 0


def test_dispose_helper_reads_weak_after_dispose():
    # 0x5d3507b calls _M_dispose() BEFORE loading/decrementing 0xc(%rbx)
    # at 0x5d3508a / 0x5d350b5. A self-held weak_ptr dropped during dispose
    # (weak 2 -> 1) must cause the post-dispose decrement to see 1 and
    # invoke _M_destroy().
    class SelfWeakDrop(Control):
        def dispose(self):
            super().dispose()
            self.weak -= 1

    c1 = SelfWeakDrop(1, 2)
    release_entry(c1, single_threaded=True)
    assert (c1.use, c1.weak) == (0, 0)
    assert c1.dispose_calls == 1 and c1.destroy_calls == 1
    assert c1.call_order == ["dispose", "destroy"]

    # Conversely, if dispose() adds a weak reference (weak 1 -> 2),
    # the post-dispose decrement lands at 1 and must NOT call destroy().
    class SelfWeakAdd(Control):
        def dispose(self):
            super().dispose()
            self.weak += 1

    c2 = SelfWeakAdd(9, 1)
    dispose_helper(c2)
    assert (c2.use, c2.weak) == (9, 1)
    assert c2.dispose_calls == 1 and c2.destroy_calls == 0


def test_free_sizes():
    assert free_size(0) == 8  # empty table: header only
    assert free_size(3) == 56
    assert free_size(8) == 0x88


def test_header_count_read_at_qword_width():
    assert free_size((1 << 64) + 3) == 56
    assert free_size((1 << 60) + 1) == 24

def test_hw_exact_integer_refused_before_mutation():
    import math
    for bad in (True, 8.0, 8.5, math.nan, math.inf, -1, "8"):
        try:
            size_for_hw(bad)
        except ValueError:
            pass
        else:
            raise AssertionError("hw spelling accepted: %r" % (bad,))
        old = Table(1, [(None, None)])
        obj = Obj(array=old, log=3)
        try:
            replace(obj, bad)
        except ValueError:
            pass
        else:
            raise AssertionError("replace hw accepted: %r" % (bad,))
        assert obj.array is old and obj.log == 3  # nothing mutated
    class HwSubclass(int):
        pass
    try:
        size_for_hw(HwSubclass(8))
    except ValueError:
        pass
    else:
        raise AssertionError("int subclass hw accepted")
    for bad in (True, 8.0, -1, "8"):
        try:
            allocation_bytes(bad)
        except ValueError:
            pass
        else:
            raise AssertionError("allocation n accepted: %r" % (bad,))


def test_control_ctor_counts_must_be_exact_integers():
    # Masking in the constructor let bool alias a dword count
    # (Control(True, True) spelled the 0x100000001 sentinel),
    # an int subclass spell it through __and__, and float/str
    # fault raw with TypeError instead of refusing.
    class WideInt(int):
        def __and__(self, other):
            return 0

    for use, weak in ((True, True), (1, False), (WideInt(1), 1),
                      (1, WideInt(1)), (1.0, 1), (1, "1")):
        try:
            Control(use, weak)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "ctor count spelling accepted: %r %r" % (use, weak))
    # Exact integers still read at dword width.
    control = Control((1 << 32) + 5, -1)
    assert (control.use, control.weak) == (5, (1 << 32) - 1)


def test_single_threaded_flag_exact_byte():
    for bad in ("false", 1.5, object()):
        c = Control(2, 1)
        try:
            release_entry(c, bad)
        except ValueError:
            assert c.use == 2 and c.weak == 1
        else:
            raise AssertionError("release_entry accepted %r" % (bad,))
        t = Table(1, [(None, c)])
        try:
            release_table(t, bad)
        except ValueError:
            assert c.use == 2
        else:
            raise AssertionError("release_table accepted %r" % (bad,))
        o = Obj(array="old", log=3)
        try:
            replace(o, 8, single_threaded=bad)
        except ValueError:
            assert o.array == "old" and o.log == 3
        else:
            raise AssertionError("replace accepted %r" % (bad,))
    # Low-byte masking (cmpb $0x0): 256 and -256 have low byte 0 (False),
    # while 257 has low byte 1 (True); the normalized bool must be what
    # propagates downstream rather than the raw truthy int.
    for raw_zero in (0, 256, -256):
        assert _single_threaded_flag(raw_zero) is False
        c = Control(1, 1)
        release_entry(c, raw_zero)
        assert c.use == 0 and c.weak == 0
        c2 = Control(1, 1)
        release_table(Table(1, [(None, c2)]), raw_zero)
        assert c2.use == 0 and c2.weak == 0
        o = Obj(array="old", log=3)
        replace(o, 9, single_threaded=raw_zero)
        assert o.log == 4
    for raw_one in (1, 257, -255):
        assert _single_threaded_flag(raw_one) is True


TESTS = [
    test_single_threaded_flag_exact_byte,
    test_sizing_small,
    test_sizing_loop,
    test_allocation_bytes_and_guard,
    test_replace_fresh_object,
    test_replace_installs_and_leaks_old,
    test_replace_alloc_failure_state,
    test_release_backward_order,
    test_release_null_control_skipped,
    test_release_sentinel_path,
    test_release_plain_decrement,
    test_release_use_one_with_weak_left,
    test_release_use_zero_wraps,
    test_dispose_helper_weak_paths,
    test_dispose_helper_reads_weak_after_dispose,
    test_free_sizes,
    test_header_count_read_at_qword_width,
    test_hw_exact_integer_refused_before_mutation,
    test_control_ctor_counts_must_be_exact_integers,
]


def main():
    for test in TESTS:
        test()
        print("PASS", test.__name__)
    print("all %d tests passed" % len(TESTS))
    return 0


if __name__ == "__main__":
    sys.exit(main())


def test_exact_table_obj_and_count_shapes_refused():
    class SubTable(Table):
        pass

    class SubObj(Obj):
        pass

    class SubList(list):
        pass

    class WideInt(int):
        def __and__(self, other):
            return 0

    def refused(fn, label):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError(label)

    refused(lambda: free_size(WideInt(3)), "int-subclass header accepted")
    refused(lambda: free_size(True), "bool header accepted")
    control = Control(3, 1)
    refused(lambda: release_table(SubTable(1, [(None, control)]), True),
            "table subclass accepted")
    refused(lambda: release_table(Table(1, SubList([(None, control)])), True),
            "entries subclass accepted")
    # A malformed entry refuses before any entry is released.
    refused(lambda: release_table(
        Table(2, [(None, control), [None, Control(1, 1)]]), True),
        "list entry accepted")
    assert control.use == 3 and control.dispose_calls == 0
    refused(lambda: release_table(Table(1, [(None, object())]), True),
            "non-control accepted")
    bad = Control(1, 1)
    bad.use = True
    refused(lambda: release_entry(bad, True), "bool use count accepted")
    assert bad.dispose_calls == 0
    obj = SubObj(array=Table(0, []), log=3)
    refused(lambda: replace(obj, 4), "obj subclass accepted")
    assert obj.log == 3


def test_exact_stored_counts_required():
    # getattr spelled a deleted count through a class attribute
    # and found a str-subclass instance-dict key through hash
    # equality, so the release arms ran on a count nobody
    # stored.
    class SubStr(str):
        pass

    def refused(fn, label):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError(label)

    control = Control(1, 1)
    del control.use
    Control.use = 1
    try:
        refused(lambda: release_entry(control, True),
                "class-attribute use count accepted")
    finally:
        del Control.use
    assert control.dispose_calls == 0

    control = Control(1, 1)
    state = control.__dict__
    state[SubStr("weak")] = state.pop("weak")
    refused(lambda: release_entry(control, True),
            "str-subclass weak count accepted")
    assert control.dispose_calls == 0

    # Exact stored counts still release as before.
    control = Control(2, 1)
    release_entry(control, True)
    assert control.use == 1 and control.dispose_calls == 0
