#!/usr/bin/env python3
"""Tests for tools/take_record_4e420_115.py.

Every expectation is grounded in the 0x5d4e420..0x5d4e59c
disassembly in research/work-items/RE-001-take-record-4e420-115/main.txt
and the 0x5d49b10..0x5d49b79 helper body in helper.txt. The protected
call ranges and cold fragment are checked in slot-reload/replay.py.
"""

import sys
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.take_record_4e420_115 import (
    REPORT_CODE,
    REPORT_MESSAGE,
    REPORT_DETAIL,
    ModelError,
    Record,
    Source,
    move_assign,
    run,
)


def harness(slot):
    calls = []
    source = Source(slot=slot, guard="G")

    def acquire(guard):
        calls.append(("acquire", guard))

    def release(guard):
        calls.append(("release", guard))

    def fill(temp, slot_object):
        calls.append(("fill", slot_object))
        temp.value = 0x12345678
        temp.flags = 0xABCD
        temp.pointer = "data"

    def destroy(slot_object):
        calls.append(("destroy", slot_object))

    def delete_object(slot_object, size):
        calls.append(("delete_object", slot_object, size))

    def report(temp, code, message, detail):
        calls.append(("report", code, message, detail))
        temp.value = 7
        temp.flags = 3
        temp.pointer = "err"

    def delete_array(pointer):
        calls.append(("delete_array", pointer))

    return source, calls, (acquire, release, fill, destroy,
                           delete_object, report, delete_array)


def test_normal_take():
    slot = object()
    source, calls, hooks = harness(slot)
    out = Record()
    assert run(out, source, *hooks) is out
    assert (out.value, out.flags, out.pointer) == (0x12345678, 0xABCD, "data")
    assert source.slot is None
    assert calls == [("acquire", "G"), ("fill", slot), ("destroy", slot),
                     ("delete_object", slot, 0x38), ("release", "G")]
    print("ok: normal take moves fields, clears slot, destroys, deletes 0x38")


def test_prefilled_out_pointer_dropped_without_delete():
    slot = object()
    source, calls, hooks = harness(slot)
    out = Record(value=9, flags=9, pointer="old")
    run(out, source, *hooks)
    assert (out.value, out.flags, out.pointer) == (0x12345678, 0xABCD, "data")
    assert not [c for c in calls if c[0] == "delete_array"]
    print("ok: pre-filled out pointer is dropped by the init, never deleted")


def test_empty_slot_report_path():
    source, calls, hooks = harness(None)
    out = Record()
    run(out, source, *hooks)
    assert (out.value, out.flags, out.pointer) == (7, 3, "err")
    assert source.slot is None
    assert calls == [("acquire", "G"),
                     ("report", 5, "No trace file to close", ""),
                     ("release", "G")]
    assert REPORT_MESSAGE == "No trace file to close"
    assert len(REPORT_MESSAGE) == 22
    assert REPORT_DETAIL == ""
    print("ok: empty slot reports, move-assigns, releases, no destroy/delete")


def test_empty_slot_leaves_no_delete():
    source, calls, hooks = harness(None)
    out = Record()
    run(out, source, *hooks)
    assert not [c for c in calls if c[0] in ("delete_array", "delete_object",
                                             "destroy")]
    print("ok: report path deletes nothing (temp pointer already moved)")


def test_move_assign_helper():
    calls = []
    dest = Record(value=1, flags=1, pointer="old-dest")
    src = Record(value=2, flags=2, pointer="new")
    move_assign(dest, src, lambda p: calls.append(p))
    assert (dest.value, dest.flags, dest.pointer) == (2, 2, "new")
    assert (src.value, src.flags, src.pointer) == (0, 0, None)
    assert calls == ["old-dest"]
    same = Record(value=5, flags=5, pointer="self")
    move_assign(same, same, lambda p: calls.append(p))
    assert (same.value, same.flags, same.pointer) == (5, 5, "self")
    assert calls == ["old-dest"]
    print("ok: helper copies six bytes, moves pointer, deletes old, self no-op")


def test_record_fields_read_at_native_width():
    # value is the dword at +0x00, flags the word at +0x04: bits
    # above those widths never reach a destination record.
    rec = Record(value=0x100000005, flags=0x10001, pointer="p")
    assert (rec.value, rec.flags, rec.pointer) == (5, 1, "p")
    # Helper path (six movzbl byte copies), with the source fields
    # set past the constructor the way fill/report set the temp.
    dest = Record()
    src = Record(pointer="new")
    src.value = 0x100000005
    src.flags = 0x10001
    move_assign(dest, src, lambda p: None)
    assert (dest.value, dest.flags, dest.pointer) == (5, 1, "new")
    assert (src.value, src.flags, src.pointer) == (0, 0, None)
    print("ok: record value/flags read at dword/word width")


def test_take_path_reads_temp_at_native_width():
    # Manual move: mov 0x20(%rsp),%eax / movzwl 0x24(%rsp),%eax.
    source = Source(slot=object(), guard="G")

    def fill(temp, slot_object):
        temp.value = 0x1ABCDEF01
        temp.flags = 0x12345
        temp.pointer = "data"

    out = Record()
    run(out, source, lambda g: None, lambda g: None, fill,
        lambda s: None, lambda s, size: None,
        lambda *a: None, lambda p: None)
    assert (out.value, out.flags, out.pointer) == \
        (0xABCDEF01, 0x2345, "data")
    assert source.slot is None
    print("ok: take path copies temp dword/word only")


def test_null_qword_slot_and_old_pointer():
    # The +0x650 slot and the record +0x08 field are qword
    # pointers, so a plain integer null spelling (0, or 2**64
    # wrapping to it) reads as null exactly like None: an empty
    # slot takes the report path (slot left untouched, no fill,
    # destroy or delete), and move-assign deletes no old pointer.
    for null_pointer in (0, 2 ** 64):
        source, calls, hooks = harness(null_pointer)
        out = Record()
        run(out, source, *hooks)
        assert (out.value, out.flags, out.pointer) == (7, 3, "err")
        assert source.slot == null_pointer
        assert calls == [("acquire", "G"),
                         ("report", REPORT_CODE, REPORT_MESSAGE,
                          REPORT_DETAIL),
                         ("release", "G")], calls
        deleted = []
        dest = Record(value=1, flags=1, pointer=null_pointer)
        src = Record(value=2, flags=2, pointer="new")
        move_assign(dest, src, deleted.append)
        assert (dest.value, dest.flags, dest.pointer) == (2, 2, "new")
        assert deleted == []
    print("ok: null qword slot reports; null qword old pointer not deleted")


def test_null_inputs_raise():
    source, _calls, hooks = harness(object())
    try:
        run(None, source, *hooks)
    except ModelError:
        pass
    else:
        raise AssertionError("null out must raise")
    try:
        run(Record(), None, *hooks)
    except ModelError:
        pass
    else:
        raise AssertionError("null source must raise")
    print("ok: null inputs raise")



def test_native_width_exactness():
    for fn in (lambda: Record(True, 0), lambda: Record(0, True),
               lambda: Record(1.0, 0)):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("bool/float record field not refused")
    dest = Record(7, 8, "old")
    src = Record(1, 2, "new")
    src.flags = True
    deleted = []
    try:
        move_assign(dest, src, deleted.append)
    except ValueError:
        pass
    else:
        raise AssertionError("mutated bool flags not refused")
    assert (dest.value, dest.flags, dest.pointer) == (7, 8, "old")
    assert deleted == []

    # run() take path: a fill-mutated bool/float temp is refused
    # before the copy into out, the slot clear, and destroy/delete.
    # out was already zeroed at entry (the pre-filled pointer drop),
    # and this model validation occurs after the protected fill call.
    for bad in (True, 1.0):
        slot = object()
        source = Source(slot=slot, guard="G")
        calls = []

        def fill(temp, slot_object, bad=bad):
            temp.value = bad
            temp.flags = 8
            temp.pointer = "data"

        out = Record(7, 8, "old")
        try:
            run(out, source,
                lambda g: calls.append(("acquire", g)),
                lambda g: calls.append(("release", g)), fill,
                lambda s: calls.append(("destroy", s)),
                lambda s, size: calls.append(("delete_object", s, size)),
                lambda *a: calls.append(("report",)),
                lambda ptr: calls.append(("delete_array", ptr)))
        except ValueError:
            pass
        else:
            raise AssertionError("fill-mutated bool/float temp not refused")
        assert (out.value, out.flags, out.pointer) == (0, 0, None)
        assert source.slot is slot
        assert calls == [("acquire", "G")], calls


def test_reloaded_slot_controls_destruction():
    # The first read passes the fill argument. The second read owns the
    # clear, null check and both sized destruction calls.
    live = object()
    for replacement in (None, 0, 2**64, -2**64, live):
        original = object()
        source, calls, hooks = harness(original)
        out = Record(7, 8, "pre-init")
        acquired, released, fill, _, delete, report, free = hooks

        def replace(temp, slot):
            assert slot is original
            assert (out.value, out.flags, out.pointer) == (0, 0, None)
            fill(temp, slot)
            source.slot = replacement
            source.guard = "changed"
            out.pointer = 2**64

        def destroy(slot):
            assert slot is replacement and source.slot is None
            calls.append(("destroy", slot))
            # r13 still holds the reloaded pointer at sized delete.
            source.slot = "later"

        assert run(out, source, acquired, released, replace, destroy,
                   delete, report, free) is out
        assert (out.value, out.flags, out.pointer) == (0x12345678, 0xABCD, "data")
        expected = [("acquire", "G"), ("fill", original)]
        if replacement is live:
            expected.extend([("destroy", replacement),
                             ("delete_object", replacement, 0x38)])
            assert source.slot == "later"
        else:
            assert source.slot is None
        assert calls == expected + [("release", "G")], calls


def test_post_fill_pointer_and_delete_order():
    # Conditional alias effects exercise 0x5d4e485, 0x5d4e4bf and
    # 0x5d4e4ce. No ordinary call is assumed to mutate unrelated records.
    source, calls, hooks = harness("initial")
    acquire, release, fill, destroy, delete, report, _ = hooks
    out = Record(7, 8, "pre-init")
    saved = []

    def alias(temp, slot):
        fill(temp, slot)
        saved.append(temp)
        out.pointer = "post-fill"
        source.slot = "after-fill"

    def free(pointer):
        calls.append(("array", pointer))
        temp, = saved
        assert (out.value, out.flags, out.pointer) == (0x12345678, 0xABCD, "data")
        if pointer == "post-fill":
            assert (temp.value, temp.flags, temp.pointer) == (0, 0, None)
            temp.pointer = "post-delete"
        else:
            assert pointer == "post-delete"
            source.slot = "after-delete"

    run(out, source, acquire, release, alias, destroy, delete, report, free)
    assert source.slot is None
    assert calls == [("acquire", "G"), ("fill", "initial"),
                     ("array", "post-fill"), ("array", "post-delete"),
                     ("destroy", "after-delete"),
                     ("delete_object", "after-delete", 0x38), ("release", "G")]


def test_report_skips_reload():
    # 0x5d4e57b and 0x5d4e586 join release directly.
    source, calls, hooks = harness(0)
    out = Record()
    acquire, release, fill, destroy, delete, report, free = hooks

    def replace(temp, *args):
        source.slot = "new"
        report(temp, *args)

    run(out, source, acquire, release, fill, destroy, delete, replace, free)
    assert source.slot == "new" and out.pointer == "err"
    assert calls == [("acquire", "G"),
                     ("report", REPORT_CODE, REPORT_MESSAGE, REPORT_DETAIL),
                     ("release", "G")]


def test_protected_calls_unwind():
    # Both LSDA entries lead to the same cold fragment. It checks out+8,
    # never the partially built stack temporary or the source slot.
    for slot in ("initial", None):
        for pointer in (None, 0, 2**64, "live"):
            source, calls, hooks = harness(slot)
            out = Record(7, 8, "pre-init")
            failure = RuntimeError("injected unwind")

            def fail(temp, *args):
                calls.append(("callee", args))
                temp.pointer = "partial"
                out.pointer = pointer
                source.guard = "changed"
                source.slot = "replacement"
                raise failure

            acquire, release, _, destroy, delete, _, free = hooks
            try:
                run(out, source, acquire, release, fail, destroy, delete, fail, free)
            except RuntimeError as caught:
                assert caught is failure
            else:
                raise AssertionError("unwind was swallowed")
            args = (slot,) if slot else (REPORT_CODE, REPORT_MESSAGE, REPORT_DETAIL)
            expected = [("acquire", "G"), ("callee", args)]
            if pointer == "live":
                expected.append(("delete_array", pointer))
            assert calls == expected + [("release", "G")]
            assert out.pointer == pointer and source.slot == "replacement"


def test_acquire_has_no_cleanup():
    source, calls, hooks = harness("slot")
    out = Record(7, 8, "old")
    failure = RuntimeError("acquire")

    def fail(guard):
        calls.append(("acquire", guard))
        raise failure

    try:
        run(out, source, fail, *hooks[1:])
    except RuntimeError as caught:
        assert caught is failure
    else:
        raise AssertionError("failed acquire returned")
    assert calls == [("acquire", "G")]
    assert source.slot == "slot"
    assert (out.value, out.flags, out.pointer) == (7, 8, "old")


def test_exact_shapes_and_callees():
    # A Record/Source subclass spells its fields and can drop
    # the stores; a non-callable callee crashes raw mid-take.
    class LyingRecord(Record):
        pass

    class LyingSource(Source):
        pass

    def refuses(fn):
        try:
            fn()
        except ModelError:
            return
        raise AssertionError("malformed shape accepted")

    refuses(lambda: move_assign(LyingRecord(), Record(), lambda p: None))
    refuses(lambda: move_assign(Record(), LyingRecord(), lambda p: None))
    dest = Record(value=1, flags=1, pointer="old")
    src = Record(value=2, flags=2, pointer="new")
    refuses(lambda: move_assign(dest, src, None))
    assert (dest.value, dest.pointer) == (1, "old")
    assert (src.value, src.pointer) == (2, "new")
    # A null old pointer never reaches delete_array.
    dest = Record()
    move_assign(dest, Record(value=3, pointer="new"), None)
    assert (dest.value, dest.pointer) == (3, "new")
    source, calls, hooks = harness("slot")
    refuses(lambda: run(LyingRecord(), source, *hooks))
    refuses(lambda: run(Record(), LyingSource(slot="slot"), *hooks))
    for i in range(len(hooks)):
        bad_hooks = list(hooks)
        bad_hooks[i] = None
        refuses(lambda h=bad_hooks: run(Record(), source, *h))
    assert calls == []
    print("ok: exact shapes and callees")


def test_pointer_spellings_refused():
    # The +0x650 slot and +0x08 pointer are qwords: a bool,
    # float/complex, or int/str-subclass spelling is not that
    # qword. Before, False/0.0 slots took the live path (fill,
    # destroy, sized delete) and a bool old pointer was deleted.
    class LyingInt(int):
        def __and__(self, mask):
            return 0

    class LyingToken(str):
        def __eq__(self, other):
            return True

    for bad in (True, False, 0.0, 1.0, 1 + 0j,
                LyingInt(0x1000), LyingToken("slot")):
        source, calls, hooks = harness(bad)
        out = Record(value=7, flags=8, pointer="pre-init")
        try:
            run(out, source, *hooks)
        except ModelError:
            pass
        else:
            raise AssertionError("bad slot spelling accepted: %r" % (bad,))
        # Refused before the acquire: nothing ran, out untouched.
        assert calls == [], calls
        assert (out.value, out.flags, out.pointer) == (7, 8, "pre-init")
        # Move-assign refuses a bad old or moved pointer before
        # any store or delete.
        for dest, src in (
                (Record(1, 1, pointer=bad), Record(2, 2, pointer="new")),
                (Record(1, 1, pointer=None), Record(2, 2, pointer=bad))):
            deleted = []
            try:
                move_assign(dest, src, deleted.append)
            except ModelError:
                pass
            else:
                raise AssertionError(
                    "bad record pointer accepted: %r" % (bad,))
            assert deleted == []
            assert (dest.value, dest.flags) == (1, 1)
            assert (src.value, src.flags) == (2, 2)
    # A fill-set bad temp pointer is refused before the move
    # into out, the slot clear, and destroy/delete.
    slot = object()
    source = Source(slot=slot, guard="G")
    calls = []

    def fill(temp, slot_object):
        temp.value = 1
        temp.flags = 2
        temp.pointer = False

    out = Record()
    try:
        run(out, source,
            lambda g: calls.append(("acquire", g)),
            lambda g: calls.append(("release", g)), fill,
            lambda s: calls.append(("destroy", s)),
            lambda s, size: calls.append(("delete_object", s, size)),
            lambda *a: calls.append(("report",)),
            lambda ptr: calls.append(("delete_array", ptr)))
    except ModelError:
        pass
    else:
        raise AssertionError("bad temp pointer accepted")
    assert (out.value, out.flags, out.pointer) == (0, 0, None)
    assert source.slot is slot
    assert calls == [("acquire", "G")], calls
    # Controls: exact int/str/object pointer spellings still run.
    source, calls, hooks = harness(0x1000)
    out = Record()
    run(out, source, *hooks)
    assert out.pointer == "data"
    assert ("destroy", 0x1000) in calls
    dest = Record(1, 1, pointer="old")
    move_assign(dest, Record(2, 2, pointer=0x2000), lambda p: None)
    assert dest.pointer == 0x2000
    print("ok: bool/float/subclass pointer spellings refused")


def test_decimal_fraction_pointer_spellings_refuse():
    # Decimal/Fraction register as numbers.Number and compare
    # equal to the null qword, but are not that pointer: a
    # Decimal(0)/Fraction(0) slot used to take the live path
    # (fill, destroy, sized delete) instead of refusing like
    # 0.0 before the acquire.
    for bad in (Decimal(0), Fraction(0), Decimal(0x1000),
                Fraction(0x1000)):
        source, calls, hooks = harness(bad)
        out = Record(value=7, flags=8, pointer="pre-init")
        try:
            run(out, source, *hooks)
        except ModelError:
            pass
        else:
            raise AssertionError("bad slot spelling accepted: %r" % (bad,))
        assert calls == [], calls
        assert (out.value, out.flags, out.pointer) == (7, 8, "pre-init")
        for dest, src in (
                (Record(1, 1, pointer=bad), Record(2, 2, pointer="new")),
                (Record(1, 1, pointer=None), Record(2, 2, pointer=bad))):
            deleted = []
            try:
                move_assign(dest, src, deleted.append)
            except ModelError:
                pass
            else:
                raise AssertionError(
                    "bad record pointer accepted: %r" % (bad,))
            assert deleted == []
            assert (dest.value, dest.flags) == (1, 1)
            assert (src.value, src.flags) == (2, 2)
    # Controls: exact int/str/object pointer spellings still run.
    source, calls, hooks = harness(0x1000)
    out = Record()
    run(out, source, *hooks)
    assert out.pointer == "data"
    assert ("destroy", 0x1000) in calls
    print("ok: Decimal/Fraction pointer spellings refused")



def test_protected_calls_base_exception_unwind():
    # The landing pad runs on BaseException unwinds too: a
    # live out pointer is deleted, the guard released, and
    # the identical exception resumes, on both arms.
    for slot in ("initial", None):
        for failure in (KeyboardInterrupt(), SystemExit(3)):
            source, calls, hooks = harness(slot)
            out = Record(7, 8, "pre-init")

            def fail(temp, *args, failure=failure):
                calls.append(("callee", args))
                out.pointer = "live"
                raise failure

            acquire, release, _, destroy, delete, _, free = hooks
            try:
                run(out, source, acquire, release, fail, destroy,
                    delete, fail, free)
            except BaseException as caught:
                assert caught is failure
            else:
                raise AssertionError("base exception was swallowed")
            args = (slot,) if slot else (
                REPORT_CODE, REPORT_MESSAGE, REPORT_DETAIL)
            assert calls == [("acquire", "G"), ("callee", args),
                             ("delete_array", "live"),
                             ("release", "G")]


def main():
    test_normal_take()
    test_prefilled_out_pointer_dropped_without_delete()
    test_empty_slot_report_path()
    test_empty_slot_leaves_no_delete()
    test_move_assign_helper()
    test_record_fields_read_at_native_width()
    test_take_path_reads_temp_at_native_width()
    test_null_qword_slot_and_old_pointer()
    test_null_inputs_raise()
    test_native_width_exactness()
    test_reloaded_slot_controls_destruction()
    test_post_fill_pointer_and_delete_order()
    test_report_skips_reload()
    test_protected_calls_unwind()
    test_protected_calls_base_exception_unwind()
    test_acquire_has_no_cleanup()
    test_exact_shapes_and_callees()
    test_pointer_spellings_refused()
    test_decimal_fraction_pointer_spellings_refuse()
    print("ALL MODEL TESTS PASSED")


if __name__ == "__main__":
    main()
