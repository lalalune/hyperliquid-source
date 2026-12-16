#!/usr/bin/env python3
"""Tests for tools/take_record_4e420_115.py.

Every expectation is grounded in the 0x5d4e420..0x5d4e59c
disassembly in research/work-items/RE-001-take-record-4e420-115/main.txt
and the 0x5d49b10..0x5d49b79 helper body in helper.txt.
"""

import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.take_record_4e420_115 import (
    REPORT_LEVEL,
    REPORT_MESSAGE,
    REPORT_PATH,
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

    def report(temp, level, message, path):
        calls.append(("report", level, message, path))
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
                     ("report", REPORT_LEVEL, REPORT_MESSAGE, REPORT_PATH),
                     ("release", "G")]
    assert REPORT_MESSAGE == "No trace file to close"
    assert len(REPORT_MESSAGE) == 22
    assert REPORT_PATH.endswith("futures-channel/src/oneshot.rs")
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
    # and the raise propagates before release, as a fill raise would.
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


def main():
    test_normal_take()
    test_prefilled_out_pointer_dropped_without_delete()
    test_empty_slot_report_path()
    test_empty_slot_leaves_no_delete()
    test_move_assign_helper()
    test_record_fields_read_at_native_width()
    test_take_path_reads_temp_at_native_width()
    test_null_inputs_raise()
    test_native_width_exactness()
    print("ALL MODEL TESTS PASSED")



class TakeRecord4e420115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'tools', 'take_record_4e420_115.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        with self.assertRaises(ValueError):
            tool._exact(5, 123)
        with self.assertRaises(ValueError):
            tool.move_assign([], tool.Record(1, 2), lambda p: None)
        with self.assertRaises(ValueError):
            tool.run([], tool.Source(), lambda g: None, lambda g: None, lambda t, s: None, lambda s: None, lambda s, n: None, lambda t, *a: None, lambda p: None)
        with self.assertRaises(ValueError):
            tool.Source(None, 123)
        out = tool.run(tool.Record(), tool.Source(), lambda g: None, lambda g: None, lambda t, s: None, lambda s: None, lambda s, n: None, lambda t, *a: setattr(t, "value", 7), lambda p: None)
        self.assertEqual(out.value, 7)
        out = tool.run(tool.Record(), tool.Source(slot="slot"), lambda g: None, lambda g: None, lambda t, s: (setattr(t, "value", 9), setattr(t, "flags", 3)), lambda s: None, lambda s, n: None, lambda t, *a: None, lambda p: None)
        self.assertEqual((out.value, out.flags), (9, 3))
        tool._exact_tables()


if __name__ == "__main__":
    main()
