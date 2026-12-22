"""Tests for tools/pipeline_group_pass_115.py (node #115 step 0x5f801f0).

Run with pytest when available, or directly: python3 this file.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from pipeline_group_pass_115 import PipelineGroupPass, ZERO

MARK = b"M" * 16


def fresh(count, f30, inline=None, heap=None, groups=None):
    inline = list(inline) if inline is not None else [MARK] * 8
    heap = list(heap) if heap is not None else []
    groups = list(groups) if groups is not None else list(range(20))
    return PipelineGroupPass(count, f30, inline, heap, groups)


def test_count_zero_truncates_heap_and_sets_cursor_zero():
    obj = fresh(0, 4, heap=[MARK, MARK])
    calls = obj.run()
    assert calls == []
    assert obj.heap == []
    assert obj.f30 == 0
    # Slots below the old cursor are preserved, not zeroed.
    assert obj.inline[0] == MARK


def test_small_count_fills_from_cursor():
    obj = fresh(3, 1)
    calls = obj.run()
    assert obj.f30 == 3
    assert obj.inline[0] == MARK
    assert obj.inline[1] == ZERO and obj.inline[2] == ZERO
    assert obj.inline[3] == MARK
    assert [c[0] for c in calls] == [0, 1, 2]
    assert calls[0][1] == MARK and calls[1][1] == ZERO
    assert all(c[2] == c[0] for c in calls)


def test_small_count_clamps_cursor_down():
    obj = fresh(3, 5)
    calls = obj.run()
    assert obj.f30 == 3
    assert obj.inline == [MARK] * 8  # no zeroing on the clamp path
    assert len(calls) == 3


def test_small_count_cursor_already_equal():
    obj = fresh(3, 3)
    assert obj.run()
    assert obj.f30 == 3


def test_count_eight_boundary():
    obj = fresh(8, 0, heap=[MARK])
    calls = obj.run()
    assert obj.heap == []  # heap truncated at count <= 8
    assert obj.f30 == 8
    assert len(calls) == 8
    assert all(c[1] == ZERO for c in calls)


def test_count_nine_uses_one_heap_slot():
    heap_slot = b"H" * 16
    obj = fresh(9, 8, inline=[ZERO] * 8, heap=[heap_slot])
    calls = obj.run()
    assert obj.f30 == 8
    assert len(obj.heap) == 1
    assert calls[8] == (8, heap_slot, 8)
    assert len(calls) == 9


def test_large_count_truncates_heap():
    obj = fresh(10, 8, inline=[ZERO] * 8,
                heap=[b"A" * 16, b"B" * 16, b"C" * 16, b"D" * 16, b"E" * 16])
    calls = obj.run()
    assert obj.heap == [b"A" * 16, b"B" * 16]
    assert calls[8][1] == b"A" * 16 and calls[9][1] == b"B" * 16


def test_large_count_grows_heap_with_unpinned_slots():
    obj = fresh(12, 8, inline=[ZERO] * 8, heap=[b"A" * 16])
    calls = obj.run()
    assert obj.heap == [b"A" * 16, None, None, None]
    assert calls[8][1] == b"A" * 16
    assert calls[9][1] is None and calls[11][1] is None


def test_large_count_fills_inline_from_cursor():
    obj = fresh(10, 3)
    obj.run()
    assert obj.f30 == 8
    assert obj.inline[:3] == [MARK] * 3
    assert obj.inline[3:] == [ZERO] * 5


def test_large_count_cursor_past_inline_fills_nothing():
    obj = fresh(10, 9)
    obj.run()
    assert obj.f30 == 8
    assert obj.inline == [MARK] * 8


def test_guards():
    for bad in (fresh(-1, 0), fresh(3, -1), fresh(4, 0, groups=[0, 1])):
        try:
            bad.run()
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError")
    try:
        fresh(2, 0, inline=[MARK] * 7).run()
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for short inline list")


def test_packet_records_match_model_windows():
    import json
    here = os.path.dirname(os.path.abspath(__file__))
    rec = json.load(open(os.path.join(
        here, "..", "research", "work-items",
        "RE-001-pipeline-group-pass-115", "records.json")))
    assert rec["windows"]["step"]["start"] == "0x5f801f0"
    assert rec["windows"]["step"]["stop"] == "0x5f8037d"
    assert rec["census"]["step"]["direct_calls"] == ["0x5f8850b"]
    assert rec["census"]["pergroup"]["direct_calls"] == [
        "0x5da98b8", "0x5f8029a"]
    assert rec["census"]["growhelper"]["direct_calls"] == [
        "0x5da9bad", "0x5f80365"]


def test_wide_count_reads_as_signed_dword():
    obj = fresh(2 ** 32 + 3, 1)
    calls = obj.run()
    assert obj.count == 3
    assert obj.f30 == 3
    assert [c[0] for c in calls] == [0, 1, 2]
    assert obj.inline[0] == MARK
    assert obj.inline[1] == ZERO and obj.inline[2] == ZERO
    assert obj.inline[3] == MARK


def test_negative_wide_count_reads_as_signed_dword():
    obj = fresh(-2 ** 32 + 3, 3)
    calls = obj.run()
    assert obj.count == 3
    assert len(calls) == 3


def test_count_dword_all_ones_still_raises():
    try:
        fresh(2 ** 32 - 1, 0).run()
    except ValueError:
        pass
    else:
        raise AssertionError("signed dword -1 count accepted")


def test_bool_count_and_cursor_raise():
    for bad in (fresh(True, 0), fresh(3, True)):
        try:
            bad.run()
        except ValueError:
            pass
        else:
            raise AssertionError("bool count/cursor accepted")


def test_stored_vectors_must_be_lists():
    # list() walked a dict's keys and a string's characters: a
    # string heap handed its characters out as heap records for
    # groups past the inline slots, and a generator was consumed.
    def expect_raises(fn, label):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError(label)

    expect_raises(lambda: PipelineGroupPass(
        10, 8, [MARK] * 8, "ab", list(range(10))),
        "string heap did not raise")
    expect_raises(lambda: PipelineGroupPass(
        2, 0, "abcdefgh", [], list(range(2))),
        "string inline did not raise")
    expect_raises(lambda: PipelineGroupPass(
        2, 0, [MARK] * 8, [], {0: 1, 1: 2}),
        "dict groups did not raise")
    expect_raises(lambda: PipelineGroupPass(
        2, 0, [MARK] * 8, [], (g for g in range(2))),
        "generator groups did not raise")
    # A vector replaced after construction refuses before the
    # run mutates count/heap/inline.
    obj = fresh(10, 8, heap=[MARK, MARK])
    obj.heap = "ab"
    expect_raises(obj.run, "replaced heap did not raise")
    assert obj.count == 10 and obj.inline == [MARK] * 8
    # Genuine lists, tuple included, run unchanged.
    obj = PipelineGroupPass(9, 8, tuple([MARK] * 8), (MARK,),
                            tuple(range(9)))
    calls = obj.run()
    assert calls[8] == (8, MARK, 8) and obj.f30 == 8


def test_wide_cursor_reads_as_qword():
    # f30 is a native qword: 2**64 + 5 is cursor 5, so a count-8
    # run zero-fills slots 5..7 rather than treating the cursor as
    # past the end and clamping it down with no fill.
    obj = fresh(8, 2 ** 64 + 5)
    calls = obj.run()
    assert obj.f30 == 8
    assert obj.inline[:5] == [MARK] * 5
    assert obj.inline[5:] == [ZERO] * 3
    assert [c[1] for c in calls] == [MARK] * 5 + [ZERO] * 3
    # Same wrap on the count > 8 path: cursor 3 fills slots 3..7.
    obj = fresh(10, 2 ** 64 + 3)
    obj.run()
    assert obj.f30 == 8
    assert obj.inline[:3] == [MARK] * 3
    assert obj.inline[3:] == [ZERO] * 5


def test_slot_records_exact_and_refusal_mutates_nothing():
    def expect_raises(fn, label):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError(label)

    for bad_slot in ("M" * 16, 42, [0] * 16, b"short", bytearray(16)):
        obj = fresh(3, 1, inline=[MARK, bad_slot] + [MARK] * 6)
        expect_raises(obj.run, "malformed inline slot did not raise")
        assert obj.inline[1] == bad_slot and obj.f30 == 1
    obj = fresh(10, 8, heap=[MARK, "H" * 16])
    expect_raises(obj.run, "malformed surviving heap slot did not raise")
    assert obj.heap == [MARK, "H" * 16]
    # Heap slots past the surviving prefix are truncated unread.
    obj = fresh(9, 8, heap=[MARK, "junk"])
    assert obj.run()[8] == (8, MARK, 8)
    assert obj.heap == [MARK]
    # A refused run stores neither the wrapped count nor cursor.
    obj = fresh(2 ** 32 + 3, 2 ** 64 + 5,
                inline=[MARK, "bad"] + [MARK] * 6)
    expect_raises(obj.run, "malformed slot did not raise")
    assert obj.count == 2 ** 32 + 3 and obj.f30 == 2 ** 64 + 5



def test_exact_pass_object_and_stored_fields_required():
    def expect_raises(fn, label):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError(label)

    class LyingPass(PipelineGroupPass):
        @property
        def count(self):
            return 0

        @count.setter
        def count(self, value):
            pass

    obj = LyingPass(3, 0, [MARK] * 8, [], list(range(20)))
    expect_raises(obj.run, "subclass pass object did not raise")
    for field in ("inline", "heap", "groups", "count", "f30"):
        obj = fresh(3, 0)
        delattr(obj, field)
        expect_raises(obj.run,
                      "missing %s field did not raise" % field)
    # The exact object with stored fields still runs.
    assert fresh(0, 0).run() == []

def test_respelled_stored_fields_refuse():
    # A str-subclass key hash-equal to a field name is not the
    # stored field: getattr found it, so count/cursor/slots
    # nobody stored under the exact name drove the pass.
    class Resp(str):
        pass

    def expect_raises(fn, label):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError(label)

    for field in ("count", "f30", "inline", "heap", "groups"):
        obj = fresh(3, 1)
        obj.__dict__ = {Resp(k) if k == field else k: v
                        for k, v in obj.__dict__.items()}
        expect_raises(obj.run,
                      "respelled %s field did not raise" % field)
        # Refusal mutates nothing and adds no exact key.
        assert obj.__dict__[Resp(field)] is not None
        assert all(type(k) is not str or k != field
                   for k in obj.__dict__)
    # All fields respelled at once refuse too; exact still runs.
    obj = fresh(3, 1)
    obj.__dict__ = {Resp(k): v for k, v in obj.__dict__.items()}
    expect_raises(obj.run, "all-respelled fields did not raise")
    assert fresh(3, 1).run()


TESTS = [v for k, v in sorted(globals().items())
         if k.startswith("test_")]

if __name__ == "__main__":
    for fn in TESTS:
        fn()
    print("%d model checks pass" % len(TESTS))
