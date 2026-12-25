"""Tests for the node #115 routine 0x5d50030 model (RE-001 counter refresh).

Run directly (pytest is not installed on this VM):
    python3 -c "import importlib.util; ..."
or through the packet's verify.py, which runs every test_* function here.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from counter_refresh_50030_115 import (  # noqa: E402
    KNOWN_HANDLER, KNOWN_PRODUCER, refresh)

OTHER_PRODUCER = 0x5D40000
OTHER_HANDLER = 0x5D40010


def test_accumulate_adds_producer_minus_sub38():
    counter, exit_, ops = refresh(10, 0, 0, 0, 3, 7, 5,
                                  slot98=OTHER_PRODUCER)
    assert (counter, exit_) == (12, "return")
    assert ops == [("producer", "direct"), ("store", 12)]


def test_replace_stores_producer_minus_sub38():
    counter, exit_, ops = refresh(10, 1, 0, 0, 3, 7, 5,
                                  slot98=OTHER_PRODUCER)
    assert (counter, exit_) == (2, "return")
    assert ops == [("producer", "direct"), ("store", 2)]


def test_extra_subtract_applies_second_store():
    counter, exit_, ops = refresh(10, 0, 0, 1, 3, 7, 5,
                                  slot98=OTHER_PRODUCER)
    assert (counter, exit_) == (5, "return")
    assert ops == [("producer", "direct"), ("store", 12), ("store", 5)]


def test_replace_reports_both_wrapping_stores_even_when_equal():
    _, _, ops = refresh(9, 1, 0, 1, 1, 0, 0)
    assert ops[1:] == [("store", (1 << 64) - 1)] * 2


def test_known_producer_uses_delegate_label():
    _, _, ops = refresh(0, 0, 0, 0, 0, 0, 9, slot98=KNOWN_PRODUCER)
    assert ops[0] == ("producer", "delegate")


def test_phase_b_skipped_when_flag21_zero():
    counter, exit_, ops = refresh(4, 0, 0, 0, 1, 0, 2,
                                  slot98=OTHER_PRODUCER,
                                  slot_c8=OTHER_HANDLER, waiter_byte=9)
    assert (counter, exit_) == (5, "return")
    assert ops == [("producer", "direct"), ("store", 5)]


def test_null_counter_and_flag21_zero_returns_at_once():
    counter, exit_, ops = refresh(None, 0, 0, 0, 3, 0, 8)
    assert (counter, exit_, ops) == (None, "return", [])


def test_null_counter_phase_b_direct_handler_call():
    counter, exit_, ops = refresh(None, 0, 1, 0, 3, 0, 8,
                                  slot_c8=OTHER_HANDLER, waiter_byte=9)
    assert counter is None
    assert exit_ == "handler_call"
    assert ops == [("producer_null_path", 5, "computed_unconsumed"),
                   ("handler", "direct_call")]


def test_known_handler_low_waiter_byte_returns():
    counter, exit_, ops = refresh(4, 0, 1, 0, 1, 0, 2,
                                  slot98=OTHER_PRODUCER,
                                  slot_c8=KNOWN_HANDLER, waiter_byte=2)
    assert (counter, exit_) == (5, "return")
    assert ops == [("producer", "direct"), ("store", 5)]


def test_known_handler_high_waiter_byte_tail_dispatches():
    counter, exit_, ops = refresh(4, 0, 1, 0, 1, 0, 2,
                                  slot98=OTHER_PRODUCER,
                                  slot_c8=KNOWN_HANDLER, waiter_byte=3)
    assert (counter, exit_) == (5, "tail_dispatch")
    assert ops == [("producer", "direct"), ("store", 5),
                   ("handler", "tail_dispatch")]


def test_full_path_accumulate_extra_subtract_tail_dispatch():
    counter, exit_, ops = refresh(100, 0, 1, 1, 10, 4, 20,
                                  slot98=KNOWN_PRODUCER,
                                  slot_c8=KNOWN_HANDLER, waiter_byte=9)
    assert (counter, exit_) == (106, "tail_dispatch")
    assert ops == [("producer", "delegate"), ("store", 110), ("store", 106),
                   ("handler", "tail_dispatch")]


def test_counter_arithmetic_wraps_64_bit():
    counter, exit_, ops = refresh(0, 0, 0, 0, 1, 0, 0,
                                  slot98=OTHER_PRODUCER)
    assert counter == (1 << 64) - 1
    assert exit_ == "return"


def test_waiter_byte_is_read_as_byte():
    # waiter_byte is the byte at waiter + 0x20 (loaded with movzbl), so
    # 0x100 behaves as 0x00 and takes the return arm.
    counter, exit_, ops = refresh(4, 0, 1, 0, 1, 0, 2,
                                  slot98=OTHER_PRODUCER,
                                  slot_c8=KNOWN_HANDLER, waiter_byte=0x100)
    assert (counter, exit_) == (5, "return")
    assert ops == [("producer", "direct"), ("store", 5)]


def test_waiter_byte_0x103_tail_dispatches():
    # Control case: 0x103 masks to byte 0x03, which tail-dispatches.
    counter, exit_, ops = refresh(4, 0, 1, 0, 1, 0, 2,
                                  slot98=OTHER_PRODUCER,
                                  slot_c8=KNOWN_HANDLER, waiter_byte=0x103)
    assert (counter, exit_) == (5, "tail_dispatch")
    assert ops == [("producer", "direct"), ("store", 5),
                   ("handler", "tail_dispatch")]


def test_null_counter_waiter_byte_is_read_as_byte():
    counter, exit_, ops = refresh(None, 0, 1, 0, 3, 0, 8,
                                  slot_c8=KNOWN_HANDLER, waiter_byte=0x100)
    assert counter is None
    assert exit_ == "return"
    assert ops == [("producer_null_path", 5, "computed_unconsumed")]


def test_byte_flags_and_qword_slots_read_at_native_width():
    # cmpb/movzbl at +0x20/+0x21/+0x22 and waiter +0x20: 0x100 is byte 0,
    # 0x102 is byte 2 (not > 2). Vtable slots are qword cmp operands.
    counter, exit_, ops = refresh(
        10, 0x100, 0x100, 0x100, 3, 7, 5,
        slot98=KNOWN_PRODUCER + (1 << 64))
    assert (counter, exit_) == (12, "return")
    assert ops[0] == ("producer", "delegate")
    counter, exit_, ops = refresh(
        4, 0, 1, 0, 1, 0, 2, slot98=OTHER_PRODUCER,
        slot_c8=KNOWN_HANDLER + (1 << 64), waiter_byte=0x102)
    assert (counter, exit_) == (5, "return")


def test_unread_fields_and_exact_ints():
    # Null counter + flag21 byte 0: phase A/B never run, so flag20,
    # flag22, sub38, sub28, producer_value, both slots and the waiter
    # byte are never read and malformed values cannot crash the call.
    assert refresh(None, None, 0x100, "x", None, "x", None,
                   slot98=None, slot_c8="x", waiter_byte=None) == (
        None, "return", [])
    # Null counter + flag21 set: flag20/flag22/sub28 stay unread;
    # direct-handler arm also leaves the waiter byte unread.
    counter, exit_, ops = refresh(
        None, None, 1, "x", 3, None, 8,
        slot98=OTHER_PRODUCER, slot_c8=OTHER_HANDLER, waiter_byte=None)
    assert (counter, exit_) == (None, "handler_call")
    assert ops == [("producer_null_path", 5, "computed_unconsumed"),
                   ("handler", "direct_call")]
    # flag22 byte 0 leaves sub28 unread; flag21 byte 0 leaves slot_c8
    # and the waiter byte unread; replace arm leaves the stored
    # counter qword unread.
    assert refresh(10, 0, 0, 0x100, 3, None, 5,
                   slot98=OTHER_PRODUCER, slot_c8=None,
                   waiter_byte="x")[0] == 12
    assert refresh("stored", 1, 0, 0, 3, None, 5,
                   slot98=OTHER_PRODUCER)[0] == 2
    # Fields actually read are exact integers: bool/float/str/None
    # refused with ValueError instead of aliasing or TypeError.
    bad_calls = [
        lambda: refresh(10, True, 0, 0, 3, 7, 5),
        lambda: refresh(10, 0, True, 0, 3, 7, 5),
        lambda: refresh(10, 0, 0, 1.0, 3, 7, 5),
        lambda: refresh(True, 0, 0, 0, 3, 7, 5),
        lambda: refresh(10, 0, 0, 0, "3", 7, 5),
        lambda: refresh(10, 0, 0, 1, 3, None, 5),
        lambda: refresh(10, 0, 0, 0, 3, 7, 5.0),
        lambda: refresh(10, 0, 0, 0, 3, 7, 5, slot98=True),
        lambda: refresh(10, 0, 1, 0, 3, 7, 5, slot_c8="x"),
        lambda: refresh(10, 0, 1, 0, 3, 7, 5,
                        slot_c8=KNOWN_HANDLER, waiter_byte=True),
        lambda: refresh(None, 0, 1, 0, None, 0, 8),
        # 0x5d5012b reads +0x98 for the call even without an identity test.
        lambda: refresh(None, 0, 1, 0, 3, 0, 8, slot98=None),
    ]
    for call in bad_calls:
        try:
            call()
        except ValueError:
            pass
        else:
            raise AssertionError("malformed read field not refused")


def test_non_null_direct_handler_skips_waiter():
    # Same direct-handler arm after a real phase A.
    counter, exit_, ops = refresh(
        4, 0, 1, 0, 1, 0, 2, slot98=OTHER_PRODUCER,
        slot_c8=OTHER_HANDLER, waiter_byte=None)
    assert (counter, exit_) == (5, "handler_call")


class _Sub(int):
    pass


class _EvilByte(int):
    def __and__(self, other):
        return 1


def test_int_subclass_fields_refused_where_read():
    # isinstance-int used to accept subclasses, so _EvilByte(0x100)
    # (flag20 byte 0, accumulate) read as byte 1 (replace) through
    # its __and__. Every field actually read now refuses subclasses.
    bad_calls = [
        lambda: refresh(10, _Sub(0), 0, 0, 3, 7, 5),
        lambda: refresh(10, 0, _Sub(1), 0, 3, 7, 5),
        lambda: refresh(10, 0, 0, _Sub(1), 3, 7, 5),
        lambda: refresh(_Sub(10), 0, 0, 0, 3, 7, 5),
        lambda: refresh(10, 0, 0, 0, _Sub(3), 7, 5),
        lambda: refresh(10, 0, 0, 1, 3, _Sub(7), 5),
        lambda: refresh(10, 0, 0, 0, 3, 7, _Sub(5)),
        lambda: refresh(10, 0, 0, 0, 3, 7, 5, slot98=_Sub(KNOWN_PRODUCER)),
        lambda: refresh(10, 0, 1, 0, 3, 7, 5, slot_c8=_Sub(KNOWN_HANDLER)),
        lambda: refresh(10, 0, 1, 0, 3, 7, 5,
                        slot_c8=KNOWN_HANDLER, waiter_byte=_Sub(9)),
        lambda: refresh(None, 0, _Sub(1), 0, 3, 0, 8),
        lambda: refresh(10, _EvilByte(0x100), 0, 0, 3, 7, 5),
    ]
    for call in bad_calls:
        try:
            call()
        except ValueError:
            pass
        else:
            raise AssertionError("int-subclass read field not refused")
    # Subclasses in fields the taken arm never reads stay unread:
    # null counter + flag21 byte 0, flag22 byte 0 (sub28), flag21
    # byte 0 (slot_c8/waiter), replace arm (stored counter).
    assert refresh(None, _Sub(1), 0x100, _Sub(1), _Sub(3), _Sub(7),
                   _Sub(5), slot98=_Sub(KNOWN_PRODUCER),
                   slot_c8=_Sub(KNOWN_HANDLER),
                   waiter_byte=_Sub(9)) == (None, "return", [])
    assert refresh(10, 0, 0, 0, 3, _Sub(7), 5,
                   slot98=OTHER_PRODUCER, slot_c8=_Sub(KNOWN_HANDLER),
                   waiter_byte=_Sub(9))[0] == 12
    assert refresh("stored", 1, 0, 0, 3, _Sub(7), 5,
                   slot98=OTHER_PRODUCER)[0] == 2


def test_tampered_pinned_constants_refused_1945():
    # Rebound KNOWN_PRODUCER misclassified the genuine producer
    # slot as a direct call; MASK=0 zeroed the stored counter;
    # a deleted KNOWN_HANDLER crashed raw in phase B.
    from counter_refresh_50030_115 import refresh as _refresh
    import counter_refresh_50030_115 as subject
    saved = (subject.MASK, subject.KNOWN_PRODUCER, subject.KNOWN_HANDLER)
    try:
        subject.KNOWN_PRODUCER = OTHER_PRODUCER
        try:
            _refresh(10, 1, 0, 0, 3, 7, 5, slot98=0x5D4D490)
        except ValueError:
            pass
        else:
            raise AssertionError("tampered KNOWN_PRODUCER accepted")
        subject.KNOWN_PRODUCER = saved[1]
        subject.MASK = 0
        try:
            _refresh(10, 1, 0, 0, 3, 7, 5, slot98=OTHER_PRODUCER)
        except ValueError:
            pass
        else:
            raise AssertionError("tampered MASK accepted")
        subject.MASK = saved[0]
        del subject.KNOWN_HANDLER
        try:
            _refresh(10, 1, 1, 0, 3, 7, 5, slot98=OTHER_PRODUCER,
                     slot_c8=0x5D48960, waiter_byte=9)
        except ValueError:
            pass
        else:
            raise AssertionError("deleted KNOWN_HANDLER accepted")
    finally:
        subject.MASK, subject.KNOWN_PRODUCER, subject.KNOWN_HANDLER = saved
    # The null-counter, flag21-byte-0 arm reads no pinned constant.
    subject.MASK = 0
    try:
        assert _refresh(None, 1, 0, 1, 3, 7, 5) == (None, "return", [])
    finally:
        subject.MASK = saved[0]
    assert _refresh(10, 1, 0, 0, 3, 7, 5,
                    slot98=0x5D4D490)[2][0] == ("producer", "delegate")
