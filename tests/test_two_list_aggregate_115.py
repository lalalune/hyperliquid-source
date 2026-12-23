"""Tests for the node #115 two-list aggregate 0x5f13130 model.

Run under plain python3 (pytest is not installed on this VM):
    python3 tests/test_two_list_aggregate_115.py
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "tools"))

from two_list_aggregate_115 import (
    Payload,
    aggregate,
    element_terms,
    refresh,
    threshold_check,
)

MASK = (1 << 64) - 1


def test_empty_lists():
    assert aggregate([], []) == 0
    # Distinguished object ignored when the second list is empty.
    assert aggregate([], [], Payload(9, 9, 9)) == 0


def test_first_list_only():
    nodes = [Payload(1, 2, 3), Payload(10, 20, 30), Payload(0, 0, 7)]
    assert aggregate(nodes, []) == 6 + 60 + 7


def test_element_terms_order():
    # Slot results first, then the direct qword; the sum is the same
    # either way, but the recorded order pins the window's reads.
    assert element_terms(Payload(5, 6, 7)) == 18


def test_both_lists_with_distinguished_subtraction():
    list1 = [Payload(1, 1, 1)]
    list2 = [Payload(2, 2, 2), Payload(3, 3, 3)]
    distinguished = Payload(4, 4, 4)
    assert aggregate(list1, list2, distinguished) == 3 + 15 - 12


def test_distinguished_ignored_when_second_list_empty():
    list1 = [Payload(1, 2, 3)]
    assert aggregate(list1, [], Payload(100, 100, 100)) == 6


def test_missing_distinguished_raises():
    try:
        aggregate([], [Payload(1, 1, 1)])
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for missing distinguished")


def test_wrapping_arithmetic():
    big = Payload((1 << 63), (1 << 63), 5)
    assert aggregate([big], []) == 5  # 2**64 wraps to 0, plus 5
    assert aggregate([Payload(10, 0, 0)], [Payload(1, 0, 0)],
                     Payload(20, 0, 0)) == (11 - 20) & MASK


def test_threshold_positive_arm():
    # base + total >= limit (unsigned) decides.
    assert threshold_check(100, 0, 0, 0, 40, 60) is True  # exact tie
    assert threshold_check(100, 0, 0, 0, 40, 59) is False
    assert threshold_check(100, 0, 0, 0, 0, 200) is True


def test_threshold_fallback_arm():
    # limit <= 0: seed <= 0 -> False; else field sum > seed.
    assert threshold_check(0, 0, 999, 999, 0, 0) is False
    assert threshold_check(-5, 10, 4, 5, 0, 0) is False  # 9 <= 10
    assert threshold_check(-5, 10, 4, 7, 0, 0) is True  # 11 > 10


def test_refresh_consumer():
    assert refresh(123, True) == {"cached_total": 123,
                                  "list2_nonempty": True}
    assert refresh(0, False) == {"cached_total": 0,
                                 "list2_nonempty": False}


def test_end_to_end_aggregate_then_refresh():
    total = aggregate([Payload(2, 3, 4)], [Payload(1, 1, 1)],
                      Payload(0, 0, 1))
    assert total == 9 + 3 - 1
    assert refresh(total, True)["cached_total"] == 11
    assert threshold_check(11, 0, 0, 0, 0, total) is True


def test_packet_records_digest():
    here = os.path.dirname(os.path.abspath(__file__))
    packet = os.path.join(here, "..", "research", "work-items",
                          "RE-001-two-list-aggregate-115", "records.json")
    records = json.load(open(packet))
    assert records["artifact_sha256"] == (
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    assert records["windows"]["main"]["start"] == "0x5f13130"
    assert records["windows"]["main"]["end"] == "0x5f13231"
    assert records["windows"]["main"]["size_bytes"] == 257
    assert records["census"]["main"]["direct_calls"] == [
        "0x5f1327b", "0x5f1345c"]


def test_threshold_inputs_read_at_native_width():
    # limit38 is a signed 64-bit field: 2**64 reads as 0 and 2**63
    # as a negative limit, so both take the seed fallback arm.
    assert threshold_check(2 ** 64, 0, 999, 999, 0, 0) is False
    assert threshold_check(2 ** 63, 10, 4, 7, 0, 0) is True
    # seed30 is a sign-extended dword: 2**32 + 10 reads as seed 10,
    # and 0x80000000 sign-extends to a non-positive seed.
    assert threshold_check(0, 2 ** 32 + 10, 4, 7, 0, 0) is True
    assert threshold_check(0, 2 ** 32 + 10, 4, 5, 0, 0) is False
    assert threshold_check(0, 0x80000000, 2 ** 33, 0, 0, 0) is False


def test_terms_and_unread_arms_at_native_width():
    wide = Payload(1 << 64, 5, -1)
    assert element_terms(wide) == 4
    try:
        element_terms(Payload(True, 0, 0))
        raise AssertionError("bool term did not raise")
    except ValueError:
        pass
    # Positive-limit arm leaves seed/fields unread; seed arm leaves
    # fields unread when it returns False.
    assert threshold_check(10, True, True, True, 4, 6) is True
    assert threshold_check(0, 0, True, True, True, True) is False
    try:
        threshold_check(10, 0, 0, 0, True, 0)
        raise AssertionError("bool base did not raise")
    except ValueError:
        pass
    assert refresh((1 << 64) + 7, True)["cached_total"] == 7


def test_exact_ints_reject_subclass_spellings():
    # An int subclass masks through its own __and__: before the
    # fix a subclass term 0 read as qword 1, a subclass limit 0
    # read as limit 1 (positive arm), a subclass seed 10 read
    # as seed 11, and subclass base/field/total values each
    # read one higher than their face value.
    class Spelling(int):
        def __and__(self, other):
            return int.__and__(self, other) + 1

    def expect_raises(fn, label):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError(label)

    expect_raises(lambda: element_terms(Payload(Spelling(0), 0, 0)),
                  "subclass slot_a50 did not raise")
    expect_raises(lambda: element_terms(Payload(0, Spelling(0), 0)),
                  "subclass slot_a58 did not raise")
    expect_raises(lambda: aggregate([Payload(0, 0, Spelling(0))], []),
                  "subclass direct did not raise")
    payload = Payload(0, 0, 0)
    payload.direct = Spelling(0)
    expect_raises(lambda: element_terms(payload),
                  "mutated subclass direct did not raise")
    expect_raises(
        lambda: threshold_check(Spelling(0), 10, 4, 7, 0, 0),
        "subclass limit38 did not raise")
    expect_raises(
        lambda: threshold_check(0, Spelling(10), 4, 7, 0, 0),
        "subclass seed30 did not raise")
    expect_raises(
        lambda: threshold_check(100, 0, 0, 0, Spelling(99), 0),
        "subclass base did not raise")
    expect_raises(
        lambda: threshold_check(0, 10, Spelling(10), 0, 0, 0),
        "subclass field10 did not raise")
    expect_raises(lambda: refresh(Spelling(0), True),
                  "subclass refresh total did not raise")
    # Unread arms stay unread, subclass spellings included, and
    # genuine wide values still read at native width.
    assert threshold_check(
        10, Spelling(0), Spelling(0), Spelling(0), 4, 6) is True
    assert threshold_check(
        0, 0, Spelling(0), Spelling(0), Spelling(0),
        Spelling(0)) is False
    assert element_terms(Payload(1 << 64, 5, -1)) == 4
    assert refresh((1 << 64) + 7, True)["cached_total"] == 7


def test_ranges_and_refresh_flag_are_exact():
    # A generator second list is truthy even when empty, so the
    # distinguished terms were subtracted for an empty range (and
    # demanded when absent); a dict/string range walked its
    # keys/characters instead of refusing.
    def expect_raises(fn, label):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError(label)

    expect_raises(lambda: aggregate([], (p for p in []),
                                    Payload(9, 9, 9)),
                  "empty generator list2 did not raise")
    expect_raises(lambda: aggregate([], (p for p in [])),
                  "empty generator list2 without distinguished")
    expect_raises(lambda: aggregate({Payload(1, 1, 1): 1}, []),
                  "dict list1 did not raise")
    expect_raises(lambda: aggregate([], "ab"),
                  "string list2 did not raise")
    expect_raises(lambda: refresh(1, "false"),
                  "truthy refresh flag did not raise")
    expect_raises(lambda: refresh(1, 1),
                  "int refresh flag did not raise")
    # Genuine ranges, tuple included, and the empty-list arm are
    # unchanged: no distinguished subtraction without list2 nodes.
    assert aggregate((Payload(1, 2, 3),), ()) == 6
    assert aggregate([], [], Payload(9, 9, 9)) == 0
    assert refresh(7, False) == {"cached_total": 7,
                                  "list2_nonempty": False}


def test_exact_payload_types_refuse():
    # Inexact payloads used to crash raw or alias the modelled
    # payload: None/int raised AttributeError on slot_a50, an
    # object merely spelling slot_a50/slot_a58/direct was summed,
    # and a Payload subclass spelled a different direct term
    # through a property than the qword it was built with.
    def expect_raises(fn, label):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError(label)

    expect_raises(lambda: element_terms(None),
                  "None payload did not raise")
    expect_raises(lambda: element_terms(5),
                  "int payload did not raise")

    class FakePayload:
        pass

    fake = FakePayload()
    fake.slot_a50 = 1
    fake.slot_a58 = 2
    fake.direct = 3
    expect_raises(lambda: element_terms(fake),
                  "fake payload did not raise")
    expect_raises(lambda: aggregate([fake], []),
                  "fake payload in list1 did not raise")
    expect_raises(
        lambda: aggregate([], [Payload(1, 1, 1)], fake),
        "fake distinguished did not raise")

    class SpellingPayload(Payload):
        @property
        def direct(self):
            return 777

        @direct.setter
        def direct(self, value):
            pass

    expect_raises(lambda: element_terms(SpellingPayload(1, 2, 3)),
                  "spelling subclass did not raise")

    # The distinguished payload stays unread when the second list
    # is empty, and exact payloads are unchanged.
    assert aggregate([Payload(1, 2, 3)], [], fake) == 6
    assert element_terms(Payload(1, 2, 3)) == 6
    assert aggregate([Payload(1, 2, 3)], [Payload(4, 5, 6)],
                     Payload(1, 1, 1)) == 18


def test_deleted_payload_fields_refuse():
    # A Payload field deleted after construction used to crash
    # raw with AttributeError on the term reads; each of the
    # three modelled qwords refuses with ValueError instead,
    # in element_terms, in a list, and as the distinguished
    # payload. An intact payload is unchanged.
    def expect_raises(fn, label):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError(label)

    for field in ("slot_a50", "slot_a58", "direct"):
        payload = Payload(1, 2, 3)
        delattr(payload, field)
        expect_raises(lambda p=payload: element_terms(p),
                      "deleted %s did not raise" % field)
        expect_raises(lambda p=payload: aggregate([p], []),
                      "deleted %s in list1 did not raise" % field)
        expect_raises(
            lambda p=payload: aggregate(
                [], [Payload(1, 1, 1)], p),
            "deleted %s distinguished did not raise" % field)
    assert element_terms(Payload(1, 2, 3)) == 6
    assert aggregate([Payload(1, 2, 3)], [Payload(4, 5, 6)],
                     Payload(1, 1, 1)) == 18


def test_str_subclass_key_refused():
    class SubKey(str):
        pass

    for field in ("slot_a50", "slot_a58", "direct"):
        p = Payload(1, 2, 3)
        delattr(p, field)
        p.__dict__[SubKey(field)] = 99
        try:
            element_terms(p)
        except ValueError:
            pass
        else:
            raise AssertionError("str-subclass key %r accepted" % field)


TESTS = [v for k, v in sorted(globals().items())
         if k.startswith("test_")]


if __name__ == "__main__":
    for fn in TESTS:
        fn()
        print("PASS", fn.__name__)
    print("ALL %d TESTS PASSED" % len(TESTS))
