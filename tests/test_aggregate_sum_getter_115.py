"""Tests for the node #115 aggregate-sum getter model.

Covers the aggregate sum, the forwarding stub, and the getter end
to end, plus packet checks on
research/work-items/RE-001-aggregate-sum-getter-115.
Runs under plain python3 (pytest is not installed on this VM):

  python3 tests/test_aggregate_sum_getter_115.py
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from aggregate_sum_getter_115 import (  # noqa: E402
    aggregate_sum,
    aggregate_sum_getter,
    forwarding_stub,
)
import aggregate_sum_getter_115 as tool  # noqa: E402

PACKET_DIR = Path(__file__).resolve().parents[1] / \
    "research" / "work-items" / "RE-001-aggregate-sum-getter-115"


def test_zero_count_returns_zero():
    assert aggregate_sum({"count": 0, "groups": [[5, 7]]}) == 0


def test_negative_count_returns_zero():
    assert aggregate_sum({"count": -3, "groups": [[5, 7]]}) == 0


def test_single_element_group():
    assert aggregate_sum({"count": 1, "groups": [[42]]}) == 42


def test_pair_of_elements():
    assert aggregate_sum({"count": 1, "groups": [[10, 20]]}) == 30


def test_odd_group_of_three():
    # The binary sums pairs with SIMD and handles the lone final
    # element separately; the observable total is the plain sum.
    assert aggregate_sum({"count": 1, "groups": [[1, 2, 3]]}) == 6


def test_empty_group_contributes_nothing():
    assert aggregate_sum({"count": 2, "groups": [[], [8]]}) == 8


def test_multiple_groups_sum():
    obj = {"count": 3, "groups": [[1, 2], [], [10, 20, 30]]}
    assert aggregate_sum(obj) == 63


def test_only_first_count_groups_counted():
    obj = {"count": 1, "groups": [[7], [100]]}
    assert aggregate_sum(obj) == 7


def test_short_group_list_raises():
    try:
        aggregate_sum({"count": 2, "groups": [[7]]})
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for a short group list")


def test_64_bit_wrap():
    obj = {"count": 1, "groups": [[(1 << 64) - 1, 2]]}
    assert aggregate_sum(obj) == 1


def test_count_read_at_signed_32_bit_width():
    # The count is the signed 32-bit value at +0x50: a raw dword with
    # the sign bit set is non-positive, and bits above bit 31 are not
    # part of the field.
    assert aggregate_sum({"count": 0xFFFFFFFF, "groups": [[5]]}) == 0
    assert aggregate_sum({"count": 0x80000000, "groups": [[5]]}) == 0
    assert aggregate_sum({"count": (1 << 32) + 1,
                          "groups": [[7], [100]]}) == 7


def test_non_integer_count_rejected():
    for bad in (True, False, 1.0, "1", None):
        try:
            aggregate_sum({"count": bad, "groups": [[5]]})
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for count %r" % (bad,))


def test_non_integer_element_rejected():
    for bad in (True, False, 1.0, "1", None):
        try:
            aggregate_sum({"count": 1, "groups": [[bad]]})
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for element %r" % (bad,))


def test_native_width_wrapping_preserved():
    assert aggregate_sum({"count": (1 << 32) + 1,
                          "groups": [[(1 << 64) + 5], [100]]}) == 5
    assert aggregate_sum({"count": 1, "groups": [[-1]]}) == (1 << 64) - 1


def test_stub_forwards_aggregate():
    member = {"field30": {"count": 2, "groups": [[3], [4, 5]]}}
    assert forwarding_stub(member) == 12


def test_getter_end_to_end_stores_and_returns_one():
    outer = {"field788": {"field30": {"count": 1, "groups": [[9, 1]]}}}
    out = [None]
    assert aggregate_sum_getter(outer, out) == 1
    assert out[0] == 10


def test_getter_reads_field788_then_field30():
    outer = {"field788": {"field30": {"count": 0, "groups": [[99]]}}}
    out = [None]
    assert aggregate_sum_getter(outer, out) == 1
    assert out[0] == 0


def test_missing_field_raises():
    try:
        aggregate_sum_getter({"field788": {}}, [None])
    except KeyError:
        pass
    else:
        raise AssertionError("expected KeyError for a missing field")


def test_packet_records():
    records = json.loads((PACKET_DIR / "records.json").read_text())
    assert records["task_id"] == "RE-001"
    starts = [w["start"] for w in records["windows"]]
    assert starts == ["0x5eeb650", "0x5d8c9d0", "0x5f6acb0"]
    # Semantic records only: no per-instruction mnemonic list.
    assert "instructions" not in records
    assert "mnemonics" not in records
    for name in ("function_0x5eeb650.txt", "function_0x5d8c9d0.txt",
                 "function_0x5f6acb0.txt"):
        assert (PACKET_DIR / name).exists()


def test_non_list_group_rejected_not_summed_as_bytes_or_keys():
    # A bytes group would sum as byte values and a dict group as its
    # keys; neither is the documented list of +0x10 values.
    for bad in (b"\x05\x07", bytearray(b"\x05\x07"), {5: "a", 7: "b"},
                (5, 7), "57"):
        try:
            aggregate_sum({"count": 1, "groups": [bad]})
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for group %r" % (bad,))


def test_non_plain_shapes_rejected():
    class DictSubclass(dict):
        pass

    class ListSubclass(list):
        pass

    for bad_obj in (DictSubclass(count=1, groups=[[5]]),
                    {"count": 1, "groups": ListSubclass([[5]])},
                    {"count": 1, "groups": [[5]]}):
        if type(bad_obj) is dict and type(bad_obj["groups"]) is list:
            continue
        try:
            aggregate_sum(bad_obj)
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for %r" % (bad_obj,))
    outer = {"field788": {"field30": {"count": 1, "groups": [[9]]}}}
    for bad_out in ({0: None}, [None, None], [], (None,)):
        try:
            aggregate_sum_getter(outer, bad_out)
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for out %r" % (bad_out,))



def test_exact_documented_key_sets():
    # Extra keys beside the documented aggregate/member/outer shapes
    # refuse; groups stays unread (and may be absent) at count <= 0.
    for bad in (lambda: aggregate_sum(
                    {"count": 1, "groups": [[5]], "extra": 1}),
                lambda: forwarding_stub(
                    {"field30": {"count": 0}, "extra": 1}),
                lambda: aggregate_sum_getter(
                    {"field788": {"field30": {"count": 0}},
                     "extra": 1}, [None])):
        try:
            bad()
        except ValueError:
            pass
        else:
            raise AssertionError("extra key accepted")
    assert aggregate_sum({"count": 0}) == 0




def test_pinned_mask64_refused_2345():
    # MASK64=255 truncated a 256 total to 0 and MASK64=0
    # zeroed every total, instead of wrapping at 64 bits.
    saved = tool.MASK64
    try:
        for bad in (255, 0):
            tool.MASK64 = bad
            try:
                aggregate_sum({"count": 1, "groups": [[256]]})
            except ValueError as exc:
                assert "not the pinned value" in str(exc)
            else:
                raise AssertionError(
                    "tampered MASK64 %r accepted" % (bad,))
    finally:
        tool.MASK64 = saved
    assert aggregate_sum({"count": 1, "groups": [[256]]}) == 256
    assert aggregate_sum(
        {"count": 1, "groups": [[(1 << 64) - 1, 2]]}) == 1


def main():
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_")]
    for test in tests:
        test()
    print("%d tests passed" % len(tests))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
