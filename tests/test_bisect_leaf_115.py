"""Tests for the node #115 bisect leaf (tools/bisect_leaf_115.py).

Run directly: python3 tests/test_bisect_leaf_115.py
(pytest is not installed on this VM; the file runs its checks under
plain python3 via the __main__ runner below, as in the recent RE-001
packets.)
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from bisect_leaf_115 import bisect_leaf, BisectLeafError  # noqa: E402
import bisect_leaf_115 as tool0115  # noqa: E402

U64 = (1 << 64) - 1
CALL_SITES = [
    "0x5f463fe", "0x5f4a482", "0x5f4ad3a", "0x5f4bcb1", "0x5f50795",
    "0x5f52f32", "0x5f709d5", "0x5f71073", "0x5f711ea", "0x5f71211",
    "0x5f71238", "0x5f7126e", "0x5f71312", "0x5f7f456",
]


def check(name, got, want):
    assert got == want, "%s: got %r, want %r" % (name, got, want)
    print("ok:", name)


def expect_error(name, fn):
    try:
        fn()
    except BisectLeafError:
        print("ok:", name)
        return
    raise AssertionError("%s: expected BisectLeafError" % name)


def test_empty():
    check("empty array returns begin", bisect_leaf([], 42), 0)


def test_single():
    check("single equal", bisect_leaf([10], 10), 0)
    check("single above", bisect_leaf([10], 5), 0)
    check("single below", bisect_leaf([10], 11), 1)


def test_middle_and_edges():
    keys = [3, 7, 7, 12, 20]
    check("first of equal run", bisect_leaf(keys, 7), 1)
    check("between keys", bisect_leaf(keys, 8), 3)
    check("below all", bisect_leaf(keys, 0), 0)
    check("above all", bisect_leaf(keys, 21), 5)
    check("exact last", bisect_leaf(keys, 20), 4)


def test_unsigned_order():
    # Signed readings would put both keys below 5; unsigned, both are
    # above it, so the lower bound is index 0.
    keys = [0x8000000000000000, U64]
    check("unsigned high-bit keys", bisect_leaf(keys, 5), 0)
    check("unsigned max target below all",
          bisect_leaf([0x8000000000000000], U64), 1)
    check("unsigned max target equal", bisect_leaf([U64], U64), 0)


def test_partial_span():
    # The array holds whole 16-byte records: a span that is not a
    # multiple of 16 is a state no record range can spell. An
    # 8-byte span still probed the first record and aliased a
    # one-record range, 24 and 40 aliased one and two records,
    # and -8 aliased the empty range.
    for span in (8, 24, 40, 31, 1, 15, (1 << 64) - 8, (1 << 64) - 24):
        expect_error("span %r is not whole records" % span,
                     lambda span=span: bisect_leaf([10, 20, 30], 11,
                                                   byte_span=span))
    check("non-positive span returns begin without reading",
          bisect_leaf([10], 11, byte_span=0), 0)
    check("negative span returns begin",
          bisect_leaf([10], 11, byte_span=(1 << 64) - 16), 0)
    check("non-positive span ignores unread keys", bisect_leaf([1 << 64], 5, byte_span=0), 0)
    check("negative span ignores unread keys", bisect_leaf([1 << 64], 5, byte_span=(1 << 64) - 16), 0)
    # The target qword is likewise unread on that arm: a placeholder
    # target must not crash a call that returns the begin index.
    check("non-positive span ignores unread target",
          bisect_leaf([10], None, byte_span=0), 0)
    check("negative span ignores unread target",
          bisect_leaf([10], True, byte_span=(1 << 64) - 16), 0)
    check("empty array ignores unread target", bisect_leaf([], None), 0)


def test_native_width():
    # Target/key are qwords: bits above bit 63 are not read.
    check("target 2**64 is target 0", bisect_leaf([10], 1 << 64), 0)
    check("key 2**64 is key 0", bisect_leaf([1 << 64], 5), 1)
    check("key -1 is the max qword", bisect_leaf([-1], 5), 0)
    check("target -1 is the max qword", bisect_leaf([10], -1), 1)


def test_probe_order():
    # Unprobed records are never read (None keys off the probe
    # path do not raise), and a record past the end pointer
    # stays unread. The record array is the exact list: a list
    # subclass spelling the probed keys through __getitem__ is
    # refused (see test_records_must_be_exact_list).
    records = [None, None, None, 4, 5, 6, None]
    check("ignore unprobed records", bisect_leaf(records, 5), 4)
    check("record past the end pointer stays unread", bisect_leaf([1, None], 2, byte_span=16), 1)
    expect_error("missing probed key", lambda: bisect_leaf(records, 1))


def test_guards():
    expect_error("target not an integer",
                 lambda: bisect_leaf([10], True))
    expect_error("key not an integer",
                 lambda: bisect_leaf([1.0], 5))
    # Span claims 3 records but only 1 is supplied; the loop's second
    # probe would read past the supplied records.
    expect_error("mid past supplied records",
                 lambda: bisect_leaf([10], 11, byte_span=48))
    expect_error("empty records with positive partial span",
                 lambda: bisect_leaf([], 5, byte_span=8))


def test_int_subclass_key_target_and_span_rejected():
    # An int subclass can override __and__ and corrupt the native
    # qword mask (masking key/target/byte_span to 0 changes the
    # lower bound); a qword field holds an exact integer, so refuse.
    class EvilAnd(int):
        def __and__(self, other):
            return 0
        __rand__ = __and__

    expect_error("target int subclass",
                 lambda: bisect_leaf([3, 7], EvilAnd(5)))
    expect_error("key int subclass",
                 lambda: bisect_leaf([3, EvilAnd(20), 12], 8))
    expect_error("byte_span int subclass",
                 lambda: bisect_leaf([3, 7, 12], 8,
                                     byte_span=EvilAnd(48)))


def test_malformed_shapes():
    class LyingInt(int):
        def __and__(self, other):
            return 0

    expect_error("bytes records searched as byte values",
                 lambda: bisect_leaf(b"\x0a\x14\x1e", 25))
    expect_error("dict records searched as integer keys",
                 lambda: bisect_leaf({0: 10, 1: 20}, 15))
    expect_error("int-subclass target masks through its own __and__",
                 lambda: bisect_leaf([10, 20, 30], LyingInt(25)))
    expect_error("int-subclass key masks through its own __and__",
                 lambda: bisect_leaf([10, LyingInt(30)], 25))
    expect_error("int-subclass byte_span",
                 lambda: bisect_leaf([10], 5, byte_span=LyingInt(16)))


def test_packet_records():
    here = os.path.dirname(os.path.abspath(__file__))
    packet = os.path.join(
        here, "..", "research", "work-items", "RE-001-bisect-leaf-115",
        "records.json")
    records = json.load(open(packet))
    check("packet window start",
          records["windows"]["bisect"]["start"], "0x5f6bba0")
    check("packet window end",
          records["windows"]["bisect"]["end"], "0x5f6bc0a")
    check("packet census call sites",
          records["census"]["bisect"]["direct_calls"], CALL_SITES)
    check("packet census tail jumps",
          records["census"]["bisect"]["tail_jumps"], [])
    check("packet census qwords",
          records["census"]["bisect"]["qword_file_offsets"], [])
    check("packet census relocations",
          records["census"]["bisect"]["relative_reloc_offsets"], [])



def test_pinned_constants_refused_0115():
    # MASK64=255 truncated the key 256 to 0 (below target 5,
    # lower bound 1 instead of 0) and the 256-byte span to 0
    # (empty range instead of probing).
    saved = tool0115.MASK64
    try:
        tool0115.MASK64 = 255
        for fn in (lambda: bisect_leaf([256], 5),
                   lambda: bisect_leaf([10], 5, byte_span=256)):
            try:
                fn()
            except ValueError as exc:
                check("tampered MASK64 refused 0115",
                      "not the pinned value" in str(exc), True)
            else:
                check("tampered MASK64 refused 0115", False, True)
    finally:
        tool0115.MASK64 = saved
    check("intact qword key 0115", bisect_leaf([256], 5), 0)
    check("intact lower bound 0115", bisect_leaf([10, 20], 15), 1)

def main():
    test_empty()
    test_single()
    test_middle_and_edges()
    test_unsigned_order()
    test_partial_span()
    test_native_width()
    test_probe_order()
    test_guards()
    test_malformed_shapes()
    test_records_must_be_exact_list()
    test_int_subclass_key_target_and_span_rejected()
    test_packet_records()
    test_pinned_constants_refused_0115()
    print("ALL MODEL TESTS PASSED")


if __name__ == "__main__":
    main()


def test_records_must_be_exact_list():
    class Records(list):
        pass

    expect_error("list-subclass records, default span",
                 lambda: bisect_leaf(Records([10, 20]), 15))
    expect_error("list-subclass records, explicit span",
                 lambda: bisect_leaf(Records([10, 20]), 15,
                                     byte_span=32))
    # The non-positive-span arm reads no record, so the shape
    # stays unread there, as the target already does.
    check("non-positive span skips records",
          bisect_leaf(Records([10]), 5, byte_span=0), 0)
