"""Tests for the node #115 unmatched-node minimum scan 0x5f134b0 model.

Run under plain python3 (pytest is not installed on this VM):
    python3 tests/test_min_scan_115.py
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "tools"))

from min_scan_115 import (
    ChainEntry,
    HashBucket,
    HashQuery,
    KeyRecord,
    LinearQuery,
    caller_min,
    scan,
)


def test_empty_list_returns_zero():
    assert scan([], None) == 0
    assert scan([], LinearQuery(None)) == 0


def test_null_query_counts_every_node():
    nodes = [KeyRecord(9, 1), KeyRecord(4, 2), KeyRecord(7, 3)]
    assert scan(nodes, None) == 4


def test_zero_results_are_skipped():
    # A zero callee result leaves the running minimum untouched, so
    # the result is the minimum over the nonzero results, not 0.
    assert scan([KeyRecord(0, 1), KeyRecord(5, 2)], None) == 5
    assert scan([KeyRecord(0, 1), KeyRecord(0, 2)], None) == 0


def test_linear_match_skips_matched_node():
    node_a = KeyRecord(2, 1)
    node_b = KeyRecord(8, 2)
    query = LinearQuery(ChainEntry(node_b, ChainEntry(node_a)))
    # Both matched: nothing is counted.
    assert scan([node_a, node_b], query) == 0
    # Only node_b matched: node_a's value counts.
    query2 = LinearQuery(ChainEntry(node_b))
    assert scan([node_a, node_b], query2) == 2


def test_linear_chain_exhausted_counts():
    node = KeyRecord(6, 1)
    other = KeyRecord(1, 9)
    query = LinearQuery(ChainEntry(other))
    assert scan([node], query) == 6


def test_hash_direct_hit_skips():
    node = KeyRecord(3, 6)  # 6 % 4 == 2
    buckets = [None, None, HashBucket(ChainEntry(node)), None]
    assert scan([node], HashQuery(4, buckets)) == 0


def test_hash_empty_bucket_counts():
    node = KeyRecord(3, 6)
    buckets = [None, None, None, None]
    assert scan([node], HashQuery(4, buckets)) == 3


def test_hash_chain_hit_skips():
    node = KeyRecord(3, 10)  # 10 % 4 == 2
    first = KeyRecord(0, 6)  # 6 % 4 == 2, same bucket
    buckets = [None, None,
               HashBucket(ChainEntry(first, ChainEntry(node))), None]
    assert scan([node], HashQuery(4, buckets)) == 0


def test_hash_wrong_bucket_entry_ends_as_no_match():
    node = KeyRecord(3, 10)  # bucket 2
    first = KeyRecord(0, 6)  # 6 % 4 == 2, same bucket, not the node
    stray = KeyRecord(0, 5)  # 5 % 4 == 1, foreign bucket
    buckets = [None, None,
               HashBucket(ChainEntry(
                   first, ChainEntry(stray, ChainEntry(node)))), None]
    # The window stops at the foreign-bucket entry before ever
    # reaching the node, so the node counts.
    assert scan([node], HashQuery(4, buckets)) == 3


def test_hash_zero_divisor_raises():
    node = KeyRecord(3, 6)
    try:
        scan([node], HashQuery(0, []))
    except ValueError:
        return
    raise AssertionError("expected a fault for divisor 0")


def test_hash_null_head_raises():
    node = KeyRecord(3, 6)
    buckets = [None, None, HashBucket(None), None]
    try:
        scan([node], HashQuery(4, buckets))
    except ValueError:
        return
    raise AssertionError("expected a fault for a null bucket head")


def test_caller_flag_zero_returns_field():
    assert caller_min(False, 42, [KeyRecord(1, 1)], 7) == 42


def test_caller_scan_candidate_wins():
    # Scan 5 < field 9; value 7 is above the candidate, so 5 wins.
    assert caller_min(True, 9, [KeyRecord(5, 1)], 7) == 5


def test_caller_value_wins_when_smallest():
    assert caller_min(True, 9, [KeyRecord(5, 1)], 3) == 3


def test_caller_zero_value_leaves_candidate():
    assert caller_min(True, 9, [KeyRecord(5, 1)], 0) == 5


def test_caller_scan_zero_falls_back_to_field():
    # Scan 0 (all values zero) -> candidate is the field; value 7 wins.
    assert caller_min(True, 9, [KeyRecord(0, 1)], 7) == 7
    assert caller_min(True, 9, [KeyRecord(0, 1)], 0) == 9


def test_packet_records_digest():
    here = os.path.dirname(os.path.abspath(__file__))
    packet = os.path.join(here, "..", "research", "work-items",
                          "RE-001-min-scan-115", "records.json")
    records = json.load(open(packet))
    assert records["artifact_sha256"] == (
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    assert records["windows"]["main"]["start"] == "0x5f134b0"
    assert records["windows"]["main"]["end"] == "0x5f135c1"
    assert records["windows"]["main"]["size_bytes"] == 273
    assert records["census"]["main"]["direct_calls"] == [
        "0x5d8bd5c", "0x5e4bfca", "0x5e4c2d5"]


def test_value_field_is_native_qword():
    # The value callee is `mov 0xc38(%rdi),%rax`: a 64-bit load, so
    # bits above bit 63 (or a negative Python int) cannot survive.
    # 2**64 reads back as 0 and is skipped like any zero result.
    assert scan([KeyRecord(1 << 64, 1), KeyRecord(5, 2)], None) == 5
    assert scan([KeyRecord((1 << 64) + 3, 1), KeyRecord(7, 2)],
                None) == 3
    # -1 is the all-ones qword, the largest unsigned value, not a
    # negative minimum.
    assert scan([KeyRecord(-1, 1), KeyRecord(7, 2)], None) == 7
    assert scan([KeyRecord(-1, 1)], None) == (1 << 64) - 1


def test_hash_divisor_and_key_are_native_qwords():
    # Bucket count is `mov 0x8(%rbp),%r8` feeding a 64-bit `div %r8`:
    # 2**64 reads back as 0, which faults like any zero divisor.
    node = KeyRecord(3, 6)
    try:
        scan([node], HashQuery(1 << 64, [None] * 7))
    except ValueError:
        pass
    else:
        raise AssertionError("expected a fault for divisor 2**64")
    # The divided key is the 64-bit pointer value: 2**64 + 6 hashes
    # as 6, so with divisor 3 it lands in bucket 0 and matches.
    wide = KeyRecord(3, (1 << 64) + 6)
    buckets = [HashBucket(ChainEntry(wide)), None, None]
    assert scan([wide], HashQuery(3, buckets)) == 0
    # The later-entry bucket re-check divides the same native key:
    # (2**64 + 10) hashes as 10, bucket 1 with divisor 3, so the
    # chain hit behind a bucket-1 first entry still counts.
    chained = KeyRecord(3, (1 << 64) + 10)
    first = KeyRecord(0, 4)  # 4 % 3 == 1, same bucket
    buckets = [None, HashBucket(ChainEntry(first, ChainEntry(chained))),
               None]
    assert scan([chained], HashQuery(3, buckets)) == 0


def test_caller_fields_are_native_qwords():
    # field948 is `mov 0x948(%rdi),%rbp` and the +0x8e8 record value
    # comes from the same qword callee: both are 64-bit loads.
    assert caller_min(False, 1 << 64, [], 7) == 0
    assert caller_min(False, (1 << 64) + 42, [], 7) == 42
    # A record value of 2**64 reads as 0 and leaves the candidate.
    assert caller_min(True, 9, [KeyRecord(5, 1)], 1 << 64) == 5
    # -1 as the record value is the largest qword, never below 9.
    assert caller_min(True, 9, [], -1) == 9


def test_caller_flag_zero_never_reads_record_value():
    # The zero-flag arm returns field948 at once: it never scans and
    # never reads the +0x8e8 record value, so placeholders for both
    # unread inputs must not be masked/touched on that arm.
    assert caller_min(False, 42, None, None) == 42
    assert caller_min(False, (1 << 64) + 42, None, None) == 42

def test_caller_flag_read_at_native_byte_width():
    # cmpb $0x0,0x978(%rdi): only the low byte decides. 256/-256
    # are the zero byte (return field948, never scan/read record);
    # 257 is byte 1 and takes the scan arm as before.
    assert caller_min(256, 42, None, None) == 42
    assert caller_min(-256, 42, None, None) == 42
    assert caller_min(257, 42, [KeyRecord(5, 1)], 7) == 5


def test_inexact_shapes_refuse():
    # Every qword field is a native 64-bit load: an int subclass
    # masks through its own __and__, so its face value is not the
    # qword in the object, and float/str spellings faulted raw.
    class LyingInt(int):
        def __and__(self, other):
            return 999

    class LyingList(list):
        def __iter__(self):
            return iter([KeyRecord(1, 1)])

    def refuses(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("expected ValueError for inexact shape")

    refuses(lambda: KeyRecord(1.5, 1))
    refuses(lambda: KeyRecord("7", 1))
    refuses(lambda: KeyRecord(LyingInt(5), 1))
    refuses(lambda: KeyRecord(True, 1))
    refuses(lambda: KeyRecord(5, 2.5))
    refuses(lambda: HashQuery(4.0, []))
    refuses(lambda: HashQuery(4, {2: HashBucket(None)}))
    refuses(lambda: HashQuery(4, (None, None)))
    refuses(lambda: scan({KeyRecord(3, 6): 1}, None))
    refuses(lambda: scan((KeyRecord(5, 1),), None))
    refuses(lambda: scan(LyingList([KeyRecord(50, 1)]), None))
    refuses(lambda: scan([{"value_c38": 3}], None))
    refuses(lambda: scan([KeyRecord(5, 1)], LinearQuery(7)))
    refuses(lambda: scan([KeyRecord(5, 1)],
                         LinearQuery(ChainEntry(KeyRecord(0, 9), 7))))
    refuses(lambda: scan([KeyRecord(3, 6)],
                         HashQuery(4, [None, None, 7, None])))
    refuses(lambda: scan([KeyRecord(3, 10)],
                         HashQuery(4, [None, None,
                                       HashBucket(ChainEntry(
                                           KeyRecord(0, 6),
                                           ChainEntry({"k": 1}))),
                                       None])))
    # Post-construction mutation is re-read at native shape.
    mutated = KeyRecord(50, 1)
    mutated.value_c38 = 1.5
    refuses(lambda: scan([mutated], None))
    query = HashQuery(4, [None] * 4)
    query.divisor = 4.5
    refuses(lambda: scan([KeyRecord(3, 6)], query))
    query.buckets = {2: HashBucket(None)}
    query.divisor = 4
    refuses(lambda: scan([KeyRecord(3, 6)], query))
    # The caller reads its field and flag byte as exact ints; the
    # zero-flag arm still never reads the scan list or record.
    refuses(lambda: caller_min(False, 42.5, None, None))
    refuses(lambda: caller_min(1.5, 42, [KeyRecord(5, 1)], 7))
    refuses(lambda: caller_min(LyingInt(256), 42, None, None))
    refuses(lambda: caller_min(True, 9, [KeyRecord(5, 1)], 3.5))
    # Subclass spellings of the modelled objects refuse: a
    # property value_c38/head could answer differently at the
    # match read and the minimum read.
    class SubRecord(KeyRecord):
        pass
    class SubEntry(ChainEntry):
        pass
    class SubLinear(LinearQuery):
        pass
    class SubHash(HashQuery):
        pass
    class SubBucket(HashBucket):
        pass
    refuses(lambda: scan([SubRecord(5, 1)], None))
    refuses(lambda: scan([KeyRecord(5, 1)],
                         LinearQuery(SubEntry(KeyRecord(0, 9)))))
    refuses(lambda: scan([KeyRecord(5, 1)], SubLinear(None)))
    refuses(lambda: scan([KeyRecord(3, 6)],
                         SubHash(4, [None] * 4)))
    refuses(lambda: scan([KeyRecord(3, 6)],
                         HashQuery(4, [None, None,
                                       SubBucket(ChainEntry(
                                           KeyRecord(0, 6))),
                                       None])))
    assert caller_min(False, 42, None, None) == 42
    assert scan([KeyRecord(9, 1), KeyRecord(4, 2)], None) == 4



def test_deleted_slots_refuse():
    # A modelled record whose slot was deleted after construction
    # must refuse with ValueError, not crash mid-walk with a raw
    # AttributeError.
    def refuses(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("expected ValueError for deleted slot")

    record = KeyRecord(5, 1)
    del record.value_c38
    refuses(lambda: scan([record], None))
    record = KeyRecord(5, 6)
    del record.key_id
    refuses(lambda: scan([record], HashQuery(4, [None] * 4)))
    query = LinearQuery(ChainEntry(KeyRecord(0, 9)))
    del query.head
    refuses(lambda: scan([KeyRecord(5, 1)], query))
    entry = ChainEntry(KeyRecord(0, 9))
    del entry.nxt
    refuses(lambda: scan([KeyRecord(5, 1)], LinearQuery(entry)))
    entry = ChainEntry(KeyRecord(0, 9))
    del entry.key
    refuses(lambda: scan([KeyRecord(5, 1)], LinearQuery(entry)))
    query = HashQuery(4, [None] * 4)
    del query.divisor
    refuses(lambda: scan([KeyRecord(5, 6)], query))
    query = HashQuery(4, [None] * 4)
    del query.buckets
    refuses(lambda: scan([KeyRecord(5, 6)], query))
    bucket = HashBucket(ChainEntry(KeyRecord(0, 6)))
    del bucket.head
    refuses(lambda: scan([KeyRecord(5, 6)],
                         HashQuery(4, [None, None, bucket, None])))
    assert scan([KeyRecord(9, 1), KeyRecord(4, 2)], None) == 4


def test_match_direct_requires_exact_key_record_and_rejects_cycles():
    import min_scan_115 as _m

    class SubKey(KeyRecord):
        pass

    sub = SubKey(10, key_id=1)
    rec = KeyRecord(10, key_id=1)
    lin = LinearQuery(ChainEntry(rec))
    hq = HashQuery(4, [None, HashBucket(ChainEntry(rec)), None, None])
    for fn, q in ((_m.match_linear, lin), (_m.match_hash, hq)):
        for bad in (sub, object()):
            try:
                fn(bad, q)
            except ValueError:
                pass
            else:
                raise AssertionError("expected ValueError for %r" % (bad,))

    # Cycles in linear and hash chains must refuse instead of looping forever.
    e1 = ChainEntry(KeyRecord(1, key_id=1))
    e2 = ChainEntry(KeyRecord(2, key_id=5), e1)
    e1.nxt = e2
    for fn, q in (
        (_m.match_linear, LinearQuery(e1)),
        (_m.match_hash, HashQuery(4, [None, HashBucket(e1), None, None])),
    ):
        try:
            fn(rec, q)
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError on cyclic chain")


TESTS = [v for k, v in sorted(globals().items())
         if k.startswith("test_")]

if __name__ == "__main__":
    for fn in TESTS:
        fn()
        print("PASS", fn.__name__)
    print("ALL %d TESTS PASSED" % len(TESTS))
