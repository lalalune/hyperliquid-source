"""Tests for tools/key_value_lookup_115.py: node #115's key lookup
0x5d8cf70 and second-stage value lookup 0x5d8ce90 (RE-001).

Run from the repository root:
    python3 tests/test_key_value_lookup_115.py
Prints "checks pass" on success, else raises.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from key_value_lookup_115 import lookup, lookup_id, value_lookup

CHECKS = []


def check(name, actual, expected):
    if actual != expected:
        raise AssertionError("%s: got %r, want %r" % (name, actual, expected))
    CHECKS.append(name)


def check_raises(name, fn):
    try:
        fn()
    except ValueError:
        CHECKS.append(name)
        return
    raise AssertionError("%s: expected ValueError" % name)


def key_node(key, node_id, stored_hash, nxt=None):
    return {"next": nxt, "key": key, "id": node_id, "hash": stored_hash}


def value_node(node_id, value, nxt=None):
    return {"next": nxt, "id": node_id, "value": value}


def base_map(**overrides):
    m = {
        "count": 3,
        "small_head": None,
        "bucket_count": 4,
        "buckets": [None, None, None, None],
        "value_flag": 0,
        "value_head": None,
        "value_bucket_count": 4,
        "value_buckets": [None, None, None, None],
    }
    m.update(overrides)
    return m


def main():
    # Small path: linear scan, order matters.
    n3 = key_node(b"plum", 30, 0)
    n2 = key_node(b"pear", 20, 0, n3)
    n1 = key_node(b"apple", 10, 0, n2)
    m = base_map(small_head=n1)
    check("small hit first", lookup_id(m, b"apple", 0), 10)
    check("small hit later", lookup_id(m, b"pear", 0), 20)
    check("small hit last", lookup_id(m, b"plum", 0), 30)
    check("small miss", lookup_id(m, b"fig", 0), None)
    check("small same-length mismatch", lookup_id(m, b"applx", 0), None)
    check("small empty head", lookup_id(base_map(), b"apple", 0), None)

    # Small path, empty key: first length-zero node wins, no memcmp.
    e2 = key_node(b"", 22, 0)
    e1 = key_node(b"kiwi", 21, 0, e2)
    m = base_map(small_head=e1)
    check("small empty key", lookup_id(m, b"", 0), 22)
    check("small empty key miss",
          lookup_id(base_map(small_head=key_node(b"kiwi", 21, 0)), b"", 0), None)

    # Hash path: bucket index = hash % count; segment rule.
    # hash 13 % 4 = 1. Nodes in bucket 1: hash 13 (match), then
    # hash 9 (9 % 4 = 1, same segment, different hash), then a
    # node with hash 10 (10 % 4 = 2, segment ends).
    seg_end = key_node(b"apple", 99, 10)
    other = key_node(b"apple", 98, 9, seg_end)
    hit = key_node(b"apple", 42, 13, other)
    m = base_map(count=21, buckets=[None, {"next": hit}, None, None])
    check("hash hit first", lookup_id(m, b"apple", 13), 42)
    # Same key bytes but a different supplied hash: no node has it.
    check("hash mismatch", lookup_id(m, b"apple", 14), None)
    # Hash matches a later node in the same segment.
    later = key_node(b"apple", 55, 9, seg_end)
    first = key_node(b"berry", 44, 13, later)
    m = base_map(count=21, buckets=[None, {"next": first}, None, None])
    check("hash hit later", lookup_id(m, b"apple", 9), 55)
    # The segment ends before a node whose stored hash equals the
    # sought hash but sits past a foreign-bucket node: the scan
    # advances from a same-bucket node (hash 13) to a foreign one
    # (hash 10, bucket 2) and stops there, never reaching the
    # matching node behind it.
    past = key_node(b"apple", 77, 9)
    foreign = key_node(b"berry", 66, 10, past)
    first_seg = key_node(b"berry", 44, 13, foreign)
    m = base_map(count=21, buckets=[None, {"next": first_seg}, None, None])
    check("hash segment end", lookup_id(m, b"apple", 9), None)
    # Empty bucket slot and empty-key hash hit (no memcmp).
    check("hash empty slot", lookup_id(base_map(count=21), b"apple", 13), None)
    ehit = key_node(b"", 33, 13)
    m = base_map(count=21, buckets=[None, {"next": ehit}, None, None])
    check("hash empty key", lookup_id(m, b"", 13), 33)
    # Hash matches but the length differs: not a match.
    lhit = key_node(b"apples", 44, 13)
    m = base_map(count=21, buckets=[None, {"next": lhit}, None, None])
    check("hash length mismatch", lookup_id(m, b"apple", 13), None)
    # Threshold: count exactly 20 stays on the small path even
    # when a bucket entry exists.
    m = base_map(count=20, small_head=n1,
                 buckets=[None, {"next": hit}, None, None])
    check("threshold 20 small", lookup_id(m, b"pear", 13), 20)

    # Value lookup, small path.
    v3 = value_node(30, 0x7000)
    v2 = value_node(20, 0x6000, v3)
    v1 = value_node(10, 0x5000, v2)
    m = base_map(value_head=v1)
    check("value small hit", value_lookup(m, 20), 0x6000)
    check("value small miss", value_lookup(m, 99), 0)
    check("value small empty", value_lookup(base_map(), 10), 0)
    vz = value_node(10, 0)
    check("value small zero value", value_lookup(base_map(value_head=vz), 10), 0)

    # Value lookup, bucketed path: id 21 % 4 = 1.
    vend = value_node(21, 0x9000)
    vother = value_node(25, 0x8000, vend)  # 25 % 4 = 1, same segment
    vfirst = value_node(17, 0x7000, vother)  # 17 % 4 = 1
    m = base_map(value_flag=1,
                 value_buckets=[None, {"next": vfirst}, None, None])
    check("value bucketed hit later", value_lookup(m, 25), 0x8000)
    check("value bucketed hit last", value_lookup(m, 21), 0x9000)
    check("value bucketed miss", value_lookup(m, 29), 0)
    check("value bucketed empty slot", value_lookup(base_map(value_flag=1), 21), 0)
    # Segment ends before a matching id past a foreign-bucket node:
    # advancing from a same-bucket node (id 17, bucket 1) to a
    # foreign one (id 22, bucket 2) stops the scan, never
    # reaching the matching node behind it.
    past_v = value_node(21, 0x9000)
    foreign_v = value_node(22, 0x8000, past_v)  # 22 % 4 = 2
    first_v = value_node(17, 0x7000, foreign_v)  # 17 % 4 = 1
    m = base_map(value_flag=1,
                 value_buckets=[None, {"next": first_v}, None, None])
    check("value bucketed segment end", value_lookup(m, 21), 0)

    # End to end: key -> id -> value; a miss returns 0 without
    # consulting the value side at all.
    m = base_map(small_head=n1, value_head=v1)
    check("end to end small", lookup(m, b"pear", 0), 0x6000)
    check("end to end miss", lookup(m, b"fig", 0), 0)
    m = base_map(count=21, buckets=[None, {"next": hit}, None, None],
                 value_flag=1,
                 value_buckets=[None, {"next": value_node(42, 0xABCD)}, None, None])
    # 42 % 4 = 2, so put the value node in bucket 2 instead.
    m["value_buckets"] = [None, None, {"next": value_node(42, 0xABCD)}, None]
    check("end to end hash+bucketed", lookup(m, b"apple", 13), 0xABCD)

    # Native field widths. The count at map+0x18 is a qword
    # compared unsigned against 20 (cmpq $0x14,0x18(%rdi); ja at
    # 0x5d8cf88): -1 is the all-ones qword and takes the hash
    # path, while 2**64 + 3 reads back as 3 and stays small.
    m = base_map(count=-1, buckets=[None, {"next": hit}, None, None])
    check("count qword all-ones hash path", lookup_id(m, b"apple", 13), 42)
    m = base_map(count=2 ** 64 + 3, small_head=n1,
                 buckets=[None, {"next": hit}, None, None])
    check("count qword wraps small", lookup_id(m, b"pear", 13), 20)

    # The computed hash (rax from _Hash_bytes), the stored hash
    # at node+0x30 (mov 0x30(%rbx),%rcx; cmp %rcx,%r14 at
    # 0x5d8d05f) and the bucket count at map+0x08 (div %rbp at
    # 0x5d8d023) are all qwords.
    m = base_map(count=21, buckets=[None, {"next": hit}, None, None])
    check("computed hash qword", lookup_id(m, b"apple", 2 ** 64 + 13), 42)
    wide_hit = key_node(b"apple", 42, 2 ** 64 + 13)
    m = base_map(count=21, buckets=[None, {"next": wide_hit}, None, None])
    check("stored hash qword", lookup_id(m, b"apple", 13), 42)
    m = base_map(count=21, bucket_count=2 ** 64 + 4,
                 buckets=[None, {"next": hit}, None, None])
    check("bucket count qword", lookup_id(m, b"apple", 13), 42)

    # The value flag at map+0x50 is a qword (cmpq $0x0,0x50(%rdi)
    # at 0x5d8ce94): 2**64 reads back as zero, the small path.
    # The value bucket count at map+0x40 is likewise a qword
    # (div %r9 at 0x5d8ced0).
    m = base_map(value_flag=2 ** 64, value_head=v1)
    check("value flag qword wraps zero", value_lookup(m, 20), 0x6000)
    m = base_map(value_flag=1, value_bucket_count=2 ** 64 + 4,
                 value_buckets=[None, {"next": vfirst}, None, None])
    check("value bucket count qword", value_lookup(m, 21), 0x9000)

    # The successor id in the bucketed segment check is loaded
    # as a dword (mov 0x8(%r8),%edi at 0x5d8cef5, zero-extended
    # before div %r9): 2**32 + 21 reads back as 21, whose
    # bucket 21 % 3 = 0 keeps the segment going. Reading it at
    # full width gives (2**32 + 21) % 3 = 1 and stops early.
    seg_hit = value_node(2 ** 32 + 21, 0x9000)
    seg_first = value_node(18, 0x7000, seg_hit)  # 18 % 3 = 0
    m = base_map(value_flag=1, value_bucket_count=3,
                 value_buckets=[{"next": seg_first}, None, None])
    check("successor id dword segment", value_lookup(m, 21), 0x9000)

    # The value at node+0x10 is a qword pointer (mov
    # 0x10(%rcx),%rcx at 0x5d8cebd).
    m = base_map(value_head=value_node(10, -1))
    check("value qword all-ones", value_lookup(m, 10), (1 << 64) - 1)
    m = base_map(value_head=value_node(10, 2 ** 64 + 0x5000))
    check("value qword wraps", value_lookup(m, 10), 0x5000)

    # Guards: missing fields and degenerate bucket counts raise.
    check_raises("guard missing count", lambda: lookup_id({}, b"a", 0))
    check_raises("guard hash zero buckets",
                 lambda: lookup_id(base_map(count=21, bucket_count=0), b"a", 1))
    check_raises("guard value zero buckets",
                 lambda: value_lookup(base_map(value_flag=1, value_bucket_count=0), 1))
    check_raises("guard null first hash node",
                 lambda: lookup_id(base_map(count=21, buckets=[{"next": None}, None, None, None]), b"a", 0))
    check_raises("guard missing value flag",
                 lambda: value_lookup({"value_head": None}, 1))

    # Exactness: bool/float field values are rejected, not silently
    # aliased to 1/0 (bool is an int subclass; a float fails later
    # with a TypeError from the bit ops). Only out-of-range ints
    # wrap, as pinned by the native-width checks above.
    check_raises("exact count bool",
                 lambda: lookup_id(base_map(count=True, small_head=n1), b"apple", 0))
    check_raises("exact count float",
                 lambda: lookup_id(base_map(count=1.0, small_head=n1), b"apple", 0))
    check_raises("exact hash bool",
                 lambda: lookup_id(base_map(small_head=n1), b"apple", True))
    check_raises("exact hash float",
                 lambda: lookup_id(base_map(small_head=n1), b"apple", 1.0))
    check_raises("exact node id bool",
                 lambda: lookup_id(base_map(small_head=key_node(b"apple", True, 0)), b"apple", 0))
    check_raises("exact node hash bool",
                 lambda: lookup_id(base_map(count=21, buckets=[None, {"next": key_node(b"apple", 42, True)}, None, None]), b"apple", 13))
    check_raises("exact bucket count bool",
                 lambda: lookup_id(base_map(count=21, bucket_count=True, buckets=[None, {"next": hit}, None, None]), b"apple", 13))
    check_raises("exact wanted id bool",
                 lambda: value_lookup(base_map(value_head=v1), True))
    check_raises("exact value flag bool",
                 lambda: value_lookup(base_map(value_flag=True, value_head=v1), 20))
    check_raises("exact value id bool",
                 lambda: value_lookup(base_map(value_head=value_node(True, 0x5000)), True))
    check_raises("exact value bool",
                 lambda: value_lookup(base_map(value_head=value_node(10, True)), 10))
    check_raises("exact value bucket count bool",
                 lambda: value_lookup(base_map(value_flag=1, value_bucket_count=True, value_buckets=[None, {"next": vfirst}, None, None]), 21))

    # Cyclic chains fail fast instead of looping forever: the
    # small key chain, the small value chain, and both bucketed
    # segments (successors staying in the same bucket).
    cyc = key_node(b"pear", 20, 0)
    cyc["next"] = cyc
    check_raises("cyclic small key chain",
                 lambda: lookup_id(base_map(small_head=cyc), b"fig", 0))
    vcyc = value_node(20, 0x5000)
    vcyc["next"] = vcyc
    check_raises("cyclic small value chain",
                 lambda: value_lookup(base_map(value_head=vcyc), 99))
    # Hash 13 % 4 == bucket 1; the self-successor stays in bucket 1.
    hcyc = key_node(b"pear", 20, 13)
    hcyc["next"] = hcyc
    check_raises("cyclic hash key chain",
                 lambda: lookup_id(
                     base_map(count=21,
                              buckets=[None, {"next": hcyc}, None, None]),
                     b"fig", 13))
    # Id 21 % 4 == bucket 1; the self-successor stays in bucket 1.
    bcyc = value_node(21, 0x5000)
    bcyc["next"] = bcyc
    check_raises("cyclic bucketed value chain",
                 lambda: value_lookup(
                     base_map(value_flag=1,
                              value_buckets=[None, {"next": bcyc},
                                             None, None]),
                     25))

    # A zero pointer qword is null at every test/je (0x5d8cf93,
    # 0x5d8cfb3, 0x5d8cff3, 0x5d8d031, 0x5d8d043 in the key lookup;
    # 0x5d8ce9f, 0x5d8ceb3, 0x5d8cede, 0x5d8cef0 in the value
    # lookup): 0 misses exactly like None.
    for null in (None, 0, 1 << 64):
        check("null small head",
              lookup_id(base_map(small_head=null), b"fig", 0), None)
        check("null small successor",
              lookup_id(base_map(small_head=key_node(b"pear", 1, 0, null)),
                        b"fig", 0), None)
        check("null small successor, empty key",
              lookup_id(base_map(small_head=key_node(b"pear", 1, 0, null)),
                        b"", 0), None)
        check("null hash slot",
              lookup_id(base_map(count=21, buckets=[null] * 4),
                        b"fig", 13), None)
        check("null hash successor",
              lookup_id(base_map(count=21, buckets=[
                  None, {"next": key_node(b"pear", 1, 13, null)},
                  None, None]), b"fig", 13), None)
        check("null value head",
              value_lookup(base_map(value_head=null), 10), 0)
        check("null value successor",
              value_lookup(base_map(
                  value_head=value_node(10, 0x5000, null)), 11), 0)
        check("null value slot",
              value_lookup(base_map(value_flag=1,
                                    value_buckets=[null] * 4), 21), 0)
        check("null bucketed value successor",
              value_lookup(base_map(value_flag=1, value_buckets=[
                  None, {"next": value_node(21, 0x5000, null)},
                  None, None]), 25), 0)
        # The header's first node is dereferenced unchecked.
        check_raises("null first hash node",
                     lambda: lookup_id(base_map(
                         count=21, buckets=[{"next": null}] * 4), b"a", 0))
        check_raises("null first value node",
                     lambda: value_lookup(base_map(
                         value_flag=1,
                         value_buckets=[{"next": null}] * 4), 1))

    # Exact container shapes: maps, nodes, headers and value
    # nodes are plain dicts and bucket arrays plain lists. A
    # dict subclass spells fields through __getitem__, a str
    # node key silently misses, and missing node fields crash
    # with a raw KeyError instead of the model's ValueError.
    class LyingDict(dict):
        def __getitem__(self, k):
            return self._spell[k]

        def __contains__(self, k):
            return k in self._spell

    class LyingList(list):
        def __len__(self):
            return len(self._spell)

        def __getitem__(self, i):
            return self._spell[i]

    lying_map = LyingDict()
    lying_map._spell = base_map(small_head=key_node(b"apple", 999, 0))
    check_raises("exact lying map",
                 lambda: lookup_id(lying_map, b"apple", 0))
    lying_node = LyingDict()
    lying_node._spell = key_node(b"apple", 999, 0)
    check_raises("exact lying node",
                 lambda: lookup_id(base_map(small_head=lying_node),
                                   b"apple", 0))
    check_raises("exact str node key",
                 lambda: lookup_id(
                     base_map(small_head=key_node("apple", 10, 0)),
                     b"apple", 0))
    check_raises("exact str key argument",
                 lambda: lookup_id(base_map(small_head=n1), "apple", 0))
    check_raises("exact list key argument",
                 lambda: lookup_id(base_map(small_head=n1),
                                   [97, 112, 112, 108, 101], 0))
    # A bytes-like key argument still compares by bytes, and a
    # key argument on an empty chain stays unread.
    check("bytearray key argument",
          lookup_id(base_map(small_head=n1), bytearray(b"apple"), 0), 10)
    check("empty chain key unread", lookup_id(base_map(), "apple", 0), None)
    check_raises("exact node missing next",
                 lambda: lookup_id(
                     base_map(small_head={"key": b"fig", "id": 1,
                                          "hash": 0}),
                     b"apple", 0))
    check_raises("exact node missing key",
                 lambda: lookup_id(
                     base_map(small_head={"next": None, "id": 1,
                                          "hash": 0}),
                     b"apple", 0))
    check_raises("exact int node",
                 lambda: lookup_id(base_map(small_head=5), b"apple", 0))
    check_raises("exact none map", lambda: lookup_id(None, b"apple", 0))
    lying_buckets = LyingList()
    lying_buckets._spell = [None, {"next": hit}, None, None]
    check_raises("exact lying buckets",
                 lambda: lookup_id(base_map(count=21,
                                            buckets=lying_buckets),
                                   b"apple", 13))
    check_raises("exact dict buckets",
                 lambda: lookup_id(base_map(count=21,
                                            buckets={1: {"next": hit}}),
                                   b"apple", 13))
    lying_header = LyingDict()
    lying_header._spell = {"next": hit}
    check_raises("exact lying header",
                 lambda: lookup_id(
                     base_map(count=21,
                              buckets=[None, lying_header, None, None]),
                     b"apple", 13))
    check_raises("exact header missing next",
                 lambda: lookup_id(
                     base_map(count=21, buckets=[None, {}, None, None]),
                     b"apple", 13))
    # A tuple bucket array is the same exact shape and scans.
    check("tuple buckets scan",
          lookup_id(base_map(count=21,
                             buckets=(None, {"next": hit}, None, None)),
                    b"apple", 13), 42)
    check_raises("exact int value node",
                 lambda: value_lookup(base_map(value_head=5), 10))
    check_raises("exact value node missing value",
                 lambda: value_lookup(
                     base_map(value_head={"next": None, "id": 10}), 10))

    from array import array

    class LyingBytes(bytes):
        def __bytes__(self):
            return b"AB"

    check("lying bytes subclass key reads underlying bytes",
          lookup_id(base_map(small_head={"next": None, "key": b"AB",
                                         "id": 7, "hash": 0}),
                    LyingBytes(b"ZZ"), 0), None)
    check("bytes subclass key with matching bytes still hits",
          lookup_id(base_map(small_head={"next": None, "key": b"AB",
                                         "id": 7, "hash": 0}),
                    LyingBytes(b"AB"), 0), 7)
    check("exact bytearray key still matches",
          lookup_id(base_map(small_head={"next": None, "key": b"AB",
                                         "id": 7, "hash": 0}),
                    bytearray(b"AB"), 0), 7)

    # A strided/multi-dimensional view is not the key memcmp
    # reads: tobytes() compacts/flattens it, so AXBX[::2]
    # fabricated a hit on node key AB.
    _ab_map = base_map(small_head={"next": None, "key": b"AB",
                                   "id": 7, "hash": 0})
    check_raises("strided key view refused",
                 lambda: lookup_id(
                     _ab_map, memoryview(bytearray(b"AXBX"))[::2], 0))
    check_raises("reversed key view refused",
                 lambda: lookup_id(
                     _ab_map, memoryview(bytearray(b"BA"))[::-1], 0))
    check_raises("2d key view refused",
                 lambda: lookup_id(
                     _ab_map,
                     memoryview(array("B", b"AB")).cast("B", [1, 2]), 0))
    check_raises("strided node key view refused",
                 lambda: lookup_id(
                     base_map(small_head={
                         "next": None,
                         "key": memoryview(bytearray(b"AXBX"))[::2],
                         "id": 7, "hash": 0}), b"AB", 0))
    check("contiguous view key still hits",
          lookup_id(_ab_map, memoryview(b"AB"), 0), 7)

    # Field keys are exact str: a str-subclass key hash-equal to
    # a field name aliased the modelled record through the plain
    # lookup in _require, on both the map and node records.
    class FieldStr(str):
        pass

    check_raises("exact str-subclass map field keys",
                 lambda: lookup_id(
                     {FieldStr("count"): 3,
                      FieldStr("small_head"): key_node(b"apple", 10, 0)},
                     b"apple", 0))
    check_raises("exact str-subclass node field keys",
                 lambda: lookup_id(
                     base_map(small_head={FieldStr("next"): None,
                                          FieldStr("key"): b"apple",
                                          FieldStr("id"): 10,
                                          FieldStr("hash"): 0}),
                     b"apple", 0))
    check_raises("exact str-subclass value field keys",
                 lambda: value_lookup(
                     {FieldStr("value_flag"): 0,
                      FieldStr("value_head"): value_node(10, 0x5000)},
                     10))
    check("exact field keys still hit",
          lookup_id(base_map(small_head=key_node(b"apple", 10, 0)),
                    b"apple", 0), 10)

    # The buffer protocol does not read a subclass's storage:
    # a __buffer__ lie spelled a key the subclass never held,
    # so storage b"ZZ" presenting b"AB" fabricated a hit on
    # node key b"AB" (and vice versa on the node side).
    class BufferLieBytes(bytes):
        def __buffer__(self, flags):
            return memoryview(b"AB")

    class BufferLieBytearray(bytearray):
        def __buffer__(self, flags):
            return memoryview(b"AB")

    check("buffer-lie bytes key reads stored bytes",
          lookup_id(_ab_map, BufferLieBytes(b"ZZ"), 0), None)
    check("buffer-lie bytearray key reads stored bytes",
          lookup_id(_ab_map, BufferLieBytearray(b"ZZ"), 0), None)
    check("buffer-lie node key reads stored bytes",
          lookup_id(base_map(small_head={
                        "next": None, "key": BufferLieBytes(b"ZZ"),
                        "id": 7, "hash": 0}),
                    b"AB", 0), None)
    check("buffer-lie key still hits on stored bytes",
          lookup_id(base_map(small_head={
                        "next": None, "key": BufferLieBytes(b"ZZ"),
                        "id": 7, "hash": 0}),
                    b"ZZ", 0), 7)

    print("%d checks pass" % len(CHECKS))


if __name__ == "__main__":
    main()
