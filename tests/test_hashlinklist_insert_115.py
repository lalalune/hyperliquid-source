"""Tests for tools/hashlinklist_insert_115.py.

The hash vectors are cross-checked by an independent second
transcription of 0x61c38a0 written directly from the disassembly
in this file (reference_hash64); the model and the reference must
agree on every length class. The hash has no executable oracle on
this VM (no cargo/rustc, no harness for the node binary), so the
two transcriptions plus the byte-for-byte excerpt check in the
packet's verify.py are the grounding; both were written from the
same disassembly and are stated as such.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

import pytest

from hashlinklist_insert_115 import (
    ChainExhausted,
    CountNode,
    HashLinkListRep,
    IndexNode,
    Record,
    compare_records,
    decode_varint32,
    encode_varint32,
    hash64,
    hex_encode,
    identity_transform,
    run_transform_chain,
)
import hashlinklist_insert_115 as packet

MASK = (1 << 64) - 1


def _mum(a, b):
    p = (a & MASK) * (b & MASK)
    return p & MASK, (p >> 64) & MASK


def _fin(x):
    y = (x ^ (x >> 37)) & MASK
    z = (y * 0x165667B19E3779F9) & MASK
    return (z ^ (z >> 32)) & MASK


def reference_hash64(data):
    """Independent transcription of 0x61c38a0, written from the
    disassembly (not imported from the model)."""
    n = len(data)
    if n > 128:
        raise ValueError("len > 128")
    if n == 0:
        return 0x5342C3010FE1DD04
    r64 = lambda o: int.from_bytes(data[o:o + 8], "little")
    r32 = lambda o: int.from_bytes(data[o:o + 4], "little")
    if n <= 3:
        v = (data[0] | (n << 24) | (data[n // 2] << 8)
             | (data[n - 1] << 16)) ^ 0x396CFEB8
        return _fin((v * 0x9E3779B185EBCA87) & MASK)
    if n <= 8:
        pre = (((r32(n - 4) << 32) | r32(0)) ^ 0xBE4BA423396CFEB8) & MASK
        t = pre ^ (pre >> 51)
        t = (t * 0x9E3779B1) & MASK
        t = (t + n) & MASK
        u = t ^ (t >> 47)
        return _fin((u * 0xC2B2AE3D27D4EB4F) & MASK)
    if n <= 16:
        a = r64(0) ^ 0xBE4BA423396CFEB8
        b = r64(n - 8) ^ 0x1CAD21F72C81017C
        # 0x61c38d3 (mov rcx,rax) precedes 0x61c38d6 (add rsi,rcx):
        # the multiplicand excludes the length.
        lo, hi = _mum(a, b)
        return _fin((a + n + b + (lo ^ hi)) & MASK)
    seed = (n * 0x9E3779B185EBCA87) & MASK
    if n > 96:
        lo1, hi1 = _mum(r64(0x30) ^ 0x3F349CE33F76FAA8,
                        r64(0x38) ^ 0x1D4F0BC7C7BBDCF9)
        lo2, hi2 = _mum(r64(n - 0x40) ^ 0x3159B4CD4BE0518A,
                        r64(n - 0x38) ^ 0x647378D9C97E9FC8)
        seed = (seed + (lo1 ^ hi1) + (lo2 ^ hi2)) & MASK
    if n > 64:
        lo1, hi1 = _mum(r64(0x20) ^ 0xCB00C391BB52283C,
                        r64(0x28) ^ 0xA32E531B8B65D088)
        lo2, hi2 = _mum(r64(n - 0x30) ^ 0x4EF90DA297486471,
                        r64(n - 0x28) ^ 0xD8ACDEA946EF1938)
        seed = (seed + (lo1 ^ hi1) + (lo2 ^ hi2)) & MASK
    if n > 32:
        lo1, hi1 = _mum(r64(0x10) ^ 0x78E5C0CC4EE679CB,
                        r64(0x18) ^ 0x2172FFCC7DD05A82)
        lo2, hi2 = _mum(r64(n - 0x20) ^ 0x8E2443F7744608B8,
                        r64(n - 0x18) ^ 0x4C263A81E69035E0)
        seed = (seed + (lo1 ^ hi1) + (lo2 ^ hi2)) & MASK
    lo1, hi1 = _mum(r64(8) ^ 0x1CAD21F72C81017C, r64(0) ^ 0xBE4BA423396CFEB8)
    lo2, hi2 = _mum(r64(n - 8) ^ 0x1F67B3B7A4A44072,
                    r64(n - 16) ^ 0xDB979083E96DD4DE)
    return _fin(((hi1 ^ lo1) + (hi2 ^ lo2) + seed) & MASK)


# ---------------------------------------------------------------- varint32

@pytest.mark.parametrize("value", [0, 1, 63, 127, 128, 300, 16383, 16384,
                                   2 ** 21 - 1, 2 ** 28 - 1])
def test_varint32_round_trip(value):
    enc = encode_varint32(value)
    assert len(enc) <= 5
    got, end = decode_varint32(enc)
    assert (got, end) == (value, len(enc))


def test_varint32_single_byte_fast_path():
    # A byte with the high bit clear is the value itself; the host
    # takes this path without calling the decoder.
    assert decode_varint32(bytes([0x05])) == (5, 1)
    assert decode_varint32(bytes([0x7F])) == (0x7F, 1)


def test_varint32_limit_failure():
    # Truncated varint at the 5-byte limit: the decoder returns 0
    # and leaves the out slot untouched (the host pre-zeroes it).
    buf = bytes([0x80, 0x80, 0x80, 0x80, 0x80])
    assert decode_varint32(buf, 0, 5) == (0, 0)
    # Start already at the limit.
    assert decode_varint32(buf, 5, 5) == (0, 5)


def test_varint32_shift_cap():
    # Five continuation bytes push the shift past 28: failure.
    buf = bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
    assert decode_varint32(buf, 0, 5) == (0, 0)
    # Four continuation bytes plus a terminal byte succeeds: the
    # shift reaches exactly 28, which is not past the cap. The
    # result is a dword, so fifth-byte bits above bit 31 wrap
    # out instead of widening the value past 2**32 - 1.
    assert decode_varint32(bytes([0xFF, 0xFF, 0xFF, 0xFF, 0x7F]), 0, 5) == (
        0xFFFFFFFF, 5)
    assert decode_varint32(bytes([0x80, 0x80, 0x80, 0x80, 0x10]), 0, 5) == (
        0, 5)


def test_record_encoding():
    rec = Record(b"hello")
    assert rec.encoded == encode_varint32(5) + b"hello"
    value, end = decode_varint32(rec.encoded, 0, 5)
    assert (value, end) == (5, 1)
    assert rec.encoded[end:] == b"hello"


# ---------------------------------------------------------------- hash64

@pytest.mark.parametrize("length", [0, 1, 2, 3, 4, 5, 8, 9, 15, 16, 17,
                                    24, 32, 33, 48, 64, 65, 80, 96, 97,
                                    112, 128])
def test_hash64_matches_reference(length):
    data = bytes((i * 37 + 11) & 0xFF for i in range(length))
    assert hash64(data) == reference_hash64(data)


def test_hash64_empty_constant():
    assert hash64(b"") == 0x5342C3010FE1DD04


def test_hash64_deterministic_and_spread():
    a = hash64(b"rocksdb")
    b = hash64(b"rocksdb")
    c = hash64(b"rocksdb!")
    assert a == b and a != c
    assert 0 <= a <= MASK


def test_hash64_over_128_is_boundary():
    with pytest.raises(ValueError):
        hash64(bytes(129))


# ---------------------------------------------------------------- hex encode

def test_hex_encode_uppercase():
    assert hex_encode(bytes([0x00, 0xFF, 0x10, 0xAB])) == b"00FF10AB"
    assert hex_encode(b"") == b""


def test_hex_encode_raw_copy():
    assert hex_encode(bytes([0x00, 0xFF]), uppercase=False) == bytes([0x00, 0xFF])


# ---------------------------------------------------------------- transform chain

def test_chain_level_arithmetic():
    seen = {}

    def terminal(pair):
        seen["pair"] = pair
        return pair

    key = bytes(range(24))
    # One canonical hop, then the terminal at index 1: it receives
    # (key, len - 8*2).
    assert run_transform_chain([None, terminal], key) == (key, 8)
    assert seen["pair"] == (key, 8)
    # Terminal first: it receives (key, len - 8).
    assert run_transform_chain([terminal], key) == (key, 16)
    # Three canonical hops then the terminal: len - 8*4.
    long_key = bytes(range(40))
    assert run_transform_chain([None, None, None, terminal], long_key) == (
        long_key, 8)


def test_chain_identity_reference():
    key = bytes(range(24))
    out, length = run_transform_chain([None, identity_transform], key)
    assert (out, length) == (key, 8)


def test_chain_exhausted():
    with pytest.raises(ChainExhausted):
        run_transform_chain([None, None], b"0123456789abcdef")


def test_chain_thirteen_hop_unrolling():
    # The host unrolls 13 hops before calling the 13th node's slot;
    # the model walks the list, which is observationally identical.
    seen = {}

    def terminal(pair):
        seen["pair"] = pair
        return pair

    key = bytes(200)
    nodes = [None] * 13 + [terminal]
    run_transform_chain(nodes, key)
    assert seen["pair"] == (key, 200 - 8 * 14)


# ---------------------------------------------------------------- insert end to end

def _rep(**kw):
    kw.setdefault("transform_nodes", [identity_transform])
    return HashLinkListRep(bucket_count=1, **kw)


def _chain(rep, bucket=0):
    head = rep.buckets[bucket]
    out = []
    if isinstance(head, IndexNode):
        return [r.key for r in head.index]
    node = head.next if isinstance(head, CountNode) else head
    while node is not None:
        out.append(node.key)
        node = node.next
    return out


def test_insert_empty_bucket_then_wrap():
    rep = _rep()
    r1 = Record(b"aaa")
    assert rep.insert(r1) == ("empty-bucket", 0)
    assert rep.buckets[0] is r1 and r1.next is None
    r2 = Record(b"bbb")
    assert rep.insert(r2) == ("linked", 0)
    head = rep.buckets[0]
    assert isinstance(head, CountNode) and head.count == 2
    assert _chain(rep) == [b"aaa", b"bbb"]


def test_insert_ordered_splice():
    rep = _rep()
    for key in (b"mmm", b"aaa", b"zzz", b"bbb"):
        rep.insert(Record(key))
    assert _chain(rep) == [b"aaa", b"bbb", b"mmm", b"zzz"]


def test_insert_convert_threshold():
    rep = _rep(convert_threshold=3)
    paths = [rep.insert(Record(k)) for k in (b"a", b"b", b"c", b"d")]
    assert paths == [("empty-bucket", 0), ("linked", 0), ("linked", 0),
                     ("converted", 0)]
    head = rep.buckets[0]
    assert isinstance(head, IndexNode) and head.count == 4
    assert [r.key for r in head.index] == [b"a", b"b", b"c", b"d"]
    assert rep.insert(Record(b"e")) == ("sub-index-insert", 0)
    assert head.count == 5
    assert [r.key for r in head.index] == [b"a", b"b", b"c", b"d", b"e"]


def test_insert_log_threshold():
    seen = []

    def sink(bucket, count, hex_key):
        seen.append((bucket, count, hex_key))

    rep = _rep(convert_threshold=3, log_threshold=2, log_sink=sink)
    rep.insert(Record(b"a"))
    rep.insert(Record(b"b"))
    # Third insert: pre-insert count 2 == log threshold 2, so the
    # log fires with the hex-encoded key, then the insert proceeds.
    rep.insert(Record(b"key42"))
    assert seen == [(0, 2, b"6B65793432")]
    # The fourth insert converts (pre-insert count 3 == threshold).
    assert rep.insert(Record(b"d")) == ("converted", 0)


def test_wrapped_slot_length_selects_bucket_and_bounds_logged_key():
    # The host decodes record+8..record+13 for hashing (0x605f76c)
    # and again for hex logging (0x605fc81). Record takes a decoded key.
    key = bytes.fromhex("01 ab cd ef 00 00 00 00")
    slot = bytes(8) + bytes.fromhex("88 80 80 80 70") + key + b"!?"
    length, start = decode_varint32(slot, 8, 13)
    assert start == 13
    record = Record(slot[start:start + length])

    # The identity terminal sees length 8 - 8. The zero-length hash
    # at 0x61c3aa6 maps to bucket 5 of 16. Logging uses all eight bytes.
    logged = []
    rep = HashLinkListRep(16, log_threshold=2, terminal=identity_transform,
                          log_sink=lambda *args: logged.append(args))
    rep.insert(Record(bytes(8)))
    rep.insert(Record(bytes([255]) * 8))
    assert rep.insert(record) == ("linked", 5)
    assert logged == [(5, 2, b"01ABCDEF00000000")]


def test_insert_log_disabled_when_threshold_nonpositive():
    seen = []
    rep = _rep(convert_threshold=3, log_threshold=0,
               log_sink=lambda *a: seen.append(a))
    for k in (b"a", b"b", b"c", b"d"):
        rep.insert(Record(k))
    assert seen == []


def test_bucket_index_uses_transformed_key():
    # With a canonical hop before the terminal, the transformed
    # length is 8 shorter, so the hash (and usually the bucket)
    # differs from the no-hop chain.
    key = bytes(range(32))
    rep_plain = HashLinkListRep(bucket_count=64,
                                transform_nodes=[identity_transform])
    rep_hop = HashLinkListRep(bucket_count=64,
                              transform_nodes=[None, identity_transform])
    b_plain, t_plain = rep_plain._bucket_index(key)
    b_hop, t_hop = rep_hop._bucket_index(key)
    # _bucket_index returns the transformed key bytes, already
    # sliced to the transformed length: len - 8*1 / len - 8*2.
    assert t_plain == key[:24]
    assert t_hop == key[:16]
    # The two transformed keys hash differently, so the bucket
    # selection differs in general; the exact bucket is checked
    # against the multiply-high formula below.
    assert hash64(t_plain) != hash64(t_hop)
    # Bucket is (count * hash) >> 64.
    h = hash64(t_plain)
    assert b_plain == ((64 * h) >> 64)


def test_bucket_spread():
    rep = HashLinkListRep(bucket_count=16,
                          transform_nodes=[identity_transform])
    # 16-byte keys: the terminal receives them at length 8, so the
    # hash input is non-empty (an 8-byte key would transform to
    # length 0 and hash to the empty constant).
    buckets = {rep._bucket_index(bytes([i]) * 16)[0] for i in range(32)}
    assert len(buckets) > 1


def test_convert_threshold_clamped_to_three():
    rep = _rep(convert_threshold=1)
    assert rep.convert_threshold == 3


def test_thresholds_and_counts_are_32bit_dwords():
    # ctor 0x605eb76..0x605ebaf: convert_threshold (+0x20) is clamped
    # unsigned in 32 bits (cmp %edx,%eax; cmovb %edx,%eax; mov %eax,0x20(%rbx)).
    rep = _rep(convert_threshold=(1 << 32) + 1)
    assert rep.convert_threshold == 3
    rep_hi = _rep(convert_threshold=(1 << 32) + 5)
    assert rep_hi.convert_threshold == 5

    # host 0x605fa52..0x605fa57: log_threshold (+0x40) is tested as signed
    # int32 (mov 0x40(%rbx),%eax; test %eax,%eax; jle), so 0x80000000 is
    # negative (-2**31) and disables logging; (1<<32)+2 wraps to +2.
    rep_neg = _rep(log_threshold=0x80000000)
    assert rep_neg.log_threshold == -(1 << 31)
    seen = []
    rep_wrap = _rep(convert_threshold=4, log_threshold=(1 << 32) + 2,
                    log_sink=lambda *a: seen.append(a))
    assert rep_wrap.log_threshold == 2
    rep_wrap.insert(Record(b"a"))
    rep_wrap.insert(Record(b"b"))
    rep_wrap.insert(Record(b"c"))
    assert len(seen) == 1 and seen[0][1] == 2

    # host 0x605fa7e..0x605fa89, 0x605fb30..0x605fb43, 0x605fb8d..0x605fba8:
    # CountNode.count and IndexNode.count increment as 32-bit dwords.
    rep_cnt = _rep(convert_threshold=5)
    rep_cnt.insert(Record(b"a"))
    rep_cnt.insert(Record(b"b"))
    rep_cnt.buckets[0].count = 0xFFFFFFFF
    rep_cnt.insert(Record(b"c"))
    assert rep_cnt.buckets[0].count == 0

    rep_idx = _rep(convert_threshold=0xFFFFFFFF)
    rep_idx.insert(Record(b"a"))
    rep_idx.insert(Record(b"b"))
    rep_idx.buckets[0].count = 0xFFFFFFFF
    assert rep_idx.insert(Record(b"c")) == ("converted", 0)
    assert rep_idx.buckets[0].count == 0
    rep_idx.buckets[0].count = 0xFFFFFFFF
    assert rep_idx.insert(Record(b"d")) == ("sub-index-insert", 0)
    assert rep_idx.buckets[0].count == 0


def test_native_width_exactness():
    for make in (lambda: hash64("abc"),
                 lambda: hash64([1, 2]),
                 lambda: encode_varint32(True),
                 lambda: decode_varint32(b"\x01", start=-1),
                 lambda: decode_varint32(b"\x01", limit=True),
                 lambda: hex_encode(b"\xab", uppercase=1.0),
                 lambda: Record("key"),
                 lambda: HashLinkListRep(bucket_count=True),
                 lambda: HashLinkListRep(bucket_count=0),
                 lambda: CountNode(None, count=1.0)):
        try:
            make()
        except ValueError:
            pass
        else:
            raise AssertionError("accepted non-exact spelling")
    assert hex_encode(b"\xab", uppercase=0x100) == b"\xab"
    assert encode_varint32((1 << 32) + 1) == encode_varint32(1)
    # Transform length range, stored-field re-reads, signed wrap.
    for bad_len in (99,):
        rep = HashLinkListRep(
            4, terminal=lambda pair, n=bad_len: (b"abc", n))
        try:
            rep.insert(Record(b"abc"))
        except ValueError:
            pass
        else:
            raise AssertionError("bad transformed length accepted")
    rep = HashLinkListRep(4, terminal=identity_transform)
    rep.bucket_count = True
    try:
        rep.insert(Record(b"abc"))
    except ValueError:
        pass
    else:
        raise AssertionError("bool stored bucket_count accepted")
    assert HashLinkListRep(4, log_threshold=1 << 100).log_threshold == 0
    # Negative tlen (short key past canonical hops) hashes the
    # empty prefix, not all-but-the-last byte.
    rep = HashLinkListRep(4, terminal=lambda pair: (b"1234567", -1))
    bucket, prefix = rep._bucket_index(b"1234567")
    assert prefix == b""
    assert bucket == ((4 * hash64(b"")) >> 64) & MASK


def test_strided_or_multidim_buffer_refused():
    # tobytes() compacts a strided view and flattens a 2-D one:
    # hash64/hex_encode would run over bytes the caller never
    # supplied (b"aXbX"[::2] hashed/encoded as b"ab").
    from array import array
    for bad in (memoryview(bytearray(b"aXbX"))[::2],
                memoryview(bytearray(b"ab"))[::-1],
                memoryview(array("B", b"abcd")).cast("B", [2, 2])):
        for make in (lambda bad=bad: hash64(bad),
                     lambda bad=bad: hex_encode(bad),
                     lambda bad=bad: Record(bad)):
            try:
                make()
            except ValueError:
                pass
            else:
                raise AssertionError("strided/multi-dim buffer accepted")
    assert hash64(memoryview(b"ab")) == hash64(b"ab")
    assert hex_encode(memoryview(b"\xab")) == b"AB"


def test_buffer_subclasses_refused():
    # _bytes_like gated on isinstance, so bytes/bytearray
    # subclasses spelled the native buffer through hash64,
    # hex_encode, Record, the comparator and the varint decoder,
    # while the sibling hash64_61c38a0_115 model of the same
    # 0x61c38a0 hash refuses them. Exact buffers hash as before.
    class SubBytes(bytes):
        pass

    class SubBytearray(bytearray):
        pass

    for bad in (SubBytes(b"ab"), SubBytearray(b"ab")):
        for make in (lambda bad=bad: hash64(bad),
                     lambda bad=bad: hex_encode(bad),
                     lambda bad=bad: Record(bad),
                     lambda bad=bad: compare_records(bad, b"ab"),
                     lambda bad=bad: decode_varint32(bad)):
            try:
                make()
            except ValueError:
                pass
            else:
                raise AssertionError("buffer subclass accepted: %r" % (bad,))
    assert hash64(b"ab") == hash64(bytearray(b"ab"))
    assert hash64(memoryview(b"ab")) == hash64(b"ab")
    assert Record(b"ab").key == b"ab"


def test_deleted_modelled_fields_refuse_cleanly():
    # A field deleted after construction crashed raw with
    # AttributeError instead of refusing like every other
    # malformed spelling this model checks.
    def refuses(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("deleted field accepted")

    rec = Record(b"k")
    del rec.key
    refuses(lambda: rec.encoded)
    refuses(lambda: HashLinkListRep(4, terminal=identity_transform).insert(rec))
    for name in ("transform_nodes", "bucket_count", "buckets"):
        rep = HashLinkListRep(4, terminal=identity_transform)
        delattr(rep, name)
        refuses(lambda r=rep: r.insert(Record(b"k")))
    # Chain-head fields, read on the second insert into a bucket.
    for name in ("count", "convert_threshold", "log_threshold"):
        rep = HashLinkListRep(1, terminal=identity_transform)
        rep.insert(Record(b"a"))
        if name == "count":
            # A bare record heads the bucket until the second insert.
            rep.insert(Record(b"b"))
            del rep.buckets[0].count
        else:
            delattr(rep, name)
        refuses(lambda r=rep: r.insert(Record(b"b")))
    rep = HashLinkListRep(1, log_threshold=1, terminal=identity_transform,
                          log_sink=lambda *a: None)
    rep.insert(Record(b"a"))
    del rep.log_sink
    refuses(lambda: rep.insert(Record(b"b")))
    # A converted bucket's index/count and a chained record's key.
    rep = HashLinkListRep(1, terminal=identity_transform)
    for k in (b"a", b"b", b"c", b"d"):
        rep.insert(Record(k))
    head = rep.buckets[0]
    del head.index
    refuses(lambda: rep.insert(Record(b"e")))
    rep = HashLinkListRep(1, terminal=identity_transform)
    for k in (b"a", b"b", b"c", b"d"):
        rep.insert(Record(k))
    del rep.buckets[0].count
    refuses(lambda: rep.insert(Record(b"e")))
    # Intact control still inserts.
    rep = HashLinkListRep(1, terminal=identity_transform)
    assert rep.insert(Record(b"a"))[0] == "empty-bucket"


def test_respelled_stored_field_keys_refuse_cleanly():
    # A str-subclass key hash-equal to a field name is not
    # that field: respelled read fields refuse like deleted
    # ones, while fields never read on an arm stay unread.
    class Resp(str):
        pass

    def respell(obj, field):
        obj.__dict__[Resp(field)] = obj.__dict__.pop(field)

    def refuses(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("respelled field accepted")

    rec = Record(b"k")
    respell(rec, "key")
    refuses(lambda: rec.encoded)
    refuses(lambda: HashLinkListRep(4, terminal=identity_transform).insert(rec))
    for name in ("transform_nodes", "bucket_count", "buckets"):
        rep = HashLinkListRep(4, terminal=identity_transform)
        respell(rep, name)
        refuses(lambda r=rep: r.insert(Record(b"k")))
    # Chain-head fields, read on the second insert into a bucket.
    for name in ("convert_threshold", "log_threshold"):
        rep = HashLinkListRep(1, terminal=identity_transform)
        rep.insert(Record(b"a"))
        respell(rep, name)
        refuses(lambda r=rep: r.insert(Record(b"b")))
    rep = HashLinkListRep(1, log_threshold=1, terminal=identity_transform,
                          log_sink=lambda *a: None)
    rep.insert(Record(b"a"))
    respell(rep, "log_sink")
    refuses(lambda: rep.insert(Record(b"b")))
    # A chain head's count and a chained record's key.
    rep = HashLinkListRep(1, terminal=identity_transform)
    rep.insert(Record(b"a"))
    rep.insert(Record(b"b"))
    respell(rep.buckets[0], "count")
    refuses(lambda: rep.insert(Record(b"c")))
    rep = HashLinkListRep(1, terminal=identity_transform)
    rep.insert(Record(b"a"))
    rep.insert(Record(b"b"))
    respell(rep.buckets[0].next, "key")
    refuses(lambda: rep.insert(Record(b"c")))
    # A converted bucket's index/count.
    for name in ("index", "count"):
        rep = HashLinkListRep(1, terminal=identity_transform)
        for k in (b"a", b"b", b"c", b"d"):
            rep.insert(Record(k))
        respell(rep.buckets[0], name)
        refuses(lambda r=rep: r.insert(Record(b"e")))
    # log_sink under a nonpositive threshold and a fresh
    # record's next on the empty-bucket arm stay unread.
    rep = HashLinkListRep(1, terminal=identity_transform)
    rep.insert(Record(b"a"))
    respell(rep, "log_sink")
    assert rep.insert(Record(b"b"))[0] == "linked"
    rec = Record(b"a")
    respell(rec, "next")
    rep = HashLinkListRep(1, terminal=identity_transform)
    assert rep.insert(rec)[0] == "empty-bucket"

def test_deleted_module_fields_refused():
    cases = [
        ('MASK', lambda: packet.hash64(b'')),
        ('M32', lambda: packet.encode_varint32(1)),
        ('_bytes_like', lambda: packet.hex_encode(b'a')),
        ('_exact', lambda: packet.HashLinkListRep(1)),
    ]
    for field, call in cases:
        saved = getattr(packet, field)
        delattr(packet, field)
        try:
            with pytest.raises(ValueError, match='missing field'):
                call()
        finally:
            setattr(packet, field, saved)


def test_zero_pointer_qwords_in_insert():
    # 0x605fa19 / 0x605fa97 / 0x605fac1 / 0x605fbb0 / 0x5fceff8 test 64-bit pointers against 0.
    for zero_ptr in (0, 1 << 64):
        hll = HashLinkListRep(4, convert_threshold=3, log_threshold=1, terminal=identity_transform, log_sink=zero_ptr)
        hll.buckets = [zero_ptr] * 4
        r1 = Record(b"alpha")
        kind1, b = hll.insert(r1)
        assert kind1 == "empty-bucket"
        r1.next = zero_ptr
        r2 = Record(b"beta")
        # Force same bucket to exercise bare-head wrap + chain splice with zero_ptr terminator.
        hll.buckets[hll._bucket_index(r2.key)[0]] = r1
        kind2, _ = hll.insert(r2)
        assert kind2 == "linked"


def test_cyclic_bucket_chain_refused_instead_of_hanging():
    rep = HashLinkListRep(1, convert_threshold=3,
                          terminal=identity_transform)
    a = Record(b"a" * 16)
    b = Record(b"b" * 16)
    assert rep.insert(a)[0] == "empty-bucket"
    assert rep.insert(b)[0] == "linked"
    b.next = a  # cycle a -> b -> a; splice walk never terminates
    with pytest.raises(ValueError, match="cyclic bucket chain"):
        rep.insert(Record(b"c" * 16))
    # Re-inserting a record already in the chain is the same cycle
    # in the making (it would splice the record into itself).
    rep2 = HashLinkListRep(1, terminal=identity_transform)
    rec = Record(b"x" * 16)
    assert rep2.insert(rec)[0] == "empty-bucket"
    with pytest.raises(ValueError, match="cyclic bucket chain"):
        rep2.insert(rec)
