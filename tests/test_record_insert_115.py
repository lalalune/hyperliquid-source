"""Tests for tools/record_insert_115.py (run directly; no pytest
on this VM).

Usage (from the repository root):
    python3 tests/test_record_insert_115.py
"""

import sys
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import record_insert_115 as model

CHECKS = [0]


def check(cond, label):
    CHECKS[0] += 1
    if not cond:
        raise AssertionError("check failed: %s" % label)


def zero_hash(data, length, seed):
    return 0


def canonical_product():
    """A product whose vtable slot 0 is the forwarder and
    whose dispatch slots are all canonical."""
    return {
        "slot0": None,
        "inner_slot2": lambda size: bytearray(size),
        "slots": {0x08: lambda keybuf, *a: None,
                  0x10: "canonical", 0x18: "canonical",
                  0x20: "canonical", 0x28: "canonical",
                  0x30: "canonical", 0x38: "canonical",
                  0x40: "canonical"},
    }


def insert_args(**over):
    args = {
        "part1": (b"key", 3), "part2": (b"val", 3),
        "keypart": 42, "typ": 3, "direct": 0x1234,
        "protection": None, "flag": 0, "context": None,
        "counters": {"total": 0, "count": 0, "typed": 0},
        "hash64": zero_hash,
    }
    args.update(over)
    return args


def main():
    # Varint encode boundaries (0x61bd410).
    check(model.encode_varint32(0) == b"\x00", "varint 0")
    check(model.encode_varint32(0x7F) == b"\x7f", "varint 0x7f")
    check(model.encode_varint32(0x80) == b"\x80\x01", "varint 0x80")
    check(model.encode_varint32(0x3FFF) == b"\xff\x7f",
          "varint 0x3fff")
    check(model.encode_varint32(0x1FFFFF) == b"\xff\xff\x7f",
          "varint 0x1fffff")
    check(model.encode_varint32(0xFFFFFFF) == b"\xff\xff\xff\x7f",
          "varint 0xfffffff")
    for value in (0, 1, 0x7F, 0x80, 0x3FFF, 0x1FFFFF,
                  0xFFFFFFF, 0xFFFFFFFF):
        check(model.varint_len(value) ==
              len(model.encode_varint32(value)),
              "varint_len matches encode for %#x" % value)
    # 0x61bd410 reads the value at dword width (esi): out-of-dword
    # inputs encode as their low 32 bits, matching the decode mask.
    check(model.encode_varint32(-1) == b"\xff\xff\xff\xff\x0f",
          "varint -1 reads as 0xffffffff")
    check(model.encode_varint32(1 << 32) == b"\x00",
          "varint 2**32 reads as 0")
    check(model.encode_varint32((1 << 35) + 5) == b"\x05",
          "varint 2**35+5 reads as 5")
    for value in (-1, 1 << 32, (1 << 35) + 5):
        check(model.varint_len(value) ==
              len(model.encode_varint32(value)),
              "varint_len matches encode for %#x" % (value & 0xFFFFFFFF))
        check(model.decode_varint32(
            model.encode_varint32(value), 0) ==
            (value & 0xFFFFFFFF, model.varint_len(value)),
            "varint round-trips dword value %#x" % (value & 0xFFFFFFFF))
    check(model.decode_varint32(b"\x80\x01", 0) == (0x80, 2),
          "varint decode 0x80")
    check(model.decode_varint32(b"\x0b", 0) == (11, 1),
          "varint decode 11")
    check(model.decode_varint32(b"\x80", 0) is None,
          "varint decode truncated")

    # Hash32 (0x61c34a0): empty input returns the seed.
    check(model.hash32(b"", 0) == 0, "hash32 empty seed 0")
    check(model.hash32(b"", 5) == 5, "hash32 empty seed 5")
    check(model.hash32(b"a", 0) == 0xCA6C9DD6, "hash32 'a'")
    check(model.hash32(b"abcd", 0) == 0x9E87A0D0,
          "hash32 'abcd' (one word)")
    check(model.hash32(b"abcde", 0xBC9F1D34) == 0x41D2C26D,
          "hash32 'abcde' seed 0xbc9f1d34")
    check(model.hash32(b"hello", 0xBC9F1D34) == 0xF795964E,
          "hash32 'hello' seed 0xbc9f1d34")
    check(model.hash32(b"a", 0) != model.hash32(b"b", 0),
          "hash32 differs across bytes")
    check(model.hash32(b"a", 0) != model.hash32(b"a", 1),
          "hash32 differs across seeds")
    # A strided/reversed/multi-dimensional view must not alias
    # the compact bytes; a contiguous view hashes identically.
    _data = bytes(range(1, 40))
    _strided = memoryview(bytes(
        bytearray(_data[i // 2] if i % 2 == 0 else 0xEE
                  for i in range(len(_data) * 2))))[::2]
    for _bad in (_strided, memoryview(_data)[::-1],
                 memoryview(bytearray(_data[:35])).cast("B", [5, 7])):
        try:
            model.hash32(_bad, 7)
        except ValueError:
            pass
        else:
            raise AssertionError("hash32 accepted non-contiguous view")
    check(model.hash32(memoryview(_data), 7) == model.hash32(_data, 7),
          "hash32 contiguous view unchanged")

    # Key build layout and total formula.
    part1, part2 = b"ABC", b"DE"
    total = model.key_total(part1, part2, 4)
    check(total == 1 + 3 + 8 + 1 + 2 + 4, "key total 19")
    key = model.build_key(part1, part2, 0x1234, 7, 4)
    check(len(key) == 19, "key length is the total")
    check(key[0] == 0x0B, "key first varint is L1+8")
    check(key[1:4] == b"ABC", "key part1 bytes")
    check(int.from_bytes(key[4:12], "little") ==
          (0x1234 << 8) | 7, "key trailer is (keypart<<8)|type")
    check(key[12] == 0x02, "key second varint is L2")
    check(key[13:15] == b"DE", "key part2 bytes")
    check(key[15:19] == b"\x00\x00\x00\x00", "key tail zeros")
    check(model.key_total(b"", b"", 0) == 1 + 0 + 8 + 1 + 0 + 0,
          "key total empty parts")

    # Resolve (0x5f09e90): direct value, width arms.
    check(model.resolve_value(0xDEADBEEF, (b"a", 1), (b"b", 1),
                              1, 7, 4, zero_hash) ==
          b"\xef\xbe\xad\xde", "resolve direct width 4")
    check(model.resolve_value(0x123, (b"a", 1), (b"b", 1),
                              1, 7, 1, zero_hash) == b"\x23",
          "resolve direct width 1")
    check(model.resolve_value(0x12345, (b"a", 1), (b"b", 1),
                              1, 7, 2, zero_hash) == b"\x45\x23",
          "resolve direct width 2")
    check(model.resolve_value(0x1122334455667788, (b"a", 1),
                              (b"b", 1), 1, 7, 8, zero_hash) ==
          bytes.fromhex("8877665544332211"),
          "resolve direct width 8")
    check(model.resolve_value(0x1234, (b"a", 1), (b"b", 1),
                              1, 7, 0, zero_hash) == b"",
          "resolve width 0 stores nothing")

    # Resolve fold: the four-way xor with the pinned seeds.
    calls = []

    def spy_hash(data, length, seed):
        calls.append((bytes(data), length, seed))
        return seed ^ length

    stored = model.resolve_value(
        None, (b"ab", 2), (b"c", 1), 2, 9, 8, spy_hash)
    expected = (model.HASH64_SEEDS[0] ^ 2) ^ \
        (model.HASH64_SEEDS[1] ^ 1) ^ \
        (model.HASH64_SEEDS[2] ^ 1) ^ \
        (model.HASH64_SEEDS[3] ^ 8)
    check(stored == expected.to_bytes(8, "little"),
          "resolve fold is the four-way xor")
    check(calls[0][2] == model.HASH64_SEEDS[0],
          "fold seed 0 for slice_a")
    check(calls[1][2] == model.HASH64_SEEDS[1],
          "fold seed 1 for slice_b")
    check(calls[2][2] == model.HASH64_SEEDS[2],
          "fold seed 2 for the byte input")
    check(calls[3][2] == model.HASH64_SEEDS[3],
          "fold seed 3 for the qword input")
    check(calls[2][0] == b"\x02", "fold byte input is L1 & 0xff")
    check(calls[3][0] == (9).to_bytes(8, "little"),
          "fold qword input is the keypart")

    # Validate (0x5f09b10): a well-formed record passes with
    # the zero hash and protection 0; protection 1 fails.
    def record(key_payload, value_payload):
        key_len = len(key_payload) + 8
        trailer = (0x1234 << 8 | 7).to_bytes(8, "little")
        return (model.encode_varint32(key_len) + key_payload
                + trailer
                + model.encode_varint32(len(value_payload))
                + value_payload)

    good = record(b"key", b"val")
    check(model.validate_key(good, 0, 0, zero_hash) == (True, None),
          "validate accepts a well-formed record")
    check(model.validate_key(good, 0, 1, zero_hash)[0] is False,
          "validate rejects a protection mismatch")
    check(model.validate_key(good, 0, 1, zero_hash)[1] ==
          b"ProtectionInfo mismatch",
          "validate mismatch message")
    check(model.validate_key(b"\x80", 0, 0, zero_hash)[1] ==
          b"Unable to parse internal key length",
          "validate truncated key varint")
    check(model.validate_key(model.encode_varint32(3) + b"ab"
                             + b"\x00" * 8, 0, 0, zero_hash)[1] ==
          b"Internal key length too short",
          "validate key too short")
    check(model.validate_key(model.encode_varint32(100) + b"ab",
                             0, 0, zero_hash)[1] ==
          b"Internal key length too long",
          "validate key too long")
    check(model.validate_key(record(b"key", b"")[:-1], 0, 0,
                             zero_hash)[1] ==
          b"Unable to parse value length",
          "validate truncated value varint")
    buf = model.encode_varint32(11) + b"key" + \
        (0x1234 << 8 | 7).to_bytes(8, "little") + \
        model.encode_varint32(1) + b"vX"
    check(model.validate_key(buf, 0, 0, zero_hash)[1] ==
          b"Value length too short",
          "validate value too short")
    buf = model.encode_varint32(11) + b"key" + \
        (0x1234 << 8 | 7).to_bytes(8, "little") + \
        model.encode_varint32(9) + b"val"
    check(model.validate_key(buf, 0, 0, zero_hash)[1] ==
          b"Value length too long",
          "validate value too long")

    # Bloom insert (0x5f0eb8c): bits land in the right words
    # and a second insert changes nothing.
    words = {}
    model.bloom_insert(words, 0x1000, 3, b"hello")
    check(len(words) > 0, "bloom sets words")
    snapshot = dict(words)
    model.bloom_insert(words, 0x1000, 3, b"hello")
    check(words == snapshot, "bloom insert is idempotent")
    h = model.hash32(b"hello", model.HASH32_SEED)
    state = (h * model.GOLDEN64) & model.MASK64
    mix_hi = ((0x1000 * h) & model.MASK64) >> 32
    for i in range(3):
        index = (mix_hi ^ i) & model.MASK64
        bits = ((1 << (state & 63))
                | (1 << ((state >> 6) & 63)))
        check(words.get(index, 0) & bits == bits,
              "bloom probe %d sets its two bits" % i)
        state = ((state >> 12) | ((state & 0xFFF) << 52)) \
            & model.MASK64
    words0 = {}
    model.bloom_insert(words0, 0x1000, 0, b"hello")
    # The probe loop is bottom-tested (0x5f0eed9 enters the body,
    # 0x5f0ef17 cmp 0x4(%rbp),%esi / jb repeats it), so a zero
    # count still sets probe 0's two bits.
    words1 = {}
    model.bloom_insert(words1, 0x1000, 1, b"hello")
    check(len(words1) == 1, "bloom one probe sets one word")
    check(words0 == words1, "bloom zero probes still runs probe 0")
    # The count is the dword at +0x4: bits above 31 never read.
    for wide, low in ((1 << 32, 1), ((1 << 32) + 3, 3)):
        got, want = {}, {}
        model.bloom_insert(got, 0x1000, wide, b"hello")
        model.bloom_insert(want, 0x1000, low, b"hello")
        check(got == want, "bloom probe count %#x reads as a dword" % wide)

    # Min-install (0x5f0ec22 / 0x5f0f188). Block A installs
    # rbx when (old-1) >= rbx; block B, gated on C20 being
    # the sentinel or rbx < C20, installs rbx when C18 ==
    # C20, C18 is the sentinel, or rbx < C18. The
    # first-install path runs only when C18 is still 0
    # afterwards, which is exactly when rbx is 0.
    check(model.min_install(0, model.C20_SENTINEL, 5) ==
          (5, model.C20_SENTINEL),
          "min-install first install sets c18, c20 stays sentinel")
    check(model.min_install(0, 10, 5) == (5, 10),
          "min-install first install keeps c20")
    check(model.min_install(10, model.C20_SENTINEL, 5) ==
          (5, model.C20_SENTINEL),
          "min-install lowers the minimum")
    check(model.min_install(5, model.C20_SENTINEL, 10) ==
          (5, model.C20_SENTINEL),
          "min-install keeps a smaller minimum")
    check(model.min_install(1, model.C20_SENTINEL, 0) == (0, 0),
          "min-install zero installs and copies to c20")
    check(model.min_install(0, 0, 7) == (7, 0),
          "min-install with c20 zero keeps c20")
    check(model.min_install(0, model.C20_SENTINEL, 0) == (0, 0),
          "min-install zero from fresh sets both to zero")
    check(model.min_install(model.C20_SENTINEL,
                            model.C20_SENTINEL,
                            0x00FFFFFFFFFFFFFF + 1) ==
          (0x00FFFFFFFFFFFFFF + 1, model.C20_SENTINEL),
          "min-install a value above the sentinel replaces it")
    c18, c20 = 0, model.C20_SENTINEL
    for rbx, want in ((10, 10), (7, 7), (9, 7), (3, 3)):
        c18, c20 = model.min_install(c18, c20, rbx)
        check(c18 == want, "min-install decreasing to %d" % want)
    check(c20 == model.C20_SENTINEL,
          "min-install c20 stays sentinel for nonzero keys")

    # Product dispatch: canonical vs non-canonical slots.
    product = canonical_product()
    check(model.dispatch_commit(product, object(), b"k") ==
          ("ok", 0x38), "commit canonical context arm -> slot 0x38")
    check(model.dispatch_commit(product, None, b"k") ==
          ("ok", 0x38), "commit canonical null context -> slot 0x38")
    product["slots"][0x30] = lambda k, c: True
    check(model.dispatch_commit(product, object(), b"k") ==
          ("ok", 0x30), "commit non-canonical slot 0x30 true")
    product["slots"][0x30] = lambda k, c: False
    check(model.dispatch_commit(product, object(), b"k") ==
          ("try_again", 0x30), "commit slot 0x30 false -> try again")
    product["slots"][0x30] = "canonical"
    product["slots"][0x28] = lambda k, c: None
    check(model.dispatch_commit(product, object(), b"k") ==
          ("ok", 0x28), "commit non-canonical slot 0x28")
    product["slots"][0x28] = "canonical"
    product["slots"][0x40] = lambda k: False
    check(model.dispatch_commit(product, None, b"k") ==
          ("try_again", 0x40), "commit slot 0x40 false -> try again")
    product["slots"][0x40] = lambda k: True
    check(model.dispatch_commit(product, None, b"k") ==
          ("ok", 0x40), "commit slot 0x40 true")
    product["slots"][0x40] = lambda k: True
    for null_context in (0, 1 << 64):
        check(model.dispatch_commit(product, null_context, b"k") ==
              ("ok", 0x40),
              "commit null-qword context -> slot 0x40 arm")
    # Inexact numeric context spellings refuse before any slot
    # runs: Decimal(0)/0.0/False alias the null qword yet took
    # the live-context arm (slot 0x38) instead of slot 0x40.
    class _SubInt(int):
        pass
    for bad_context in (False, True, 0.0, 1.0, 0j, 1 + 0j,
                        Decimal(0), Decimal(1), Fraction(0),
                        Fraction(1), _SubInt(0), _SubInt(1)):
        try:
            model.dispatch_commit(product, bad_context, b"k")
        except ValueError:
            pass
        else:
            raise AssertionError(
                "inexact context spelling accepted: %r"
                % (bad_context,))
        CHECKS[0] += 1
    check(model.dispatch_commit(product, 0x1234, b"k") ==
          ("ok", 0x38), "commit exact-int context -> live arm")
    product["slots"][0x40] = "canonical"
    product["slots"][0x20] = lambda k, v: True
    check(model.dispatch_map(product, b"k", [None]) ==
          ("ok", 0x20), "map slot 0x20 true")
    product["slots"][0x20] = lambda k, v: False
    check(model.dispatch_map(product, b"k", [None]) ==
          ("try_again", 0x20), "map slot 0x20 false -> try again")
    product["slots"][0x20] = "canonical"
    product["slots"][0x18] = lambda k, v: None
    check(model.dispatch_map(product, b"k", [None]) ==
          ("ok", 0x18), "map slot 0x18")
    product["slots"][0x18] = "canonical"
    check(model.dispatch_map(product, b"k", [None]) ==
          ("ok", 0x08), "map all canonical -> slot 0x8")
    product["slots"][0x10] = lambda k: False
    check(model.dispatch_flag0_direct(product, b"k") ==
          ("try_again", 0x10),
          "flag0 direct slot 0x10 false -> try again")
    product["slots"][0x10] = lambda k: True
    check(model.dispatch_flag0_direct(product, b"k") ==
          ("ok", 0x10), "flag0 direct slot 0x10 true")
    product["slots"][0x10] = "canonical"
    check(model.dispatch_flag0_direct(product, b"k") ==
          ("ok", 0x08), "flag0 direct canonical -> slot 0x8")

    # Map find-or-insert (0x5f0e660): miss allocates, hit
    # returns the same value slot; a second key is separate.
    owner = model.fresh_owner()
    slot_a = model.map_find_or_insert(owner, b"key1", 4)
    slot_a[0] = "first"
    slot_b = model.map_find_or_insert(owner, b"key1", 4)
    check(slot_b is slot_a, "map hit returns the same slot")
    check(slot_b[0] == "first", "map hit keeps the value")
    slot_c = model.map_find_or_insert(owner, b"key2", 4)
    check(slot_c is not slot_a, "map miss allocates a new node")
    check(owner["map"]["count"] == 2, "map counts two nodes")

    # Shared_ptr install (type 0xf tail): big use ends at N.
    owner = model.fresh_owner(table_bits=2)
    check(model.install_shared(owner) == 4,
          "shared install N = 1 << d18")
    check(owner["big_use"] == 4, "shared install big use is N")
    check(len(owner["installed"]) == 4, "shared install N entries")
    check(all(e["small_use"] == 1 for e in owner["installed"]),
          "shared install small use is 1")
    check(owner["a60"] == 0, "shared install clears a60")

    # End to end, flag 0, canonical product, no filters.
    owner = model.fresh_owner()
    owner["products"][0xA50] = canonical_product()
    owner["products"][0xA58] = canonical_product()
    out = bytearray(b"\xab" * 16)
    args = insert_args()
    status, message, events = model.record_insert(
        owner, out, **args)
    check(status == "ok", "end-to-end flag 0 succeeds")
    check(message is None, "end-to-end no message")
    check(out[0:6] == bytes(6) and out[8:16] == bytes(8),
          "end-to-end out zeroed")
    check(out[6:8] == b"\xab\xab",
          "end-to-end out bytes 6..7 preserved")
    check("resolve" in events and "direct:0x8" in events,
          "end-to-end ran resolve and the direct arm")
    check("min_install" in events, "end-to-end ran min-install")
    check(events[-2:] == ["once", "resolver"],
          "end-to-end ran the tail")
    counters = args["counters"]
    check(counters["count"] == 0,
          "flag 0 never touches the caller counters")
    check(counters["total"] == 0,
          "flag 0 leaves the caller total at zero")
    check(owner["a70"] == 1 and
          owner["a68"] == model.key_total(b"key", b"val", 8),
          "flag 0 updates the owner counters")
    check(owner["a78"] == 0, "owner a78 not bumped for type 3")
    # 0x5f0f1a0..0x5f0f1b0: +0xc20 still holds the sentinel, so
    # the flag==0 first install copies the key-part there too.
    check(owner["c18"] == 42 and owner["c20"] == 42,
          "end-to-end first install of the keypart")
    # The two paths install differently. flag==0 tests +0xc18 for
    # zero (0x5f0ef3a/0x5f0ef3d) and otherwise leaves both fields
    # alone; flag!=0 runs the CAS loops (0x5f0ec22..0x5f0ec64),
    # which lower +0xc18 and never write +0xc20.
    sentinel = model.C20_SENTINEL
    for flag, before, keypart, after in (
            (0, (100, 100), 42, (100, 100)),
            (0, (0, 7), 42, (42, 7)),
            (0, (0, sentinel), 0, (0, 0)),
            (1, (0, sentinel), 42, (42, sentinel)),
            (1, (100, sentinel), 42, (42, sentinel)),
            (1, (1, sentinel), 0, (0, sentinel))):
        owner_m = model.fresh_owner()
        owner_m["products"][0xA50] = canonical_product()
        owner_m["c18"], owner_m["c20"] = before
        model.record_insert(
            owner_m, bytearray(16),
            **insert_args(flag=flag, context=object(), keypart=keypart))
        check((owner_m["c18"], owner_m["c20"]) == after,
              "flag %d install of %d over %r" % (flag, keypart, before))

    # End to end, flag 1: the caller counters move and the
    # owner counter fields do not.
    owner = model.fresh_owner()
    owner["products"][0xA50] = canonical_product()
    owner["products"][0xA58] = canonical_product()
    out = bytearray(16)
    args = insert_args(flag=1, context=object())
    status, message, events = model.record_insert(
        owner, out, **args)
    check(status == "ok", "end-to-end flag 1 succeeds")
    check("commit:0x38" in events, "flag 1 ran the commit")
    check("counters" in events, "flag 1 updated the counters")
    check(args["counters"]["count"] == 1,
          "flag 1 caller count is 1")
    check(args["counters"]["total"] ==
          model.key_total(b"key", b"val", 8),
          "flag 1 caller total is the key total")
    check(args["counters"]["typed"] == 0,
          "flag 1 caller typed stays 0 for nonzero type 3 (0x5f0eb1c test %r15b,%r15b; jne skips)")
    # 0x5f0eb1c..0x5f0eb21 increments counters["typed"] (+0x10) iff (typ & 0xff) == 0.
    for ztyp in (0, 0x100):
        owner_z = model.fresh_owner()
        owner_z["products"][0xA50] = canonical_product()
        owner_z["products"][0xA58] = canonical_product()
        args_z = insert_args(typ=ztyp, flag=1, context=object())
        model.record_insert(owner_z, bytearray(16), **args_z)
        check(args_z["counters"]["typed"] == 1,
              "flag 1 caller typed increments when (typ & 0xff) == 0 (%#x)" % ztyp)

    # 0x5f0e9fd/0x5f0ea32: resolve_value 5th arg (%r8d) is typ & 0xff, NOT len(part1[0]) & 0xff.
    seen_hash_calls = []

    def capture_hash(data, length, seed):
        seen_hash_calls.append((bytes(data), length, seed))
        return 0

    owner_r = model.fresh_owner()
    owner_r["products"][0xA50] = canonical_product()
    owner_r["products"][0xA58] = canonical_product()
    model.record_insert(
        owner_r, bytearray(16),
        **insert_args(part1=(b"key", 3), typ=7, direct=None, hash64=capture_hash))
    byte_calls = [c for c in seen_hash_calls if c[2] == model.HASH64_SEEDS[2]]
    check(len(byte_calls) == 1 and byte_calls[0][0] == b"",
          "record_insert passes typ & 0xff (not len(part1)) to resolve_value")
    check(owner["a70"] == 0 and owner["a68"] == 0,
          "flag 1 never touches the owner counters")

    # End to end, type 0, 7 and 20 bump owner+0xa78 (bits 0,
    # 7, 20 of 0x100081); other types do not.
    for typ, want in ((0, 1), (7, 1), (3, 0), (16, 0), (17, 0),
                      (20, 1), (21, 0)):
        owner = model.fresh_owner()
        owner["products"][0xA50] = canonical_product()
        owner["products"][0xA58] = canonical_product()
        out = bytearray(16)
        model.record_insert(owner, out, **insert_args(typ=typ))
        check(owner["a78"] == want,
              "owner a78 for type %#x" % typ)

    # Type and flag are byte operands: cmp $0xf,%r15b (0x5f0e971,
    # 0x5f0ef4b), cmp $0x14,%r15b (0x5f0ee31) and cmpb
    # $0x0,0x48(%rsp) (0x5f0eaae) never see the bits above 7.
    for typ, want in ((0x100, 1), (0x107, 1), (0x114, 1),
                      (0x103, 0), (-1, 0)):
        owner = model.fresh_owner()
        owner["products"][0xA50] = canonical_product()
        model.record_insert(owner, bytearray(16), **insert_args(typ=typ))
        check(owner["a78"] == want,
              "owner a78 reads type %#x as a byte" % typ)
    owner = model.fresh_owner()
    owner["products"][0xA58] = canonical_product()
    events = model.record_insert(
        owner, bytearray(16), **insert_args(typ=0x10F))[2]
    check("shared_install" in events,
          "type 0x10f picks +0xa58 and the table tail")
    owner = model.fresh_owner()
    owner["products"][0xA50] = canonical_product()
    events = model.record_insert(
        owner, bytearray(16), **insert_args(flag=0x100))[2]
    check("direct:0x8" in events and owner["a70"] == 1,
          "flag 0x100 takes the flag==0 path")

    # The tail calls per (type, flag). The once helper call at
    # 0x5f0ef46 is on the flag==0 path only, ahead of the type
    # test at 0x5f0ef4b; the type-0xf install rejoins at
    # 0x5f0ef58 (jmp at 0x5f0f201), so 0x5f074e0 always runs.
    for typ, flag, want in (
            (0x01, 0, ["once", "resolver"]),
            (0x01, 1, ["resolver"]),
            (0x0F, 0, ["once", "shared_install", "resolver"]),
            (0x0F, 1, ["mutex_lock", "shared_install", "resolver"])):
        owner = model.fresh_owner()
        owner["products"][0xA50] = canonical_product()
        owner["products"][0xA58] = canonical_product()
        events = model.record_insert(
            owner, bytearray(16),
            **insert_args(typ=typ, flag=flag, context=object()))[2]
        check(events[events.index("min_install") + 1:] == want,
              "tail calls for type %#x flag %d" % (typ, flag))

    # End to end, type 0xf installs the shared_ptr table.
    owner = model.fresh_owner(table_bits=1)
    owner["products"][0xA50] = canonical_product()
    owner["products"][0xA58] = canonical_product()
    out = bytearray(16)
    status, message, events = model.record_insert(
        owner, out, **insert_args(typ=0x0F, flag=1, context=object()))
    check(status == "ok", "end-to-end type 0xf succeeds")
    check("shared_install" in events, "type 0xf ran the install")
    check("mutex_lock" in events, "type 0xf flag 1 locks")
    check(owner["big_use"] == 2, "type 0xf big use is N")
    check(owner["ce8_locked"] is False, "mutex released after")
    owner = model.fresh_owner(table_bits=1)
    owner["products"][0xA50] = canonical_product()
    owner["products"][0xA58] = canonical_product()
    out = bytearray(16)
    status, message, events = model.record_insert(
        owner, out, **insert_args(typ=0x0F, flag=0))
    check("mutex_lock" not in events,
          "type 0xf flag 0 does not lock")
    check(owner["big_use"] == 2, "type 0xf flag 0 still installs")

    # All four boolean failure edges reach the Status builder at
    # 0x5f0f30d. Reusing an out buffer must not leave an earlier status.
    for slot, phase in ((0x10, "direct"), (0x20, "map"),
                        (0x30, "commit"), (0x40, "commit")):
        owner = model.fresh_owner()
        product = canonical_product()
        product["slots"][slot] = lambda *args: False
        owner["products"][0xA50] = product
        owner["products"][0xA58] = canonical_product()
        if slot == 0x20:
            owner["filter78_obj"] = {
                "slot_a0": lambda pair: True,
                "slot_98": lambda pair: pair,
            }
        args = insert_args(flag=int(phase == "commit"),
                           context=object() if slot == 0x30 else None)
        out = bytearray(range(0xA0, 0xB0))
        result, message, events = model.record_insert(owner, out, **args)
        check((result, message) == ("try_again", b"key+seq exists"),
              "duplicate status and message at slot %#x" % slot)
        check(events[-1] == "%s:%#x" % (phase, slot),
              "return immediately after failed slot %#x" % slot)
        check(out == bytes([13, 0, 0, 0, 0, 0, 0xA6, 0xA7]) + bytes(8),
              "TryAgain stores status and preserves padding at slot %#x" % slot)
        check(owner["a70"] == 0 and args["counters"]["count"] == 0,
              "no increment after failed slot %#x" % slot)

    # End to end, flag 1 with a failing slot -> TryAgain,
    # and nothing after the commit runs.
    owner = model.fresh_owner()
    product = canonical_product()
    product["slots"][0x30] = lambda k, c: False
    owner["products"][0xA50] = product
    owner["products"][0xA58] = canonical_product()
    out = bytearray(16)
    args = insert_args(flag=1, context=object())
    status, message, events = model.record_insert(
        owner, out, **args)
    check(status == "try_again", "end-to-end try again on slot")
    check(message == model.TRY_AGAIN_MESSAGE,
          "try again message is key+seq exists")
    check("min_install" not in events,
          "try again skips the min-install")
    check(args["counters"]["count"] == 0,
          "try again skips the caller counters")
    check(owner["a70"] == 0, "try again skips the counters")

    # End to end, validate failure -> Corruption, code 2 in out.
    owner = model.fresh_owner()
    owner["products"][0xA50] = canonical_product()
    owner["products"][0xA58] = canonical_product()
    out = bytearray(16)
    status, message, events = model.record_insert(
        owner, out, **insert_args(protection=1))
    check(status == "corruption", "end-to-end corruption")
    check(message == b"ProtectionInfo mismatch",
          "end-to-end corruption message")
    check(out[0] == model.STATUS_CORRUPTION,
          "end-to-end corruption code in out")
    check("validate_fail" in events, "validate failure recorded")
    check(owner["a70"] == 0, "corruption skips the counters")

    # End to end, flag 0 with the +0xc78 filter gate: the map
    # path runs and a repeat insert finds the same node.
    owner = model.fresh_owner()
    owner["products"][0xA50] = canonical_product()
    owner["products"][0xA58] = canonical_product()
    owner["filter78_obj"] = {
        "slot_a0": lambda pair: True,
        "slot_98": lambda pair: (pair[0], pair[1]),
    }
    out = bytearray(16)
    status, message, events = model.record_insert(
        owner, out, **insert_args())
    check(status == "ok", "end-to-end map path succeeds")
    check("map:0x8" in events, "map path ran slot 0x8")
    check(owner["map"]["count"] == 1, "map path inserted one node")
    out = bytearray(16)
    status, message, events = model.record_insert(
        owner, out, **insert_args())
    check(owner["map"]["count"] == 1,
          "map path repeat insert finds the node")

    # End to end, the bloom filter: variant 1 via the slots,
    # variant 2 when *(owner+0x30) != 0.
    owner = model.fresh_owner()
    owner["products"][0xA50] = canonical_product()
    owner["products"][0xA58] = canonical_product()
    owner["filter_obj"] = {
        "slot_a0": lambda pair: True,
        "slot_98": lambda pair: (pair[0], pair[1]),
    }
    owner["filter_state"] = {"first": 0x1000, "probes": 2,
                             "words": {}}
    out = bytearray(16)
    status, message, events = model.record_insert(
        owner, out, **insert_args())
    check("bloom" in events, "bloom variant 1 ran")
    check("bloom2" not in events, "bloom variant 2 skipped")
    check(len(owner["filter_state"]["words"]) > 0,
          "bloom words were set")
    owner["c30"] = 1
    out = bytearray(16)
    status, message, events = model.record_insert(
        owner, out, **insert_args())
    check("bloom2" in events, "bloom variant 2 ran with c30")
    # 0x5f0eb36..0x5f0ec17: null filter_obj (+0xc58) skips variant 1 (je 0x5f0ec17)
    # and still runs variant 2 whenever filter_state (+0xc60) is non-null and byte c30 != 0.
    owner_b2 = model.fresh_owner()
    owner_b2["products"][0xA50] = canonical_product()
    owner_b2["products"][0xA58] = canonical_product()
    owner_b2["filter_obj"] = None
    owner_b2["filter_state"] = {"first": 0x1000, "probes": 2, "words": {}}
    owner_b2["c30"] = 1
    status, message, events = model.record_insert(
        owner_b2, bytearray(16), **insert_args())
    check("bloom" not in events and "bloom2" in events,
          "bloom variant 2 runs even when filter_obj (+0xc58) is None")
    check(len(owner_b2["filter_state"]["words"]) > 0,
          "bloom variant 2 populated words with filter_obj None")
    owner_b2["c30"] = 0x100  # cmpb $0x0,0x30(%r13) tests the low byte only
    status, message, events = model.record_insert(
        owner_b2, bytearray(16), **insert_args())
    check("bloom2" not in events,
          "bloom variant 2 skipped when (c30 & 0xff) == 0")

    # A non-canonical product slot 0 supplies the buffer.
    owner = model.fresh_owner()
    seen = {}

    def slot0(out_slot, size):
        seen["size"] = size
        out_slot[0] = bytearray(size)

    product = canonical_product()
    product["slot0"] = slot0
    owner["products"][0xA50] = product
    owner["products"][0xA58] = canonical_product()
    out = bytearray(16)
    status, message, events = model.record_insert(
        owner, out, **insert_args())
    check(status == "ok", "non-canonical slot 0 still inserts")
    check(seen["size"] == model.key_total(b"key", b"val", 8),
          "slot 0 asked for the key total")

    # A malformed out status is refused before any phase
    # mutates the owner: a short bytearray would silently
    # grow under the tail slice stores (2 bytes -> 14, still
    # short of the 16-byte struct), a list would take the
    # zero bytes as ints, and an immutable out would only
    # fault after the counters/bloom/min-install ran.
    for bad_out in (bytearray(b"\xaa\xaa"), bytearray(15),
                    bytearray(17), [0] * 16, bytes(16), None):
        owner = model.fresh_owner()
        owner["products"][0xA50] = canonical_product()
        owner["products"][0xA58] = canonical_product()
        snapshot = None if bad_out is None else bytes(bad_out) \
            if isinstance(bad_out, (bytes, bytearray)) \
            else list(bad_out)
        try:
            model.record_insert(owner, bad_out, **insert_args())
        except ValueError:
            pass
        else:
            raise AssertionError(
                "malformed out accepted: %r" % (bad_out,))
        check(owner["a70"] == 0 and owner["a68"] == 0,
              "malformed out refused before owner counters")
        if snapshot is not None:
            after = bytes(bad_out) \
                if isinstance(bad_out, (bytes, bytearray)) \
                else list(bad_out)
            check(after == snapshot,
                  "malformed out left untouched")

    # 0x5f0e9f6 shl $0x8,%rax is a 64-bit shift: the key-part's top
    # byte leaves the trailer, while the resolve step (0x5f0ea38) and
    # the min-install (0x5f0ef33) still see the whole qword.
    for keypart in ((1 << 56) - 1, 1 << 56, 0xAB00000000001234,
                    model.MASK64):
        want = ((keypart << 8) & model.MASK64) | 7
        built = model.build_key(b"ABC", b"DE", keypart, 7, 0)
        check(built[4:12] == want.to_bytes(8, "little"),
              "trailer of key-part %#x is a 64-bit shift" % keypart)
        owner = model.fresh_owner()
        owner["products"][0xA50] = canonical_product()
        status = model.record_insert(
            owner, bytearray(16), **insert_args(keypart=keypart))[0]
        check(status == "ok" and owner["c18"] == keypart,
              "insert completes for key-part %#x" % keypart)

    # 0x5f0eb07 call *0x38(%rax): with the gated slots canonical, both
    # flag!=0 arms (0x5f0eafc fall-through, 0x5f0f178 je) call slot
    # 0x38 once with the key buffer and do not test its result.
    for context in (object(), None):
        seen = []

        def slot38(keybuf):
            seen.append(bytes(keybuf))
            return False

        product = canonical_product()
        product["slots"][0x38] = slot38
        owner = model.fresh_owner()
        owner["products"][0xA50] = product
        args = insert_args(flag=1, context=context)
        status, message, events = model.record_insert(
            owner, bytearray(16), **args)
        check(len(seen) == 1 and seen[0][:12] ==
              model.build_key(b"key", b"", 42, 3, 0)[:12],
              "flag 1 calls slot 0x38 once with the key buffer")
        check(status == "ok" and "commit:0x38" in events
              and args["counters"]["count"] == 1,
              "slot 0x38 result is not tested")
        # A gated slot that is taken replaces the slot-0x38 call.
        product["slots"][0x40 if context is None else 0x30] = \
            lambda *a: True
        model.record_insert(
            owner, bytearray(16), **insert_args(flag=1, context=context))
        check(len(seen) == 1, "slot 0x38 not called after a gated slot")

    for _np in (0, 1 << 64):
        _ow = model.fresh_owner()
        _ow["products"][0xA50] = canonical_product()
        _ow["filter78_obj"] = _np
        _ow["filter_state"] = _np
        _ow["filter_obj"] = _np
        _args = insert_args(flag=1, context=None)
        _args["protection"] = None
        _args["counters"] = _np
        _res = model.record_insert(_ow, bytearray(16), **_args)
        check(_res[0] == "ok" and "counters" not in _res[2] and "bloom" not in _res[2],
              "record_insert treats zero qword ptrs %#x as null (flag=1)" % _np)
        _args0 = insert_args(flag=0, context=None)
        _args0["protection"] = None
        _res0 = model.record_insert(_ow, bytearray(16), **_args0)
        check(_res0[0] == "ok" and "bloom" not in _res0[2],
              "record_insert treats zero qword ptrs %#x as null (flag=0)" % _np)
    # Protection value 0 is a valid integer hash (not a null pointer) and must still validate.
    _ow_p = model.fresh_owner()
    _ow_p["products"][0xA50] = canonical_product()
    _args_p = insert_args(flag=0, context=None)
    _args_p["protection"] = 0
    _args_p["direct"] = 0
    _args_p["hash64"] = lambda data, length, seed: 0
    _res_p = model.record_insert(_ow_p, bytearray(16), **_args_p)
    check(_res_p[0] == "ok" and "validate_ok" in _res_p[2],
          "record_insert keeps protection=0 as a valid non-null hash value")

    print("ALL %d CHECKS PASSED" % CHECKS[0])


if __name__ == "__main__":
    main()
