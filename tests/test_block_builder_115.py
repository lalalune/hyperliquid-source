"""Pure-model checks for tools/block_builder_115.py.

Run from the repository root:
    python3 tests/test_block_builder_115.py

Prints the number of checks and "checks pass" on success.
"""

import random
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.block_builder_115 import (  # noqa: E402
    BlockBuilder,
    HashIndexAnnex,
    LengthError,
    encode_varint32,
    hash32,
    num_buckets,
    trailer_word,
    varint32_len,
)
import tools.block_builder_115 as tool0115  # noqa: E402

CHECKS = 0


def check(cond, msg):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(msg)


def eq(got, want, msg):
    check(got == want, "%s: got %r want %r" % (msg, got, want))


# -- varint32 --------------------------------------------------------

for value, want in [(0, b"\x00"), (1, b"\x01"), (0x7F, b"\x7f"),
                    (0x80, b"\x80\x01"), (0x3FFF, b"\xff\x7f"),
                    (0x4000, b"\x80\x80\x01"),
                    (0x1FFFFF, b"\xff\xff\x7f"),
                    (0x200000, b"\x80\x80\x80\x01"),
                    (0xFFFFFFF, b"\xff\xff\xff\x7f"),
                    (0x10000000, b"\x80\x80\x80\x80\x01"),
                    (0xFFFFFFFF, b"\xff\xff\xff\xff\x0f")]:
    eq(encode_varint32(value), want, "varint32 %#x" % value)
    eq(varint32_len(value), len(want), "varint32_len %#x" % value)

rng = random.Random(115)
for _ in range(2000):
    v = rng.randrange(0, 1 << 32)
    enc = encode_varint32(v)
    # canonical LEB128 round trip
    out = 0
    shift = 0
    for byte in enc:
        out |= (byte & 0x7F) << shift
        shift += 7
    eq(out, v, "varint round trip")
    eq(len(enc), varint32_len(v), "varint len matches")

# -- Hash ------------------------------------------------------------

# Hand-derived from the body: empty input returns the seed term
# with no final mix (h = seed ^ 0).
eq(hash32(b"", 0x18D), 0x18D, "hash empty")
eq(hash32(b"", 0), 0, "hash empty seed 0")
# One byte 0x00: h = seed ^ m; tail adds s8(0)=0; final mix.
m = 0xC6A4A793
h = (0x18D ^ m) & 0xFFFFFFFF
h = (h * m) & 0xFFFFFFFF
h ^= h >> 24
eq(hash32(b"\x00", 0x18D), h, "hash one zero byte")
# A 4-byte group with no tail: final mix is skipped.
h = (7 ^ (4 * m)) & 0xFFFFFFFF
h = (h + 0x04030201) & 0xFFFFFFFF
h = (h * m) & 0xFFFFFFFF
h ^= h >> 16
eq(hash32(b"\x01\x02\x03\x04", 7), h, "hash one group no tail")
# Sign extension of tail bytes: 0xff contributes -1, not 255.
h = (0 ^ (1 * m)) & 0xFFFFFFFF
h = (h - 1) & 0xFFFFFFFF
h = (h * m) & 0xFFFFFFFF
h ^= h >> 24
eq(hash32(b"\xff", 0), h, "hash tail sign extension")
check(hash32(b"\xff", 0) != hash32(b"\x7f", 0), "sign matters")

for _ in range(500):
    n = rng.randrange(0, 40)
    data = bytes(rng.randrange(256) for _ in range(n))
    seed = rng.randrange(1 << 32)
    # Structural invariants only; exact vectors come from the
    # Unicorn differential run recorded in the packet.
    v = hash32(data, seed)
    check(0 <= v <= 0xFFFFFFFF, "hash range")
    eq(hash32(data, seed), v, "hash deterministic")

# -- trailer word / num_buckets --------------------------------------

eq(trailer_word(0, 0), 0, "trailer 0")
eq(trailer_word(1, 0), 1, "trailer plain")
eq(trailer_word(1, 1), 0x80000001, "trailer hash bit")
eq(trailer_word(0x1234, 2), 0x1234, "trailer flag != 1")
for _restarts, _flag in ((3, True), (3, 1.0), (True, 1), (3.0, 1), ("3", 1)):
    try:
        trailer_word(_restarts, _flag)
    except ValueError:
        check(True, "trailer operands exact")
    else:
        check(False, "trailer operands exact")
eq(num_buckets(0.0), 1, "buckets zero acc")
eq(num_buckets(1.0), 1, "buckets 1")
eq(num_buckets(2.0), 3, "buckets 2")
eq(num_buckets(3.9), 3, "buckets trunc")
eq(num_buckets(65536.0), 1, "buckets low16 wrap")
eq(num_buckets(float("nan")), 1, "buckets NaN")

# -- plain builder: byte-exact block layout --------------------------

b = BlockBuilder(16, 0, 0, 0, 0.75)
eq(b.estimate, 8, "ctor estimate")
eq(b.restarts, [0], "ctor restarts")
b.add(b"key-0001" + b"\x01" * 8, b"v1")
b.add(b"key-0002" + b"\x01" * 8, b"v2")
block = b.finish()
# entry: shared=0 (no delta), non_shared=16, vlen=2, key, value
e1 = b"\x00\x10\x02" + b"key-0001" + b"\x01" * 8 + b"v1"
e2 = b"\x00\x10\x02" + b"key-0002" + b"\x01" * 8 + b"v2"
want = e1 + e2 + struct.pack("<I", 0) + struct.pack("<I", 1)
eq(block, want, "plain block bytes")
eq(b.finished, 1, "finished flag")

# -- delta encoding: shared prefixes ---------------------------------

b = BlockBuilder(2, 1, 0, 0, 0.75)
b.add(b"aaaa" + b"\x00" * 8, b"1")
b.add(b"aaab" + b"\x00" * 8, b"2")
# second entry: shared=3 ("aaa"), non_shared=9, vlen=1
b.add(b"zzzz" + b"\x00" * 8, b"3")  # counter hits interval -> restart
block = b.finish()
e1 = b"\x00\x0c\x01" + b"aaaa" + b"\x00" * 8 + b"1"
e2 = b"\x03\x09\x01" + b"b" + b"\x00" * 8 + b"2"
e3 = b"\x00\x0c\x01" + b"zzzz" + b"\x00" * 8 + b"3"
want = e1 + e2 + e3 + struct.pack("<II", 0, len(e1) + len(e2))
want += struct.pack("<I", 2)  # num_restarts = 2, no hash bit
eq(block, want, "delta block bytes")
eq(b.restarts, [0, len(e1) + len(e2)], "restart offsets")
eq(b.estimate, len(want), "estimate invariant")
eq(bytes(b.last_key), b"zzzz" + b"\x00" * 8, "last key kept")

# -- value delta encoding ---------------------------------------------

b = BlockBuilder(16, 1, 1, 0, 0.75)
b.add(b"kkkk" + b"\x00" * 8, b"value-one")
b.add(b"kkkk" + b"\x00" * 8, b"value-two", value_delta=b"D")
block = b.finish()
# entry1: header (0, 12) only two varints, then key, then full value
e1 = b"\x00\x0c" + b"kkkk" + b"\x00" * 8 + b"value-one"
# entry2: shared=12 -> header (12, 0), no key bytes, delta appended
e2 = b"\x0c\x00" + b"D"
want = e1 + e2 + struct.pack("<I", 0) + struct.pack("<I", 1)
eq(block, want, "value delta block bytes")
# with shared == 0 the delta slice is ignored, full value appended
b = BlockBuilder(16, 1, 1, 0, 0.75)
b.add(b"aaaa" + b"\x00" * 8, b"full", value_delta=b"X")
block = b.finish()
e1 = b"\x00\x0c" + b"aaaa" + b"\x00" * 8 + b"full"
eq(block, e1 + struct.pack("<I", 0) + struct.pack("<I", 1),
   "value delta ignored at shared 0")

# -- hash annex --------------------------------------------------------

b = BlockBuilder(16, 1, 0, 1, 0.75)
eq(b.annex.increment, 1.0 / 0.75, "annex increment")
eq(b.annex.enabled, 1, "annex enabled")
keys = []
for i in range(6):
    key = ("user-key-%02d" % i).encode() + struct.pack("<Q", i)
    keys.append(key)
    b.add(key, b"v")
eq(len(b.annex.entries), 6, "annex entries recorded")
for i, (digest, restart_byte) in enumerate(b.annex.entries):
    eq(digest, hash32(keys[i][:-8], 0x18D), "annex hash %d" % i)
    eq(restart_byte, 0, "annex restart byte %d" % i)
block = b.finish()
count = num_buckets(b.annex.accumulator)
# repeated double addition of 4/3 six times gives 7.999999999999999,
# so (int32)acc is 7 and the bucket count is 7 | 1 = 7
eq(count, 7, "annex bucket count")
block_body = block[:len(block) - 4]
trailer = struct.unpack("<I", block[-4:])[0]
eq(trailer, 0x80000001, "hash trailer word")
# bucket section sits between the restarts array and the trailer:
# layout: entries..., restarts (4 bytes), buckets (count), count16
bucket_section = block_body[-(count + 2):]
eq(struct.unpack("<H", bucket_section[-2:])[0], count, "bucket count word")
buckets = bucket_section[:-2]
eq(len(buckets), count, "bucket bytes")
for digest, restart_byte in b.annex.entries:
    check(buckets[digest % count] in (restart_byte, 0xFE),
          "bucket slot populated")

# bucket-count check via the accumulator formula directly
annex = HashIndexAnnex(4.0 / 3.0, 1)
for i in range(6):
    annex.add(b"k" * 12, 0)
want_acc = 0.0
for _ in range(6):
    want_acc += 4.0 / 3.0
eq(annex.accumulator, want_acc, "accumulator sum")
eq(annex.accumulator, 7.999999999999999, "accumulator fp value")

# restart index above 0xfd disables the annex for good
annex = HashIndexAnnex(1.0, 1)
annex.add(b"abc", 0xFD)
eq(annex.enabled, 1, "0xfd accepted")
annex.add(b"abc", 0xFE)
eq(annex.enabled, 0, "0xfe disables")
eq(len(annex.entries), 1, "disabling add records nothing")

# sticky disable across Reset: Reset's annex call is gated on the
# same flag, so a cleared flag is never restored by reset()
b = BlockBuilder(1, 0, 0, 1, 1.0)  # restart every entry
for i in range(300):
    b.add(("k%03d" % i).encode() + b"\x00" * 8, b"v")
check(b.annex.enabled == 0, "annex disabled by >0xfd restarts")
entries_before = len(b.annex.entries)
b.reset()
eq(b.annex.enabled, 0, "disable is sticky across reset")
eq(len(b.annex.entries), entries_before, "entries kept while disabled")

# -- Reset -------------------------------------------------------------

b = BlockBuilder(2, 1, 0, 0, 0.75)
b.add(b"aaaa" + b"\x00" * 8, b"1")
b.add(b"aaab" + b"\x00" * 8, b"2")
b.add(b"aaac" + b"\x00" * 8, b"3")
b.reset()
eq(b.restarts, [0], "reset restarts truncated")
eq(b.estimate, 8, "reset estimate")
eq(b.counter, 0, "reset counter")
eq(b.finished, 0, "reset finished")
eq(len(b.buffer), 0, "reset buffer")
eq(bytes(b.last_key), b"", "reset last key")

# -- EstimateSizeAfterKV ------------------------------------------------

b = BlockBuilder(16, 0, 0, 0, 0.75)
eq(b.estimate_after_kv(10, 5),
   8 + 10 + 5 + 4 + varint32_len(10) + varint32_len(5),
   "estimate plain")
b = BlockBuilder(1, 0, 0, 0, 0.75)  # counter 0 >= interval 1? no: 0 < 1
b.add(b"12345678", b"v")
eq(b.counter, 1, "counter after add")
# now counter (1) >= interval (1): restart imminent -> allowance 8
before = b.estimate
eq(b.estimate_after_kv(200, 3),
   before + 200 + 3 + 8 + varint32_len(200) + varint32_len(3),
   "estimate restart imminent")
b = BlockBuilder(16, 1, 1, 0, 0.75)
eq(b.estimate_after_kv(10, 100),
   8 + 10 + (100 >> 1) + 4 + varint32_len(10),
   "estimate value delta")

# -- length guard --------------------------------------------------------

from tools.block_builder_115 import _GuardedBuffer  # noqa: E402

buf = _GuardedBuffer()
buf.data = bytearray(8)
try:
    # Pretend the string is already at the maximum: emulate by
    # calling append with a piece longer than the headroom left
    # under a shrunken STRING_MAX via a subclass-free trick:
    import tools.block_builder_115 as model
    saved = model.STRING_MAX
    model.STRING_MAX = 10
    try:
        buf.append(b"12345")  # 8 + 5 > 10 -> guard trips
        check(False, "guard should have raised")
    except LengthError as exc:
        check(exc.message == "basic_string::append", "guard message")
    finally:
        model.STRING_MAX = saved
except LengthError:
    check(False, "unexpected LengthError")

# -- native-width ctor/estimate fields -------------------------------

# 0x6129a14 stores the interval dword. 0x6129aaa tests only bpl.
b = BlockBuilder((1 << 32) + 1, 0, 0, (1 << 32) + 1, 1.0)
eq(b.restart_interval, 1, "restart interval int32 width")
check(b.annex.live(), "index type low byte enables annex")
check(BlockBuilder(1, 0, 0, 257, 1.0).annex.live(), "index type 257 enables annex")
check(not BlockBuilder(1, 0, 0, 256, 1.0).annex.live(), "index type 256 disables annex")
# Slice sizes in EstimateSizeAfterKV are qwords.
b = BlockBuilder(16, 0, 0, 0, 0.75)
eq(b.estimate_after_kv((1 << 64) + 3, (1 << 64) + 5),
   b.estimate_after_kv(3, 5), "estimate sizes qword width")

# counter_ is int32: at the top of its range the next add takes the
# restart branch (counter >= restart_interval) instead of wrapping
# past INT32_MAX, so a wrapped negative counter is unreachable.
b = BlockBuilder((1 << 31) - 1, 0, 0, 0, 0.75)
b.counter = (1 << 31) - 2
b.add(b"aaaa" + b"\x00" * 8, b"1")
eq(b.counter, (1 << 31) - 1, "counter reaches int32 max")
restarts_before = len(b.restarts)
b.add(b"bbbb" + b"\x00" * 8, b"2")
eq(len(b.restarts), restarts_before + 1, "counter max forces restart")
eq(b.counter, 1, "counter resets at restart, never wraps negative")
# The estimate counts seven-bit groups across all 64 bits. Its
# return value wraps even when the input sizes are both near 2**64.
b = BlockBuilder(16, 0, 0, 0, 0.75)
eq(b.estimate_after_kv(-1, -2),
   b.estimate_after_kv((1 << 64) - 1, (1 << 64) - 2),
   "negative estimate sizes read at qword width")
eq(b.estimate_after_kv(-1, -2), 29, "8 - 1 - 2 + 4 + 10 + 10")
eq(b.estimate_after_kv(1 << 35, 0), (1 << 35) + 19, "six key groups")
eq(b.estimate_after_kv(0, 1 << 63), (1 << 63) + 23, "ten value groups")
b = BlockBuilder(16, 0, 2, 0, 0.75)
eq(b.estimate_after_kv(127, 128), 204, "single key group returns immediately")
eq(b.estimate_after_kv(128, 128), 208, "long key tests delta byte against one")

# Bool/float operands are refused, not aliased by the masks.
for make in (lambda: BlockBuilder(True, 0, 0, 0, 1.0),
             lambda: BlockBuilder(16, 0, 0, True, 1.0),
             lambda: BlockBuilder(16, 0, 0, 0, 0.75)
             .estimate_after_kv(True, 5),
             lambda: BlockBuilder(16, 0, 0, 0, 0.75)
             .estimate_after_kv(3, 1.5)):
    try:
        make()
    except ValueError:
        check(True, "non-integer operand refused")
    else:
        check(False, "non-integer operand refused")

# A missing value_delta on the shared-prefix arm is refused before
# any state changes: no partial entry in the buffer, and the
# estimate/restarts/counter/last_key bookkeeping is untouched, so
# the caller can retry the same add with the delta supplied.
b = BlockBuilder(16, 1, 1, 0, 0.75)
b.add(b"abcdefgh", b"v1")
state_before = (bytes(b.buffer.data), list(b.restarts), b.estimate,
                b.counter, bytes(b.last_key))
try:
    b.add(b"abcdefgx", b"v2")
except ValueError:
    check(True, "missing value_delta refused")
else:
    check(False, "missing value_delta refused")
eq((bytes(b.buffer.data), list(b.restarts), b.estimate,
    b.counter, bytes(b.last_key)), state_before,
   "missing value_delta leaves builder unchanged")
b.add(b"abcdefgx", b"v2", b"d2")
eq(bytes(b.buffer.data), b"\x00\x08abcdefghv1\x07\x01xd2",
   "retry with value_delta appends the entry once")

# -- exact operand spellings in the public helpers -------------------
# Bool/int-subclass spellings are refused like trailer_word's, a
# list/bytes-subclass is not the contiguous buffer Hash reads, and
# bool/float-subclass doubles are not the accumulator/ratio doubles.
class _LyingInt(int):
    def __and__(self, other):
        return 0


class _LyingBytes(bytes):
    def __len__(self):
        return 0


class _LyingFloat(float):
    def __lt__(self, other):
        return True


for make in (lambda: encode_varint32(True),
             lambda: encode_varint32(_LyingInt(0x80)),
             lambda: varint32_len(True),
             lambda: hash32(b"", True),
             lambda: hash32(b"", _LyingInt(7)),
             lambda: hash32([1, 2, 3, 4], 7),
             lambda: hash32(_LyingBytes(b"\x01\x02\x03\x04"), 7),
             lambda: num_buckets(True),
             lambda: num_buckets(_LyingFloat(2.0)),
             lambda: BlockBuilder(16, _LyingInt(1), 0, 0, 0.75),
             lambda: BlockBuilder(16, 0, 0, 1, True),
             lambda: BlockBuilder(16, 0, 0, 0, 0.75).add([1, 2], b"v"),
             lambda: BlockBuilder(16, 0, 0, 0, 0.75).add(b"k", "v")):
    try:
        make()
    except (ValueError, TypeError):
        check(True, "non-canonical operand refused")
    else:
        check(False, "non-canonical operand refused")
eq(encode_varint32(0x80), b"\x80\x01", "genuine varint still encodes")
eq(num_buckets(2), 3, "whole-valued accumulator still converts")

# -- hash annex short internal key and unsigned u64 restart_index ----
# 0x612a30e subtracts 8 from key.size() when the annex is live; keys
# shorter than the 8-byte internal-key trailer must be refused before
# mutating builder state rather than slicing key[:len(key) - 8] with a
# negative Python index.
b = BlockBuilder(16, 1, 0, 1, 0.75)
b.add(b"user-key" + b"\x00" * 8, b"v1")
state_before = (bytes(b.buffer.data), list(b.restarts), b.estimate,
                b.counter, bytes(b.last_key), list(b.annex.entries),
                b.annex.accumulator, b.annex.enabled)
for short_key in (b"", b"a", b"abcdefg"):
    try:
        b.add(short_key, b"v2")
    except ValueError:
        check(True, "short annex key refused len=%d" % len(short_key))
    else:
        check(False, "short annex key accepted len=%d" % len(short_key))
eq((bytes(b.buffer.data), list(b.restarts), b.estimate,
    b.counter, bytes(b.last_key), list(b.annex.entries),
    b.annex.accumulator, b.annex.enabled), state_before,
   "short annex key refusal leaves builder unchanged")
# Exactly 8 bytes (empty user key + 8-byte trailer) is valid.
b.add(b"\x00" * 8, b"v2")
eq(b.annex.entries[-1][0], hash32(b"", 0x18D), "8-byte key hashes empty user key")

# 0x612ca95 tests restart_index as unsigned 64-bit rdx (`cmp $0xfd,%rdx; jbe`):
# negative spellings (-1 == 0xffffffffffffffff, -2 == 0xfffffffffffffffe)
# exceed 0xfd and must disable the annex rather than storing reserved
# bucket sentinels 0xff (empty) / 0xfe (collision).
for neg_idx in (-1, -2, -256):
    annex = HashIndexAnnex(1.0, 1)
    annex.add(b"abc", neg_idx)
    eq(annex.enabled, 0, "negative u64 restart_index %d disables annex" % neg_idx)
    eq(len(annex.entries), 0, "disabled annex records no entry for %d" % neg_idx)
# Wide qword wrapping modulo 2**64 reads rdx at native 64-bit width.
annex = HashIndexAnnex(1.0, 1)
annex.add(b"abc", (1 << 64) + 5)
eq(annex.enabled, 1, "u64-wrapped restart_index 5 stays enabled")
eq(annex.entries, [(hash32(b"abc", 0x18D), 5)], "u64-wrapped restart_index stored")
# Non-exact int restart_index is refused.
for bad_idx in (True, 1.0, "0", _LyingInt(0)):
    annex = HashIndexAnnex(1.0, 1)
    try:
        annex.add(b"abc", bad_idx)
    except ValueError:
        check(True, "non-exact restart_index refused")
    else:
        check(False, "non-exact restart_index accepted")

# -- trailer_word low-byte flag & u64 estimate wrapping --------------
# 0x612ce9e tests `cmp $0x1,%dil`: only the low byte of flag decides.
eq(trailer_word(0x1234, 0x101), 0x80001234, "trailer low-byte 0x101 sets bit 31")
eq(trailer_word(0x1234, -255), 0x80001234, "trailer low-byte -255 sets bit 31")
eq(trailer_word(0x1234, 0x100), 0x1234, "trailer low-byte 0x100 clears bit 31")
eq(trailer_word(0x1234, 0x102), 0x1234, "trailer low-byte 0x102 clears bit 31")

# 0x612a325..0x612a33a & 0x612a451 wrap estimate mod 2**64 on add;
# 0x6129d1e..0x6129d2a wraps `estimate + num_buckets + 2` mod 2**64
# before comparing `<= 0x10000` in finish().
b_wrap = BlockBuilder(1, 0, 0, 1, 0.75)
b_wrap.estimate = (1 << 64) - 2
b_wrap.add(b"userkey1" + b"\x00" * 8, b"val")
check(0 <= b_wrap.estimate < (1 << 64), "add wraps estimate mod 2**64")
b_fin = BlockBuilder(16, 0, 0, 1, 0.75)
b_fin.estimate = (1 << 64) - 3  # + num_buckets(0.0)==1 + 2 == 0 mod 2**64 <= 0x10000
out_fin = b_fin.finish()
trailer_fin = struct.unpack("<I", out_fin[-4:])[0]
eq(trailer_fin, 0x80000001, "finish wraps estimate+count+2 mod 2**64 and appends annex")

# Pinned constants 0115: MASK32=255 truncated the varint32
# value 256 to 0; MASK64=255 truncated the estimate key size
# 256 to 0; STRING_MAX=0 refused every append as a length
# error; HASH_MULT=1 / HASH_SEED=0 spelled another digest.
_saved_0115 = {name: getattr(tool0115, name) for name in (
    'MASK32', 'MASK64', 'STRING_MAX', 'HASH_MULT', 'HASH_SEED')}
try:
    for _field, _bad, _call in (
            ('MASK32', 255, lambda: encode_varint32(256)),
            ('MASK64', 255, lambda: BlockBuilder(
                16, 0, 0, 0, 1.0).estimate_after_kv(256, 0)),
            ('STRING_MAX', 0, lambda: BlockBuilder(
                16, 0, 0, 0, 1.0).add(b'k', b'v')),
            ('HASH_MULT', 1,
             lambda: hash32(b'\x01\x02\x03\x04', 7)),
            ('HASH_SEED', 0,
             lambda: HashIndexAnnex(1.0, 1).add(b'abc', 0))):
        setattr(tool0115, _field, _bad)
        try:
            _call()
            check(False, "tampered %s refused 0115" % _field)
        except ValueError as _exc:
            check("not the pinned value" in str(_exc),
                  "tampered %s refused 0115" % _field)
        finally:
            setattr(tool0115, _field, _saved_0115[_field])
finally:
    for _name, _value in _saved_0115.items():
        setattr(tool0115, _name, _value)
eq(encode_varint32(256), b'\x80\x02', "intact varint32 0115")
eq(BlockBuilder(16, 0, 0, 0, 1.0).estimate_after_kv(256, 0), 271,
   "intact estimate 0115")
eq(hash32(b'\x01\x02\x03\x04', 7), 0xA42C3B88, "intact hash 0115")
_annex_0115 = HashIndexAnnex(1.0, 1)
_annex_0115.add(b'abc', 0)
eq(_annex_0115.entries, [(hash32(b'abc', 0x18D), 0)],
   "intact annex seed 0115")
_builder_0115 = BlockBuilder(16, 0, 0, 0, 1.0)
_builder_0115.add(b'k', b'v')
check(len(_builder_0115.buffer) > 0, "intact append guard 0115")

print("%d checks pass" % CHECKS)
