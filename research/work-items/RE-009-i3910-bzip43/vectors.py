"""Differential checks against locally rebuilt, licensed libbzip2 1.0.8."""
import ctypes as c
from collections import Counter
from hashlib import sha256
from pathlib import Path
import random
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
lib = c.CDLL(sys.argv[1])
lib.BZ2_bzlibVersion.restype = c.c_char_p
assert lib.BZ2_bzlibVersion().startswith(b"1.0.8")
print("libbzip2", lib.BZ2_bzlibVersion().decode())
child = subprocess.Popen([sys.argv[2]], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
tests = Counter()
fingerprint = sha256()
rng = random.Random(1153910)


def request(label, frame, version, limit, expected):
    data = struct.pack("<III", version, limit, len(frame)) + frame
    child.stdin.write(data)
    child.stdin.flush()
    tag = child.stdout.read(1)
    assert tag, (label, child.poll())
    if tag == b"\0":
        length, = struct.unpack("<I", child.stdout.read(4))
        result = child.stdout.read(length)
    elif tag == b"\1":
        result = "invalid"
    else:
        assert tag == b"\2"
        n, = struct.unpack("<Q", child.stdout.read(8))
        result = ("limit", n)
    assert result == expected, (label, version, limit, len(frame), frame[:32].hex(),
                                str(result)[:100], str(expected)[:100])
    tests[label] += 1
    fingerprint.update(data + tag)
    if isinstance(result, bytes):
        fingerprint.update(result)


def prefix(value):
    out = bytearray()
    while value >= 128:
        out.append((value & 127) | 128)
        value >>= 7
    return bytes(out) + bytes([value])


def encode(plain, level):
    n = c.c_uint(len(plain) * 2 + 1000)
    buf = c.create_string_buffer(n.value)
    code = lib.BZ2_bzBuffToBuffCompress(buf, c.byref(n), plain, len(plain), level, 0, 30)
    assert code == 0
    return buf[:n.value]


def reference(data, size):
    n = c.c_uint(size + 1)
    buf = c.create_string_buffer(n.value)
    code = lib.BZ2_bzBuffToBuffDecompress(buf, c.byref(n), data, len(data), 0, 0)
    assert code in (0, -4, -5, -7), (code, size)
    return buf[:n.value] if code == 0 else "invalid"


for row in (HERE / "expected.txt").read_text().splitlines():
    _, version, tag, frame, footer, plain = row.split()
    version = int(version)
    frame = bytes.fromhex(frame)
    plain = bytes.fromhex(plain)
    assert frame[-5] == int(tag) == 3
    data = frame[:-5]
    request("sst", data, version, len(plain), plain)
    body = data if version < 2 else data[len(prefix(len(plain))):]
    assert reference(body, len(plain)) == plain
    request("first stream", data + body, version, len(plain), plain)
    request("unread tail", data + rng.randbytes(80), version, len(plain), plain)

    # Native accepts both a larger capacity and a smaller, growing capacity.
    request("growth", prefix(5) + body, 2, len(plain), plain)
    request("capacity", prefix(len(plain) + 7) + body, 5, len(plain) + 7, plain)
    request("hint limit", prefix(len(plain) + 1) + body, 2, len(plain), ("limit", len(plain)+1))
    request("legacy limit", body, 0, 0, ("limit", 1))
    request("growth limit", prefix(5) + body, 2, 1 + 5, ("limit", 7))
    request("fifth byte low bits", bytes.fromhex("8580808070") + body, 2, len(plain), plain)
    request("fifth continuation", bytes.fromhex("858080808000") + body, 2, len(plain), "invalid")
    request("wrong version", body, 2, len(plain), "invalid")
    request("legacy prefixed", prefix(len(plain)) + body, 1, len(plain), "invalid")

# Use the bundled upstream library both as independent encoder and as strict
# bounded decoder. No source-generated or captured executable supplies input.
for level in range(1, 10):
    for k in range(22):
        n = [0, 1, 2, 3, 4, 5, 49, 50, 51, 255, 256, 257, 4096][k] if k < 13 else rng.randrange(1, 18_000)
        plain = [rng.randbytes(n), bytes([level]) * n,
                 (bytes(range(256)) * ((n+255)//256))[:n],
                 bytes(rng.randrange(7) for _ in range(n))][k % 4]
        payload = encode(plain, level)
        assert reference(payload, n) == plain
        request("seeded legacy", payload, k % 2, n, plain)
        request("seeded sized", prefix(n) + payload, 2+k % 4, n, plain)
        request("seeded tail", payload + b"trailing\0BZh", 1, n, plain)

for level, plain in [(1, rng.randbytes(204_800)), (9, rng.randbytes(900_001)),
                     (2, b"\xff" * 1_500_000), (3, bytes(range(256)) * 3000)]:
    payload = encode(plain, level)
    assert reference(payload, len(plain)) == plain
    request("large", payload, 0, len(plain), plain)
    request("large growth", b"\x05" + payload, 5, len(plain), plain)
    request("large limit", payload, 0, 0, ("limit", 1))


# Stream API checks capacities that can never grow in RocksDB's C++ loop.
# Do not run that loop on incomplete input or on a nonprogressing capacity.
class Stream(c.Structure):
    _fields_ = [("next_in", c.c_void_p), ("avail_in", c.c_uint),
                ("in_lo", c.c_uint), ("in_hi", c.c_uint),
                ("next_out", c.c_void_p), ("avail_out", c.c_uint),
                ("out_lo", c.c_uint), ("out_hi", c.c_uint),
                ("state", c.c_void_p), ("alloc", c.c_void_p),
                ("free", c.c_void_p), ("opaque", c.c_void_p)]


def bounded(payload, cap):
    src = c.create_string_buffer(payload)
    dst = c.create_string_buffer(max(1, cap))
    st = Stream()
    ptr = c.byref(st)
    assert lib.BZ2_bzDecompressInit(ptr, 0, 0) == 0
    st.next_in = c.addressof(src)
    st.next_out = c.addressof(dst)
    st.avail_in = len(payload)
    st.avail_out = cap
    code = lib.BZ2_bzDecompress(ptr)
    if code == 0:
        observed = (st.avail_in, st.avail_out, st.out_lo)
        assert lib.BZ2_bzDecompress(ptr) == 0
        assert observed == (st.avail_in, st.avail_out, st.out_lo)
    assert lib.BZ2_bzDecompressEnd(ptr) == 0
    return code, dst[:st.out_lo], st.avail_in


for n in range(7):
    plain = bytes(range(n))
    payload = encode(plain, 1)
    for hint in range(5):
        status, result, _ = bounded(payload, hint)
        assert status == (4 if n <= hint else 0) and result == plain[:hint]
        request("small hints", prefix(hint)+payload, 2, 9, plain if n <= hint else "invalid")
assert bounded(payload + b"NEXT", len(plain)) == (4, plain, 4)
assert bounded(payload[:-2], len(plain) + 20)[0] == 0
print("35 small-hint pairs, BZ_OK without progress at capacity 0..4 on excess, BZ_STREAM_END leaves tail")


def randomized(plain):
    # Modern compressors clear the old mode bit. Synthesize a legal old
    # stream with the same original CRC and the mask applied before sorting.
    # Every neighbor differs by more than one, so RLE1 is the identity.
    numbers = (c.c_int * 512).in_dll(lib, "BZ2_rNums")
    masked = bytearray(plain)
    cursor = 0
    i = 0
    while True:
        cursor += numbers[i % 512]
        if cursor - 2 >= len(masked):
            break
        masked[cursor - 2] ^= 1
        i += 1
    original = encode(plain, 9)
    coded = bytearray(encode(bytes(masked), 9))
    assert original[4:10] == coded[4:10] == b"1AY&SY"
    coded[14] |= 128
    coded[10:14] = original[10:14]
    bits = "".join(f"{b:08b}" for b in coded)
    end = bits.rindex(f"{0x177245385090:048b}") + 48
    assert 32 <= len(bits)-end < 40, "one final combined CRC"
    bits = bits[:end] + f"{int.from_bytes(original[10:14], 'big'):032b}" + bits[end+32:]
    return int(bits, 2).to_bytes(len(coded), "big"), i


for n in (1, 617, 618, 619, 620, 1338, 5000, 279_100):
    original = bytes(2 * (i % 126) for i in range(n))
    encoded, flips = randomized(original)
    assert reference(encoded, n) == original
    request("randomized block", encoded, 0, n, original)
    request("randomized sized", prefix(n)+encoded, 4, n, original)
    if flips:
        damaged = encoded[:14] + bytes([encoded[14] ^ 128]) + encoded[15:]
        assert reference(damaged, n) == "invalid"
        request("wrong randomization", damaged, 1, n, "invalid")
assert flips > 512
print("randomized final case", n, "bytes,", flips, "flips, table wraps")

sample = encode(b"aaaabbbbaaaaaaaaaaabaaaabccceeeeefg", 1)
for j in range(len(sample)):
    assert reference(sample[:j], 65536) == "invalid"
    request("truncations", sample[:j], 0, 65536, "invalid")
for j in range(len(sample) * 8):
    damaged = bytearray(sample)
    damaged[j // 8] ^= 1 << (j % 8)
    damaged = bytes(damaged)
    want = reference(damaged, 65536)
    request("bit error" if want == "invalid" else "accepted mutation", damaged, 0, 65536, want)

# Prefix failures and tightly bounded arbitrary data.
for n in range(6):
    request("truncated prefix", b"\x80"*n, 5, 64, "invalid")
for i in range(180):
    data = b"BZh" + bytes([49 + i % 9]) + b"1AY&SY" + rng.randbytes(i + 1)
    assert reference(data, 65536) == "invalid"
    request("random invalid", data, 0, 65536, "invalid")
# Single-symbol block. RUNA and EOB occupy two bits each in an incomplete
# tree. The old library validates every unary rank but clips the stored list.
def pack_bits(bits):
    padded = bits + "0" * (-len(bits) % 8)
    return int(padded, 2).to_bytes(len(padded)//8, "big")


def bits_of(data):
    return "".join(f"{b:08b}" for b in data)


start_mark = f"{0x314159265359:048b}"
end_mark = f"{0x177245385090:048b}"
one_crc = bits_of(encode(b"a", 1)[10:14])


def simple(count=1, trees=2, ranks=None, origin=0, length=2, body="0010"):
    if ranks is None:
        ranks = "0" * count
    header = start_mark + one_crc + "0" + f"{origin:024b}"
    masks = f"{0x02004000:032b}"
    groups = f"{trees:03b}{count:015b}" + ranks
    tables = (f"{length:05b}" + "000") * trees
    return b"BZh1" + pack_bits(header + masks + groups + tables + body + end_mark + one_crc)


for count in (1, 18_001, 18_002, 18_003, 32_767):
    data = simple(count)
    assert reference(data, 2) == b"a"
    request("selector boundary", data, 1, 1, b"a")
for data in [simple(trees=1), simple(trees=7), simple(count=0), simple(ranks="110"),
             simple(count=18_003, ranks="0" * 18_002 + "110"), simple(origin=1),
             simple(origin=0xffffff), simple(length=0), simple(length=21),
             simple(body="00"*18 + "10"), simple(body="11"*20)]:
    assert reference(data, 65536) == "invalid"
    request("structured rejection", data, 1, 65536, "invalid")

# Arrange for the first randomization mask to hit the *repeat count*.
# RLE1 encodes six Z bytes as four Zs then 2. Masking 2 gives 3.
before = bytes(i % 64 for i in range(613))
orig = before + b"Z"*6 + b"suffix"
altered = before + b"Z"*7 + b"suffix"
bits = bits_of(encode(altered, 1))
crc = bits_of(encode(orig, 1)[10:14])
block = start_mark + crc + "1" + bits[113:bits.rindex(end_mark)]
data = b"BZh1" + pack_bits(block + end_mark + crc)
assert reference(data, len(orig)) == orig
request("randomized run count", data, 1, len(orig), orig)
# A second block must reset both countdown and mask index.
n = int(crc, 2)
combined = ((n << 1) | (n >> 31)) & 0xffffffff ^ n
data = b"BZh1" + pack_bits(block * 2 + end_mark + f"{combined:032b}")
assert reference(data, len(orig)*2) == orig * 2
request("randomized second block", data, 1, 2 * len(orig), orig * 2)

child.stdin.close()
assert child.wait() == 0
for group in sorted(tests):
    print(group, tests[group])
print("PASS exact requests", sum(tests.values()), "transcript", fingerprint.hexdigest())
