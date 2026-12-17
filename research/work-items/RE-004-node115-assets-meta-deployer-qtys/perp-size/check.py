"""RE-004 #3908. Run from repository root, reading only node #115."""
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack, unpack_from

elf = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(elf).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-004 #3908 node #115", digest)
# .text VA - file offset = 0x1000. .rodata uses identical coordinates.
code = elf[0x50BDB30:0x50BDBBA]
assert sha256(code).hexdigest() == "501b588df3b0c89aa458eb415b13ccb5cdc26c5a4c3eba40c7d86af2ed35489f"
assert code[0x6C:0x71] == bytes.fromhex("f2 0f 5e 04 c1")  # divsd (%rcx,%rax,8)
table = 0x50BEB9C + unpack_from("<i", code, 0x68)[0]
assert table == 0x91B7C0
data = elf[table:table + 2048]
assert data == elf[0x5ED748:0x5EDF48]
scales = unpack("<256d", data)
scale = 1.0
for stored in scales:
    assert stored == scale
    scale *= 10.0
print("256/256 successive binary64 scales", sha256(data).hexdigest())

# punpckldq places each half of RDI under one of two stored exponent words.
exponents = unpack_from("<II", elf, 0x451210)
bias = unpack_from("<dd", elf, 0x450170)
print("exponents", [hex(x) for x in exponents], "bias", [x.hex() for x in bias])


def numerator(n):
    lanes = pack("<4I", n & 0xffffffff, exponents[0], n >> 32, exponents[1])
    low, high = unpack("<dd", lanes)
    return (high - bias[1]) + (low - bias[0])


def bits(x):
    return pack(">d", x).hex()


maximum = 2**64 - 1
for index, n in [
    (7, 10**7), (19, maximum), (20, maximum), (25, maximum),
    (128, 2**63 + 1025), (255, 1), (255, maximum),
    (0, 2**53 + 1), (0, 2**53 + 3), (0, maximum - 1024),
    (0, maximum - 1023), (6, maximum),
]:
    assert numerator(n) == float(n)
    print(index, n, bits(numerator(n) / scales[index]))

# In-memory controls only. A stride of four addresses a different double.
for label, divisor in [
    ("wrong stride", unpack_from("<d", data, 25 * 4)[0]),
    ("single rounding", float(10**25)),
]:
    altered = bits(numerator(maximum) / divisor)
    assert altered != bits(numerator(maximum) / scales[25])
    print(label, "rejected at index 25", altered)
