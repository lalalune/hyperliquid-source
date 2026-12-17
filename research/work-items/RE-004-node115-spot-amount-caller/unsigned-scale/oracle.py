"""Static #115 data extraction and split-lane reference, no target execution."""
import hashlib
import platform
import struct
import subprocess
import sys
from pathlib import Path

import capstone as cs

target = Path("artifacts/node/115/hl-node")
blob = target.read_bytes()
digest = hashlib.sha256(blob).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-004 node115", digest, platform.python_version(), cs.__version__)
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
start, end = 0x22e5090, 0x22e537d
body = blob[start-4096:end-4096]
ins = {i.address: i for i in decoder.disasm(body, start)}
assert sum(i.size for i in ins.values()) == len(body)
for i in ins.values():
    if i.address <= 0x22e5106 or 0x22e51d6 <= i.address < 0x22e52a6:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)


def constants(image):
    result = []
    for pc, name, size, va in (
        (0x22e5242, "unpcklps", 16, 0x451210),
        (0x22e5249, "subpd", 16, 0x450170),
        (0x22e525d, "mulsd", 8, 0x459718),
        (0x22e5265, "ucomisd", 8, 0x459010),
    ):
        i = ins[pc]
        assert i.mnemonic == name and i.reg_name(i.operands[1].mem.base) == "rip"
        assert pc + i.size + i.disp == va
        result.append(image[va:va+size])
    return result


pack, bias, scale, guard = constants(blob)
print("RIP data", *(v.hex() for v in (pack, bias, scale, guard)))
low, high = struct.unpack("<II", pack[:8])
a, b = struct.unpack("<dd", bias)
factor, = struct.unpack("<d", scale)
limit, = struct.unpack("<d", guard)
assert (a, b, factor, limit) == (2**52, 2**84, 60, float("inf"))
assert (low, high) == (0x43300000, 0x45300000)


def lane(word, prefix):
    return struct.unpack("<d", struct.pack("<II", word, prefix))[0]


def reference(n, multiplier):
    x = lane(n & 0xffffffff, low) - a
    y = lane(n >> 32, high) - b
    z = (y + x) * multiplier
    return 0.0 if z == limit else z


def bits(f):
    return struct.unpack("<Q", struct.pack("<d", f))[0]


values = set(range(1024))
for k in range(32, 65):
    step = 1 << max(0, k-52)
    for offset in range(-4*step, 4*step+1):
        n = 2**k + offset
        if 0 <= n < 2**64:
            values.add(n)
values = sorted(values)
run = subprocess.run([sys.argv[1]], input="".join(f"{n}\n" for n in values),
                     capture_output=True, text=True, check=True)
actual = list(map(int, run.stdout.split()))
expected = [bits(reference(n, factor)) for n in values]
assert actual == expected
bad = bytearray(blob)
bad[0x45971e] ^= 1
wrong, = struct.unpack("<d", constants(bad)[2])
for label, candidate in (("mutated scale byte", lambda n: reference(n, wrong)),
                         ("single rounding", lambda n: float(n*60))):
    misses = [n for n, got in zip(values, actual) if bits(candidate(n)) != got]
    assert misses
    print(label, len(misses), "first", misses[0], candidate(misses[0]).hex(),
          reference(misses[0], factor).hex())
for n in (0, 2**53+1, 2**63, 2**64-1):
    print(n, reference(n, factor).hex())
print("matched binary64 words", len(actual), "of", len(values))
