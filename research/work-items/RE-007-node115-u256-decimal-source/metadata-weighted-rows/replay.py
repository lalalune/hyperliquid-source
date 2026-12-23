"""RE-004 #3908. Run from repository root. No target execution."""
import hashlib
import math
import struct
import subprocess as sp
import tempfile
from pathlib import Path

import capstone

packet = Path(__file__).parent
target = Path("artifacts/node/115/hl-node")
b = target.read_bytes()
sha = lambda data: hashlib.sha256(data).hexdigest()
assert sha(b) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-004 #115", sha(b), "capstone", capstone.__version__)
print(sp.check_output(["rustc", "-V"], text=True).strip())
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
ranges = [
    (0x2c736e0, 0x2c738a5, "aa580f8294a0a69cfaf817af42ffca3fdd4d9dde0078c1c0c39d1874ec42884d"),
    (0x5488110, 0x54882da, "5a6ea18b4f716ad95ccaeea448e0ad9907fae4236202bde9c109f5940cc4199d"),
    (0x548b250, 0x548b41a, "e009fd98e8df41cac9b1cc706c3762ed4eda8d3a3d742602e06fe835ce17d1fd"),
]
for start, end, digest in ranges:
    code = b[start-4096:end-4096]
    assert sha(code) == digest
    n = 0
    for i in md.disasm(code, start):
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
        n += i.size
    assert n == len(code)
    # Flip the branch accepting unordered factors into the skip path.
    j = code.index(bytes.fromhex("0f82"))
    assert sha(code[:j+1] + b"\x83" + code[j+2:]) != digest
    print("rejected inverted branch at", hex(start+j))

for va in (0x451210, 0x450170, 0x4590b8, 0x459010, 0x459090, 0x459360, 0x458d58):
    print(hex(va), b[va:va+16].hex())
double = lambda x: struct.unpack("<d", struct.pack("<Q", x))[0]
bits = lambda x: struct.unpack("<Q", struct.pack("<d", x))[0]
limit = struct.unpack_from("<d", b, 0x4590b8)[0]
tags = struct.unpack_from("<II", b, 0x451210)
bias = struct.unpack_from("<dd", b, 0x450170)
assert limit == 1.01 and bias == (2**52, 2**84)
mask = 2**64 - 1
bound = 0x0ccc_cccc_cccc_cccc
factors = [0., -1., -math.inf, math.inf, math.nan, .5, 1., limit,
           math.nextafter(limit, math.inf), math.nextafter(limit, 0.), 5e-324]
rows = []
hits = 0

def case(tag, e, raw, factor):
    global hits
    values = [tag, e % 256, int(raw is not None)]
    if raw is not None:
        values.extend((raw >> k) & mask for k in range(0, 256, 64))
    values.extend([bits(factor), mask-len(rows), len(rows) % 256])
    amount = None
    if tag == 1 and raw is not None and abs(e) <= 19:
        amount = raw // 10**e if e >= 0 else raw * 10**(-e)
    if amount is None or amount >= bound or math.isnan(factor) or factor > limit:
        values.append(0)
    else:
        # Emulate the two biased lanes of PUNPCKLDQ/SUBPD, then ADDSD.
        lo, hi = struct.unpack("<II", struct.pack("<Q", amount))
        lanes = [double(t << 32 | x) - y for t, x, y in zip(tags, (lo, hi), bias)]
        product = (lanes[1] + lanes[0]) * factor
        adjusted = 0 if not product > 0 else math.trunc(product)
        values.extend([1, amount, adjusted])
        hits += 1
    rows.append(" ".join(map(str, values)))

for e in range(-128, 128):
    for raw in (0, 1, 2**256-1, mask, mask+1):
        case(1, e, raw, 1.)
for e in range(-19, 20):
    for a in (0, 1, 2**53-1, 2**53+1, 2**53+3, bound-1, bound):
        x = a * 10**e if e >= 0 else a // 10**(-e)
        for f in factors:
            case(1, e, x, f)
            case(1, e, x+1, f)
for tag in range(256):
    case(tag, 0, 17, .5)
case(1, 0, None, 1.)
print("publish", hits, "skip", len(rows)-hits, "2^53+1 rounds to", int(float(2**53+1)))
with tempfile.TemporaryDirectory() as tmp:
    for level in ("0", "3"):
        exe = tmp + "/check"
        sp.run(["rustc", "--edition=2024", "-Copt-level="+level,
                packet/"check.rs", "-o", exe], check=True)
        print("opt", level, sp.check_output([exe], input="\n".join(rows)+"\n", text=True).strip())
