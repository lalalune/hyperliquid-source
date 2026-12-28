"""RE-010 #3919. Read selected node #115 instructions and check builder offsets."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

node = Path("artifacts/node/115/hl-node")
with node.open("rb") as f:
    digest = hashlib.file_digest(f, "sha256").hexdigest()
if digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise ValueError(digest)
print(digest, node)


def lines(*args):
    return subprocess.check_output(args, text=True).splitlines()


print(sys.version.split()[0], lines("objdump", "--version")[0], lines("readelf", "--version")[0])
for row in lines("readelf", "-SW", node):
    if " .rodata " in row or " .text " in row:
        print(row)
for row in lines("readelf", "-rW", node):
    if row[:16] in {"00000000064df508", "00000000064e5b18", "00000000064e5b20"}:
        print(row)

# Inclusive instruction starts. The preceding limit-inputs packet covers the
# fee wrapper, limit call ABI and conversion of the resulting debit.
windows = {
    "0x2c3cb80": "2c3cb94 2c3ccb3-2c3ccf3 2c3cd19-2c3cd21",
    "0x23ea310": """23ea324 23ea356 23ea3d9 23ea4b8-23ea4cc 23ea4ea 23ea4f7-23ea514
        23ea640-23ea651 23ea668-23ea697 23ea6ae-23ea6b6 23ea6e8-23ea704
        23ea7b6-23ea7e4 23ea838-23ea850 23ea8fb-23ea90b""",
    "0x23ebea0": """23ebee3 23ebef4 23ebf04 23ebf3b 23ebf52 23ebf6d-23ebf72
        23ebfc1 23ebfc7 23ebfca 23ebffe 23ec004 23ec1b0 23ecb14-23ecb36 23ecb43 23ecb51-23ecb6a 23ecc40
        23ecd59 23ecf13-23ecf51 23ecf67-23ecf75 23ede37-23edea3
        23ee00b-23ee02f 23ee0c9-23ee101 23ee1b0 23ee1c6 23ee1cf-23ee1d6 23ee8d9 23ee902-23ee916
        23ee97e-23ee9ac 23ee9c2-23ee9ca 23ee9f8-23eea27 23eea3d-23eea45""",
    "0x23cd2d0": """23cd2e1 23cd2ef-23cd2f2 23cd477 23cd47f 23cd488 23cd491
        23cd4a7-23cd4b0 23cd4ca-23cd4cd 23cd4f4-23cd512 23cd55c 23cd566-23cd56f
        23cd578-23cd5a6 23cd613-23cd625""",
    "0x23f5460": "23f5474 23f5636 23f5655-23f5668 23f5699-23f56a1 23f56d5-23f56e0 23f570c",
    "0x4487fa0": "4487fb8 448804f 448805d 4488076-448808d 44880d7",
    "0x3c15ba0": """3c15bd1-3c15bd5 3c15df8 3c15e8b-3c15e91 3c15f16-3c15f56
        3c15f5a-3c15f6c 3c15f8a-3c15fc4 3c15ff5 3c16000 3c16045 3c1606b-3c1606e
        3c160c5 3c16154 3c16164 3c162a0 3c162ae 3c162b8 3c163ec 3c16500
        3c165f8-3c16608""",
}
ends = {}
for row in Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines():
    start, end, *_ = row.split()
    if start in windows:
        ends[start] = end
code = {}
for start, selection in windows.items():
    print("FDE", start, ends[start])
    spans = [tuple(int(x, 16) for x in s.split("-")) for s in selection.split()]
    for line in lines("objdump", "-dw", "-Mintel", "--start-address=" + start,
                      "--stop-address=" + ends[start], node):
        fields = line.split("\t")
        if len(fields) != 3:
            continue
        va = int(fields[0].strip().rstrip(":"), 16)
        if any(s[0] <= va <= s[-1] for s in spans):
            code[va] = bytes.fromhex(fields[1])
            print(f"{va:x}", code[va].hex(), fields[2].split(" <")[0].rstrip())
    for span in spans:
        for va in span:
            if va not in code:
                raise ValueError(hex(va))


def word(va):
    return int.from_bytes(code[va][-4:], "little")


# Associate each MOVUPS load with its following store. Project byte offsets
# through the two descriptor copies, both caller arms and both slab writes.
origin = word(0x23ea7b6) - word(0x23ea8fb)
scratch = word(0x23ede8e)
assert word(0x23ede3c) == word(0x23ede96)
assert origin + 56 <= min(word(0x23ede37), word(0x23ede9e))
assert code[0x23f5655][-1] == code[0x23f5664][-1] == 0x78
for source, size in [(0x23ee986, 0x23ee98e), (0x23eea00, 0x23eea08)]:
    for write in [0x23cd4ff, 0x23cd59e]:
        assert word(size) == word(write) == word(0x23ecf3f) == 0x110
        offsets = {}
        for load in [0x23ee0c9, 0x23ee0d9, 0x23ee0e9, 0x23ee0f9]:
            for i in range(16):
                offsets[word(load + 8) - word(source) + i] = word(load) - scratch + i
        for displacement in [code[0x23f5655][-1], code[0x23f5655][-1] ^ 8]:
            hits = sum(offsets.get(displacement + i) == origin + i for i in range(56))
            print(hex(source), hex(write), hex(displacement), "descriptor", hex(origin),
                  "bytes in position", hits, "/ 56")
            assert hits == (56 if displacement == 0x78 else 0)


def constant(va, fmt):
    op = code[va]
    address = va + len(op) + struct.unpack("<i", op[-4:])[0]
    with node.open("rb") as f:
        f.seek(address)  # .rodata VA equals file offset
        raw = f.read(struct.calcsize(fmt))
    print(hex(address), raw.hex(), struct.unpack(fmt, raw))
    return struct.unpack(fmt, raw)


tags = constant(0x3c15f33, "<II")
bias = constant(0x3c15f3a, "<dd")
upper, = constant(0x3c15f64, "<d")
assert upper == 2**63
scale, = constant(0x3c15f4e, "<d")
divisor, = constant(0x44880d7, "<d")
notional = word(0x448804f)
assert notional == divisor == 1e9 and scale == 100000
different = []
for fee in range(101):
    raw = struct.pack("<4I", fee, tags[0], 0, tags[1])
    lo, hi = struct.unpack("<dd", raw)
    product = ((hi - bias[1]) + (lo - bias[0])) / scale * notional
    debit = int(product)
    assert debit == int(fee / 100000.0 * 1e9)
    if debit != fee * 10000:
        different.append(fee)
        print(fee, product.hex(), debit, "integer control", fee * 10000)
print("integer control mismatches", len(different), "/ 101")
assert different == [13, 26, 52]
