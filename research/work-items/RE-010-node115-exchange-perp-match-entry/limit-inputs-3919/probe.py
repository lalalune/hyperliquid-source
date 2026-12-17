"""RE-010 #3919. Static fee argument at the two match limit calls."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

node = Path("artifacts/node/115/hl-node")
quotes = Path("research/work-items/RE-010-node115-netting-fees/quotes.tsv")
for path, digest in (
    (node, "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"),
    (quotes, "3a18af32d488a875831ae0b7f31fbebfb5c91556a8e9027bc838b84608137920"),
):
    with path.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != digest:
            raise ValueError(path)
    print(digest, path)


def run(*args):
    return subprocess.check_output(args, text=True).splitlines()


print(sys.version.split()[0], run("objdump", "--version")[0], run("readelf", "--version")[0])
for row in run("readelf", "-SW", node):
    if " .rodata " in row or " .text " in row:
        print(row)
for row in run("readelf", "-rW", node):
    if row.startswith(("00000000064e5b18 ", "00000000064e5b20 ", "00000000064e4e80 ")):
        print(row)

# Inclusive instruction starts selected from linear disassembly at each FDE start.
windows = {
    "0x23ebea0": "23ecc9b-23ecca3 23ece7e-23ece8b 23ecf0b-23ecf1e 23ecf2b-23ecf75",
    "0x23f5460": """23f5471-23f54a8 23f54b5-23f54bc
        23f5536-23f5544 23f55bb-23f55f9 23f562f-23f5636
        23f5655-23f571a 23f5727-23f572a
        23f5747-23f57f0""",
    "0x4487fa0": """4487fb1-4487fc4 4487fcf-4487fdc 448803f-44880df
        44880f0""",
    "0x3c15ba0": """3c15bb1 3c15bd1-3c15bd9 3c15c1c 3c15c86 3c15ce9
        3c15e80-3c15e91 3c15f16 3c16390 3c163ec 3c1648b-3c16496 3c16500-3c16508""",
    "0x447fe90": """447fe90-447feaf 447ff3f-447ff44 44802a8 4480310
        4480338-4480348 4480381 448053e-4480556 44805a6""",
}
ends = {}
for line in Path("work/index/node-115-fde.tsv").read_text().splitlines():
    start, end, *_ = line.split()
    if start in windows:
        ends[start] = end

code = {}
for start, selection in windows.items():
    print("FDE", start, ends[start])
    spans = [tuple(int(x, 16) for x in span.split("-")) for span in selection.split()]
    for line in run("objdump", "-dw", "-Mintel", "--start-address=" + start,
                    "--stop-address=" + ends[start], node):
        fields = line.split("\t")
        if len(fields) != 3:
            continue
        va = int(fields[0].strip().rstrip(":"), 16)
        if any(s[0] <= va <= s[-1] for s in spans):
            code[va] = bytes.fromhex(fields[1])
            print(f"{va:x}", code[va].hex(), fields[2].split(" <")[0].rstrip())
    for span in spans:
        for endpoint in span:
            if endpoint not in code:
                raise ValueError(endpoint)


# The three RIP-relative constants are in .rodata (VA == file offset).
def constant(va, fmt):
    op = code[va]
    address = va + len(op) + struct.unpack("<i", op[-4:])[0]
    with node.open("rb") as f:
        f.seek(address)
        raw = f.read(struct.calcsize(fmt))
    print(hex(address), raw.hex(), struct.unpack(fmt, raw))
    return struct.unpack(fmt, raw)


with node.open("rb") as f:
    f.seek(0x4553c0)
    print("descriptor", hex(f.tell()), f.read(8).hex())
tags = constant(0x44880bb, "<II")
bias = constant(0x44880c3, "<dd")
divisor, = constant(0x44880d7, "<d")
notional, = struct.unpack("<I", code[0x448804f][-4:])


def output_offset(load):
    return struct.unpack("<i", load[-4:])[0] - code[0x4488076][-1]


load = code[0x448808d]
offset = output_offset(load)
print("notional", notional, "quote offset", hex(offset), "divisor", divisor)
if notional != divisor or divisor != 1_000_000_000 or offset != 0x60:
    raise ValueError("unexpected quote projection")


def rate(word):
    # PUNPCKLDQ interleaves each half with the corresponding exponent word.
    raw = struct.pack("<4I", word & 0xffffffff, tags[0], word >> 32, tags[1])
    lo, hi = struct.unpack("<dd", raw)
    return ((hi - bias[1]) + (lo - bias[0])) / divisor


pairs = [tuple(map(int, row.split()[18:20])) for row in quotes.read_text().splitlines()]
pairs += [(x, 0) for x in (2**32 - 1, 2**32, 2**53 + 1, 2**63, 2**64 - 1)]
# Flip displacement bit 3 in the extracted load only, selecting the adjacent word.
changed = bytearray(load)
changed[-4] ^= 8
other = output_offset(changed)
print("load control", load.hex(), changed.hex(), hex(other))
expected = [rate(d) for d, _ in pairs]
for label, project in (
    ("net", lambda d, r: (d - r) / divisor),
    ("clamped net", lambda d, r: max(0, d - r) / divisor),
    ("changed load", lambda d, r: rate({0x60: d, 0x68: r}[other])),
    ("signed", lambda d, r: (d if d < 2**63 else d - 2**64) / divisor),
    ("debit", lambda d, r: float(d) / 1e9),
):
    bad = [(i, d, r, y.hex(), project(d, r).hex()) for i, ((d, r), y)
           in enumerate(zip(pairs, expected)) if y != project(d, r)]
    print(label, "mismatches", len(bad), "/", len(pairs), "first", bad[:1])
    if (label == "debit" and bad) or (label != "debit" and not bad):
        raise ValueError(label)
