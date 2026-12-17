"""RE-010 #3919. Static ELF operands only, from the repository root."""
import hashlib
from pathlib import Path
import re
import struct
import subprocess
import sys

node = Path("artifacts/node/115/hl-node")
with node.open("rb") as f:
    digest = hashlib.file_digest(f, "sha256").hexdigest()
    f.seek(0x5ec79c)
    table = f.read(16)
if digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise ValueError(digest)
print("RE-010 #3919", digest, node)


def lines(*args):
    return subprocess.check_output(args, text=True).splitlines()


print(sys.version.split()[0], lines("objdump", "-v")[0], lines("readelf", "-v")[0])
for row in lines("readelf", "-SW", node):
    if " .text " in row or " .rodata " in row:
        print(row)
for row in lines("readelf", "-rW", node):
    if row[:16] in {"00000000064df480", "00000000064df4a0", "00000000064df508"}:
        print(row)
print("5ec79c", table.hex(), *(hex(0x5ec79c + x) for x in struct.unpack("<4i", table)))

# Inclusive instruction starts, selected from FDE-bounded disassembly.
sites = {
    "23ebea0": """23ebee3 23ebef4 23ebf04 23ebf3b 23ebf52 23ebf6d-23ebf72 23ebfc1-23ebfca
        23ebffe 23ec004 23ec1b0 23ede37-23ede4a 23ede88-23edea3 23ee0c9-23ee101
        23ee8d9 23ee902-23ee916 23ee974-23ee9ac 23ee9ca 23ee9ed-23eea27 23eea45
        23ecb14-23ecb32 23ecb55-23ecb7a 23ecc38-23ecc62 23ecf13-23ecf85 23ed080-23ed083 23ed09b 23ed0ac-23ed0b4 23ed0f9 23ed10d
        23ed128-23ed144 23ed193 23ed1b0-23ed1ef 23ed205 23ed209-23ed233
        23ed295 23ed2df 23ed5c9-23ed66e 23ed673 23ed6cf-23ed6ef 23ed75c
        23ed771 23ed79b 23ed7e3 23ed7ea 23ed814 23ed85c 23ed8e9-23ed917
        23ed9ae-23ed9c4 23eda9b 23edad3-23edb20 23edb3e-23edb42 23edbc9-23edbde 23edc0c-23edc20
        23edc29 23edc34-23edc59 23edc69-23edcb0 23edcb8 23edcc3 23edce3-23edd13""",
    "23cd2d0": """23cd2ef-23cd2f2 23cd477 23cd47f 23cd488 23cd491 23cd4a7-23cd4b0
        23cd4ca-23cd4cd 23cd4f4-23cd507 23cd578-23cd5a6""",
    "23f5460": "23f5474 23f547a 23f54da 23f5577-23f558c 23f562f-23f5643 23f5655-23f5668 23f56a1 23f6264-23f62b4",
    "25da3e0": "25da3f1-25da41b 25da44d 25da473 25da487-25da49d 25da4ab 25da4e9 25da513",
    "23ce3e0": """23ce400 23ce412 23ce433-23ce442 23cef1b-23cef2d 23cf285-23cf295
        23cf2e1-23cf301 23cf322-23cf347 23cf4be-23cf4eb 23cf518-23cf550
        23cf82f 23cf967-23cf988 23cf98e-23cfa24 23cfa97-23cfaa3 23cfabb-23cfadc 23cfb16 23cfb38
        23cfc89-23cfd92 23cfdb5-23cfdca 23cfdea-23cfea8 23d00c7-23d00f5
        23d0115-23d011d 23d0155 23d029c-23d030c""",
    "2322930": "2322938-2322988",
}
ends = {}
for row in Path("work/index/node-115-fde.tsv").read_text().splitlines():
    start, end, *_ = row.split()
    ends[start[2:]] = end
code = {}
stores = []
for start, spans in sites.items():
    print("FDE", start, ends[start])
    decoded = {}
    for row in lines("objdump", "-dw", "-Mintel", "--start-address=0x" + start,
                     "--stop-address=" + ends[start], node):
        parts = row.split("\t")
        if len(parts) >= 3:
            va = int(parts[0].strip(" :"), 16)
            if start == "25da3e0" and re.search(r"PTR \[rdi[^]]*\],", row):
                stores.append(va)
            decoded[va] = (bytes.fromhex(parts[1]), parts[2].split(" <")[0].strip())
    for span in spans.split():
        bounds = [int(x, 16) for x in span.split("-")]
        for va in bounds:
            if va not in decoded:
                raise ValueError(span)
        for va, (raw, op) in decoded.items():
            if bounds[0] <= va <= bounds[-1]:
                code[va] = op
                print(f"{va:x} {raw.hex()} {op}")


def operand(va):
    return int(re.findall(r"0x[0-9a-f]+", code[va])[-1], 16)


# A copy maps a field only if it covers the whole selected interval.
def mapped(field, src, dst, length, width=56):
    if src <= field and field + width <= src + length:
        return dst + field - src
    return None


def check(label, actual, expected):
    if actual != expected:
        raise ValueError((label, actual, expected))
    print(label, actual)


slot = operand(0x23f5655)
check("maker offset", slot, 0x78)
descriptor = operand(0x23ebf6d)
scratch = mapped(descriptor, 0, operand(0x23ede3c), operand(0x23ede37))
staged = mapped(scratch, operand(0x23ede96), operand(0x23ede8e), operand(0x23ede9e))
for i, load in enumerate((0x23ee0f9, 0x23ee0e9, 0x23ee0d9, 0x23ee0c9)):
    check(f"lane {i}", (operand(load), operand(load + 8)),
          (staged + 16*i, operand(0x23ee986) + slot + 16*i))
for base, caller in [(0x23ee986, 0x23ee98e), (0x23eea00, 0x23eea08)]:
    for insert in (0x23cd4ff, 0x23cd59e):
        size = min(operand(caller), operand(insert))
        check(f"rest {caller:x}/{insert:x}", mapped(operand(0x23ee101), operand(base),
                                                     0, size), slot)
check("direct rdi stores", stores, [0x25da414])
check("size store outside builder", operand(0x25da414) >= slot + 56, True)
first = mapped(slot, operand(0x23cf9d6), operand(0x23cf9da), operand(0x23cf9e2))
for dst, length, src in [(0x23cfc92, 0x23cfc9a, 0x23cfc9f), (0x23d00c7, 0x23d00d3, 0x23d00d8)]:
    removed = mapped(first, operand(src), operand(dst), operand(length))
    check(f"removed {dst:x}", removed, operand(0x23cfcfd))
    check("short copy rejected", mapped(first, operand(src), operand(dst),
                                       first + 55 - operand(src)), None)
    for delta, load in [(0, 0x23d02ba), (8, 0x23d02c2)]:
        moved = mapped(removed + delta, operand(0x23cfe64), operand(0x23cfe95),
                       operand(0x23cfe9d), 8)
        check("original cleanup", moved, operand(load))
        shifted = mapped(removed + delta, operand(0x23cfe64) + 8, operand(0x23cfe95),
                         operand(0x23cfe9d), 8)
        check("shifted source rejected", shifted != operand(load), True)
check("journal offset", operand(0x23cfe32) - operand(0x23cfe77), 0xb8)
check("journal pointer/length", operand(0x23cfe05) - operand(0x23cfe77), 0xc0)
check("journal fee", operand(0x23cfe0e) - operand(0x23cfe77), 0xd0)
check("journal record size", operand(0x23cfe86), operand(0x23cfe6c))

# Valid vector cases only. Descriptor presence and nonzero allocation differ.
absent = operand(0x23cfcf0)
check("absent", absent, operand(0x23f5636) - operand(0x23f5659))
check("drop test", code[0x23d02e7], "lea    rcx,[rbx*2+0x0]")
check("source length", operand(0x232293b), 16)
check("clone and release shifts", (operand(0x232294b), operand(0x23d02f8)), (5, 5))
for cap, length, expected in [(absent, None, (False, None, 0)), (0, 0, (True, 0, 0)),
                              (1, 1, (True, 32, 32)), (3, 2, (True, 64, 96))]:
    clone = None if cap == absent else length << operand(0x232294b)
    release = cap << operand(0x23d02f8) if (cap * 2) % (1 << 64) else 0
    check(f"cap={cap} len={length}", (cap != absent, clone, release), expected)
