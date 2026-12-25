"""RE-010 #3914. Resolve the delayed sample in the grouped ledger route."""
from pathlib import Path
import re
import struct
import subprocess
import sys
from edges import node, exe, read, symbol, dest, pair, follow, built

assert __debug__
root = Path(sys.argv[1]).parent
objects = sorted(root.glob("linked.clock*.o")) + sorted(root.glob("linked.chrono-*.o"))
relocs = subprocess.check_output(["objdump", "-r", *objects], text=True)


def compare(frame, va, n, key, count):
    block, = re.findall(r"RELOCATION RECORDS FOR \[\.text\.[^\n]*" + key +
                        r"[^\n]*\n(.*?)\n\n", relocs, re.S)
    print(block)
    fields = [int(x, 16) for x in re.findall(
        r"^([0-9a-f]+)\s+R_X86_64_(?:PC32|GOTPCREL)\s+\S+-0x0000000000000004$",
        block, re.M)]
    assert len(fields) == count == block.count("R_X86_64_")
    assert len({i for f in fields for i in range(f, f+4) if i < n}) == count*4
    edges = pair(frame, va, n, key, fields)
    print("outside", n - count*4)
    return dict(zip(fields, edges))


def data(edge, n):
    a, b = edge
    x, y = read(node, a, n), read(exe, b, n)
    assert x == y and x != y[:-1] + bytes([y[-1] ^ 1])
    print("equal", hex(a), hex(b), n, x.hex())
    return x



base, size = symbol("5clock7delayed")
buf = read(exe, base, size)
print("wrapper", hex(base), size, buf.hex())


def edge(pc, op, offset, source=None):
    code = read(node, pc, len(op)+4)
    print(hex(pc), code.hex())
    assert code.startswith(op) and buf[offset-len(op):offset] == (source or op)
    return dest(pc, code, len(op)), dest(base, buf, offset)


assert data(edge(0x51ca5be, bytes.fromhex("f20f1005"), 0x1d), 8) == struct.pack("<d", 0.1)
data(edge(0x51ca6e2, bytes.fromhex("4c8d3d"), 0x10a, bytes.fromhex("4c8d35")), 12)
for pc, offset, frame, va, n, key, count in [
    (0x51ca5c6, 0x23, 0xcbca20, 0x15ed960, 545, "21duration_from_seconds", 6),
    (0x51ca623, 0x7e, 0xcbf2a4, 0x162a9a0, 354, "22overflowing_add_signed", 12),
    (0x51ca693, 0xe9, 0xcbee28, 0x16290d0, 556, "8add_days", 12),
]:
    slots = edge(pc, b"\xff\x15", offset)
    follow(slots, va, key)
    built[slots[1]] ^= 1
    try:
        follow(slots, va, key)
    except AssertionError:
        print("rejected changed slot")
    else:
        raise AssertionError("accepted wrong helper")
    built[slots[1]] ^= 1
    fields = compare(frame, va, n, key, count)
    if va == 0x15ed960:
        follow(fields[25], 0x63efe40, "round")
        for i, op in [(8,"660f2805"),(20,"660f5605")]:
            assert read(node, 0x63efe40+i-4, 4) == bytes.fromhex(op)
        for item in pair(0x103d450, 0x63efe40, 113, "round", [8,20]):
            data(item, 16)
        assert fields[85] == fields[103]
        for i in [19, 85, 131, 164]:
            data(fields[i], 8)
    if va == 0x16290d0:
        data(fields[0x76], 401)
        data(fields[0x19c], 400)
print("PASS delayed record clock")
