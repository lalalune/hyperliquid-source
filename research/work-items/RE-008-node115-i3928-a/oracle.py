"""Interpret #115's in-place withdrawal filter over an internal B-tree and two leaves."""
import csv
import struct
import sys
from pathlib import Path

sys.path.insert(0, "tools")
from x86_115 import HEAP_BASE, Machine, RAX, RDI, RSI, RDX, load_image

if not __debug__:
    sys.exit("run with assertions enabled")
image = load_image()
start = 0x3D5DFB0
with open("work/index/node-115-fde.tsv") as f:
    ends = {int(r["start_va"], 16): int(r["end_va"], 16)
            for r in csv.DictReader(f, delimiter="\t")}
assert ends[start] == 0x3D5E1F8 and ends[0x3C3B790] == 0x3C3B8D5
for site, dest in [(0x3C3B87F, 0x3D70460), (0x3C3B8C2, start)]:
    op, rel = struct.unpack_from("<Bi", image.blob, image.offset(site))
    assert op == 232 and site + 5 + rel == dest

MAX = 2**64 - 1
balances = {k: k for k in range(1, 12)}
balances.update({1: 0, 6: 10, 11: MAX})


def compare(m):
    assert m.regs[RDX] == 20
    a, b = [m.memory.bytes_at(m.regs[r], 20) for r in (RDI, RSI)]
    m.regs[RAX] = ((a > b) - (a < b)) & MAX


def run(rows, patches=None):
    m = Machine(image, patches=patches)
    mem = m.memory
    mem.statics[0x64DFB50] = 0x1000
    m.slots[0x1000] = compare
    out, it, buf, table, root, left, right = [HEAP_BASE + n * 4096 for n in range(1, 8)]

    def words(p, *values):
        mem.put_bytes(p, struct.pack("<" + "Q" * len(values), *values))

    words(table, 1 << 63, root, 1, 11)
    words(root + 0x1f0, left, right)
    slots = {}
    for node, keys in [(root, [6]), (left, range(1, 6)), (right, range(7, 12))]:
        mem.put_bytes(node + 0x1ee, struct.pack("<H", len(keys)))
        for i, key in enumerate(keys):
            mem.put_bytes(node + 0x110 + i * 20, bytes([key]) * 20)
            slots[key] = node + 8 + i * 24
            words(slots[key], balances[key], MAX, key)
    words(it, buf, buf, 16, buf + 32 * len(rows), table)
    for i, (key, wei) in enumerate(rows):
        mem.put_bytes(buf + i * 32, struct.pack("<Q20sI", wei, bytes([key]) * 20, i))
    assert m.run(start, {RDI: out, RSI: it}) == out
    cap, ptr, n = struct.unpack("<QQQ", mem.bytes_at(out, 24))
    assert (cap, ptr) == (16, buf) and n <= len(rows)
    paid = []
    for wei, addr, pos in struct.iter_unpack("<Q20sI", mem.bytes_at(buf, n * 32)):
        assert addr == bytes([addr[0]]) * 20 and rows[pos] == (addr[0], wei)
        paid.append((addr[0], wei))
    after = {}
    for k, slot in sorted(slots.items()):
        assert mem.bytes_at(slot + 8, 16) == struct.pack("<QQ", MAX, k)
        after[k] = mem.read(slot, 8)
    return paid, after


def fmt(rows):
    return ",".join(f"{k}:{wei}" for k, wei in rows) or "-"


cases = {
    "empty": [],
    "mixed": [(6, 4), (6, 7), (2, 3), (6, 6), (2, 2), (9, 1)],
    "miss": [(0, 0), (12, 1), (0, MAX)],
    "zero": [(1, 1), (1, 0), (11, MAX), (11, 1), (11, 0)],
    "edge": [(5, 4), (7, 8), (7, 7), (5, 1), (5, 1)],
}
for name, rows in cases.items():
    paid, after = run(rows)
    print(name, fmt(balances.items()), fmt(rows), fmt(paid), fmt(after.items()))
for va, old, new, case in [(0x3D5E160, 0x82, 0x86, "mixed"),
                           (0x3D5E160, 0x82, 0x83, "zero")]:
    assert image.blob[image.offset(va)] == old
    rows = cases[case]
    changed = run(rows, {va: new})
    assert changed != run(rows)
    print(f"control {va:#x} {old:02x}->{new:02x} {case} paid={fmt(changed[0])}", file=sys.stderr)
