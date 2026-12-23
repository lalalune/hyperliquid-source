#!/usr/bin/env python3
"""RE-010. Interpret the #115 central SpotUser entry on a two-key leaf."""
import argparse
import hashlib
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))

import x86_115 as x
from byte_progress import require

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = x.HEAP_BASE
SET, NODE, KEY, OUT = (BASE + n for n in (0x648, 0x5000, 0x5400, 0x5500))
ENTRY = 0x2ceb570
REAL = {0x243f0e0, 0x1d5d520, 0x1d51f20, 0x26dc590, 0x1c64f90}


def check_image(image):
    for va in sorted(REAL | {ENTRY, 0x2bdbaa0, 0x2c12c10}):
        _, end = image.exact_fde(va)
        start = image.offset(va)
        raw = image.blob[start:start + end - va]
        print(f"FDE {va:#x}..{end:#x} {len(raw)} {hashlib.sha256(raw).hexdigest()}")
    for load, op, site in [(0x2bdc70c, "410fb6742408", 0x2bdc71d),
                           (0x2c12f0c, "400fb6f5", 0x2c12f19)]:
        require(image.blob.startswith(bytes.fromhex(op), image.offset(load)), "mode load")
        call, rel = struct.unpack_from("<Bi", image.blob, image.offset(site))
        require(call == 0xe8 and site + 5 + rel == ENTRY, "SpotUser call")
        print(f"movzx esi {load:#x} call {site:#x} -> {ENTRY:#x}")
    imports = {}
    for slot, kind, addend, index in image.relocations():
        if slot in (0x64df568, 0x64dfb50):
            require((kind, addend) == (6, 0), "GLOB_DAT")
            sym = image.named[".dynsym"]["offset"] + index * 24
            name = image.named[".dynstr"]["offset"] + struct.unpack_from("<I", image.blob, sym)[0]
            imports[slot] = image.blob[name:image.blob.index(0, name)]
    require(imports == {0x64df568: b"memmove", 0x64dfb50: b"memcmp"}, "imports")
    require(image.relative()[0x64df480] == 0x6355830, "allocator")


def machine(image, patches=None):
    m = x.Machine(image, patches)
    m.real = REAL
    mem = m.memory
    mem.statics[0x64dfb50] = x.MARK_BASE + 1
    mem.statics[0x64df568] = x.MARK_BASE + 2
    mem.statics[0x64df480] = image.relative()[0x64df480]

    def compare(cpu):
        a, b, n = (cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        require(n == 20, "key width")
        left, right = mem.bytes_at(a, n), mem.bytes_at(b, n)
        cpu.regs[x.RAX] = int(left > right) - int(left < right)

    def move(cpu):
        dst, src, n = (cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        require(n in (0, 20) and NODE <= dst <= NODE + 48 and NODE <= src <= NODE + 48,
                "key shift")
        mem.copy(dst, src, n)
        cpu.regs[x.RAX] = dst

    def alloc(cpu):
        require(cpu.regs[x.RDI] == 0xe8 and not cpu.allocations, "one leaf")
        cpu.allocations += 1
        cpu.regs[x.RAX] = NODE

    m.slots = {x.MARK_BASE + 1: compare, x.MARK_BASE + 2: move, 0x6355830: alloc}
    return m


def trial(m, setup, flag):
    mem = m.memory
    mem.reset(0x5600)
    mem.put_bytes(BASE, bytes(0x4400))
    mem.write(BASE + 0xa18, 8, 1 << 63)
    m.allocations = 0

    def call(user, mode):
        mem.put_bytes(OUT, b"\xa5" * 128)
        mem.put_bytes(KEY, bytes([user]) * 20)
        m.run(ENTRY, {x.RDI: OUT, x.RSI: mode, x.RDX: KEY, x.RCX: BASE})
        status = mem.read(OUT, 1)
        require(status in (14, 15), "outer tag")
        reply = 0 if status == 14 else mem.read(OUT + 16, 2)
        require(status == 14 or reply in (0x147, 0x148), "rejection tag")
        root, height, length = struct.unpack("<QQQ", mem.bytes_at(SET, 24))
        require(root == NODE * m.allocations and height == 0 and length <= 2, "leaf retained")
        if root:
            require(mem.read(root + 0xe6, 2) == length and mem.read(root, 8) == 0, "leaf count")
        keys = [mem.bytes_at(root + 8 + i * 20, 20) for i in range(length)]
        mask = sum(bit for k, bit in [(1, 1), (3, 2)] if bytes([k]) * 20 in keys)
        require(mask.bit_count() == length and keys == sorted(keys), "keys")
        return reply, mask

    if setup != "fresh":
        other = setup == "other"
        require(call(3 if other else 1, 1) == (0, 2 if other else 1), "insert")
        require(m.allocations == 1, "leaf allocated")
    if setup == "removed":
        require(call(1, 0) == (0, 0) and m.allocations == 1, "last removal")
    return call(1, flag)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = x.load_image(expected=SHA)
    print(f"node #115 sha256 {SHA}")
    check_image(image)
    m = machine(image)
    states = ("fresh", "removed", "member", "other")
    rows = [["flag"] + [s + field for s in states for field in ("_reply", "_mask")]]
    expected = {}
    for flag in range(256):
        row = [flag]
        for setup in states:
            expected[setup, flag] = trial(m, setup, flag)
            row.extend(expected[setup, flag])
        rows.append(row)
    require(REAL | {0x2ceb7c5, 0x2ceb81f, 0x2ceb798} <= m.seen, "coverage")
    print(f"{len(expected)} cases, {len(m.seen)} distinct interpreted instruction addresses")
    for flag in (0, 1, 2, 3, 255):
        print(" ".join(str(v) for v in rows[flag + 1]))
    for label, patches, affected in [
        ("test bit zero on fresh", {0x2ceb7c5: 0xf6, 0x2ceb7c6: 0x44, 0x2ceb7cb: 0x84}, {"fresh"}),
        ("compare whole byte on miss", {0x2ceb81f: 0x80, 0x2ceb820: 0x7c, 0x2ceb82a: 0x85},
         {"removed", "other"}),
    ]:
        mutant = machine(image, patches)
        changes = {k for k, v in expected.items() if trial(mutant, *k) != v}
        require(changes == {(s, f) for s in affected for f in range(3, 256, 2)}, label)
        print(f"control {label} changed {len(changes)} cases")
    data = "".join("\t".join(map(str, row)) + "\n" for row in rows).encode()
    path = HERE / "flags.tsv"
    if args.write:
        path.write_bytes(data)
    require(path.read_bytes() == data, "fixture drift")
    print(f"flags.tsv sha256 {hashlib.sha256(data).hexdigest()}")


if __name__ == "__main__":
    main()
