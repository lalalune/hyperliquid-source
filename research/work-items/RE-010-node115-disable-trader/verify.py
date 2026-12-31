#!/usr/bin/env python3
"""RE-010. Interpret both #115 disable-trading handlers on synthetic keys."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import risk_position_update115 as cpu
from risk_position_update115 import RAX, RCX, RDX, RDI, RSI

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WRAPPER = 0x2c149b0
DIRECT, TIMED = 0x2cfe960, 0x58c3680
REAL = {0x35bdc20, 0x4559130, 0x26dc590, 0x51d3200, 0x1c64f90, 0x4c39500}
ROUTES = [(0x2bda7c0, 0x609f00, 0x2bdaee3, 0x2bdaef3, 0x2c149b0),
          (0x2bdbaa0, 0x60a360, 0x2bdc5dd, 0x2bdc5ef, DIRECT),
          (0x55f99b0, 0x927b08, 0x55fa4d9, 0x55fa4eb, TIMED)]
SLOTS = {0x64df480: 0x6355830, 0x64dfb50: "memcmp", 0x64df568: "memmove"}
EX = cpu.HEAP_BASE
PAY, CALLER, OUT, LINKS, TREE, NEW, TEXT = (EX + i * 0x1000 for i in range(5, 12))
MESSAGE = b"Trading user is not linked to this user."
USER = bytes(range(10, 30))
TRADER = bytes(range(100, 120))
LOW, HIGH = bytes([3])*20, bytes([211])*20
DECODER = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def require(ok, what):
    if not ok:
        raise ValueError(what)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def audit(image):
    def read(va, size):
        pos = image.offset(va)
        return image.blob[pos:pos+size]

    def call(site, target):
        require(read(site, 5) == b"\xe8" + struct.pack("<i", target - site - 5), hex(site))

    for base, table, arm, site, sink in ROUTES:
        require(read(table + 85*4, 4) == struct.pack("<i", arm-table), "arm 85 entry")
        require(image.fde(arm)[0] == image.fde(site)[0] == base, "router extent")
        call(site, sink)
    call(0x2c14c8c, DIRECT)
    bindings = {}
    for slot, kind, addend, index in image.relocations():
        if slot not in SLOTS:
            continue
        if kind == 8:
            bindings[slot] = addend
        else:
            require(kind == 6 and addend == 0, "GLOB_DAT")
            name = struct.unpack("<I", read(image.named[".dynsym"]["address"] + index*24, 4))[0]
            bindings[slot] = read(image.named[".dynstr"]["address"] + name, 32).split(b"\0")[0].decode()
    require(bindings == SLOTS, "linked slots")
    records = []
    for start in sorted(REAL | {DIRECT, TIMED, 0x2c149b0} | {r[0] for r in ROUTES}):
        end = image.exact_fde(start)[1]
        body = read(start, end-start)
        ops = list(DECODER.disasm(body, start))
        require(sum(op.size for op in ops) == len(body), "incomplete disassembly")
        records.append(dict(start=hex(start), end=hex(end), offset=image.offset(start), bytes=len(body),
                            sha256=digest(body), instructions=len(ops)))
    return dict(target_sha256=SHA, fdes=records, capstone=capstone.__version__,
                routes=[list(map(hex, r)) for r in ROUTES],
                bindings={hex(k): v for k, v in bindings.items()})


def cases():
    # Tag, byte differing in peer (-1 for none), pre-existing restriction set.
    for tag in range(256):
        yield tag, -1, 0
    for pos in range(20):
        yield 1, pos, 0
    for tag in (-1, 0, 1, 2, 255):
        for shape in range(1, 5):
            yield tag, -1, shape
    for shape in range(5):
        yield 1, 19, shape


def reference(m, entry, tree, case):
    tag, mismatch, shape = case
    peer = bytearray(USER)
    if mismatch != -1:
        peer[mismatch] ^= 1
    links = [(LOW, 2, USER), (HIGH, 1, USER)]
    if tag >= 0:
        links.insert(1, (TRADER, tag, peer))
    before = [[], [TRADER], [LOW], [HIGH], [LOW, HIGH]][shape]
    mem = m.memory
    mem.reset(0xc000)
    mem.put_bytes(EX, bytes(0xc000))
    mem.put_bytes(CALLER, USER)
    mem.put_bytes(PAY, b"!"*40 + TRADER + b"?"*24)
    put = mem.put_bytes

    def pack(addr, fmt, *values):
        put(addr, struct.pack("<" + fmt, *values))

    def allocate(machine):
        size = machine.regs[RDI]
        require(size in (40, 232), "allocation")
        machine.regs[RAX] = TEXT if size == 40 else NEW

    def compare(machine):
        a, b, n = [machine.regs[reg] for reg in (RDI, RSI, RDX)]
        require(n == 20, "key width")
        x, y = mem.bytes_at(a, n), mem.bytes_at(b, n)
        machine.regs[RAX] = ((x > y) - (x < y)) & 0xffffffff

    def move(machine):
        dst, src, count = [machine.regs[reg] for reg in (RDI, RSI, RDX)]
        mem.copy(dst, src, count)
        machine.regs[RAX] = dst

    expected = bytes([55])*20
    checks = []

    def override(machine):
        r = machine.regs
        require(r[RSI] == EX and mem.bytes_at(r[RDX], 20) == USER, "override arguments")
        put(r[RDI], b"\x01" + expected)

    def admit(machine):
        r = machine.regs
        require(r[RSI] == EX and mem.bytes_at(r[RDX], 20) == expected, "effective address")
        require(mem.read(r[RCX]+16, 8) == 0, "empty keys")
        checks.append(r[RDI])
        pack(r[RDI], "H", 0x1a2)

    m.real = REAL | {DIRECT}
    m.calls = {0x2a8ab70: override, 0x2c202b0: admit, 0x2c206b0: admit}
    m.slots = {0x6355830: allocate, 0x64dfb50: compare, 0x64df568: move}
    mem.statics.update({k: k if isinstance(v, str) else v for k,v in SLOTS.items()})
    if tree:
        pack(EX+0x40a0, "QQQQ", 1 << 63, LINKS, 0, len(links))
        pack(LINKS+0xe6, "H", len(links))
        for i, (key, kind, owner) in enumerate(links):
            put(LINKS+8+20*i, key)
            put(LINKS+0xe8+21*i, bytes([kind]) + owner)
    else:
        pack(EX+0x40a0, "QQQQ", 4, LINKS, 3, len(links))
        for i, (key, kind, owner) in enumerate(links):
            put(LINKS+41*((3+i) % 4), key + bytes([kind]) + owner)
    if before:
        pack(EX+0xb78, "QQQ", TREE, 0, len(before))
        pack(TREE+0xe6, "H", len(before))
        put(TREE+8, b"".join(before))
    fixed = mem.bytes_at(LINKS, 0x300)
    args = {RDI: OUT, RSI: PAY, RDX: CALLER, RCX: EX}
    if entry == WRAPPER:
        args[RSI], args[RCX] = EX, PAY
    require(m.run(entry, args) == OUT, "sret")
    require(len(checks) == (2 if entry == WRAPPER else 0), "admission calls")
    require(mem.bytes_at(LINKS, 0x300) == fixed, "link mutation")
    result = mem.read(OUT, 1)
    if result == 15:
        require(mem.read(OUT+0x10, 2) == 0x16f, "error")
        require([mem.read(OUT+offset, 8) for offset in (24, 32, 40)] == [40, TEXT, 40], "string")
        require(mem.bytes_at(TEXT, 40) == MESSAGE, "reason")
    else:
        require(result == 14, "tag")
    root, height, count = struct.unpack("<QQQ", mem.bytes_at(EX+0xb78, 24))
    require(height == 0 and count <= 3 and root in (0, TREE, NEW), "tree shape")
    if root:
        require(count == mem.read(root + 0xe6, 2), "tree length")
    after = [mem.bytes_at(root + 8 + 20*i, 20) for i in range(count)]
    require(after == sorted(set(before) | ({TRADER} if result == 14 else set())), "restriction keys")
    if entry == WRAPPER and TRADER in after:
        for alias in (False, True):
            if alias:
                expected = TRADER
                put(CALLER, USER)
                m.calls[0x2a8ab70] = override
            else:
                put(CALLER, TRADER)
                m.calls[0x2a8ab70] = lambda machine: put(machine.regs[RDI], b"\x00")
            put(OUT, bytes(128))
            m.run(entry, args)
            require((mem.read(OUT, 1), mem.read(OUT+16, 2)) == (15, 0x120), "prior restriction")
            require(len(checks) == 2, "prior check order")
    return result, int(TRADER in after), count


def controls(image):
    # Change the checked link tag, equality mask or result
    # at the instruction operand. Read clean evidence for all other bytes.
    DECODER.detail = True
    checks = []
    for start, tree_tag, ring_tag, mask, error, success in [
        (DIRECT, 0x2cfea03, 0x2cfea57, 0x2cfea90, 0x2cfead0, 0x2cfec09),
        (TIMED, 0x58c370e, 0x58c375d, 0x58c3794, 0x58c37d0, 0x58c3811),
    ]:
        good = (1, -1, 0)
        for pc, tree, case, failure in [(tree_tag, True, good, None), (ring_tag, False, good, None),
                                         (mask, False, good, None), (error, True, (2, -1, 0), "error"),
                                         (success, False, good, "tag")]:
            offset = image.offset(pc)
            ins = next(DECODER.disasm(image.blob[offset:offset+15], pc))
            pos = ins.imm_offset
            require(pos > 0, "expected immediate")
            change = {pc+pos: ins.bytes[pos] ^ (2 if pc == success else 1)}
            machine = cpu.Machine(image, patches=change)
            try:
                changed = reference(machine, start, tree, case)
            except ValueError as ex:
                require(str(ex) == failure, f"unexpected control failure at {pc:#x}")
            else:
                require(failure is None and changed == (15, 0, 0), f"missed mutation at {pc:#x}")
            require(pc in machine.seen, "inactive mutation")
            checks.append(dict(pc=hex(pc), operand=hex(pc+pos), original=ins.bytes.hex(),
                               detected=failure or "rejection"))
    return checks


def main(write):
    image = cpu.load_image(expected=SHA)
    packet = audit(image)
    m = cpu.Machine(image)
    data = []
    for case in cases():
        values = {reference(m, entry, tree, case) for entry in (DIRECT, TIMED, WRAPPER) for tree in (0, 1)}
        require(len(values) == 1, f"storage or handler disagreement on {case}")
        data.append((*case, *values.pop()))
    print(SHA, len(packet["fdes"]), "FDEs,", len(data)*6, "routes,", m.steps, "instructions")
    for record in packet["fdes"]:
        start, end = int(record["start"], 0), int(record["end"], 0)
        record["observed_instructions"] = sum(start <= v < end for v in m.seen)
        print(hex(start), record["observed_instructions"], "/", record["instructions"])
    packet["controls"] = controls(image)
    print(len(packet["controls"]), "operand mutations rejected")
    rows = "".join("\t".join(map(str, row)) + "\n" for row in data)
    packet["vectors_sha256"] = digest(rows.encode())
    for file, content in [("cases.tsv", rows), ("records.json", json.dumps(packet, indent=2, sort_keys=True)+"\n")]:
        if write:
            (HERE / file).write_text(content)
        require((HERE / file).read_text() == content, file)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)
