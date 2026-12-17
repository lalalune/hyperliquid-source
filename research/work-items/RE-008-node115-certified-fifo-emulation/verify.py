#!/usr/bin/env python3
"""RE-008 #3926: node #115 certified-hash FIFO. The consensus constructor 0x2e1b6b0
writes the eviction limit that 0x2cacdb0 reads at state+0x198, and the upsert
0x2cacdb0 is emulated together with its map helpers over exact vectors.

Target: Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured binary is never executed: tools/x86_115.py interprets its
instruction bytes. The upsert, the map entry lookup, insertion, removal, the
ring/tree conversions and the growth helpers run as target code; only the
allocator, memcpy/memmove and the conflict diagnostic are stubs. The default
mode re-derives facts.tsv, fifo.tsv and controls.tsv and fails on any
difference; --write regenerates them.
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

import capstone
import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

U64 = (1 << 64) - 1
NICHE = 1 << 63
LIMIT = 0x186A0

RECORD, UPSERT, CTOR = 0x2E1FE30, 0x2CACDB0, 0x2E1B6B0
# Target code executed by the interpreter (direct callees and RELATIVE slot targets).
REAL = frozenset({
    RECORD, UPSERT,
    0x24C5F50,  # ring binary search
    0x2DB9A40,  # map entry lookup, with both representation conversions
    0x24BD820,  # ring insert at index
    0x2DCB4B0,  # map removal
    0x24DEE50,  # ring wrap copy
    0x26D4800, 0x1C80650,  # tree vacant insert and split
    0x243DA90, 0x1D5EC30, 0x1D595D0,  # tree removal and rebalancing
    0x2380870, 0x2444FA0,  # tree -> ring collection and tree drain
    0x23B9860, 0x2347BA0, 0x1CE9D70, 0x4F44D30,  # ring -> tree build
    0x4FA47B0, 0x1CBBA40, 0x1CCEC40, 0x1CC54F0,  # its sort and bulk-push callees
    0x58002B0, 0x5962380,  # key queue growth
    0x58007D0, 0x5962770,  # ring growth
    0x5963650,  # shared finish_grow
})
SLOTS = (0x64DF4A0, 0x64DF480, 0x64DF488, 0x64DF490, 0x64DF498, 0x64DF4C0, 0x64DF580, 0x64DF588,
         0x64DF590, 0x64DF6B8, 0x64DF730, 0x64DF770, 0x64DF830, 0x64E0B18, 0x64E59A8, 0x64E5DF0,
         0x64E5F58, 0x64E6AB8, 0x64EBF28, 0x64DF570)
FREE, MALLOC, REALLOC, LOG = 0x635DE30, 0x6355830, 0x635A7A0, 0x150B310
MEMCPY_SLOT, MEMMOVE_SLOT = 0x64DF508, 0x64DF568  # GLOB_DAT imports, no RELATIVE record
MEMCPY_MARK, MEMMOVE_MARK = x.MARK_BASE + 0x508, x.MARK_BASE + 0x568
LOC_MISS = 0x6451C70

STATE = x.HEAP_BASE + 0x10000
STATE_SIZE = 0x1000
OBJ = STATE + 0xB8      # 0x2e08750 passes state+0xb8 to 0x2e1fe30
FIFO = OBJ + 0xA0       # 0x2e1fe30 passes obj+0xa0 to 0x2cacdb0 (state+0x158)
MAP = FIFO + 0x20       # state+0x178
QBUF = x.HEAP_BASE + 0x30000
RBUF = x.HEAP_BASE + 0x40000
HASHBUF = x.HEAP_BASE + 0x50000
NODES = x.HEAP_BASE + 0x60000
NODE_STRIDE = 0x400
ARENA = x.HEAP_BASE + 0x100000
ARENA_END = x.HEAP_BASE + x.HEAP_SIZE


class Mismatch(Exception):
    pass


def require(cond, what):
    if not cond:
        raise Mismatch(what)


def v(key):
    """Stored payload for a key."""
    return struct.pack("<4Q", key, key ^ 0xA5A5A5A5A5A5A5A5, ~key & U64, 0x5EED)


def w(key):
    """A different payload for the same key."""
    return struct.pack("<4Q", key, 0xC0FFEE, key, 0xFEED)


# ---------------------------------------------------------------- static facts

def text_array(img):
    lo, data = img.text_bytes()
    return lo, np.frombuffer(data, dtype=np.uint8)


def e8_callers(img, target):
    """Every E8 rel32 in .text whose destination is target (byte census; decode-checked by the caller)."""
    lo, data = text_array(img)
    n = len(data) - 5
    idx = np.nonzero(data[:n] == 0xE8)[0]
    rel = (data[idx + 1].astype(np.int64) | data[idx + 2].astype(np.int64) << 8
           | data[idx + 3].astype(np.int64) << 16 | data[idx + 4].astype(np.int64) << 24)
    rel = np.where(rel >= 1 << 31, rel - (1 << 32), rel)
    return [lo + int(i) for i in idx[lo + idx + 5 + rel == target]]


def ff15_sites(img, slot):
    """Every FF15 rip-relative call in .text through the given slot."""
    lo, data = text_array(img)
    n = len(data) - 6
    idx = np.nonzero((data[:n] == 0xFF) & (data[1:n + 1] == 0x15))[0]
    rel = (data[idx + 2].astype(np.int64) | data[idx + 3].astype(np.int64) << 8
           | data[idx + 4].astype(np.int64) << 16 | data[idx + 5].astype(np.int64) << 24)
    rel = np.where(rel >= 1 << 31, rel - (1 << 32), rel)
    return [lo + int(i) for i in idx[lo + idx + 6 + rel == slot]]


def decode_fde(md, img, start):
    start, end = img.fde(start)
    data = bytes(img.blob[img.offset(start):img.offset(start) + end - start])
    body = list(md.disasm(data, start))
    require(body and body[-1].address + body[-1].size == end, f"{start:#x}: decode stops before the FDE end")
    return start, body


def mem_operand(ins, k):
    op = ins.operands[k]
    if op.type != capstone.x86.X86_OP_MEM:
        return None
    base = ins.reg_name(op.mem.base) if op.mem.base else None
    index = ins.reg_name(op.mem.index) if op.mem.index else None
    return base, index, op.mem.disp


def ctor_facts(img, md):
    """Follow the limit from its immediate store in 0x2e1b6b0 to the moved 0xbd8-byte state."""
    end = img.exact_fde(CTOR)[1]
    data = bytes(img.blob[img.offset(CTOR):img.offset(CTOR) + end - CTOR])
    body = list(md.disasm(data, CTOR))
    require(body[-1].address + body[-1].size == end, "constructor decode stops before its FDE end")
    at = {ins.address: ins for ins in body}
    rows = [("fde", f"{CTOR:#x}", f"{end:#x}", str(end - CTOR), hashlib.sha256(data).hexdigest())]

    def text(va):
        ins = at[va]
        return f"{ins.bytes.hex()} {ins.mnemonic} {ins.op_str}"

    # Three FIFO initializers share one block; xmm0 is zeroed at 0x2e1bfe2.
    require(at[0x2E1BFE2].mnemonic == "xorps" and at[0x2E1BFE2].op_str == "xmm0, xmm0", "xmm0 cleared")
    stores = {}
    for ins in body:
        if 0x2E1BFCA <= ins.address <= 0x2E1C11D and ins.mnemonic in ("mov", "movups") and ins.operands:
            m = mem_operand(ins, 0)
            if m and m[0] == "rsp" and m[1] is None:
                src = ins.operands[1]
                value = src.imm if src.type == capstone.x86.X86_OP_IMM else ins.reg_name(src.reg)
                stores[m[2]] = (ins.address, ins.size, value)
    fifos = []
    for disp, (va, size, value) in sorted(stores.items()):
        if value == LIMIT:
            base = disp - 0x40
            layout = []
            for off, width in ((0, 8), (8, 8), (0x10, 16), (0x20, 8), (0x28, 8), (0x30, 16), (0x40, 8), (0x48, 1)):
                require(base + off in stores, f"FIFO at rsp+{base:#x}: no store at +{off:#x}")
                got = stores[base + off][2]
                layout.append(str(got))
            fifos.append(base)
            rows.append(("ctor_fifo", f"rsp+{base:#x}", f"{va:#x}", ",".join(layout), text(va)))
    require(fifos == [0x410, 0x538, 0xB80], f"FIFO initializers {fifos}")
    # The certified FIFO at rsp+0xb80 is copied as five 16-byte words to rsp+0x710.
    loads, copies = {}, []
    for ins in body:
        if 0x2E1C451 <= ins.address <= 0x2E1C499:
            if ins.mnemonic == "movups":
                loads[ins.op_str.split(",")[0]] = mem_operand(ins, 1)[2]
            elif ins.mnemonic == "movaps":
                copies.append((loads.pop(ins.op_str.split(", ")[1]), mem_operand(ins, 0)[2]))
    require(copies == [(0xB80, 0x710), (0xB90, 0x720), (0xBA0, 0x730), (0xBB0, 0x740), (0xBC0, 0x750)],
            f"FIFO copy {copies}")
    rows.append(("ctor_copy", "rsp+0xb80..+0xbd0", "rsp+0x710..+0x760", "0x2e1c451..0x2e1c4a1",
                 ";".join(f"{a:#x}->{b:#x}" for a, b in copies)))
    # Straight line from the limit store to the copy: no branch, no branch target, no other
    # write or address of rsp+0xb80..+0xbd0.
    for ins in body:
        if 0x2E1C11D < ins.address < 0x2E1C451:
            require(not ins.mnemonic.startswith("j") and ins.mnemonic != "ret", f"branch at {ins.address:#x}")
        for k, op in enumerate(ins.operands):
            m = mem_operand(ins, k)
            if m and m[0] == "rsp" and 0xB80 <= m[2] < 0xBD0 and 0x2E1C11D < ins.address < 0x2E1C451:
                raise Mismatch(f"rsp+{m[2]:#x} touched at {ins.address:#x}")
        if ins.mnemonic.startswith("j") and ins.operands and ins.operands[0].type == capstone.x86.X86_OP_IMM:
            target = ins.operands[0].imm
            require(not 0x2E1BFCA < target <= 0x2E1C451, f"jump into the block from {ins.address:#x}")
    rows.append(("ctor_path", "0x2e1c11d", "0x2e1c451", "straight-line", "no branch, branch target or rsp+0xb80..0xbd0 access"))
    # Writes to the mempool's limit word rsp+0x750: only the copy.
    writers = []
    for ins in body:
        if ins.operands:
            m = mem_operand(ins, 0)
            if m and m[0] == "rsp" and m[2] <= 0x750 < m[2] + ins.operands[0].size and ins.mnemonic not in ("cmp", "test", "lea"):
                writers.append(ins.address)
    require(writers == [0x2E1C499], f"writers of rsp+0x750 {writers}")
    rows.append(("ctor_writers", "rsp+0x750", ",".join(f"{a:#x}" for a in writers), "-", "mempool+0xe0 (limit)"))
    # Addresses inside the FIFO and mempool temporaries that are handed to callees.
    for lo, hi, name in ((0xB80, 0xBD0, "fifo"), (0x670, 0x978, "mempool")):
        leas = [f"{ins.address:#x}:{mem_operand(ins, 1)[2] - lo:#x}" for ins in body
                if ins.mnemonic == "lea" and mem_operand(ins, 1) and mem_operand(ins, 1)[0] == "rsp"
                and lo <= mem_operand(ins, 1)[2] < hi]
        rows.append(("ctor_leas", f"rsp+{lo:#x}", name, str(len(leas)), ",".join(leas)))
    # The 0x308-byte mempool lands at rsp+0xdd8 = state+0xb8 of the state at rsp+0xd20.
    seq = [text(va) for va in (0x2E1CC34, 0x2E1CC3C, 0x2E1CC44, 0x2E1CC49, 0x2E1CC50)]
    require([s.split(" ", 1)[1] for s in seq] == [
        "lea rdi, [rsp + 0xdd8]", "lea rsi, [rsp + 0x670]", "mov edx, 0x308",
        "mov r14, qword ptr [rip + 0x36c28b8]", "call r14"], f"mempool memcpy {seq}")
    for va in (0x2E1CC49, 0x2E1CF68):
        ins = at[va]
        require(ins.address + ins.size + mem_operand(ins, len(ins.operands) - 1)[2] == MEMCPY_SLOT, f"{va:#x} slot")
    rows.append(("ctor_memcpy", "rsp+0x670", "rsp+0xdd8", "0x308", "0x2e1cc50 memcpy via 0x64df508"))
    seq = [text(va).split(" ", 1)[1] for va in (0x2E1CF58, 0x2E1CF60, 0x2E1CF65, 0x2E1CF68)]
    require(seq == ["lea rsi, [rsp + 0xd20]", "mov edx, 0xbd8", "mov rdi, rbx",
                    "call qword ptr [rip + 0x36c259a]"], f"state memcpy {seq}")
    rows.append(("ctor_memcpy", "rsp+0xd20", "rbx", "0xbd8", "0x2e1cf68 memcpy via 0x64df508"))
    rows.append(("ctor_offsets", "rsp+0xbc0", "rsp+0x750", "rsp+0xeb8",
                 "fifo+0x40 = mempool+0xe0 = state+0x198"))
    # The clock word at state+0xb9c (rsp+0x18bc) starts at 1970-01-01 00:00:00.
    require(text(0x2E1CCB3).split(" ", 1)[1] == "mov qword ptr [rsp + 0x18bc], 0xf6401a", "clock store")
    require(text(0x2E1CCBF).split(" ", 1)[1] == "mov dword ptr [rsp + 0x18c4], 0", "clock nanos store")
    rows.append(("ctor_clock", "rsp+0x18bc", "state+0xb9c", "0xf6401a:0:0", "year 1970, ordinal 1, flags 0o12"))
    # The earliest vote time at state+0xb90 (rsp+0x18b0) starts at the same instant.
    require(text(0x2E1CB8F).split(" ", 1)[1] == "mov qword ptr [rsp + 0x18b0], 0xf6401a", "vote time store")
    require(text(0x2E1CB9B).split(" ", 1)[1] == "mov dword ptr [rsp + 0x18b8], 0", "vote time nanos store")
    rows.append(("ctor_min_vote", "rsp+0x18b0", "state+0xb90", "0xf6401a:0:0", "year 1970, ordinal 1, flags 0o12"))
    # Both time stores lie on every path to the state memcpy: the range is entered only at
    # 0x2e1cb57 (fallthrough and the jump at 0x2e1cb49), and its one branch skips the QC call.
    lo, hi = 0x2E1CB57, 0x2E1CF6E
    inner = [(ins.address, ins.operands[0].imm) for ins in body if lo <= ins.address < hi
             and (ins.mnemonic.startswith("j") or ins.mnemonic == "ret")]
    into = sorted((ins.address, ins.operands[0].imm) for ins in body if ins.mnemonic.startswith("j")
                  and ins.operands and ins.operands[0].type == capstone.x86.X86_OP_IMM
                  and lo <= ins.operands[0].imm < hi)
    require(inner == [(0x2E1CF41, 0x2E1CF58)], f"branches in the time path {inner}")
    require(into == [(0x2E1CB49, 0x2E1CB57), (0x2E1CF41, 0x2E1CF58)], f"jumps into the time path {into}")
    require(at[0x2E1CF41].mnemonic == "jne" and at[0x2E1CF53].op_str == "0x2e08750", "QC call skip")
    rows.append(("ctor_time_path", f"{lo:#x}", f"{hi:#x}", "0x2e1cb49->0x2e1cb57;0x2e1cf41->0x2e1cf58",
                 "one entry; the only branch skips the QC call 0x2e1cf53"))
    return rows


def census_facts(img, md):
    rows = []
    for target in (UPSERT, CTOR):
        sites = []
        for site in e8_callers(img, target):
            start, body = decode_fde(md, img, site)
            ins = next((i for i in body if i.address == site), None)
            if ins is not None and ins.mnemonic == "call" and ins.operands[0].imm == target:
                sites.append((site, start))
        rows.append(("callers", f"{target:#x}", str(len(sites)),
                     ",".join(f"{s:#x}@{f:#x}" for s, f in sites), "E8 census, decode-checked"))
    sites = []
    lo, data = img.text_bytes()
    for site in ff15_sites(img, MEMCPY_SLOT):
        if b"\xba\xd8\x0b\x00\x00" not in data[site - lo - 16:site - lo]:
            continue
        start, body = decode_fde(md, img, site)
        index = next((k for k, i in enumerate(body) if i.address == site), None)
        if index is None or body[index].mnemonic != "call":
            continue
        if any(i.mnemonic == "mov" and i.op_str == "edx, 0xbd8" for i in body[max(0, index - 3):index]):
            sites.append((site, start))
    rows.append(("memcpy_0xbd8", f"{MEMCPY_SLOT:#x}", str(len(sites)), ",".join(f"{s:#x}@{f:#x}" for s, f in sites),
                 "mov edx, 0xbd8 within three instructions"))
    return rows


# ---------------------------------------------------------------- machine set-up

class Run:
    def __init__(self, img, patches=None):
        self.events = []
        self.sizes = {}
        self.brk = ARENA
        m = x.Machine(img, patches)
        m.step_limit = 3_000_000
        m.real = REAL
        rel = img.relative()
        for slot in SLOTS:
            m.memory.statics[slot] = rel[slot]
        m.memory.statics[MEMCPY_SLOT] = MEMCPY_MARK
        m.memory.statics[MEMMOVE_SLOT] = MEMMOVE_MARK
        m.slots[MEMCPY_MARK] = self.on_copy
        m.slots[MEMMOVE_MARK] = self.on_copy
        m.slots[FREE] = self.on_free
        m.slots[MALLOC] = self.on_malloc
        m.slots[REALLOC] = self.on_realloc
        m.slots[LOG] = self.on_log
        m.memory.reset()
        self.m = m

    def take(self, size):
        self.brk = (self.brk + 0xF) & ~0xF
        ptr = self.brk
        self.brk += size
        require(self.brk <= ARENA_END, "arena exhausted")
        self.sizes[ptr] = size
        return ptr

    def on_copy(self, cpu):
        r = cpu.regs
        cpu.memory.copy(r[x.RDI], r[x.RSI], r[x.RDX])
        cpu.regs[x.RAX] = r[x.RDI]

    def on_free(self, cpu):
        r = cpu.regs
        self.events.append(("free", r[x.RSI]))

    def on_malloc(self, cpu):
        size = cpu.regs[x.RDI]
        cpu.regs[x.RAX] = self.take(size)
        self.events.append(("malloc", size))

    def on_realloc(self, cpu):
        r = cpu.regs
        old, size = r[x.RDI], r[x.RSI]
        require(old in self.sizes, f"realloc of unknown block {old:#x}")
        new = self.take(size)
        cpu.memory.copy(new, old, min(size, self.sizes[old]))
        cpu.regs[x.RAX] = new
        self.events.append(("realloc", self.sizes[old], size))

    def on_log(self, cpu):
        self.events.append(("log",))


# ---------------------------------------------------------------- collections

def put_queue(run, base, cap, head, items, buf, stride):
    mem = run.m.memory
    require(len(items) <= cap or cap == 0 and not items, "queue rows")
    for i, item in enumerate(items):
        at = buf + stride * ((head + i) % cap)
        if stride == 8:
            mem.write(at, 8, item)
        else:
            mem.write(at, 8, item[0])
            mem.put_bytes(at + 8, item[1])
    if cap:
        run.sizes[buf] = cap * stride
    for off, word in zip((0, 8, 0x10, 0x18), (cap, buf if cap else 8, head, len(items))):
        mem.write(base + off, 8, word)


def read_queue(mem, base, stride):
    cap, buf, head, count = (mem.read(base + o, 8) for o in (0, 8, 0x10, 0x18))
    out = []
    for i in range(count):
        at = buf + stride * ((head + i) % cap)
        out.append(mem.read(at, 8) if stride == 8 else (mem.read(at, 8), mem.bytes_at(at + 8, 32)))
    return cap, head, out


def tree_spec(keys, fanout):
    """A height-1 tree: `fanout` leaves split by separators, from sorted keys."""
    keys = sorted(keys)
    per = (len(keys) - (fanout - 1)) // fanout
    leaves, seps, pos = [], [], 0
    for i in range(fanout):
        take = per if i < fanout - 1 else len(keys) - pos
        leaves.append(([(k, v(k)) for k in keys[pos:pos + take]],))
        pos += take
        if i < fanout - 1:
            seps.append((keys[pos], v(keys[pos])))
            pos += 1
    return (seps, leaves)


def put_tree(run, spec):
    mem = run.m.memory
    made = []

    def make(node, parent, index):
        addr = NODES + len(made) * NODE_STRIDE
        made.append(addr)
        entries = node[0]
        require(len(entries) <= 11, "node capacity")
        mem.write(addr + 0x160, 8, parent)
        mem.write(addr + 0x1C0, 2, index)
        mem.write(addr + 0x1C2, 2, len(entries))
        for i, (key, value) in enumerate(entries):
            mem.write(addr + 0x168 + 8 * i, 8, key)
            mem.put_bytes(addr + 32 * i, value)
        for i, child in enumerate(node[1] if len(node) > 1 else ()):
            mem.write(addr + 0x1C8 + 8 * i, 8, make(child, addr, i))
        return addr

    root = make(spec, 0, 0)
    height, probe = 0, spec
    while len(probe) > 1:
        height, probe = height + 1, probe[1][0]
    count = len(spec_rows(spec))
    for off, word in zip((0, 8, 0x10, 0x18), (NICHE, root, height, count)):
        mem.write(MAP + off, 8, word)


def spec_rows(node):
    out = []
    kids = node[1] if len(node) > 1 else None
    for i, entry in enumerate(node[0]):
        if kids:
            out += spec_rows(kids[i])
        out.append(entry)
    if kids:
        out += spec_rows(kids[-1])
    return out


def read_tree(mem):
    root, height, count = (mem.read(MAP + o, 8) for o in (8, 0x10, 0x18))
    out = []

    def walk(node, depth, parent, index):
        size = mem.read(node + 0x1C2, 2)
        require(1 <= size <= 11 or not parent and size == 0, f"node length {size}")
        if parent:
            require(mem.read(node + 0x160, 8) == parent and mem.read(node + 0x1C0, 2) == index, "parent link")
        for i in range(size):
            if depth:
                walk(mem.read(node + 0x1C8 + 8 * i, 8), depth - 1, node, i)
            out.append((mem.read(node + 0x168 + 8 * i, 8), mem.bytes_at(node + 32 * i, 32)))
        if depth:
            walk(mem.read(node + 0x1C8 + 8 * size, 8), depth - 1, node, size)

    if root:
        walk(root, height, 0, 0)
    require(len(out) == count, "tree count")
    return height, out


# ---------------------------------------------------------------- vectors

def ring(cap, head, keys):
    return ("ring", cap, head, sorted(keys))


def tree(keys, fanout):
    return ("tree", fanout, sorted(keys))


def order(cap, head, keys):
    return (cap, head, list(keys))


BASE3 = [5, 7, 9]
K32 = list(range(1, 11)) + [100] + list(range(101, 111)) + [200] + list(range(201, 211))  # 32 keys
K64 = list(range(10, 650, 10))  # 64 keys
K63 = K64[:-1]


def cases():
    q3 = order(8, 0, BASE3)
    r3 = ring(8, 0, BASE3)
    rev32 = list(reversed(K32))
    return [
        # id, entry, order, map, limit, key, payload
        ("F01", "record", order(0, 0, []), ring(0, 0, []), LIMIT, 7, "w"),
        ("F02", "record", q3, r3, 4, 11, "w"),
        ("F03", "record", q3, r3, 3, 11, "w"),
        ("F04", "record", q3, r3, 2, 11, "w"),
        ("F05", "record", q3, r3, 0, 11, "w"),
        ("F06", "record", order(8, 0, [9, 5, 7]), r3, 3, 6, "w"),
        ("F07", "record", order(4, 3, BASE3), r3, 3, 11, "w"),
        ("F08", "record", order(3, 1, BASE3), r3, 3, 11, "w"),
        ("F09", "record", q3, ring(4, 2, BASE3), 3, 6, "w"),
        ("F10", "record", q3, ring(3, 0, BASE3), 4, 8, "w"),
        ("F11", "record", q3, r3, U64, 11, "w"),
        ("F12", "record", q3, r3, 0, 7, "v"),
        ("F13", "record", q3, r3, 0, 7, "w"),
        ("F14", "record", order(64, 0, K63), ring(64, 0, K63), 64, 1000, "w"),
        ("F15", "record", order(128, 0, K64), ring(64, 0, K64), 64, 15, "w"),
        ("F16", "record", order(128, 0, K64), ring(64, 0, K64), 31, 15, "w"),
        ("T01", "record", order(8, 0, [9, 5, 7]), tree(BASE3, 1), 3, 11, "w"),
        ("T02", "record", order(64, 0, rev32), tree(K32, 3), 33, 50, "w"),
        ("T03", "record", order(64, 0, rev32), tree(K32, 3), 32, 50, "w"),
        ("T04", "record", order(64, 0, rev32), tree(K32, 3), 31, 50, "w"),
        ("T05", "record", order(64, 0, rev32), tree(K32, 3), 0, 50, "w"),
        ("T06", "record", order(64, 0, K32), tree(K32, 3), 32, 7, "v"),
        ("U01", "upsert", q3, r3, 3, 7, "w"),
        ("U02", "upsert", q3, r3, 1, 7, "w"),
        ("U03", "upsert", order(64, 0, K32), tree(K32, 3), 32, 101, "w"),
        ("U04", "upsert", order(64, 0, K32), tree(K32, 3), 30, 101, "w"),
    ]


def put_map(run, spec):
    if spec[0] == "ring":
        _, cap, head, keys = spec
        put_queue(run, MAP, cap, head, [(k, v(k)) for k in keys], RBUF, 40)
    else:
        _, fanout, keys = spec
        put_tree(run, ([(k, v(k)) for k in keys],) if fanout == 1 else tree_spec(keys, fanout))


def map_text(form, rows, incoming_key):
    keys = []
    for key, value in rows:
        if value == v(key):
            keys.append(str(key))
        elif value == w(key) and key == incoming_key:
            keys.append(f"{key}*")
        else:
            raise Mismatch(f"unexpected payload for key {key}")
    return f"{form}:" + (",".join(keys) or "-")


def run_case(img, case, patches=None):
    ident, entry, (qcap, qhead, qkeys), mspec, limit, key, which = case
    run = Run(img, patches)
    mem = run.m.memory
    put_queue(run, FIFO, qcap, qhead, qkeys, QBUF, 8)
    put_map(run, mspec)
    mem.write(FIFO + 0x40, 8, limit)
    payload = v(key) if which == "v" else w(key)
    mem.put_bytes(HASHBUF, payload)
    before = mem.bytes_at(STATE, STATE_SIZE)
    if entry == "record":
        run.m.run(RECORD, {x.RDI: OBJ, x.RSI: key, x.RDX: HASHBUF})
    else:
        run.m.run(UPSERT, {x.RDI: FIFO, x.RSI: key, x.RDX: HASHBUF, x.RCX: LOC_MISS})
    after = mem.bytes_at(STATE, STATE_SIZE)
    changed = [i for i in range(STATE_SIZE) if before[i] != after[i]]
    require(all(0x158 <= i < 0x198 for i in changed), f"{ident}: write outside state+0x158..+0x198")
    require(mem.bytes_at(HASHBUF, 32) == payload, f"{ident}: incoming payload written")
    cap, head, keys = read_queue(mem, FIFO, 8)
    if mem.read(MAP, 8) == NICHE:
        height, rows = read_tree(mem)
        form = f"tree:h{height}"
    else:
        mcap, mhead, rows = read_queue(mem, MAP, 40)
        form = f"ring:{mcap}:{mhead}"
    logs = sum(1 for e in run.events if e[0] == "log")
    alloc = [e for e in run.events if e[0] != "log"]
    effects = ";".join(f"{e[0]}:{','.join(str(a) for a in e[1:])}" for e in alloc) or "-"
    return (f"{cap}:{head}:" + (",".join(map(str, keys)) or "-"), map_text(form, rows, key),
            f"log={logs}", effects)


def describe_map(spec):
    if spec[0] == "ring":
        return f"ring:{spec[1]}:{spec[2]}:" + (",".join(map(str, spec[3])) or "-")
    return f"tree:f{spec[1]}:" + ",".join(map(str, spec[2]))


def fifo_table(img, patches=None):
    out = []
    for case in cases():
        ident, entry, (qcap, qhead, qkeys), mspec, limit, key, which = case
        try:
            row = run_case(img, case, patches)
        except (x.Halt, x.EvidenceError, Mismatch) as exc:
            row = ("halt", str(exc).split(":")[0].replace(" ", "_"), "-", "-")
        out.append((ident, entry, f"{qcap}:{qhead}:" + (",".join(map(str, qkeys)) or "-"), describe_map(mspec),
                    str(limit), str(key), which) + row)
    return out


# ---------------------------------------------------------------- mutation controls

CONTROLS = [
    ("C01", 0x2CACF97, "7662", "7262", "insertion trim jbe->jb: trims at length == limit"),
    ("C02", 0x2CACEA1, "0f8654010000", "0f8254010000", "replacement trim jbe->jb"),
    ("C03", 0x2CACF93, "483b4340", "483b4338", "insertion compares the map length word +0x38, not the limit"),
    ("C04", 0x2CACFDA, "488b04ca", "488b04f2", "evict the key at the new front instead of the old one"),
    ("C05", 0x2DB9BAC, "49837f183f", "49837f183e", "ring->tree threshold 63 -> 62"),
    ("C06", 0x2DB9A6F, "4883f820", "4883f821", "tree->ring lookup threshold 32 -> 33"),
    ("C07", 0x2DCB5E8, "4983ff1f", "4983ff20", "tree->ring removal threshold 31 -> 32"),
    ("C08", 0x2CACFF9, "77b5", "73b5", "insertion trim loop ja->jae"),
]


def control_table(img, base):
    rows = []
    for ident, va, old, new, label in CONTROLS:
        got = bytes(img.blob[img.offset(va):img.offset(va) + len(old) // 2]).hex()
        require(got == old, f"{ident}: original bytes at {va:#x} are {got}")
        patches = {va + i: b for i, b in enumerate(bytes.fromhex(new))}
        changed = [a[0] for a, b in zip(base, fifo_table(img, patches)) if a != b]
        require(changed, f"{ident}: mutation not detected")
        rows.append((ident, f"{va:#x}", old, new, label, str(len(changed)), ",".join(changed)))
    return rows


# ---------------------------------------------------------------- output

FILES = {
    "facts.tsv": ("kind", "a", "b", "c", "d"),
    "fifo.tsv": ("id", "entry", "order_in", "map_in", "limit", "key", "payload", "order_out", "map_out",
                 "log", "alloc"),
    "controls.tsv": ("id", "va", "original", "patched", "mutation", "changed_vectors", "vector_ids"),
}


def render(header, rows):
    return "\n".join("\t".join(r) for r in [header, *rows]) + "\n"


def executed_fdes(img):
    """FDE extents and body digests of every function the baseline vectors execute."""
    seen = set()
    for case in cases():
        run = Run(img)
        mem = run.m.memory
        ident, entry, (qcap, qhead, qkeys), mspec, limit, key, which = case
        put_queue(run, FIFO, qcap, qhead, qkeys, QBUF, 8)
        put_map(run, mspec)
        mem.write(FIFO + 0x40, 8, limit)
        mem.put_bytes(HASHBUF, v(key) if which == "v" else w(key))
        if entry == "record":
            run.m.run(RECORD, {x.RDI: OBJ, x.RSI: key, x.RDX: HASHBUF})
        else:
            run.m.run(UPSERT, {x.RDI: FIFO, x.RSI: key, x.RDX: HASHBUF, x.RCX: LOC_MISS})
        seen |= run.m.seen
    rows = []
    for start in sorted(REAL):
        got = img.exact_fde(start)
        require(got and got[0] == start, f"FDE at {start:#x}")
        end = got[1]
        hit = sum(1 for va in seen if start <= va < end)
        body = bytes(img.blob[img.offset(start):img.offset(start) + end - start])
        rows.append(("fde", f"{start:#x}", f"{end:#x}", f"{end - start}:{hit}", hashlib.sha256(body).hexdigest()))
    outside = [va for va in seen if not any(s <= va < img.exact_fde(s)[1] for s in REAL)]
    require(not outside, f"executed outside the listed FDEs: {outside[:3]}")
    return rows


def static_facts(img):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    rel = img.relative()
    rows = executed_fdes(img)
    for slot in SLOTS:
        rows.append(("slot", f"{slot:#x}", f"{rel[slot]:#x}", "R_X86_64_RELATIVE", "-"))
    for slot in (MEMCPY_SLOT, MEMMOVE_SLOT):
        require(slot not in rel, f"{slot:#x} is an import")
    rows += ctor_facts(img, md)
    rows += census_facts(img, md)
    return rows


def derive(img):
    fifo = fifo_table(img)
    for row in fifo:
        require(row[7] != "halt", f"{row[0]} halted: {row[8]}")
    tables = {
        "facts.tsv": static_facts(img),
        "fifo.tsv": fifo,
        "controls.tsv": control_table(img, fifo),
    }
    return {name: render(FILES[name], rows) for name, rows in tables.items()}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="regenerate the retained TSV files")
    args = ap.parse_args()
    texts = derive(x.load_image())
    status = 0
    for name, text in texts.items():
        path = HERE / name
        if args.write:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            print(f"MISMATCH {name}")
            status = 1
    print(f"fifo vectors {len(texts['fifo.tsv'].splitlines()) - 1}; controls "
          f"{len(texts['controls.tsv'].splitlines()) - 1} detected")
    print("OK" if status == 0 else "FAILED")
    return status


if __name__ == "__main__":
    sys.exit(main())
