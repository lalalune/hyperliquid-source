#!/usr/bin/env python3
"""Bind #115 B-tree map layouts for Slots 8 (bridge2) and 10 (c_staking).

Static analysis and offline x86-64 interpretation only (Python stdlib plus
repo-local tools/x86_115.py; no third-party packages required):
- authenticates artifacts/node/115/hl-node (SHA-256);
- verifies exact .eh_frame half-open [start, end) FDE bounds for both slot
  visitors/constructors, all 25 B-tree map iterators, and the uninhabited
  NoVoter panic helper 0x34affe0 (string at 0x797d20);
- executes both slots in ring and height-1 B-tree representations via
  tools/x86_115.py and asserts byte-identical 32-byte BLAKE3 reduction roots
  matching the pinned golden digests;
- verifies mutation controls change both slot roots and checks Rust source pins.
"""
import argparse
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

if not __debug__:
    raise SystemExit("assertions required")

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "research/work-items/RE-009-i11359-compact-locus-cls-full"))
import x86_115 as X  # noqa: E402
from verify import blake3, encode_reduction_tree  # noqa: E402

BINARY = ROOT / "artifacts/node/115/hl-node"
BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BINARY_SIZE = 105_896_032
NOVOTER_PANIC_VA = 0x797D20
NOVOTER_PANIC_BYTES = b"attempted to instantiate uninhabited type `hard_quorum_policy::NoVoter`"

FDE_RANGES = {
    0x34AFFE0: 0x34AFFF3,
    0x37C2CC0: 0x37C2EEA,
    0x37C2EF0: 0x37C3118,
    0x37C3960: 0x37C3B7A,
    0x37C3DB0: 0x37C3FD8,
    0x37C4430: 0x37C4644,
    0x37C4880: 0x37C4A94,
    0x37C5300: 0x37C5529,
    0x37C5530: 0x37C5759,
    0x37C5760: 0x37C5974,
    0x37C5980: 0x37C5B96,
    0x37C6000: 0x37C621B,
    0x37C6450: 0x37C658C,
    0x37C6BF0: 0x37C6E06,
    0x37C7030: 0x37C7251,
    0x37C7AF0: 0x37C7D19,
    0x37C8560: 0x37C877C,
    0x37C8780: 0x37C89AA,
    0x37C9490: 0x37C96B1,
    0x37C9B00: 0x37C9C14,
    0x37CA060: 0x37CA274,
    0x37CAB00: 0x37CAD24,
    0x37CB820: 0x37CBA49,
    0x37CBE90: 0x37CC0B9,
    0x37CCF90: 0x37CD1BA,
    0x37CD3F0: 0x37CD52C,
    0x37CDDE0: 0x37CDFF6,
    0x3D26B40: 0x3D26C2D,
    0x3D26C30: 0x3D272F0,
    0x44E6FF0: 0x44E708C,
    0x44E7090: 0x44E74FB,
}

PINNED_ROOTS = {
    "slot8_bridge2": "20d655c73e5ddca722cbf67b037cac8b12414a480cccac3621dda0dc75882a88",
    "slot10_c_staking": "b6af68c19f5fe8b54401b531a218a1557c1ab6798852c72f03e2dfd8bd2dc1f6",
}

H = X.HEAP_BASE
NICHE_NONE = 1 << 63
UNCREATED = NICHE_NONE + 1
ALLOC_SLOT = 0x64DF480
FREE_SLOT = 0x64DF4A0
OOM_SLOT = 0x64DF498
MEMCPY_SLOT = 0x64DF508
GROW_SLOT = 0x64E4D40
DROP_FN = 0x41C70D0

LEAF_CREATORS = (
    0x14193F0, 0x14196D0, 0x1419DF0, 0x141A020, 0x141A250, 0x141B3B0, 0x141B600,
    0x141B700, 0x141BA70, 0x3916020, 0x3D5E820, 0x41AD060, 0x43025F0,
    0x4303710, 0x4305820, 0x43CE3E0, 0x4507050, 0x4507060, 0x457D470, 0x459C7D0,
)

# Bridge2 layouts
SLOTS_B_T1_OUT = (0x2C0, 0, 0x2C8, 72, 0x5E2, 0x5E8)      # 0x37c7af0
SLOTS_B_T23_OUT = (0x160, 0, 0x168, 72, 0x482, 0x488)     # 0x37c5300 (Keyed)
SLOTS_B_T45_OUT = (0, 8, 0x60, 40, 0x21A, 0x220)          # 0x37ca060
SLOTS_B_T123_IN = (0x420, 0x2C0, 0, 64, 0x42A, 0x430)     # 0x37c8780/0x37ccf90 (Digests)
SLOTS_B_T45_IN = (0x2C0, 0x2CC, 0, 64, 0x2CA, 0x2D0)      # 0x37c7030 (Pairs)
SLOTS_B_HASHES = (0x160, 0, 0x16C, 0, 0x16A, 0x170)       # 0x37c9490 (Hashes)
SLOTS_B_ADDRS = (0, 8, 0xE8, 0, 0xE6, 0xE8)               # 0x37c5980 (Addresses)
SLOTS_B_RECS = (0, 0x324, 8, 72, 0x322, 0x328)            # 0x37c6450
SLOTS_B_UNITS = (0, 0xC, 0xC, 0, 0xA, 0x10)               # 0x37c9b00
SLOTS_B_ENTRIES = (0x2C0, 0, 0x2C8, 40, 0x482, 0x488)     # 0x37cb820
SLOTS_B_ACCTS = (0x160, 0x168, 0, 32, 0x246, 0x248)       # 0x37c3db0 (SpotTwapOwners)
SLOTS_B_TIMES = (0x160, 0, 0x168, 12, 0x1EE, 0x1F0)       # 0x37cbe90

# CStaking layouts
SLOTS_CS_MSC1 = (0xB0, 0xB8, 0, 16, 0x196, 0x198)         # 0x37c2ef0
SLOTS_CS_HIST1 = (0, 8, 0x60, 72, 0x37A, 0x380)           # 0x37c5760
SLOTS_CS_HIST2 = (0, 8, 0x60, 24, 0x16A, 0x170)           # 0x37c4880
SLOTS_CS_RECS = (0, 0x3D0, 8, 88, 0x4AE, 0x4B0)           # 0x37c8560
SLOTS_CS_ADDR32 = (0x160, 0x168, 0, 32, 0x246, 0x248)     # 0x37c3db0
SLOTS_CS_ADDR24 = (0, 0x110, 8, 24, 0x1EE, 0x1F0)         # 0x37c3960
SLOTS_CS_ADDR40 = (0, 0x1C0, 8, 40, 0x29E, 0x2A0)         # 0x37c6bf0
SLOTS_CS_HASHES = (0x6E0, 0x580, 0, 128, 0x6EA, 0x6F0)    # 0x37c2cc0
SLOTS_CS_ATIMES = (0, 8, 0xE4, 12, 0x16A, 0x170)          # 0x37c6000
SLOTS_CS_UTIMES = (0, 0x90, 8, 12, 0x8E, 0x90)            # 0x37cd3f0
SLOTS_CS_SCHED = (0, 0x110, 8, 24, 0x196, 0x198)          # 0x37cdde0
SLOTS_CS_BALS = (0, 0x60, 8, 8, 0x13E, 0x140)             # 0x37c4430
SLOTS_CS_EVENTS = (0, 8, 0xE4, 28, 0x21A, 0x220)          # 0x37cab00


def exec_fn(xi, rel, create_va, visit_va, obj_va, heap_init):
    m = X.Machine(xi)
    deny = set()

    class AllowAll:
        def __contains__(self, x):
            return x not in deny

    m.real = AllowAll()
    m.step_limit = 5_000_000
    m.memory.reset(0x800000)
    arena = [H + 0x200000]

    def bump(size):
        p = arena[0]
        arena[0] = (p + max(size, 16) + 15) & ~15
        return p

    for va, target in rel.items():
        if 0x63F0000 <= va < 0x6600000:
            m.memory.statics[va] = target
    # Zero-backed .bss static at 0x6500098 (read by 0x44e7090)
    for bss_va in range(0x6500000, 0x6501000, 8):
        m.memory.statics.setdefault(bss_va, 0)

    def malloc_hook(cpu):
        cpu.regs[X.RAX] = bump(cpu.regs[X.RDI])

    def free_hook(cpu):
        pass

    def oom_hook(cpu):
        raise X.Halt("oom")

    def memcpy_hook(cpu):
        dst, src, n = cpu.regs[X.RDI], cpu.regs[X.RSI], cpu.regs[X.RDX]
        if n:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
        cpu.regs[X.RAX] = dst

    def grow_vec_hook(cpu):
        vec = cpu.regs[X.RDI]
        old_cap, old_ptr, old_len = (
            m.memory.read(vec, 8),
            m.memory.read(vec + 8, 8),
            m.memory.read(vec + 16, 8),
        )
        new_cap = max(4, old_cap * 2)
        new_ptr = bump(new_cap * 16)
        if old_len:
            m.memory.put_bytes(new_ptr, m.memory.bytes_at(old_ptr, old_len * 16))
        m.memory.write(vec, 8, new_cap)
        m.memory.write(vec + 8, 8, new_ptr)

    def leaf_extend_hook(cpu):
        vec, src, n = cpu.regs[X.RDI], cpu.regs[X.RSI], cpu.regs[X.RDX]
        cap, buf, ln = (
            m.memory.read(vec, 8),
            m.memory.read(vec + 8, 8),
            m.memory.read(vec + 16, 8),
        )
        if ln + n > cap:
            new_cap = max(cap * 2, ln + n + 64)
            new_buf = bump(new_cap)
            if ln:
                m.memory.put_bytes(new_buf, m.memory.bytes_at(buf, ln))
            buf = new_buf
            m.memory.write(vec, 8, new_cap)
            m.memory.write(vec + 8, 8, buf)
        if n:
            m.memory.put_bytes(buf + ln, m.memory.bytes_at(src, n))
        m.memory.write(vec + 16, 8, ln + n)
        cpu.regs[X.RAX] = 0

    def drop_hook(cpu):
        tag = m.memory.read(cpu.regs[X.RDI], 8)
        assert tag == UNCREATED, f"dropped non-placeholder: {tag:#x}"

    def make_leaf_hook(cpu):
        out = cpu.regs[X.RDI]
        vec = bump(24)
        buf = bump(4096)
        m.memory.write(vec, 8, 4096)
        m.memory.write(vec + 8, 8, buf)
        m.memory.write(vec + 16, 8, 0)
        m.memory.write(out, 8, NICHE_NONE)
        m.memory.write(out + 8, 8, vec)
        m.memory.write(out + 16, 8, 0)
        cpu.regs[X.RAX] = out

    m.memory.statics[MEMCPY_SLOT] = 0x7200000000
    m.slots[rel[ALLOC_SLOT]] = malloc_hook
    m.slots[rel[FREE_SLOT]] = free_hook
    m.slots[rel[OOM_SLOT]] = oom_hook
    m.slots[0x7200000000] = memcpy_hook
    m.calls[0x7200000000] = memcpy_hook
    deny.add(0x7200000000)
    m.slots[rel[GROW_SLOT]] = grow_vec_hook
    m.slots[rel[0x64DF4A8]] = leaf_extend_hook
    m.calls[DROP_FN] = drop_hook
    for slot_va in (0x64DF4F8, 0x64DF550, 0x64DF4C8):
        if slot_va in rel:
            tgt = rel[slot_va]
            m.slots[tgt] = make_leaf_hook
            m.calls[tgt] = make_leaf_hook
            deny.add(tgt)
    for lc in LEAF_CREATORS:
        m.slots[lc] = make_leaf_hook
        m.calls[lc] = make_leaf_hook
        deny.add(lc)
    for fn in (rel[ALLOC_SLOT], rel[FREE_SLOT], rel[OOM_SLOT], rel[GROW_SLOT], rel[0x64DF4A8], DROP_FN):
        deny.add(fn)

    for addr, data in heap_init.items():
        m.memory.put_bytes(addr, data)

    dest = bump(24)
    m.run(create_va, {X.RDI: dest, X.RSI: obj_va})
    m.run(visit_va, {X.RDI: obj_va, X.RSI: dest})
    ret = m.regs[X.RAX] & 0xFF
    assert ret == 4, f"visit returned {ret}"

    def read_node(ptr):
        tag = m.memory.read(ptr, 8)
        if tag == UNCREATED:
            return None
        if tag == NICHE_NONE:
            vec = m.memory.read(ptr + 8, 8)
            buf = m.memory.read(vec + 8, 8)
            ln = m.memory.read(vec + 16, 8)
            return m.memory.bytes_at(buf, ln)
        arr = m.memory.read(ptr + 8, 8)
        cnt = m.memory.read(ptr + 16, 8)
        rows = []
        for i in range(cnt):
            child = read_node(arr + i * 24)
            if child is not None:
                rows.append((i, child))
        return rows

    return read_node(dest), m.steps


class Builder:
    def __init__(self):
        self.cursor = H + 0x10000
        self.heap = {}

    def alloc(self, data: bytes) -> int:
        p = self.cursor
        self.cursor = (p + max(len(data), 16) + 15) & ~15
        self.heap[p] = data
        return p

    def reserve_va(self, size: int) -> int:
        p = self.cursor
        self.cursor = (p + max(size, 16) + 15) & ~15
        return p

    def mk_str(self, s: bytes) -> bytes:
        if not s:
            return struct.pack("<QQQ", 0, 1, 0)
        p = self.alloc(s)
        return struct.pack("<QQQ", len(s), p, len(s))

    def put_map_ring(self, entries, stride, val_off):
        if not entries:
            return struct.pack("<QQQQ", 0, 1, 0, 0)
        if stride == 0:
            return struct.pack("<QQQQ", len(entries), 1, 0, len(entries))
        buf = bytearray()
        for k, v in entries:
            row = bytearray(stride)
            if k:
                row[:len(k)] = k
            if v:
                row[val_off:val_off + len(v)] = v
            buf.extend(row)
        p = self.alloc(bytes(buf))
        return struct.pack("<QQQQ", len(entries), p, 0, len(entries))

    def put_map_tree_h1(self, entries, slots):
        if not entries:
            return struct.pack("<QQQQ", NICHE_NONE, 0, 0, 0)
        assert len(entries) == 3
        parent_off, key_off, val_off, val_w, len_off, edges_off = slots
        pidx_off = len_off - 2
        leaf_sz = edges_off
        root_sz = edges_off + 12 * 8
        root_va = self.reserve_va(root_sz)
        l0_va = self.reserve_va(leaf_sz)
        l1_va = self.reserve_va(leaf_sz)

        def make_node(sz, parent, pidx, item, edges=None):
            k, v = item
            assert len(v) == val_w, f"{len(v)} != {val_w}"
            node = bytearray(sz)
            struct.pack_into("<Q", node, parent_off, parent)
            if k:
                node[key_off:key_off + len(k)] = k
            if v:
                node[val_off:val_off + val_w] = v
            struct.pack_into("<H", node, pidx_off, pidx)
            struct.pack_into("<H", node, len_off, 1)
            if edges:
                for i, e in enumerate(edges):
                    struct.pack_into("<Q", node, edges_off + i * 8, e)
            return bytes(node)

        self.heap[l0_va] = make_node(leaf_sz, root_va, 0, entries[0])
        self.heap[l1_va] = make_node(leaf_sz, root_va, 1, entries[2])
        self.heap[root_va] = make_node(root_sz, 0, 0, entries[1], edges=[l0_va, l1_va])
        return struct.pack("<QQQQ", NICHE_NONE, root_va, 1, 3)

    def put_map(self, entries, stride, val_off, slots, use_tree):
        if use_tree:
            return self.put_map_tree_h1(entries, slots)
        return self.put_map_ring(entries, stride, val_off)


def mk_time(year, day, secs, frac):
    date = (year << 13) | (day << 4)
    return struct.pack("<iII", date, secs, frac)


def mk_five(seed):
    f = bytearray(64)
    struct.pack_into("<QQQ", f, 0, 1 + seed, 2 + seed, 3 + seed)
    f[24:56] = bytes([0x10 + seed] * 32)
    f[56] = seed % 6
    return bytes(f)


def mk_aw(seed):
    a = bytearray(32)
    struct.pack_into("<Q", a, 0, 10 + seed)
    a[8:28] = bytes([0x20 + seed] * 20)
    return bytes(a)


def mk_sig72(seed):
    s = bytearray(72)
    s[0:32] = bytes([0x30 + seed] * 32)
    s[32:64] = bytes([0x40 + seed] * 32)
    s[64] = 27 + (seed % 2)
    return bytes(s)


def build_slot8(use_tree, tweak=0):
    b = Builder()
    field = bytearray(488)
    # Tracker 1 at +24: outer 136B (key 64B, val 72B), inner 96B (key 32B, val 64B: Hashes + Addresses)
    field[24:48] = b.mk_str(b"t1")
    t1_out = []
    for i in range(3):
        t1_in = []
        for j in range(3):
            hs = [(bytes([0x50 + i * 3 + j + m] * 32), b"") for m in range(3)]
            ads = [(bytes([0x60 + i * 3 + j + m] * 20), b"") for m in range(3)]
            iv = b.put_map(hs, 32, 32, SLOTS_B_HASHES, use_tree) + b.put_map(ads, 20, 20, SLOTS_B_ADDRS, use_tree)
            t1_in.append((mk_aw(i * 10 + j), iv))
        v = bytearray(72)
        struct.pack_into("<I", v, 0, 0)
        v[8:40] = mk_aw(i)
        v[40:72] = b.put_map(t1_in, 96, 32, SLOTS_B_T123_IN, use_tree)
        t1_out.append((mk_five(i), bytes(v)))
    field[48:80] = b.put_map(t1_out, 136, 64, SLOTS_B_T1_OUT, use_tree)

    # Tracker 2 at +128: outer 104B, inner 96B (KeyedRecords + Records)
    field[128:152] = b.mk_str(b"t2")
    t2_out = []
    for i in range(3):
        t2_in = []
        for j in range(3):
            krs = [(bytes([0x70 + j + m] * 32), mk_sig72(j + m)) for m in range(3)]
            rs = []  # uninhabited NoVoter key (0x37c6450 panics on non-empty tree)
            iv = b.put_map(krs, 104, 32, SLOTS_B_T23_OUT, use_tree) + b.put_map(rs, 72, 0, SLOTS_B_RECS, use_tree)
            t2_in.append((mk_aw(30 + i * 3 + j), iv))
        v = bytearray(72)
        struct.pack_into("<I", v, 0, 1)
        v[40:72] = b.put_map(t2_in, 96, 32, SLOTS_B_T123_IN, use_tree)
        t2_out.append((mk_aw(40 + i), bytes(v)))
    field[152:184] = b.put_map(t2_out, 104, 32, SLOTS_B_T23_OUT, use_tree)

    # Tracker 3 at +184: outer 104B, inner 96B (Hashes + Units)
    field[184:208] = b.mk_str(b"t3")
    t3_out = []
    for i in range(3):
        t3_in = []
        for j in range(3):
            hs = [(bytes([0x80 + i * 3 + j + m] * 32), b"") for m in range(3)]
            us = []  # uninhabited NoVoter key (0x37c9b00 panics on non-empty tree)
            iv = b.put_map(hs, 32, 32, SLOTS_B_HASHES, use_tree) + b.put_map(us, 0, 0, SLOTS_B_UNITS, use_tree)
            t3_in.append((bytes([0x90 + i * 3 + j] * 32), iv))
        v = bytearray(72)
        v[0:32] = b.put_map(t3_in, 96, 32, SLOTS_B_T123_IN, use_tree)
        v[32] = 0
        v[33:65] = bytes([0xA0 + i] * 32)
        t3_out.append((mk_aw(50 + i), bytes(v)))
    field[208:240] = b.put_map(t3_out, 104, 32, SLOTS_B_T23_OUT, use_tree)

    # Tracker 4 at +240: outer 48B (key 8B, val 40B), inner 64B (key 0, val 64B: KeyedRecords + Records)
    field[240:264] = b.mk_str(b"t4")
    t4_out = []
    for i in range(3):
        t4_in = []
        for j in range(3):
            krs = [(bytes([0xB0 + j + m] * 32), mk_sig72(20 + j + m)) for m in range(3)]
            rs = []  # uninhabited NoVoter key (0x37c6450 panics on non-empty tree)
            iv = b.put_map(krs, 104, 32, SLOTS_B_T23_OUT, use_tree) + b.put_map(rs, 72, 0, SLOTS_B_RECS, use_tree)
            t4_in.append((b"", iv))
        v = bytearray(40)
        v[0:32] = b.put_map(t4_in, 64, 0, SLOTS_B_T45_IN, use_tree)
        v[32] = 0
        t4_out.append((struct.pack("<Q", 100 + i), bytes(v)))
    field[264:296] = b.put_map(t4_out, 48, 8, SLOTS_B_T45_OUT, use_tree)

    # Tracker 5 at +296: outer 48B, inner 64B (Hashes + Units)
    field[296:320] = b.mk_str(b"t5")
    t5_out = []
    for i in range(3):
        t5_in = []
        for j in range(3):
            hs = [(bytes([0xC0 + i * 3 + j + m] * 32), b"") for m in range(3)]
            us = []  # uninhabited NoVoter key (0x37c9b00 panics on non-empty tree)
            iv = b.put_map(hs, 32, 32, SLOTS_B_HASHES, use_tree) + b.put_map(us, 0, 0, SLOTS_B_UNITS, use_tree)
            t5_in.append((b"", iv))
        v = bytearray(40)
        v[0:32] = b.put_map(t5_in, 64, 0, SLOTS_B_T45_IN, use_tree)
        v[32] = 1
        t5_out.append((struct.pack("<Q", 200 + i), bytes(v)))
    field[320:352] = b.put_map(t5_out, 48, 8, SLOTS_B_T45_OUT, use_tree)

    # entries at +352 (104B: key 64B, val 40B)
    ents = []
    for i in range(3):
        v = bytearray(40)
        struct.pack_into("<Q", v, 0, 300 + i + tweak)
        v[8:20] = mk_time(2025, 1 + i, 10 + i, 1)
        v[20:40] = bytes([0xD0 + i] * 20)
        ents.append((mk_five(10 + i), bytes(v)))
    field[352:384] = b.put_map(ents, 104, 64, SLOTS_B_ENTRIES, use_tree)

    # accounts at +384 (56B: key 20B, val 32B)
    accts = []
    for i in range(3):
        v = bytearray(32)
        struct.pack_into("<QQ", v, 0, 400 + i, 500 + i)
        if i != 1:
            v[16:28] = mk_time(2025, 2 + i, 20 + i, 2)
        accts.append((bytes([0xE0 + i] * 20), bytes(v)))
    field[384:416] = b.put_map(accts, 56, 24, SLOTS_B_ACCTS, use_tree)

    # times at +416 (48B: key 32B, val 12B)
    tms = [(mk_aw(60 + i), mk_time(2025, 3 + i, 30 + i, 3)) for i in range(3)]
    field[416:448] = b.put_map(tms, 48, 32, SLOTS_B_TIMES, use_tree)

    va = b.alloc(bytes(field))
    return va, b.heap


def build_slot10(use_tree, tweak=0):
    b = Builder()
    field = bytearray(0x360)  # 864B
    # 1. current::amounts at +16 (40B: ExchangeMscFirst)
    c_amts = [(bytes([0x10 + i] * 20), struct.pack("<QQ", 10 + i, 20 + i)) for i in range(3)]
    field[16:48] = b.put_map(c_amts, 40, 24, SLOTS_CS_MSC1, use_tree)
    # 2. first_history::snapshots at +72 (80B: ReserveAccumulators)
    fh = []
    for i in range(3):
        cur = bytearray(72)
        struct.pack_into("<I", cur, 0, 1)
        struct.pack_into("<Q", cur, 8, 100 + i + tweak)
        sub = [(bytes([0x15 + i * 3 + j] * 20), struct.pack("<QQ", 30 + j, 40 + j)) for j in range(3)]
        cur[16:48] = b.put_map(sub, 40, 24, SLOTS_CS_MSC1, use_tree)
        fh.append((struct.pack("<Q", 1 + i), bytes(cur)))
    field[72:104] = b.put_map(fh, 80, 8, SLOTS_CS_HIST1, use_tree)
    # 3. tracker at +152: name + entries at +176 (64B: CStakingAddr40) -> inner (64B: Pairs) -> address_times (32B) + right (12B: CStakingUnitTimes)
    field[152:176] = b.mk_str(b"cs")
    tr_ents = []
    for i in range(3):
        inners = []
        for j in range(3):
            atms = [(bytes([0x20 + j + m] * 20), mk_time(2025, 1 + m, 5 + j, 1)) for m in range(3)]
            utms = []  # uninhabited NoVoter key (0x37cd3f0 panics on non-empty tree)
            iv = b.put_map(atms, 32, 20, SLOTS_CS_ATIMES, use_tree) + b.put_map(utms, 12, 0, SLOTS_CS_UTIMES, use_tree)
            inners.append((b"", iv))
        v = bytearray(40)
        v[0:32] = b.put_map(inners, 64, 0, SLOTS_B_T45_IN, use_tree)
        v[32] = i % 2
        tr_ents.append((bytes([0x25 + i] * 20), bytes(v)))
    field[176:208] = b.put_map(tr_ents, 64, 24, SLOTS_CS_ADDR40, use_tree)
    # 4. records at +208 (112B: BookAccounts)
    recs = []
    for i in range(3):
        v = bytearray(88)
        v[0:24] = b.mk_str(f"r{i}".encode())
        v[24:48] = b.mk_str(f"d{i}".encode())
        struct.pack_into("<QI", v, 48, 50 + i, 60 + i)
        v[60:80] = bytes([0x30 + i] * 20)
        v[80] = i % 2
        recs.append((bytes([0x35 + i] * 20), bytes(v)))
    field[208:240] = b.put_map(recs, 112, 24, SLOTS_CS_RECS, use_tree)
    # 5. balances::first at +240 (56B: SpotTwapOwners) -> inner (48B: AddressDwords)
    bf = []
    for i in range(3):
        ins = []
        for j in range(3):
            iv = bytearray(24)
            struct.pack_into("<Q", iv, 0, 70 + j)
            iv[8:20] = mk_time(2025, 3 + j, 7 + i, 3)
            ins.append((bytes([0x40 + i * 3 + j] * 20), bytes(iv)))
        bf.append((bytes([0x45 + i] * 20), b.put_map(ins, 48, 24, SLOTS_CS_ADDR24, use_tree)))
    field[240:272] = b.put_map(bf, 56, 24, SLOTS_CS_ADDR32, use_tree)
    # 6. balances::second at +272 (64B: CStakingAddr40) -> inner (48B: AddressDwords)
    bs = []
    for i in range(3):
        ins = [(bytes([0x50 + i * 3 + j] * 20), struct.pack("<QQQ", 80 + j, 90 + j, 100 + j)) for j in range(3)]
        v = bytearray(40)
        v[0:32] = b.put_map(ins, 48, 24, SLOTS_CS_ADDR24, use_tree)
        struct.pack_into("<Q", v, 32, 110 + i)
        bs.append((bytes([0x55 + i] * 20), bytes(v)))
    field[272:304] = b.put_map(bs, 64, 24, SLOTS_CS_ADDR40, use_tree)
    # 7. hashes at +304 (160B: CStakingHashes) -> inner at +48 (40B: ExchangeMscFirst)
    hs = []
    for i in range(3):
        ins = []
        for j in range(3):
            iv = bytearray(16)
            struct.pack_into("<Q", iv, 0, 120 + j)
            iv[8] = j % 3
            ins.append((bytes([0x60 + i * 3 + j] * 20), bytes(iv)))
        v = bytearray(128)
        v[0:24] = b.mk_str(f"h{i}".encode())
        v[24:48] = b.mk_str(f"u{i}".encode())
        v[48:80] = b.put_map(ins, 40, 24, SLOTS_CS_MSC1, use_tree)
        struct.pack_into("<Q", v, 80, 130 + i)
        v[88:100] = mk_time(2025, 4 + i, 8 + i, 4)
        v[100:120] = bytes([0x65 + i] * 20)
        v[120] = i % 4
        hs.append((bytes([0x6A + i] * 32), bytes(v)))
    field[304:336] = b.put_map(hs, 160, 32, SLOTS_CS_HASHES, use_tree)
    # 8. second_history at +336 (32B: PerpSeries)
    sh = [(struct.pack("<Q", 200 + i), bytes(24)) for i in range(3)]
    field[336:368] = b.put_map(sh, 32, 8, SLOTS_CS_HIST2, use_tree)
    # 9. address_times at +424 & +456 (32B: AddressTimes)
    at1 = [(bytes([0x70 + i] * 20), mk_time(2025, 5 + i, 9, 5)) for i in range(3)]
    at2 = [(bytes([0x75 + i] * 20), mk_time(2025, 6 + i, 10, 6)) for i in range(3)]
    field[424:456] = b.put_map(at1, 32, 20, SLOTS_CS_ATIMES, use_tree)
    field[456:488] = b.put_map(at2, 32, 20, SLOTS_CS_ATIMES, use_tree)
    # 10. transfers at +488 (56B: SpotTwapOwners)
    trf = []
    for i in range(3):
        v = bytearray(32)
        struct.pack_into("<Q", v, 0, 140 + i)
        v[8:28] = bytes([0x80 + i] * 20)
        trf.append((bytes([0x85 + i] * 20), bytes(v)))
    field[488:520] = b.put_map(trf, 56, 24, SLOTS_CS_ADDR32, use_tree)
    # 11. amounts at +520 (32B: Balances)
    amts = [(bytes([0x90 + i] * 20), struct.pack("<Q", 150 + i)) for i in range(3)]
    field[520:552] = b.put_map(amts, 32, 24, SLOTS_CS_BALS, use_tree)
    # 12. dated at +552 (48B: AddressDwords)
    dtd = []
    for i in range(3):
        v = bytearray(24)
        struct.pack_into("<Q", v, 0, 160 + i)
        if i != 1:
            v[8:20] = mk_time(2025, 7 + i, 11, 7)
        dtd.append((bytes([0x95 + i] * 20), bytes(v)))
    field[552:584] = b.put_map(dtd, 48, 24, SLOTS_CS_ADDR24, use_tree)
    # 13. by_time::first at +584 (40B: Schedule) & second at +616 (40B: ExchangeMscFirst)
    bt1 = []
    for i in range(3):
        el = bytearray(32)
        struct.pack_into("<Q", el, 0, 170 + i)
        el[8:28] = bytes([0xA0 + i] * 20)
        vp = b.alloc(bytes(el))
        bt1.append((mk_time(2025, 8 + i, 12, 8), struct.pack("<QQQ", 1, vp, 1)))
    field[584:616] = b.put_map(bt1, 40, 16, SLOTS_CS_SCHED, use_tree)
    bt2 = [(bytes([0xA5 + i] * 20), struct.pack("<QQ", 180 + i, 190 + i)) for i in range(3)]
    field[616:648] = b.put_map(bt2, 40, 24, SLOTS_CS_MSC1, use_tree)
    # 14. events at +648 (48B: CStakingEvents)
    evs = []
    for i in range(3):
        v = bytearray(28)
        v[0:12] = mk_time(2025, 9 + i, 13, 9)
        v[12:24] = mk_time(2025, 10 + i, 14, 10)
        v[24] = i % 2
        evs.append((bytes([0xB0 + i] * 20), bytes(v)))
    field[648:680] = b.put_map(evs, 48, 20, SLOTS_CS_EVENTS, use_tree)
    field[848:860] = mk_time(2025, 11, 15, 11)

    va = b.alloc(bytes(field))
    return va, b.heap


def check_rust_pins():
    cols = (ROOT / "src/hl-node/src/checkpoint_root/signature_trackers/columns.rs").read_text()
    for name in (
        "BridgeTrackerFirstOuter",
        "BridgeTrackerFourthOuter",
        "BridgeEntries",
        "BridgeTimes",
        "CStakingAddr40",
        "CStakingHashes",
        "CStakingEvents",
    ):
        assert name in cols, f"missing Collection::{name}"
    test_src = (ROOT / "src/hl-node/tests/checkpoint_tree_maps_batch3.rs").read_text()
    for root in PINNED_ROOTS.values():
        assert root in test_src, f"missing pinned root {root}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--cargo", action="store_true")
    args = ap.parse_args()

    blob = BINARY.read_bytes()
    assert len(blob) == BINARY_SIZE
    digest = hashlib.sha256(blob).hexdigest()
    assert digest == BINARY_SHA256

    xi = X.Image(blob)
    rel = xi.relative()
    for start, expected_end in FDE_RANGES.items():
        actual_start, actual_end = xi.fde(start)
        assert (actual_start, actual_end) == (start, expected_end), (
            f"FDE mismatch {start:#x}: got ({actual_start:#x}, {actual_end:#x})"
        )

    nv_off = xi.offset(NOVOTER_PANIC_VA)
    assert blob[nv_off:nv_off + len(NOVOTER_PANIC_BYTES)] == NOVOTER_PANIC_BYTES

    summary = []
    for name, cr, vis, fn in [
        ("slot8_bridge2", 0x44E6FF0, 0x44E7090, build_slot8),
        ("slot10_c_staking", 0x3D26B40, 0x3D26C30, build_slot10),
    ]:
        va_r, heap_r = fn(False)
        t_r, s_r = exec_fn(xi, rel, cr, vis, va_r, heap_r)
        h_r = blake3(encode_reduction_tree(t_r)).hex()

        va_t, heap_t = fn(True)
        t_t, s_t = exec_fn(xi, rel, cr, vis, va_t, heap_t)
        h_t = blake3(encode_reduction_tree(t_t)).hex()

        va_m, heap_m = fn(True, tweak=1)
        t_m, _ = exec_fn(xi, rel, cr, vis, va_m, heap_m)
        h_m = blake3(encode_reduction_tree(t_m)).hex()

        assert h_r == h_t == PINNED_ROOTS[name], f"{name}: ring={h_r} tree={h_t}"
        assert h_m != h_t, f"{name}: mutation control unchanged"
        summary.append(f"{name}=ok(ring={s_r},tree={s_t},root={h_t[:16]})")

    check_rust_pins()
    if args.cargo:
        subprocess.run(
            [
                "cargo",
                "test",
                "--offline",
                "--locked",
                "--manifest-path",
                str(ROOT / "src/hl-node/Cargo.toml"),
                "--test",
                "checkpoint_tree_maps_batch3",
                "--test",
                "checkpoint_root",
                "--test",
                "checkpoint_compact_roots",
            ],
            check=True,
        )
    print(f"OK binary={BINARY_SHA256[:16]} fdes={len(FDE_RANGES)} novoter_panic=ok " + " ".join(summary))


if __name__ == "__main__":
    main()
