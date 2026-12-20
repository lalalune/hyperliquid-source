#!/usr/bin/env python3
"""Bind the hl-node reader of Locus child 10 (ctr) to pinned node #115 bytes.

Static analysis and offline x86-64 interpretation only (Python stdlib plus
repo-local tools/x86_115.py, tools/elf_index.py, tools/fde_extents.py, and
tools/freeze_snapshot_115.py; no third-party Python packages required):
- authenticates artifacts/node/115/hl-node (SHA-256) and exact .eh_frame FDE
  extents for all 17 functions in the ctr visit/create graph;
- re-runs RE-009-node115-locus-context-root-captures/verify.py and binds
  captures.tsv row 0.10 (ctr at Locus +0xa78);
- verifies all 7 descriptors (drop == 0, size, align, visit, create) via
  R_X86_64_RELATIVE relocations, the clock GOT slot 0x64df5a0 -> 0x141b1e0,
  all 4 group constructors (allocation bytes and child counts), and all 4
  lane-runner arity checks;
- executes the 4 lane runners (0x41ae850, 0x41ad3c0, 0x41ad070, 0x41ae280) on
  multi-item, empty, and wrong-arity nodes via tools/x86_115.py;
- executes the complete #115 ctr visitor graph end-to-end (0x3d251d0 +
  0x3d2e000 descending natively through 0x41ae850, 0x3b83200, 0x3b83280,
  0x41ad3c0, 0x3b83430, 0x3b83490, 0x41ad070, 0x41f7be0, 0x4306a30,
  0x41ae280, 0x14199b0, 0x3d5e950, and 0x141b1e0) on zero, populated,
  padding/flag-mutated, and boundary clock fixtures;
- binds every offset, length, call sequence, and Locus child-10 wiring in
  src/hl-node/src/checkpoint_root/locus_ctr.rs and locus.rs;
- rejects 30/30 mutation controls (8 relocation, 10 executed ELF, 12 Rust).

With --cargo it also runs the hl-node checkpoint_locus* tests. The target
binary is never executed natively.
"""

import argparse
import csv
import hashlib
import os
import random
import re
import struct
import subprocess
import sys
from pathlib import Path

if not __debug__:
    raise SystemExit("assertions required")

ROOT = Path(__file__).resolve().parents[3]
ITEMS = ROOT / "research/work-items"
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as X  # noqa: E402
from freeze_snapshot_115 import read_va  # noqa: E402

TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
CAPTURES_PACKET = ITEMS / "RE-009-node115-locus-context-root-captures"
CAPTURES_TSV = CAPTURES_PACKET / "captures.tsv"
RUST_CTR = ROOT / "src/hl-node/src/checkpoint_root/locus_ctr.rs"
RUST_LOCUS = ROOT / "src/hl-node/src/checkpoint_root/locus.rs"

H = X.HEAP_BASE
UNCREATED = 0x8000000000000001
ALLOC_SLOT = 0x64DF480
OOM_SLOT = 0x64DF498
CLOCK_SLOT = 0x64DF5A0
DROP_FN = 0x41C70D0

# Exact .eh_frame FDE half-open [start, end) ranges in node #115.
FDE_RANGES = {
    0x3D2E000: 0x3D2E17C,  # ctr visit
    0x3D251D0: 0x3D2523B,  # ctr create (8 children, 0xc0 bytes)
    0x3B83280: 0x3B83421,  # ctr.ac visit
    0x3B83200: 0x3B83272,  # ctr.ac create (9 children, 0xd8 bytes)
    0x3B83490: 0x3B83566,  # 5-word group visit (M, b, c)
    0x3B83430: 0x3B83489,  # 5-word group create (5 children, 0x78 bytes)
    0x4306A30: 0x4306A95,  # (word, Time) pair visit (s, t)
    0x41F7BE0: 0x41F7C2D,  # (word, Time) pair create (2 children, 0x30 bytes)
    0x41AE850: 0x41AED5C,  # 8-lane runner
    0x41AD3C0: 0x41AD994,  # 9-lane runner
    0x41AD070: 0x41AD3BF,  # 5-lane runner
    0x41AE280: 0x41AE3DB,  # 2-lane runner
    0x14199B0: 0x1419A59,  # qword leaf writer
    0x14196D0: 0x14198F8,  # qword leaf constructor
    0x3D5E950: 0x3D5E956,  # clock thunk (jmp *0x64df5a0)
    0x3D5E820: 0x3D5E94A,  # clock leaf constructor
    0x141B1E0: 0x141B3A3,  # PackedDateTime leaf writer
}

# Descriptor table: va -> (size, align, visit, create). Every descriptor has drop == 0.
DESCRIPTORS = {
    0x64794C0: (0x100, 0x8, 0x3D2E000, 0x3D251D0),  # ctr (captures row 0.10)
    0x6479650: (0xC8, 0x8, 0x3B83280, 0x3B83200),   # ctr.ac
    0x6474178: (0x28, 0x8, 0x3B83490, 0x3B83430),   # 5-word group (M, b, c)
    0x64741A0: (0x18, 0x8, 0x4306A30, 0x41F7BE0),   # (word, Time) pair (s, t)
    0x6473FF8: (0x8, 0x8, 0x14199B0, 0x14196D0),    # qword leaf (ctr, ac, 5-word)
    0x6482968: (0x8, 0x8, 0x14199B0, 0x14196D0),    # qword leaf (pair.n)
    0x6482708: (0xC, 0x4, 0x3D5E950, 0x3D5E820),    # PackedDateTime leaf (pair.t)
}

# Group constructors: va -> (arity, alloc_bytes)
CONSTRUCTORS = {
    0x3D251D0: (8, 0xC0),
    0x3B83200: (9, 0xD8),
    0x3B83430: (5, 0x78),
    0x41F7BE0: (2, 0x30),
}

# Lane runners: va -> arity
RUNNERS = {
    0x41AE850: 8,
    0x41AD3C0: 9,
    0x41AD070: 5,
    0x41AE280: 2,
}

# Exact expected lane specs derived from #115 static/executed analysis:
CTR_OUTER_OFFSETS = {
    "TN": 0xC8, "VN": 0xD0, "TC": 0xD8, "SC": 0xE0,
    "TO": 0xE8, "SO": 0xF0, "AC": 0x00, "AD": 0xF8,
}
AC_WORD_OFFSETS = [0x30, 0x38, 0x40, 0x48]
AC_GROUP_OFFSETS = [0x50, 0x78, 0xA0]
AC_PAIR_OFFSETS = [0x00, 0x18]
GROUP_WORD_OFFSETS = [0x00, 0x08, 0x10, 0x18, 0x20]
PAIR_WORD_OFFSET = 0x00
PAIR_CLOCK_OFFSET = 0x08
CLOCK_LEN = 0x0C

REAL_EXEC_FNS = frozenset({
    0x3D2E000, 0x3D251D0, 0x3B83280, 0x3B83200,
    0x3B83490, 0x3B83430, 0x4306A30, 0x41F7BE0,
    0x41AE850, 0x41AD3C0, 0x41AD070, 0x41AE280,
    0x14199B0, 0x3D5E950, 0x141B1E0,
})


def packed_clock_bytes(raw12):
    """Independent specification of #115 0x141b1e0 (PackedDateTime -> 12 bytes)."""
    date, secs, frac = struct.unpack("<iII", raw12)
    year = date >> 13
    ordinal = (date >> 4) & 0x1FF
    y = year - 1
    days = 0
    if year <= 0:
        cycles = (1 - year) // 400 + 1
        y += cycles * 400
        days -= cycles * 146_097
    hundreds = y // 100
    days += ordinal + ((y * 1461) >> 2) - hundreds + (hundreds >> 2) - 719_163
    unix = days * 86_400 + secs
    return struct.pack("<qI", unix, frac)


def spec_ctr_tree(buf):
    """Independent Python specification of the 30-leaf raw byte tree for 0x100-byte ctr."""
    assert len(buf) == 0x100

    def qword(off):
        return bytes(buf[off:off + 8])

    def five(base):
        return [qword(base + w) for w in GROUP_WORD_OFFSETS]

    def pair(base):
        return [
            qword(base + PAIR_WORD_OFFSET),
            packed_clock_bytes(buf[base + PAIR_CLOCK_OFFSET:base + PAIR_CLOCK_OFFSET + CLOCK_LEN]),
        ]

    ac = [
        *[qword(o) for o in AC_WORD_OFFSETS],
        *[five(b) for b in AC_GROUP_OFFSETS],
        *[pair(b) for b in AC_PAIR_OFFSETS],
    ]
    return [
        qword(0xC8), qword(0xD0), qword(0xD8), qword(0xE0),
        qword(0xE8), qword(0xF0), ac, qword(0xF8),
    ]


def decode_fde(xi, va):
    """Decode every instruction in exact FDE [start, end) using tools/x86_115."""
    start, end = xi.exact_fde(va)
    blob = xi.blob

    def read_code(addr, n):
        off = xi.offset(addr)
        return blob[off:off + n]

    insns = []
    pc = start
    while pc < end:
        ins = X.decode(read_code, pc)
        insns.append(ins)
        pc += ins.size
    assert pc == end, f"FDE {va:#x} did not end on instruction boundary: {pc:#x} != {end:#x}"
    return start, end, insns


def check_binary_static(xi, rel):
    """Verify FDE extents, 7 descriptors, clock GOT/thunk, 4 constructors, 4 runner arities."""
    fails = []

    def expect(cond, msg):
        if not cond:
            fails.append(msg)

    for va, want_end in FDE_RANGES.items():
        s, e = xi.exact_fde(va)
        expect((s, e) == (va, want_end), f"FDE {va:#x}: [{s:#x}, {e:#x}) != [{va:#x}, {want_end:#x})")

    for desc, (size, align, visit, create) in DESCRIPTORS.items():
        drop_raw = int.from_bytes(read_va(xi.blob, desc, 8), "little")
        expect(drop_raw == 0 and desc not in rel, f"descriptor {desc:#x} drop != 0")
        got_size = int.from_bytes(read_va(xi.blob, desc + 0x08, 8), "little")
        got_align = int.from_bytes(read_va(xi.blob, desc + 0x10, 8), "little")
        expect(got_size == size, f"descriptor {desc:#x} size {got_size:#x} != {size:#x}")
        expect(got_align == align, f"descriptor {desc:#x} align {got_align:#x} != {align:#x}")
        expect(rel.get(desc + 0x18) == visit, f"descriptor {desc:#x} visit {rel.get(desc + 0x18)} != {visit:#x}")
        expect(rel.get(desc + 0x20) == create, f"descriptor {desc:#x} create {rel.get(desc + 0x20)} != {create:#x}")

    # Clock thunk 0x3d5e950: single jmp qword ptr [rip + ...] targeting 0x64df5a0 -> 0x141b1e0.
    expect(rel.get(CLOCK_SLOT) == 0x141B1E0, f"slot {CLOCK_SLOT:#x} -> {rel.get(CLOCK_SLOT)}")
    _, _, thunk_insns = decode_fde(xi, 0x3D5E950)
    expect(
        len(thunk_insns) == 1
        and thunk_insns[0].op == "jmpi"
        and thunk_insns[0].a == ("m", None, None, 1, CLOCK_SLOT, False),
        f"clock thunk 0x3d5e950 mismatch: {thunk_insns[0].op if thunk_insns else None}",
    )

    # Group constructors: verify allocation size (mov edi, 24*arity) and child length (mov qword [rbx+0x10], arity).
    for va, (arity, alloc_bytes) in CONSTRUCTORS.items():
        _, _, insns = decode_fde(xi, va)
        alloc_ok = any(
            i.op == "mov" and i.a == ("r", X.RDI) and i.b == ("i", alloc_bytes)
            for i in insns[:8]
        )
        len_ok = any(
            i.op == "mov" and i.a == ("m", X.RBX, None, 1, 0x10, False) and i.b == ("i", arity)
            for i in insns
        )
        cap_ok = any(
            i.op == "mov" and i.a == ("m", X.RBX, None, 1, 0x0, False) and i.b == ("i", arity)
            for i in insns
        )
        expect(alloc_ok and len_ok and cap_ok, f"constructor {va:#x}: alloc={alloc_ok} len={len_ok} cap={cap_ok}")

    # Leaf constructors 0x14196d0 and 0x3d5e820 both allocate 0x798-byte BLAKE3 leaf state.
    for va in (0x14196D0, 0x3D5E820):
        _, _, insns = decode_fde(xi, va)
        alloc_ok = any(i.op == "mov" and i.a == ("r", X.RDI) and i.b == ("i", 0x798) for i in insns[:10])
        expect(alloc_ok, f"leaf constructor {va:#x} alloc != 0x798")

    # Lane runners: verify cmp qword ptr [rdi + 0x10], arity in prologue.
    for runner, arity in RUNNERS.items():
        _, _, insns = decode_fde(xi, runner)
        arity_ok = any(
            i.op == "cmp" and i.a == ("m", X.RDI, None, 1, 0x10, False) and i.b == ("i", arity)
            for i in insns[:20]
        )
        expect(arity_ok, f"runner {runner:#x} missing arity check {arity}")

    return fails


def run_lane_runner(xi, runner, arity, counts, node_arity=None, patches=None):
    """Execute one #115 lane runner on a synthetic node with stubbed descriptors."""
    rel = xi.relative()
    m = X.Machine(xi, patches)
    m.step_limit = 200_000
    m.memory.reset(0x200000)
    events = []
    node, children, lanes, items, descs = H + 0x100, H + 0x1000, H + 0x200, H + 0x2000, H + 0x8000

    def put(at, *words):
        for i, w in enumerate(words):
            m.memory.write(at + 8 * i, 8, w)

    put(node, 2, children, arity if node_arity is None else node_arity)
    for k in range(arity):
        put(children + 24 * k, UNCREATED, 0, 0)

    visit_base, create_base = 0x7000000000, 0x7100000000
    for k, n in enumerate(counts):
        put(lanes + 16 * k, items + 0x400 * k, n)
        for i in range(n):
            d = descs + 0x40 * (16 * k + i)
            put(items + 0x400 * k + 16 * i, 0x5000 + 0x100 * k + i, d)
            put(d + 0x18, visit_base + 16 * k + i, create_base + 16 * k + i)

    def child_idx(ptr):
        assert (ptr - children) % 24 == 0
        return (ptr - children) // 24

    for k, n in enumerate(counts):
        for i in range(n):
            def on_visit(cpu, k=k, i=i):
                events.append(("visit", k, i, cpu.regs[X.RDI] - 0x5000, child_idx(cpu.regs[X.RSI])))
                cpu.regs[X.RAX] = 4

            def on_create(cpu, k=k, i=i):
                out = cpu.regs[X.RDI]
                events.append(("create", k, i, cpu.regs[X.RSI] - 0x5000))
                put(out, 0x40 + k, 0, 0)
                cpu.regs[X.RAX] = out

            m.slots[visit_base + 16 * k + i] = on_visit
            m.slots[create_base + 16 * k + i] = on_create

    m.calls[DROP_FN] = lambda cpu: events.append(("drop", child_idx(cpu.regs[X.RDI])))
    m.memory.statics[ALLOC_SLOT] = rel[ALLOC_SLOT]
    m.memory.statics[OOM_SLOT] = rel[OOM_SLOT]
    result = m.run(runner, {X.RDI: node, X.RSI: lanes}) & 0xFF
    return result, events


def verify_runners(xi):
    """Execute all 4 #115 lane runners on valid and mismatched-arity nodes."""
    total_visits = 0
    for runner, arity in RUNNERS.items():
        counts = [(k * 2 + 1) % 4 for k in range(arity)]
        if arity > 2:
            counts[-1] = 0
        result, events = run_lane_runner(xi, runner, arity, counts)
        want = []
        for k, n in enumerate(counts):
            for i in range(n):
                if i == 0:
                    want += [("create", k, 0, 0x100 * k), ("drop", k)]
                want.append(("visit", k, i, 0x100 * k + i, k))
        assert result == 4 and events == want, (hex(runner), result, events)
        bad, bad_events = run_lane_runner(xi, runner, arity, counts, node_arity=arity + 1)
        assert bad == 3 and bad_events == [], (hex(runner), bad, bad_events)
        total_visits += sum(counts)
    return total_visits


def execute_ctr_end_to_end(xi, raw_ctr, patches=None):
    """Run #115 0x3d251d0 + 0x3d2e000 natively in tools/x86_115.py on a 0x100-byte ctr buffer.

    Every group constructor (0x3d251d0, 0x3b83200, 0x3b83430, 0x41f7be0),
    every group visitor (0x3d2e000, 0x3b83280, 0x3b83490, 0x4306a30),
    every lane runner (0x41ae850, 0x41ad3c0, 0x41ad070, 0x41ae280),
    the qword writer (0x14199b0), and the clock thunk + calendar writer
    (0x3d5e950 -> 0x141b1e0) execute their actual #115 machine instructions.
    Only allocator/OOM, placeholder drop, and leaf buffer allocation (0x14196d0,
    0x3d5e820) are hooked.
    """
    assert len(raw_ctr) == 0x100
    rel = xi.relative()
    m = X.Machine(xi, patches)
    m.real = REAL_EXEC_FNS
    m.step_limit = 200_000
    m.memory.reset(0x200000)

    arena = [H + 0x100000]

    def bump(size):
        p = arena[0]
        arena[0] = (p + max(size, 16) + 15) & ~15
        return p

    slots = [ALLOC_SLOT, OOM_SLOT, CLOCK_SLOT] + [
        d + off for d in DESCRIPTORS for off in (0x18, 0x20)
    ]
    for s in slots:
        m.memory.statics[s] = rel[s]

    def malloc_hook(cpu):
        cpu.regs[X.RAX] = bump(cpu.regs[X.RDI])

    def oom_hook(cpu):
        raise X.Halt("oom")

    def drop_hook(cpu):
        tag = m.memory.read(cpu.regs[X.RDI], 8)
        assert tag == UNCREATED, f"dropped non-placeholder child: {tag:#x}"

    def make_leaf_hook(cpu):
        out = cpu.regs[X.RDI]
        vec = bump(24)
        buf = bump(64)
        m.memory.write(vec, 8, 64)
        m.memory.write(vec + 8, 8, buf)
        m.memory.write(vec + 16, 8, 0)
        m.memory.write(out, 8, 1 << 63)
        m.memory.write(out + 8, 8, vec)
        m.memory.write(out + 16, 8, 0)
        cpu.regs[X.RAX] = out

    m.slots[rel[ALLOC_SLOT]] = malloc_hook
    m.slots[rel[OOM_SLOT]] = oom_hook
    m.calls[DROP_FN] = drop_hook
    m.slots[0x14196D0] = make_leaf_hook
    m.slots[0x3D5E820] = make_leaf_hook

    ctr_buf = H + 0x1000
    root = H + 0x2000
    m.memory.put_bytes(ctr_buf, raw_ctr)

    created = m.run(0x3D251D0, {X.RDI: root})
    assert created == root
    ret = m.run(0x3D2E000, {X.RDI: ctr_buf, X.RSI: root}) & 0xFF
    if ret != 4:
        return ret, None, m.steps

    def walk(node):
        w0 = m.memory.read(node, 8)
        w1 = m.memory.read(node + 8, 8)
        w2 = m.memory.read(node + 16, 8)
        if w0 == (1 << 63):
            buf_ptr = m.memory.read(w1 + 8, 8)
            length = m.memory.read(w1 + 16, 8)
            return m.memory.bytes_at(buf_ptr, length)
        assert w0 == w2, f"unexpected node header ({w0:#x}, {w2:#x})"
        return [walk(w1 + 24 * i) for i in range(w2)]

    return ret, walk(root), m.steps


def make_populated_ctr():
    """Distinct, non-palindromic 0x100-byte ctr fixture with edge clocks and padding noise."""
    raw = bytearray(0x100)
    outer = [
        (0xC8, (1 << 64) - 1),
        (0xD0, 0x0102030405060708),
        (0xD8, 0x1112131415161718),
        (0xE0, 0x2122232425262728),
        (0xE8, 0x3132333435363738),
        (0xF0, 0x4142434445464748),
        (0xF8, 0x5152535455565758),
    ]
    for off, val in outer:
        struct.pack_into("<Q", raw, off, val)
    for idx, off in enumerate(AC_WORD_OFFSETS):
        struct.pack_into("<Q", raw, off, 0xA000000000000001 + idx * 0x101010101010101)
    for g_idx, base in enumerate(AC_GROUP_OFFSETS):
        for w_idx, w_off in enumerate(GROUP_WORD_OFFSETS):
            val = ((g_idx + 1) << 40) | ((w_idx + 1) << 8) | 0x5A
            struct.pack_into("<Q", raw, base + w_off, val)
    # Pair s (+0x00): leap day 2000-02-29T23:59:59, flags=0xf, frac=0x80000001.
    struct.pack_into("<Q", raw, 0x00, 0xFEEDFACECAFEBABE)
    struct.pack_into("<iII", raw, 0x08, (2000 << 13) | (60 << 4) | 0xF, 86_399, 0x80000001)
    raw[0x14:0x18] = b"\xde\xad\xbe\xef"
    # Pair t (+0x18): pre-epoch 1969-12-31T00:00:01, flags=0xa, frac=999999999.
    struct.pack_into("<Q", raw, 0x18, 7)
    struct.pack_into("<iII", raw, 0x20, (1969 << 13) | (365 << 4) | 0xA, 1, 999_999_999)
    raw[0x2C:0x30] = b"\xca\xfe\xba\xbe"
    return bytes(raw)


def verify_clock_writer_stress(xi):
    """Execute #115 0x3d5e950 -> 0x141b1e0 across calendar boundaries and 100 random dates."""
    rel = xi.relative()
    rng = random.Random(115)
    vectors = [
        (0, 0, 0),
        ((1970 << 13) | (1 << 4) | 0x0, 0, 0),
        ((2000 << 13) | (60 << 4) | 0xF, 86_399, 0x80000001),
        ((1969 << 13) | (365 << 4) | 0xA, 1, 999_999_999),
        ((1900 << 13) | (59 << 4) | 0x5, 43_200, 12345),
        ((-400 << 13) | (1 << 4) | 0x3, 12, 34),
        ((2026 << 13) | (365 << 4) | 0x7, 86_399, 0xFFFFFFFF),
    ]
    for _ in range(100):
        raw_d = rng.getrandbits(32)
        signed_d = raw_d - (1 << 32) if raw_d >> 31 else raw_d
        vectors.append((signed_d, rng.getrandbits(32), rng.getrandbits(32)))

    for date, secs, frac in vectors:
        raw12 = struct.pack("<iII", date, secs, frac)
        m = X.Machine(xi)
        m.real = frozenset({0x3D5E950, 0x141B1E0})
        m.step_limit = 20_000
        m.memory.reset(0x20000)
        m.memory.statics[CLOCK_SLOT] = rel[CLOCK_SLOT]
        src, node, vec, buf = H + 0x40, H + 0x100, H + 0x200, H + 0x400
        m.memory.put_bytes(src, raw12)
        m.memory.write(node, 8, 1 << 63)
        m.memory.write(node + 8, 8, vec)
        m.memory.write(vec, 8, 64)
        m.memory.write(vec + 8, 8, buf)
        m.memory.write(vec + 16, 8, 0)
        ret = m.run(0x3D5E950, {X.RDI: src, X.RSI: node}) & 0xFF
        assert ret == 4
        got = m.memory.bytes_at(buf, m.memory.read(vec + 16, 8))
        want = packed_clock_bytes(raw12)
        assert got == want, (hex(date & 0xFFFFFFFF), secs, frac, got.hex(), want.hex())
    return len(vectors)


def verify_executed_ctr(xi):
    """Run all end-to-end #115 ctr executions and verify padding/flag invariance."""
    zero = bytes(0x100)
    ret_z, tree_z, steps_z = execute_ctr_end_to_end(xi, zero)
    assert ret_z == 4 and tree_z == spec_ctr_tree(zero), "zero ctr mismatch"

    pop = make_populated_ctr()
    ret_p, tree_p, steps_p = execute_ctr_end_to_end(xi, pop)
    assert ret_p == 4 and tree_p == spec_ctr_tree(pop), "populated ctr mismatch"

    # Mutate all 8 tail-padding bytes and both 4-bit low clock flag nibbles.
    mut = bytearray(pop)
    for off in list(range(0x14, 0x18)) + list(range(0x2C, 0x30)):
        mut[off] ^= 0xFF
    mut[0x08] ^= 0x0F
    mut[0x20] ^= 0x0F
    ret_m, tree_m, _ = execute_ctr_end_to_end(xi, bytes(mut))
    assert ret_m == 4 and tree_m == tree_p, "padding/flag invariance failed"

    return steps_z, steps_p


def check_rust_implementation(capture_row, ctr_src, locus_src):
    """Bind locus_ctr.rs constants, call order, and locus.rs child[10] wiring."""
    fails = []

    def expect(cond, msg):
        if not cond:
            fails.append(msg)

    def const_usize(name):
        m = re.search(rf"const {name}: usize = (0x[0-9a-fA-F]+|\d+);", ctr_src)
        return int(m.group(1), 0) if m else None

    def const_array(name, count):
        m = re.search(rf"const {name}: \[usize; {count}\] = \[([^\]]+)\];", ctr_src)
        if not m:
            return None
        return [int(x.strip(), 0) for x in m.group(1).split(",") if x.strip()]

    expect(
        capture_row["path"] == "0.10"
        and capture_row["key"] == "ctr"
        and int(capture_row["compact_offset"], 16) == 0xA78
        and int(capture_row["descriptor"], 16) == 0x64794C0
        and int(capture_row["visit"], 16) == 0x3D2E000
        and int(capture_row["create"], 16) == 0x3D251D0,
        f"captures.tsv row 0.10 mismatch: {capture_row}",
    )

    expect(const_usize("CTR") == int(capture_row["compact_offset"], 16), "CTR offset")
    expect(const_usize("CTR_LEN") == DESCRIPTORS[0x64794C0][0], "CTR_LEN")
    for name, off in CTR_OUTER_OFFSETS.items():
        expect(const_usize(name) == off, f"{name} != {off:#x}")
    expect(const_usize("AC_LEN") == DESCRIPTORS[0x6479650][0], "AC_LEN")
    expect(const_array("AC_WORDS", 4) == AC_WORD_OFFSETS, "AC_WORDS")
    expect(const_array("AC_GROUPS", 3) == AC_GROUP_OFFSETS, "AC_GROUPS")
    expect(const_usize("AC_GROUP_LEN") == DESCRIPTORS[0x6474178][0], "AC_GROUP_LEN")
    expect(const_array("AC_PAIRS", 2) == AC_PAIR_OFFSETS, "AC_PAIRS")
    expect(const_usize("AC_PAIR_LEN") == DESCRIPTORS[0x64741A0][0], "AC_PAIR_LEN")
    expect(const_array("GROUP_WORDS", 5) == GROUP_WORD_OFFSETS, "GROUP_WORDS")
    expect(const_usize("PAIR_WORD") == PAIR_WORD_OFFSET, "PAIR_WORD")
    expect(const_usize("PAIR_CLOCK") == PAIR_CLOCK_OFFSET, "PAIR_CLOCK")
    expect(const_usize("CLOCK_LEN") == DESCRIPTORS[0x6482708][0], "CLOCK_LEN")

    # Verify exact child order in subtree(), activity(), and clock_pair().
    m_sub = re.search(r"pub\(super\) fn subtree\(.*?\n\}", ctr_src, re.S)
    sub_body = m_sub.group(0) if m_sub else ""
    want_sub_order = [
        "qword(field, TN)", "qword(field, VN)", "qword(field, TC)", "qword(field, SC)",
        "qword(field, TO)", "qword(field, SO)", "activity(&field[AC..AC + AC_LEN])",
        "qword(field, AD)",
    ]
    sub_positions = [sub_body.find(tok) for tok in want_sub_order]
    expect(all(p != -1 for p in sub_positions) and sub_positions == sorted(sub_positions), "subtree child order")

    m_act = re.search(r"fn activity\(.*?\n\}", ctr_src, re.S)
    act_body = m_act.group(0) if m_act else ""
    want_act_order = [
        "qword(bytes, AC_WORDS[0])", "qword(bytes, AC_WORDS[1])",
        "qword(bytes, AC_WORDS[2])", "qword(bytes, AC_WORDS[3])",
        "AC_GROUPS[0]", "AC_GROUPS[1]", "AC_GROUPS[2]",
        "AC_PAIRS[0]", "AC_PAIRS[1]",
    ]
    act_positions = [act_body.find(tok) for tok in want_act_order]
    expect(all(p != -1 for p in act_positions) and act_positions == sorted(act_positions), "activity child order")

    m_five = re.search(r"fn five_words\(.*?\n\}", ctr_src, re.S)
    five_body = m_five.group(0) if m_five else ""
    expect("group(GROUP_WORDS.map(|at| Some(qword(bytes, at))))" in five_body, "five_words body")

    m_pair = re.search(r"fn clock_pair\(.*?\n\}", ctr_src, re.S)
    pair_body = m_pair.group(0) if m_pair else ""
    p0 = pair_body.find("qword(bytes, PAIR_WORD)")
    p1 = pair_body.find("clock(&bytes[PAIR_CLOCK..PAIR_CLOCK + CLOCK_LEN])")
    expect(p0 != -1 and p1 != -1 and p0 < p1, "clock_pair order")

    # Verify Locus child 10 wiring in locus.rs.
    locus_wire = re.search(
        r"children\[10\]\s*=\s*Some\(locus_ctr::subtree\(\s*&image\[locus_ctr::CTR\.\.locus_ctr::CTR \+ locus_ctr::CTR_LEN\],?\s*\)\);",
        locus_src,
        re.S,
    )
    expect(locus_wire is not None, "locus.rs children[10] wiring")

    return fails


def run_mutation_controls(xi, rel, capture_row, ctr_src, locus_src):
    """Apply 30 non-vacuous mutation controls (8 relocation, 10 executed ELF, 12 Rust)."""
    pop = make_populated_ctr()
    pop_spec = spec_ctr_tree(pop)

    # 1) 8 relocation rebinding controls.
    rel_targets = [
        ("ctr visit reloc", 0x64794C0 + 0x18),
        ("ac visit reloc", 0x6479650 + 0x18),
        ("five_words visit reloc", 0x6474178 + 0x18),
        ("pair visit reloc", 0x64741A0 + 0x18),
        ("qword visit reloc", 0x6473FF8 + 0x18),
        ("pair_qword visit reloc", 0x6482968 + 0x18),
        ("clock visit reloc", 0x6482708 + 0x18),
        ("clock GOT slot", CLOCK_SLOT),
    ]
    for label, slot in rel_targets:
        mut_rel = dict(rel)
        mut_rel[slot] = rel[slot] + 0x10
        assert check_binary_static(xi, mut_rel), f"relocation control missed: {label}"

    # 2) 10 executed #115 ELF byte-mutation controls (exact expected failure mode).
    elf_mutations = [
        ("ctr tn offset 0xc8->0xd0", 0x3D2E00D, 0xC8, 0xD0, 4),
        ("ctr ad offset 0xf8->0xf0", 0x3D2E08B, 0xF8, 0xF0, 4),
        ("ac p offset 0x30->0x38", 0x3B8328D, 0x30, 0x38, 4),
        ("ac M offset 0x50->0x78", 0x3B832CC, 0x50, 0x78, 4),
        ("ac t pair offset 0x18->0x10", 0x3B83314, 0x18, 0x10, 4),
        ("five_words child 4 offset 0x20->0x18", 0x3B834D8, 0x20, 0x18, 4),
        ("pair clock offset 0x08->0x0c", 0x4306A4B, 0x08, 0x0C, 4),
        ("clock ordinal shift 4->3", 0x141B239, 0x04, 0x03, 4),
        ("ctr constructor len 8->7", 0x3D25222, 0x08, 0x07, 3),
        ("8-lane runner arity 8->9", 0x41AE880, 0x08, 0x09, 3),
    ]
    for label, va, old_b, new_b, want_ret in elf_mutations:
        actual = xi.blob[xi.offset(va)]
        assert actual == old_b, f"{label}: byte at {va:#x} is {actual:#x}, expected {old_b:#x}"
        ret, tree, _ = execute_ctr_end_to_end(xi, pop, patches={va: new_b})
        if want_ret == 4:
            assert ret == 4 and tree != pop_spec, f"executed ELF control missed: {label}"
        else:
            assert ret == want_ret and tree is None, f"executed ELF arity control missed: {label}"

    # 3) 12 Rust source mutation controls.
    rust_mutations = [
        ("CTR offset", "const CTR: usize = 0xa78;", "const CTR: usize = 0xa80;", False),
        ("CTR_LEN", "const CTR_LEN: usize = 0x100;", "const CTR_LEN: usize = 0xf8;", False),
        ("TN offset", "const TN: usize = 0xc8;", "const TN: usize = 0xd0;", False),
        ("AC offset", "const AC: usize = 0x0;", "const AC: usize = 0x8;", False),
        ("AD offset", "const AD: usize = 0xf8;", "const AD: usize = 0xf0;", False),
        ("AC_WORDS[0]", "[0x30, 0x38, 0x40, 0x48]", "[0x38, 0x38, 0x40, 0x48]", False),
        ("AC_GROUPS[1]", "[0x50, 0x78, 0xa0]", "[0x50, 0x80, 0xa0]", False),
        ("AC_PAIRS[1]", "[0x0, 0x18]", "[0x0, 0x20]", False),
        ("GROUP_WORDS[4]", "[0x0, 0x8, 0x10, 0x18, 0x20]", "[0x0, 0x8, 0x10, 0x18, 0x28]", False),
        ("PAIR_CLOCK", "const PAIR_CLOCK: usize = 0x8;", "const PAIR_CLOCK: usize = 0xc;", False),
        ("swap TN/VN order",
         "Some(qword(field, TN)),\n        Some(qword(field, VN)),",
         "Some(qword(field, VN)),\n        Some(qword(field, TN)),",
         False),
        ("locus children[10] index", "children[10] = Some(locus_ctr::subtree(", "children[11] = Some(locus_ctr::subtree(", True),
    ]
    for label, old, new, on_locus in rust_mutations:
        target = locus_src if on_locus else ctr_src
        assert old in target, f"Rust control needle missing: {label}"
        mutated = target.replace(old, new, 1)
        fails = check_rust_implementation(
            capture_row,
            ctr_src if on_locus else mutated,
            mutated if on_locus else locus_src,
        )
        assert fails, f"Rust control missed: {label}"

    return len(rel_targets), len(elf_mutations), len(rust_mutations)


def main():
    parser = argparse.ArgumentParser(description="Verify compact Locus child 10 (ctr) against node #115.")
    parser.add_argument("--check", action="store_true", help="Run all static, executed, and mutation checks (default).")
    parser.add_argument("--cargo", action="store_true", help="Also run cargo +1.95.0 hl-node checkpoint tests.")
    args = parser.parse_args()

    # 1) Authenticate pinned target ELF.
    blob = X.BINARY.read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    assert len(blob) == TARGET_SIZE and digest == TARGET_SHA, f"target mismatch: {len(blob)} {digest}"
    print(f"PASS: authenticated node #115 ({len(blob)} bytes, SHA-256 {digest})")

    # 2) Re-run upstream Locus capture table verifier.
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    up = subprocess.run(
        [sys.executable, "-B", str(CAPTURES_PACKET / "verify.py")],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    for line in up.stdout.strip().splitlines():
        print(f"  [upstream] {line}")

    with CAPTURES_TSV.open(newline="") as f:
        rows = {r["path"]: r for r in csv.DictReader(f, delimiter="\t")}
    capture_row = rows["0.10"]
    print(
        f"PASS: captures.tsv row 0.10 -> key={capture_row['key']} "
        f"offset={capture_row['compact_offset']} desc={capture_row['descriptor']} "
        f"visit={capture_row['visit']} create={capture_row['create']}"
    )

    # 3) Static binary structure: 17 FDEs, 7 descriptors, clock thunk/GOT, 4 constructors, 4 runners.
    xi = X.Image(blob)
    rel = xi.relative()
    static_fails = check_binary_static(xi, rel)
    assert not static_fails, f"static binary check failed: {static_fails}"
    print(
        f"PASS: static #115 checks ({len(FDE_RANGES)} exact FDEs, {len(DESCRIPTORS)} descriptors "
        f"with drop==0, 1 clock thunk+GOT slot, {len(CONSTRUCTORS)} group constructors, "
        f"2 leaf constructors, {len(RUNNERS)} lane-runner arity checks)"
    )

    # 4) Execute all 4 lane runners + clock writer stress test + full end-to-end ctr visitor tree.
    runner_visits = verify_runners(xi)
    print(f"PASS: executed 4 lane runners ({runner_visits} child visits + 4 wrong-arity rejections)")

    clock_cases = verify_clock_writer_stress(xi)
    print(f"PASS: executed clock writer 0x3d5e950 -> 0x141b1e0 across {clock_cases} calendar/random vectors")

    steps_z, steps_p = verify_executed_ctr(xi)
    print(
        f"PASS: executed full #115 ctr visitor graph end-to-end (0x3d251d0 + 0x3d2e000): "
        f"zero ({steps_z} steps), populated ({steps_p} steps), padding/flag-nibble invariance -> 30/30 leaves match"
    )

    # 5) Bind Rust implementation in locus_ctr.rs and locus.rs.
    ctr_src = RUST_CTR.read_text()
    locus_src = RUST_LOCUS.read_text()
    rust_fails = check_rust_implementation(capture_row, ctr_src, locus_src)
    assert not rust_fails, f"Rust binding check failed: {rust_fails}"
    print("PASS: Rust implementation constants, child orders, and locus.rs children[10] wiring match #115")

    # 6) Run 30 non-vacuous mutation controls.
    n_rel, n_elf, n_rust = run_mutation_controls(xi, rel, capture_row, ctr_src, locus_src)
    total_mut = n_rel + n_elf + n_rust
    print(
        f"PASS: mutation controls rejected {total_mut}/{total_mut} "
        f"({n_rel} relocation, {n_elf} executed ELF, {n_rust} Rust source)"
    )

    if args.cargo:
        cmd = [
            "cargo", "+1.95.0", "test", "--offline", "--locked",
            "--manifest-path", "src/hl-node/Cargo.toml",
            "--lib", "checkpoint_root::locus_ctr",
        ]
        subprocess.run(cmd, cwd=ROOT, check=True)
        cmd_int = [
            "cargo", "+1.95.0", "test", "--offline", "--locked",
            "--manifest-path", "src/hl-node/Cargo.toml",
            "--test", "checkpoint_locus",
            "--test", "checkpoint_locus_ctr",
            "--test", "checkpoint_locus_uar",
        ]
        subprocess.run(cmd_int, cwd=ROOT, check=True)
        print("PASS: cargo +1.95.0 offline-locked locus_ctr unit and integration tests")


if __name__ == "__main__":
    main()
