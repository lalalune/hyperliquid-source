#!/usr/bin/env python3
"""RE-008 #3919: Offline #115 emulation & parity verifier for Question Settlement Triplet
(0x55d46f0, 0x55d5540, 0x2c5be90).

Reads Linux x86-64 node #115 ELF bytes strictly offline via tools/x86_115.py
(never executes captured binaries).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile

# Refuse running under Python -O / -OO (assertion stripping).
if not __debug__:
    raise SystemExit("ERROR: verify.py refuses to run under -O/-OO (__debug__ is False)")

PACKET_DIR = pathlib.Path(__file__).resolve().parent
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

CRATE_DIR = ROOT / "src" / "exchange"
VECTORS_PATH = PACKET_DIR / "vectors.jsonl"
RUST_TEST_NAME = "question_settlement_triplet_115"

COPY_A = 0x55D46F0
COPY_B = 0x55D5540
COPY_C = 0x2C5BE90
TRIPLET_SIZE = 3658
TRIPLET_INSNS = 810
TRIPLET_NOPS = 17
TRIPLET_TAIL_INSNS = 44
TRIPLET_UNREACH_NICHE_INSNS = 90
REACHABLE_NORMAL_INSNS = 659
PANIC_UNWIND_START_OFFSET = 0xDA3  # 0x55d5493 - 0x55d46f0

# Provably unreachable Rust UsizeNoHighBit niche-impossibility blocks
# (String.cap can never equal 0x8000_0000_0000_0000 in valid Rust):
#  1. [0x77b, 0x820) + [0xc54, 0xca4): VecDeque drop via r15==0x8000..0 at +0x770
#  2. [0x955, 0x9a4): BTreeMap remaining-elements drop after dying_next returned None
#  3. [0xca4, 0xca9): to_settle early-break via str.cap==0x8000..0 at +0xac7
#  4. [0xccf, 0xd0c): to_settle remaining-elements drop when rsi!=r13 after normal exit
UNREACHABLE_NICHE_OFFSET_RANGES = (
    (0x77B, 0x820),
    (0xC54, 0xCA4),
    (0x955, 0x9A4),
    (0xCA4, 0xCA9),
    (0xCCF, 0xD0C),
)

COPIES = {
    "A": {
        "entry": COPY_A,
        "settle": 0x55D4420,
        "caller_site": 0x55D3E67,
        "caller_fde": (0x55D1FF0, 0x55D4150),
        "dying_next": 0x51E06D0,
        "collect": 0x5B82340,
        "drop_into_iter": 0x59D4520,
        "drop_smallmap": 0x56285C0,
        "drop_iter": 0x5629120,
        "drop_losers": 0x5625490,
        "rodata_base": 0x92A433,
    },
    "B": {
        "entry": COPY_B,
        "settle": 0x55D4150,
        "caller_site": 0x55D1D07,
        "caller_fde": (0x55CFE90, 0x55D1FF0),
        "dying_next": 0x51E06D0,
        "collect": 0x5B82340,
        "drop_into_iter": 0x59D4520,
        "drop_smallmap": 0x56285C0,
        "drop_iter": 0x5629120,
        "drop_losers": 0x5625490,
        "rodata_base": 0x92A433,
    },
    "C": {
        "entry": COPY_C,
        "settle": 0x2C5BAC0,
        "caller_site": 0x2C5B7D7,
        "caller_fde": (0x2C59960, 0x2C5BAC0),
        "dying_next": 0x2444FA0,
        "collect": 0x2345E90,
        "drop_into_iter": 0x2826F20,
        "drop_smallmap": 0x2C8C8D0,
        "drop_iter": 0x2C8CFB0,
        "drop_losers": 0x2C893C0,
        "rodata_base": 0x60E819,
    },
}

FDES: dict[int, tuple[int, str]] = {
    0x55D46F0: (0x55D553A, "Question settlement Copy A"),
    0x55D5540: (0x55D638A, "Question settlement Copy B"),
    0x2C5BE90: (0x2C5CCDA, "Question settlement Copy C"),
    0x47172C0: (0x4717433, "IndexMap SipHash-1-3 over u64"),
    0x45927A0: (0x4592977, "SipHasher13::write"),
    0x3ED2B10: (0x3ED2C04, "hashbrown RawTable::find for IndexMap<u64, Question>"),
    0x51E06D0: (0x51E0A7A, "BTreeMap<u64, (f64, String)>::IntoIter::dying_next (A/B)"),
    0x2444FA0: (0x244534A, "BTreeMap<u64, (f64, String)>::IntoIter::dying_next (C)"),
    0x5B82340: (0x5B825F8, "Vec::from_iter(losers.chain(once(winner))) (A/B)"),
    0x2345E90: (0x234614D, "Vec::from_iter(losers.chain(once(winner))) (C)"),
    0x2B7F3A0: (0x2B7F4DC, "Chain::fold(losers, once(winner)) (C)"),
    0x2829160: (0x28291DB, "drop_in_place::<vec::IntoIter<(u64, String)>> (C)"),
    0x59D4520: (0x59D45AF, "drop_in_place::<vec::IntoIter<(u64, f64, String)>> (A/B)"),
    0x2826F20: (0x2826FAF, "drop_in_place::<vec::IntoIter<(u64, f64, String)>> (C)"),
    0x59624D0: (0x5962534, "RawVec::<(u64, String)>::grow_one"),
    0x5963650: (0x5963739, "RawVecInner::grow_amortized"),
    0x56285C0: (0x56287B4, "drop_in_place::<SmallMap<u64, (f64, String)>> (A/B)"),
    0x2C8C8D0: (0x2C8CAC4, "drop_in_place::<SmallMap<u64, (f64, String)>> (C)"),
    0x5629120: (0x56292D1, "drop_in_place::<SmallMapIntoIter> (A/B)"),
    0x2C8CFB0: (0x2C8D161, "drop_in_place::<SmallMapIntoIter> (C)"),
    0x5625490: (0x5625508, "drop_in_place::<Vec<(u64, String)>> (A/B)"),
    0x2C893C0: (0x2C89438, "drop_in_place::<Vec<(u64, String)>> (C)"),
    0x55D4420: (0x55D46E2, "settle_outcome callee (Copy A)"),
    0x55D4150: (0x55D4412, "settle_outcome callee (Copy B)"),
    0x2C5BAC0: (0x2C5BE8E, "settle_outcome callee (Copy C)"),
    0x55D1FF0: (0x55D4150, "Enclosing handler Copy A (call site 0x55d3e67)"),
    0x55CFE90: (0x55D1FF0, "Enclosing handler Copy B (call site 0x55d1d07)"),
    0x2C59960: (0x2C5BAC0, "Enclosing handler Copy C (call site 0x2c5b7d7)"),
}

EXECUTED_NORMAL_FDES = frozenset({
    0x55D46F0, 0x55D5540, 0x2C5BE90,
    0x47172C0, 0x45927A0, 0x3ED2B10,
    0x51E06D0, 0x2444FA0,
    0x5B82340, 0x2345E90, 0x2B7F3A0, 0x2829160,
    0x59D4520, 0x2826F20,
    0x59624D0, 0x5963650,
})

RELATIVE_SLOTS: dict[int, int] = {
    0x64DF480: 0x6355830,  # malloc
    0x64DF498: 0x141E264,  # handle_alloc_error
    0x64DF4A0: 0x635DE30,  # sdallocx
    0x64DF4C0: 0x1680CAB,  # panic_nounwind / panic_cannot_unwind
    0x64DF520: 0x1681DA0,  # panic_const_add_overflow
    0x64DF588: 0x635A7A0,  # realloc
    0x64DF620: 0x1680CBF,  # panic_bounds_check
    0x64DF830: 0x1680C10,  # panic_explicit
    0x64E7DF0: 0x59624D0,  # RawVec::grow_one
}

LOCATION_RECORDS: dict[int, tuple[str, int, int]] = {
    0x6493B30: ("/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map.rs", 762, 26),
    0x647A850: ("/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map/core.rs", 59, 35),
    0x647A940: ("/home/ubuntu/hl/code_Mainnet/z_vendor/hashbrown-0.15.2/src/raw/mod.rs", 88, 9),
    0x647A958: ("/home/ubuntu/hl/code_Mainnet/z_vendor/hashbrown-0.15.2/src/raw/mod.rs", 89, 9),
    0x647A970: ("/home/ubuntu/hl/code_Mainnet/z_vendor/hashbrown-0.15.2/src/raw/mod.rs", 1886, 29),
}

RODATA_ONE_F64_VA = 0x4592B0

RODATA_STRINGS = (
    (0x00, b"question settlement must include all remaining outcomes"),  # 55 = 0x37
    (0x37, b"question settlement must have a winner"),                   # 38 = 0x26
    (0x5D, b"question outcomes must be settled to exactly 0 or 1"),      # 51 = 0x33
    (0x90, b"invalid question settlement fraction"),                     # 36 = 0x24
    (0xB4, b"invalid question settlement outcome"),                      # 35 = 0x23
)

OK_TAG = 0x1A2
TEXT_ERR_TAG = 0x191
MISSING_Q_TAG = 0x193
MISSING_Q_SUBCODE = 0x08
OUT_SIZE = 112
NICHE_CAP = 0x8000000000000000

F64_POS_ZERO = 0x0000000000000000
F64_NEG_ZERO = 0x8000000000000000
F64_ONE = 0x3FF0000000000000
F64_HALF = 0x3FE0000000000000
F64_TWO = 0x4000000000000000
F64_NEG_ONE = 0xBFF0000000000000
F64_QNAN = 0x7FF8000000000000
F64_POS_INF = 0x7FF0000000000000


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def self_test_require() -> None:
    """Confirm require() actually raises (independent of -O)."""
    try:
        require(False, "self-test")
    except AssertionError:
        return
    raise SystemExit("ERROR: require() did not raise")


def find_gnu_tool(name: str) -> str:
    for candidate in (f"/opt/homebrew/opt/binutils/bin/{name}", shutil.which(name)):
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            proc = subprocess.run([candidate, "--version"], capture_output=True, text=True)
            if proc.returncode == 0 and "GNU" in proc.stdout:
                return candidate
    raise SystemExit(f"ERROR: GNU {name} not found (prepend /opt/homebrew/opt/binutils/bin to PATH)")


class HeapAllocator:
    """Simple bump/tracking allocator inside x86_115 HEAP with leak & double-free detection."""

    def __init__(self, base: int = x.HEAP_BASE + 0x10000, limit: int = x.HEAP_BASE + x.HEAP_SIZE):
        self.cursor = base
        self.limit = limit
        self.live: dict[int, int] = {}

    def alloc(self, size: int, align: int = 16, mem: x.Memory | None = None, fill: int | None = None) -> int:
        require(size > 0, f"non-positive alloc size {size}")
        addr = (self.cursor + align - 1) & ~(align - 1)
        require(addr + size <= self.limit, f"heap exhausted at {addr:#x} + {size}")
        self.cursor = addr + size
        self.live[addr] = size
        if mem is not None and fill is not None:
            mem.put_bytes(addr, bytes([fill]) * size)
        return addr

    def realloc(self, mem: x.Memory, old_ptr: int, new_size: int, fill: int) -> int:
        require(old_ptr in self.live, f"realloc of unknown ptr {old_ptr:#x}")
        old_size = self.live.pop(old_ptr)
        new_ptr = self.alloc(new_size, align=16, mem=mem, fill=fill)
        copy_n = min(old_size, new_size)
        mem.copy(new_ptr, old_ptr, copy_n)
        return new_ptr

    def free(self, ptr: int, expected_size: int | None = None) -> None:
        require(ptr in self.live, f"free of unknown/already-freed ptr {ptr:#x}")
        actual_size = self.live.pop(ptr)
        if expected_size is not None:
            require(
                actual_size == expected_size,
                f"sized free mismatch at {ptr:#x}: actual={actual_size} freed={expected_size}",
            )


def alloc_rust_string(
    mem: x.Memory, alloc: HeapAllocator, text: str, poison_byte: int
) -> tuple[int, int, int]:
    """Allocate an owned Rust String (cap, ptr, len)."""
    raw = text.encode("utf-8")
    if not raw:
        return 0, 1, 0
    ptr = alloc.alloc(len(raw), align=8, mem=mem, fill=poison_byte)
    mem.put_bytes(ptr, raw)
    return len(raw), ptr, len(raw)


def build_btreeset_u64(
    mem: x.Memory, alloc: HeapAllocator, keys_sorted: list[int], poison_byte: int
) -> tuple[int, int, int]:
    """Build a Rust alloc BTreeSet<u64> (root_ptr, height, len) matching #115 layout."""
    n = len(keys_sorted)
    if n == 0:
        return 0, 0, 0

    def write_leaf(keys: list[int], parent: int, parent_idx: int) -> int:
        require(1 <= len(keys) <= 11, f"leaf len out of range: {len(keys)}")
        ptr = alloc.alloc(0x68, align=8, mem=mem, fill=poison_byte)
        mem.write(ptr + 0x00, 8, parent)
        for i, k in enumerate(keys):
            mem.write(ptr + 0x08 + i * 8, 8, k)
        mem.write(ptr + 0x60, 2, parent_idx)
        mem.write(ptr + 0x62, 2, len(keys))
        return ptr

    if n <= 11:
        root = write_leaf(keys_sorted, 0, 0)
        return root, 0, n

    # Height-1 tree: split into leaves of size 5 separated by internal root keys.
    leaves: list[list[int]] = []
    seps: list[int] = []
    idx = 0
    while idx < n:
        rem = n - idx
        if rem <= 11:
            leaves.append(keys_sorted[idx:])
            break
        leaves.append(keys_sorted[idx:idx + 5])
        seps.append(keys_sorted[idx + 5])
        idx += 6
    require(1 <= len(seps) <= 11 and len(leaves) == len(seps) + 1, "height-1 split invariant")
    root = alloc.alloc(0xC8, align=8, mem=mem, fill=poison_byte)
    mem.write(root + 0x00, 8, 0)
    for i, k in enumerate(seps):
        mem.write(root + 0x08 + i * 8, 8, k)
    mem.write(root + 0x60, 2, 0)
    mem.write(root + 0x62, 2, len(seps))
    for i, leaf_keys in enumerate(leaves):
        child = write_leaf(leaf_keys, root, i)
        mem.write(root + 0x68 + i * 8, 8, child)
    return root, 1, n


def build_btreemap_entries(
    mem: x.Memory,
    alloc: HeapAllocator,
    entries_sorted: list[tuple[int, int, str]],
    poison_byte: int,
) -> tuple[int, int, int]:
    """Build a Rust alloc BTreeMap<u64, (f64, String)> (root, height, len) matching #115 0x51e06d0."""
    n = len(entries_sorted)
    if n == 0:
        return 0, 0, 0

    def write_node(
        items: list[tuple[int, int, str]],
        parent: int,
        parent_idx: int,
        internal: bool,
    ) -> int:
        require(1 <= len(items) <= 11, f"BTreeMap node len out of range: {len(items)}")
        size = 0x228 if internal else 0x1C8
        ptr = alloc.alloc(size, align=8, mem=mem, fill=poison_byte)
        for i, (k, fbits, desc) in enumerate(items):
            cap, sptr, slen = alloc_rust_string(mem, alloc, desc, poison_byte)
            mem.put_bytes(ptr + i * 32, struct.pack("<QQQQ", fbits, cap, sptr, slen))
            mem.write(ptr + 0x168 + i * 8, 8, k)
        mem.write(ptr + 0x160, 8, parent)
        mem.write(ptr + 0x1C0, 2, parent_idx)
        mem.write(ptr + 0x1C2, 2, len(items))
        return ptr

    if n <= 11:
        root = write_node(entries_sorted, 0, 0, internal=False)
        return root, 0, n

    # Height-1 BTreeMap: split into leaves of size 5 separated by internal root items.
    leaves: list[list[tuple[int, int, str]]] = []
    seps: list[tuple[int, int, str]] = []
    idx = 0
    while idx < n:
        rem = n - idx
        if rem <= 11:
            leaves.append(entries_sorted[idx:])
            break
        leaves.append(entries_sorted[idx:idx + 5])
        seps.append(entries_sorted[idx + 5])
        idx += 6
    require(1 <= len(seps) <= 11 and len(leaves) == len(seps) + 1, "BTreeMap height-1 split")
    root = write_node(seps, 0, 0, internal=True)
    for i, leaf_items in enumerate(leaves):
        child = write_node(leaf_items, root, i, internal=False)
        mem.write(root + 0x1C8 + i * 8, 8, child)
    return root, 1, n


def compute_115_siphash_u64(image: x.Image, k0: int, k1: int, key: int) -> int:
    """Compute IndexMap u64 hash by running #115's own 0x47172c0 -> 0x45927a0 natively."""
    m = x.Machine(image)
    m.real = frozenset({0x45927A0})
    m.memory.reset()
    return m.run(0x47172C0, {x.RDI: k0, x.RSI: k1, x.RDX: key})


def build_exchange_questions(
    image: x.Image,
    mem: x.Memory,
    alloc: HeapAllocator,
    questions: list[dict[str, object]],
    poison_byte: int,
    corrupt_oob_index: bool = False,
) -> tuple[int, int]:
    """Build Exchange object (only +0x1b0..+0x1f8 IndexMap<u64, Question> is read)."""
    exch_ptr = alloc.alloc(0x280, align=16, mem=mem, fill=poison_byte)
    k0 = 0x0123456789ABCDEF
    k1 = 0xFEDCBA9876543210
    n = len(questions)
    if n == 0:
        entries_cap = 0
        entries_ptr = 0x8
        ctrl_ptr = alloc.alloc(32, align=16, mem=mem, fill=0xFF)
        bucket_mask = 0
        growth_left = 0
    else:
        entries_cap = max(n, 4)
        entries_ptr = alloc.alloc(entries_cap * 0x78, align=8, mem=mem, fill=poison_byte)
        num_buckets = 16
        while num_buckets < n * 2:
            num_buckets *= 2
        bucket_mask = num_buckets - 1
        # RawTable layout: [indices array: num_buckets * 8 bytes] [ctrl array: (num_buckets + 16) bytes]
        table_size = num_buckets * 8 + num_buckets + 16
        table_base = alloc.alloc(table_size, align=16, mem=mem, fill=0xFF)
        ctrl_ptr = table_base + num_buckets * 8
        ctrl = bytearray([0xFF] * (num_buckets + 16))

        for i, q in enumerate(questions):
            qid = int(q["question_id"])  # type: ignore[arg-type]
            rem = sorted(int(v) for v in q["remaining_outcomes"])  # type: ignore[attr-defined]
            root, height, length = build_btreeset_u64(mem, alloc, rem, poison_byte)
            b_addr = entries_ptr + i * 0x78
            mem.write(b_addr + 0x38, 8, root)
            mem.write(b_addr + 0x40, 8, height)
            mem.write(b_addr + 0x48, 8, length)
            mem.write(b_addr + 0x70, 8, qid)

            h = compute_115_siphash_u64(image, k0, k1, qid)
            h2 = (h >> 57) & 0x7F
            pos = h & bucket_mask
            stride = 0
            placed = False
            while not placed:
                for off in range(16):
                    slot = (pos + off) & bucket_mask
                    if ctrl[slot] == 0xFF:
                        ctrl[slot] = h2
                        if slot < 16:
                            ctrl[num_buckets + slot] = h2
                        stored_idx = (n + 5) if corrupt_oob_index else i
                        mem.write(ctrl_ptr - (slot + 1) * 8, 8, stored_idx)
                        placed = True
                        break
                stride += 16
                pos = (pos + stride) & bucket_mask
        mem.put_bytes(ctrl_ptr, bytes(ctrl))
        growth_left = num_buckets - n

    mem.put_bytes(
        exch_ptr + 0x1B0,
        struct.pack(
            "<QQQQQQQQQ",
            entries_cap,
            entries_ptr,
            n,
            ctrl_ptr,
            bucket_mask,
            growth_left,
            n,
            k0,
            k1,
        ),
    )
    return exch_ptr, n


def build_smallmap_input(
    mem: x.Memory,
    alloc: HeapAllocator,
    input_kind: str,
    entries: list[dict[str, object]],
    poison_byte: int,
    vecdeque_cap: int = 0,
    vecdeque_head: int = 0,
) -> tuple[int, set[int]]:
    """Build owned SmallMap<u64, (f64, String)> at r8 (32 bytes); return (ptr, owned_heap_ptrs)."""
    before = set(alloc.live.keys())
    map_ptr = alloc.alloc(0x20, align=8, mem=mem, fill=poison_byte)
    # map_ptr itself is caller-stack/arg storage, NOT freed by callee; track inner heap allocs!
    after_arg = set(alloc.live.keys())

    if input_kind == "small":
        n = len(entries)
        cap = max(vecdeque_cap, n)
        if cap == 0:
            buf_ptr = 0x8
            head = 0
        else:
            head = vecdeque_head % cap
            buf_ptr = alloc.alloc(cap * 40, align=8, mem=mem, fill=poison_byte)
            for i, e in enumerate(entries):
                slot = (head + i) % cap
                oid = int(e["outcome_id"])  # type: ignore[arg-type]
                fbits = int(str(e["fraction_bits"]), 16)
                desc = str(e["desc"])
                scap, sptr, slen = alloc_rust_string(mem, alloc, desc, poison_byte)
                mem.put_bytes(
                    buf_ptr + slot * 40,
                    struct.pack("<QQQQQ", oid, fbits, scap, sptr, slen),
                )
        mem.put_bytes(map_ptr, struct.pack("<QQQQ", cap, buf_ptr, head, n))
    elif input_kind == "large":
        sorted_entries = sorted(
            (int(e["outcome_id"]), int(str(e["fraction_bits"]), 16), str(e["desc"]))  # type: ignore[arg-type]
            for e in entries
        )
        root, height, length = build_btreemap_entries(mem, alloc, sorted_entries, poison_byte)
        mem.put_bytes(map_ptr, struct.pack("<QQQQ", NICHE_CAP, root, height, length))
    else:
        raise AssertionError(f"unknown input_kind {input_kind}")

    owned_inner = set(alloc.live.keys()) - after_arg
    _ = before
    return map_ptr, owned_inner


def setup_machine_hooks(
    image: x.Image,
    m: x.Machine,
    alloc: HeapAllocator,
    poison_byte: int,
    copy_info: dict[str, object],
    expected_exch_ptr: int,
    expected_user_ptr: int,
    fail_on_call: dict[str, object] | None,
    recorded_calls: list[dict[str, object]],
    force_oob_return: bool = False,
) -> None:
    rel = image.relative()
    # Populate GOT slots in statics from actual ELF .rela.dyn!
    for slot in (0x64DF480, 0x64DF498, 0x64DF4A0, 0x64DF4C0, 0x64DF520, 0x64DF588, 0x64DF620, 0x64DF830, 0x64E7DF0):
        if slot in rel:
            m.memory.statics[slot] = rel[slot]

    def hook_malloc(mach: x.Machine) -> None:
        size = mach.regs[x.RDI]
        mach.regs[x.RAX] = alloc.alloc(size, align=16, mem=mach.memory, fill=poison_byte)

    def hook_realloc(mach: x.Machine) -> None:
        ptr = mach.regs[x.RDI]
        new_size = mach.regs[x.RSI]
        mach.regs[x.RAX] = alloc.realloc(mach.memory, ptr, new_size, fill=poison_byte)

    def hook_sdallocx(mach: x.Machine) -> None:
        ptr = mach.regs[x.RDI]
        size = mach.regs[x.RSI]
        flags = mach.regs[x.RDX]
        require(flags == 0, f"sdallocx unexpected flags={flags}")
        alloc.free(ptr, expected_size=size)

    def hook_panic_bounds(mach: x.Machine) -> None:
        raise x.Panicked(
            f"panic_bounds_check idx={mach.regs[x.RDI]} len={mach.regs[x.RSI]} loc={mach.regs[x.RDX]:#x}"
        )

    def hook_panic_generic(name: str):
        def _h(mach: x.Machine) -> None:
            raise x.Panicked(f"{name} rdi={mach.regs[x.RDI]:#x}")
        return _h

    m.slots[rel[0x64DF480]] = hook_malloc
    m.slots[rel[0x64DF588]] = hook_realloc
    m.slots[rel[0x64DF4A0]] = hook_sdallocx
    m.slots[rel[0x64DF620]] = hook_panic_bounds
    m.slots[rel[0x64DF498]] = hook_panic_generic("handle_alloc_error")
    m.slots[rel[0x64DF4C0]] = hook_panic_generic("panic_nounwind")
    m.slots[rel[0x64DF520]] = hook_panic_generic("panic_const_add_overflow")
    m.slots[rel[0x64DF830]] = hook_panic_generic("panic_explicit")

    # Real native execution of ALL helper FDEs (including RawVec::grow_one via GOT 0x64e7df0)!
    real_set = {
        0x47172C0,
        0x45927A0,
        0x3ED2B10,
        int(copy_info["dying_next"]),  # type: ignore[arg-type]
        int(copy_info["collect"]),  # type: ignore[arg-type]
        int(copy_info["drop_into_iter"]),  # type: ignore[arg-type]
        0x2B7F3A0,
        0x2829160,
        0x59624D0,
        0x5963650,
    }
    if force_oob_return:
        real_set.remove(0x3ED2B10)

        def hook_oob_find(mach: x.Machine) -> None:
            mach.regs[x.RAX] = 1
            mach.regs[x.RDX] = 999
            mach.keep_rdx = True

        m.calls[0x3ED2B10] = hook_oob_find

    m.real = frozenset(real_set)

    # Single domain boundary hook: settle_outcome (0x55d4420 / 0x55d4150 / 0x2c5bac0).
    settle_va = int(copy_info["settle"])  # type: ignore[arg-type]

    def hook_settle_outcome(mach: x.Machine) -> None:
        out_ptr = mach.regs[x.RDI]
        exch_ptr = mach.regs[x.RSI]
        user_ptr = mach.regs[x.RDX]
        outcome_id = mach.regs[x.RCX]
        frac_bits = mach.xmm[0] & x.MASK[8]
        desc_ptr = mach.regs[x.R8]

        require(exch_ptr == expected_exch_ptr, f"settle_outcome rsi mismatch: {exch_ptr:#x} != {expected_exch_ptr:#x}")
        require(user_ptr == expected_user_ptr, f"settle_outcome rdx mismatch: {user_ptr:#x} != {expected_user_ptr:#x}")

        scap, sptr, slen = struct.unpack("<QQQ", mach.memory.bytes_at(desc_ptr, 24))
        if slen == 0:
            desc = ""
        else:
            desc = mach.memory.bytes_at(sptr, slen).decode("utf-8")
        # Ownership of description String was moved into settle_outcome; free its heap buffer now!
        if scap != 0:
            alloc.free(sptr, expected_size=scap)

        idx = len(recorded_calls)
        recorded_calls.append({
            "outcome_id": outcome_id,
            "fraction_bits": f"{frac_bits:#018x}",
            "desc": desc,
        })

        if fail_on_call is not None and idx == int(fail_on_call["call_index"]):  # type: ignore[arg-type]
            raw = bytes.fromhex(str(fail_on_call["raw_hex"]))
            require(len(raw) == OUT_SIZE, "fail raw_hex must be 112 bytes")
            mach.memory.put_bytes(out_ptr, raw)
        else:
            # Write Ok(()) tag 0x1a2 at out[0..2]; leave rest poisoned to test no bogus reads.
            mach.memory.put_bytes(out_ptr, bytes([poison_byte]) * OUT_SIZE)
            mach.memory.write(out_ptr, 2, OK_TAG)

    m.calls[settle_va] = hook_settle_outcome


def decode_result_buffer(
    image: x.Image,
    mem: x.Memory,
    out_ptr: int,
    poison_byte: int,
    copy_key: str,
    fail_on_call: dict[str, object] | None,
) -> dict[str, object]:
    raw = mem.bytes_at(out_ptr, OUT_SIZE)
    tag = struct.unpack_from("<H", raw, 0)[0]

    if tag == OK_TAG:
        require(
            raw[2:] == bytes([poison_byte]) * (OUT_SIZE - 2),
            "Ok(()) unexpectedly modified out[2..112]",
        )
        return {"expected_status": "ok", "expected_tag": tag}

    if tag == MISSING_Q_TAG and (fail_on_call is None or struct.unpack_from("<H", bytes.fromhex(str(fail_on_call["raw_hex"])), 0)[0] != MISSING_Q_TAG):
        subcode = raw[2]
        require(
            raw[24:] == bytes([poison_byte]) * (OUT_SIZE - 24),
            "0x193 unexpectedly modified out[24..112]",
        )
        return {
            "expected_status": "question_not_found",
            "expected_tag": tag,
            "expected_subcode": subcode,
        }

    # Check if this is one of the 5 static .rodata text errors (tag 0x191) from the triplet itself.
    rodata_base = int(COPIES[copy_key]["rodata_base"])  # type: ignore[arg-type]
    str_ptr, str_len = struct.unpack_from("<QQ", raw, 8)
    known_msgs = {
        "invalid question settlement outcome": "invalid_outcome",
        "invalid question settlement fraction": "duplicate_winner",
        "question outcomes must be settled to exactly 0 or 1": "non_binary_fraction",
        "question settlement must have a winner": "missing_winner",
        "question settlement must include all remaining outcomes": "incomplete_outcomes",
    }
    if tag == TEXT_ERR_TAG and rodata_base <= str_ptr < rodata_base + 0x100 and str_len < 128:
        msg = image.blob[image.offset(str_ptr):image.offset(str_ptr) + str_len].decode("utf-8")
        require(msg in known_msgs, f"unexpected rodata error message {msg!r}")
        require(
            raw[24:] == bytes([poison_byte]) * (OUT_SIZE - 24),
            "0x191 unexpectedly modified out[24..112]",
        )
        return {
            "expected_status": known_msgs[msg],
            "expected_tag": tag,
            "expected_message": msg,
        }

    # Otherwise it is a forwarded settle_outcome error (or mutant output): capture full 112-byte payload.
    return {
        "expected_status": "settle_outcome_failed",
        "expected_tag": tag,
        "expected_raw_hex": raw.hex(),
    }


def emulate_vector(
    image: x.Image,
    spec: dict[str, object],
    *,
    poison_byte: int | None = None,
    patches: dict[int, int] | None = None,
    corrupt_oob_index: bool = False,
    force_oob_return: bool = False,
) -> tuple[dict[str, object], int, set[int]]:
    copy_key = str(spec["copy"])
    copy_info = COPIES[copy_key]
    pbyte = int(spec["poison_byte"]) if poison_byte is None else poison_byte  # type: ignore[arg-type]

    m = x.Machine(image, patches=patches)
    m.memory.fresh = (bytes([pbyte]) * x.STACK_SIZE, bytes([pbyte]) * x.HEAP_SIZE)
    m.memory.reset()
    alloc = HeapAllocator()

    out_ptr = alloc.alloc(OUT_SIZE, align=16, mem=m.memory, fill=pbyte)
    user_ptr = alloc.alloc(0x40, align=16, mem=m.memory, fill=pbyte)
    exch_ptr, _ = build_exchange_questions(
        image,
        m.memory,
        alloc,
        list(spec["questions"]),  # type: ignore[arg-type]
        pbyte,
        corrupt_oob_index=corrupt_oob_index,
    )
    baseline_live = set(alloc.live.keys())

    map_ptr, _owned_inner = build_smallmap_input(
        m.memory,
        alloc,
        str(spec["input_kind"]),
        list(spec["entries"]),  # type: ignore[arg-type]
        pbyte,
        vecdeque_cap=int(spec.get("vecdeque_cap", 0)),  # type: ignore[arg-type]
        vecdeque_head=int(spec.get("vecdeque_head", 0)),  # type: ignore[arg-type]
    )
    baseline_live.add(map_ptr)

    recorded_calls: list[dict[str, object]] = []
    fail_spec = spec.get("fail_on_call")
    setup_machine_hooks(
        image,
        m,
        alloc,
        pbyte,
        copy_info,
        expected_exch_ptr=exch_ptr,
        expected_user_ptr=user_ptr,
        fail_on_call=fail_spec if isinstance(fail_spec, dict) else None,
        recorded_calls=recorded_calls,
        force_oob_return=force_oob_return,
    )

    m.run(
        int(copy_info["entry"]),  # type: ignore[arg-type]
        {
            x.RDI: out_ptr,
            x.RSI: exch_ptr,
            x.RDX: user_ptr,
            x.RCX: int(spec["question_id"]),  # type: ignore[arg-type]
            x.R8: map_ptr,
        },
    )

    # Zero heap leaks: every owned input string/node/VecDeque/losers/to_settle buffer must be freed!
    if patches is None:
        leaked = set(alloc.live.keys()) - baseline_live
        require(not leaked, f"{spec['id']}: leaked {len(leaked)} heap allocations: {[hex(a) for a in leaked]}")

    res = decode_result_buffer(
        image,
        m.memory,
        out_ptr,
        pbyte,
        copy_key,
        fail_spec if isinstance(fail_spec, dict) else None,
    )
    res["expected_settle_calls"] = recorded_calls
    return res, m.steps, set(m.seen)


def build_scenario_templates() -> list[dict[str, object]]:
    """24 rich scenarios covering 100% of reachable instructions, edge cases, and error paths."""
    even14 = [2 * i for i in range(1, 15)]  # 14 outcomes -> height-1 BTreeSet!
    tens15 = [10 * i for i in range(1, 16)]  # 15 outcomes -> height-1 BTreeSet!
    fail_payload = bytes([0x55, 0x01] + [((i * 37 + 13) & 0xFF) for i in range(2, OUT_SIZE)]).hex()

    def ent(oid: int, fbits: int, desc: str) -> dict[str, object]:
        return {"outcome_id": oid, "fraction_bits": f"{fbits:#018x}", "desc": desc}

    return [
        # 1. Question not found: empty questions + empty VecDeque (cap=0)
        {
            "desc": "q_not_found_empty_questions_empty_vecdeque",
            "questions": [],
            "question_id": 10,
            "input_kind": "small",
            "vecdeque_cap": 0,
            "vecdeque_head": 0,
            "entries": [],
            "fail_on_call": None,
        },
        # 2. Question not found: len==1 mismatch + empty VecDeque with non-zero cap=4
        {
            "desc": "q_not_found_len1_mismatch_alloc_empty_vecdeque",
            "questions": [{"question_id": 10, "remaining_outcomes": [1, 2]}],
            "question_id": 99,
            "input_kind": "small",
            "vecdeque_cap": 4,
            "vecdeque_head": 0,
            "entries": [],
            "fail_on_call": None,
        },
        # 3. Question not found: len>=2 SipHash miss + WRAPPED VecDeque with empty & non-empty strings in both slices
        {
            "desc": "q_not_found_hash_miss_wrapped_vecdeque",
            "questions": [
                {"question_id": 10, "remaining_outcomes": [1]},
                {"question_id": 20, "remaining_outcomes": [2]},
                {"question_id": 30, "remaining_outcomes": [3]},
            ],
            "question_id": 999,
            "input_kind": "small",
            "vecdeque_cap": 4,
            "vecdeque_head": 2,
            "entries": [
                ent(1, F64_ONE, "s1"),
                ent(2, F64_POS_ZERO, ""),
                ent(3, F64_POS_ZERO, "s3"),
                ent(4, F64_POS_ZERO, ""),
            ],
            "fail_on_call": None,
        },
        # 4. Question not found: unwrapped VecDeque (head=0, cap=4, len=2 -> skip second slice)
        {
            "desc": "q_not_found_unwrapped_vecdeque",
            "questions": [{"question_id": 10, "remaining_outcomes": [1]}],
            "question_id": 77,
            "input_kind": "small",
            "vecdeque_cap": 4,
            "vecdeque_head": 0,
            "entries": [ent(1, F64_ONE, "a"), ent(2, F64_POS_ZERO, "")],
            "fail_on_call": None,
        },
        # 5. Question not found: empty BTreeMap (root=0)
        {
            "desc": "q_not_found_empty_btreemap",
            "questions": [],
            "question_id": 5,
            "input_kind": "large",
            "entries": [],
            "fail_on_call": None,
        },
        # 6. Question not found: non-empty height-1 BTreeMap (mix empty & non-empty strings)
        {
            "desc": "q_not_found_height1_btreemap",
            "questions": [
                {"question_id": 10, "remaining_outcomes": [1]},
                {"question_id": 20, "remaining_outcomes": [2]},
            ],
            "question_id": 404,
            "input_kind": "large",
            "entries": [
                ent(i, F64_ONE if i == 3 else F64_POS_ZERO, "" if i % 2 == 0 else f"d{i}")
                for i in range(1, 15)
            ],
            "fail_on_call": None,
        },
        # 7. Invalid outcome: question has EMPTY remaining_outcomes (root=0)
        {
            "desc": "err_invalid_outcome_empty_remaining_set",
            "questions": [{"question_id": 10, "remaining_outcomes": []}],
            "question_id": 10,
            "input_kind": "small",
            "vecdeque_cap": 2,
            "vecdeque_head": 0,
            "entries": [ent(1, F64_ONE, "desc1")],
            "fail_on_call": None,
        },
        # 8. Invalid outcome (< min leaf key) mid-loop in WRAPPED VecDeque with existing winner (non-empty) & losers (mixed)
        {
            "desc": "err_invalid_outcome_low_wrapped_vecdeque",
            "questions": [{"question_id": 10, "remaining_outcomes": even14}],
            "question_id": 10,
            "input_kind": "small",
            "vecdeque_cap": 8,
            "vecdeque_head": 2,
            "entries": [
                ent(4, F64_ONE, "winner_alloc"),
                ent(2, F64_POS_ZERO, ""),
                ent(6, F64_POS_ZERO, "loser_alloc"),
                ent(1, F64_POS_ZERO, "bad_low"),  # miss < min key!
                ent(8, F64_POS_ZERO, "rem1"),
                ent(10, F64_POS_ZERO, ""),
                ent(12, F64_POS_ZERO, "rem3"),
                ent(14, F64_POS_ZERO, ""),
            ],
            "fail_on_call": None,
        },
        # 9. Invalid outcome (> max leaf key) mid-loop in height-1 BTreeMap with empty winner & remaining BTreeMap items
        {
            "desc": "err_invalid_outcome_high_height1_btreemap",
            "questions": [{"question_id": 10, "remaining_outcomes": even14}],
            "question_id": 10,
            "input_kind": "large",
            "entries": [
                ent(2, F64_ONE, ""),
                ent(4, F64_POS_ZERO, "l4"),
                ent(28, F64_POS_ZERO, ""),
                ent(99, F64_POS_ZERO, ""),  # > max key -> hits 0x55d4bb7!
                ent(100, F64_POS_ZERO, "tail_a"),
                ent(101, F64_POS_ZERO, ""),
                ent(102, F64_POS_ZERO, "tail_b"),
                ent(103, F64_POS_ZERO, ""),
                ent(104, F64_POS_ZERO, "tail_c"),
                ent(105, F64_POS_ZERO, ""),
                ent(106, F64_POS_ZERO, "tail_d"),
                ent(107, F64_POS_ZERO, ""),
                ent(108, F64_POS_ZERO, "tail_e"),
                ent(109, F64_POS_ZERO, "tail_f"),
            ],
            "fail_on_call": None,
        },
        # 10. Invalid outcome on LAST item of BTreeMap (exhausted mid-loop drop, empty losers)
        {
            "desc": "err_invalid_outcome_last_item_btreemap",
            "questions": [{"question_id": 10, "remaining_outcomes": [1, 2]}],
            "question_id": 10,
            "input_kind": "large",
            "entries": [ent(9, F64_POS_ZERO, "only_bad")],
            "fail_on_call": None,
        },
        # 11. Invalid outcome on LAST item of VecDeque with empty desc (remaining len==0)
        {
            "desc": "err_invalid_outcome_last_item_vecdeque_empty_desc",
            "questions": [{"question_id": 10, "remaining_outcomes": [1, 2]}],
            "question_id": 10,
            "input_kind": "small",
            "vecdeque_cap": 2,
            "vecdeque_head": 0,
            "entries": [ent(9, F64_POS_ZERO, "")],
            "fail_on_call": None,
        },
        # 12. Invalid outcome on first item of UNWRAPPED VecDeque (head=0, len=3 -> skip wrap slice on mid-loop drop)
        {
            "desc": "err_invalid_outcome_unwrapped_vecdeque_remaining",
            "questions": [{"question_id": 10, "remaining_outcomes": [1, 2]}],
            "question_id": 10,
            "input_kind": "small",
            "vecdeque_cap": 4,
            "vecdeque_head": 0,
            "entries": [
                ent(9, F64_POS_ZERO, "bad0"),
                ent(1, F64_ONE, "rem_ok"),
                ent(2, F64_POS_ZERO, ""),
            ],
            "fail_on_call": None,
        },
        # 13. Duplicate winner with non-empty description
        {
            "desc": "err_duplicate_winner_nonempty_desc",
            "questions": [{"question_id": 10, "remaining_outcomes": [1, 2, 3]}],
            "question_id": 10,
            "input_kind": "small",
            "vecdeque_cap": 4,
            "vecdeque_head": 0,
            "entries": [
                ent(1, F64_ONE, "w1"),
                ent(2, F64_ONE, "w2_dup"),
                ent(3, F64_POS_ZERO, "l3"),
            ],
            "fail_on_call": None,
        },
        # 14. Duplicate winner with empty description
        {
            "desc": "err_duplicate_winner_empty_desc",
            "questions": [{"question_id": 10, "remaining_outcomes": [1, 2]}],
            "question_id": 10,
            "input_kind": "small",
            "vecdeque_cap": 2,
            "vecdeque_head": 0,
            "entries": [ent(1, F64_ONE, "w1"), ent(2, F64_ONE, "")],
            "fail_on_call": None,
        },
        # 15. Non-binary fraction (0.5) with non-empty desc
        {
            "desc": "err_non_binary_fraction_half",
            "questions": [{"question_id": 10, "remaining_outcomes": [1, 2]}],
            "question_id": 10,
            "input_kind": "small",
            "vecdeque_cap": 2,
            "vecdeque_head": 0,
            "entries": [ent(1, F64_HALF, "half_desc"), ent(2, F64_ONE, "w")],
            "fail_on_call": None,
        },
        # 16. Non-binary fraction (qNaN) with empty desc (tests jp NaN guards at both 1.0 and 0.0!)
        {
            "desc": "err_non_binary_fraction_qnan_empty_desc",
            "questions": [{"question_id": 10, "remaining_outcomes": [1, 2]}],
            "question_id": 10,
            "input_kind": "small",
            "vecdeque_cap": 2,
            "vecdeque_head": 0,
            "entries": [ent(1, F64_QNAN, ""), ent(2, F64_ONE, "w")],
            "fail_on_call": None,
        },
        # 17. Non-binary fraction (-1.0 with valid winner 1.0 -> rejects -1.0, catches <= 0.0 mutants!)
        {
            "desc": "err_non_binary_fraction_neg_one",
            "questions": [{"question_id": 10, "remaining_outcomes": [1, 2]}],
            "question_id": 10,
            "input_kind": "small",
            "vecdeque_cap": 2,
            "vecdeque_head": 0,
            "entries": [ent(1, F64_NEG_ONE, "neg"), ent(2, F64_ONE, "w")],
            "fail_on_call": None,
        },
        # 18. Missing winner: empty VecDeque (cap=0, len=0)
        {
            "desc": "err_missing_winner_empty_vecdeque",
            "questions": [{"question_id": 10, "remaining_outcomes": [1]}],
            "question_id": 10,
            "input_kind": "small",
            "vecdeque_cap": 0,
            "vecdeque_head": 0,
            "entries": [],
            "fail_on_call": None,
        },
        # 19. Missing winner: all losers in BTreeMap (mixed empty & non-empty strings)
        {
            "desc": "err_missing_winner_all_losers_btreemap",
            "questions": [{"question_id": 10, "remaining_outcomes": [1, 2]}],
            "question_id": 10,
            "input_kind": "large",
            "entries": [ent(1, F64_POS_ZERO, "l1"), ent(2, F64_NEG_ZERO, "")],
            "fail_on_call": None,
        },
        # 20. Incomplete outcomes: non-empty winner + mixed losers
        {
            "desc": "err_incomplete_outcomes_nonempty_winner_and_losers",
            "questions": [{"question_id": 10, "remaining_outcomes": [1, 2, 3, 4]}],
            "question_id": 10,
            "input_kind": "small",
            "vecdeque_cap": 4,
            "vecdeque_head": 0,
            "entries": [
                ent(1, F64_ONE, "win_str"),
                ent(2, F64_POS_ZERO, "l2"),
                ent(3, F64_POS_ZERO, ""),
            ],
            "fail_on_call": None,
        },
        # 21. Incomplete outcomes: empty winner + zero losers
        {
            "desc": "err_incomplete_outcomes_empty_winner_no_losers",
            "questions": [{"question_id": 10, "remaining_outcomes": [1, 2]}],
            "question_id": 10,
            "input_kind": "small",
            "vecdeque_cap": 1,
            "vecdeque_head": 0,
            "entries": [ent(1, F64_ONE, "")],
            "fail_on_call": None,
        },
        # 22. OK: single winner in len==1 questions map via BTreeMap
        {
            "desc": "ok_single_winner_len1_questions_btreemap",
            "questions": [{"question_id": 42, "remaining_outcomes": [7]}],
            "question_id": 42,
            "input_kind": "large",
            "entries": [ent(7, F64_ONE, "sole_winner")],
            "fail_on_call": None,
        },
        # 23. OK: len>=2 hash lookup, height-1 remaining_outcomes (15), wrapped VecDeque with winner FIRST,
        #     -0.0 canonicalized to +0.0, losers grow 0->4->8->16 (malloc + realloc), losers settled before winner!
        {
            "desc": "ok_multi_loser_grow_neg_zero_height1_wrapped",
            "questions": [
                {"question_id": 100, "remaining_outcomes": [5]},
                {"question_id": 200, "remaining_outcomes": tens15},
                {"question_id": 300, "remaining_outcomes": [1]},
            ],
            "question_id": 200,
            "input_kind": "small",
            "vecdeque_cap": 16,
            "vecdeque_head": 11,
            "entries": (
                [ent(80, F64_ONE, "winner_80")]
                + [
                    ent(
                        o,
                        F64_NEG_ZERO if o % 20 == 0 else F64_POS_ZERO,
                        "" if o % 30 == 0 else f"loser_{o}",
                    )
                    for o in tens15
                    if o != 80
                ]
            ),
            "fail_on_call": None,
        },
        # 24. Forwarded settle_outcome error mid-sequence (short-circuits before remaining loser & winner,
        #     forwards all 112 bytes verbatim, drops remaining unconsumed Strings via 0x59d4520/0x2826f20!)
        {
            "desc": "err_settle_outcome_forwarded_mid_sequence_btreemap",
            "questions": [
                {"question_id": 10, "remaining_outcomes": [1]},
                {"question_id": 20, "remaining_outcomes": even14},
            ],
            "question_id": 20,
            "input_kind": "large",
            "entries": [
                ent(o, F64_ONE if o == 6 else F64_POS_ZERO, "" if o == 12 else f"b_{o}")
                for o in even14
            ],
            "fail_on_call": {"call_index": 2, "raw_hex": fail_payload},
        },
    ]


def build_vector_specs() -> list[dict[str, object]]:
    templates = build_scenario_templates()
    specs: list[dict[str, object]] = []
    idx = 1
    for copy_key in ("A", "B", "C"):
        cinfo = COPIES[copy_key]
        for tpl in templates:
            row = dict(tpl)
            row["id"] = f"V{idx:02d}"
            row["copy"] = copy_key
            row["entry_va"] = f"{int(cinfo['entry']):#x}"  # type: ignore[arg-type]
            row["settle_callee_va"] = f"{int(cinfo['settle']):#x}"  # type: ignore[arg-type]
            row["desc"] = f"copy_{copy_key}_{tpl['desc']}"
            row["poison_byte"] = 0xA5
            specs.append(row)
            idx += 1
    return specs


# 19 surgical GNU-objdump-verified ELF mutants spanning Copy A, Copy B, Copy C, Collect_AB, and Chain::fold_C.
# Every mutant MUST be killed purely semantically (fault_kills == 0).
ELF_MUTANTS: list[tuple[str, int, bytes, bytes, str, str, str, str]] = [
    (
        "E01",
        0x55D4730,
        bytes.fromhex("0f85c3000000"),
        bytes.fromhex("0f84c3000000"),
        "V02",
        r"\bjne\b",
        r"\bje\b",
        "Copy A len==1 question mismatch jne -> je",
    ),
    (
        "E02",
        0x55D48FC,
        bytes.fromhex("6641bf9301"),
        bytes.fromhex("6641bf9401"),
        "V01",
        r"\$0x193,%r15w",
        r"\$0x194,%r15w",
        "Copy A missing-question VecDeque tag 0x193 -> 0x194",
    ),
    (
        "E03",
        0x55D57F5,
        bytes.fromhex("6641bf9301"),
        bytes.fromhex("6641bf9201"),
        "V29",
        r"\$0x193,%r15w",
        r"\$0x192,%r15w",
        "Copy B missing-question BTreeMap tag 0x193 -> 0x192",
    ),
    (
        "E04",
        0x2C5CAAD,
        bytes.fromhex("41c6450208"),
        bytes.fromhex("41c6450209"),
        "V49",
        r"movb\s+\$0x8,0x2\(%r13\)",
        r"movb\s+\$0x9,0x2\(%r13\)",
        "Copy C missing-question subcode byte 0x08 -> 0x09",
    ),
    (
        "E05",
        0x55D4B95,
        bytes.fromhex("7439"),
        bytes.fromhex("7539"),
        "V22",
        r"\bje\b",
        r"\bjne\b",
        "Copy A BTreeSet key hit je -> jne",
    ),
    (
        "E06",
        0x55D4BE0,
        bytes.fromhex("7a3e"),
        bytes.fromhex("6690"),
        "V16",
        r"\bjp\b",
        r"\bxchg\b|\bnop\b",
        "Copy A fraction==1.0 NaN parity guard jp -> nop (accepts NaN as winner)",
    ),
    (
        "E07",
        0x55D5A7E,
        bytes.fromhex("0f8af8060000"),
        bytes.fromhex("660f1f440000"),
        "V40",
        r"\bjp\b",
        r"\bnopw\b",
        "Copy B fraction==0.0 NaN parity guard jp -> nopw (accepts NaN as loser)",
    ),
    (
        "E08",
        0x2C5C386,
        bytes.fromhex("0f8575030000"),
        bytes.fromhex("0f8475030000"),
        "V70",
        r"\bjne\b",
        r"\bje\b",
        "Copy C duplicate-winner check jne -> je",
    ),
    (
        "E09",
        0x55D4C28,
        bytes.fromhex("0f85fe060000"),
        bytes.fromhex("0f84fe060000"),
        "V23",
        r"\bjne\b",
        r"\bje\b",
        "Copy A fraction==0.0 check jne -> je",
    ),
    (
        "E10",
        0x55D5E08,
        bytes.fromhex("0f85e8000000"),
        bytes.fromhex("0f84e8000000"),
        "V47",
        r"\bjne\b",
        r"\bje\b",
        "Copy B VecDeque missing-winner check jne -> je",
    ),
    (
        "E11",
        0x55D50A6,
        bytes.fromhex("498d4601"),
        bytes.fromhex("498d4602"),
        "V23",
        r"lea\s+0x1\(%r14\),%rax",
        r"lea\s+0x2\(%r14\),%rax",
        "Copy A losers.len()+1 -> losers.len()+2",
    ),
    (
        "E12",
        0x2C5C853,
        bytes.fromhex("0f85cc010000"),
        bytes.fromhex("0f84cc010000"),
        "V71",
        r"\bjne\b",
        r"\bje\b",
        "Copy C remaining-outcomes count equality jne -> je",
    ),
    (
        "E13",
        0x55D511C,
        bytes.fromhex("48b8000000000000f03f"),
        bytes.fromhex("48b80000000000000040"),
        "V22",
        r"0x3ff0000000000000,%rax",
        r"0x4000000000000000,%rax",
        "Copy A winner settlement fraction 1.0 -> 2.0",
    ),
    (
        "E14",
        0x55D60AF,
        bytes.fromhex("3da2010000"),
        bytes.fromhex("3da3010000"),
        "V47",
        r"cmp\s+\$0x1a2,%eax",
        r"cmp\s+\$0x1a3,%eax",
        "Copy B settle_outcome Ok tag compare 0x1a2 -> 0x1a3",
    ),
    (
        "E15",
        0x2C5CA04,
        bytes.fromhex("0f85b9010000"),
        bytes.fromhex("0f84b9010000"),
        "V72",
        r"\bjne\b",
        r"\bje\b",
        "Copy C settle_outcome error forward jne -> je",
    ),
    (
        "E16",
        0x55D5303,
        bytes.fromhex("6641bf9101"),
        bytes.fromhex("6641bf9001"),
        "V15",
        r"\$0x191,%r15w",
        r"\$0x190,%r15w",
        "Copy A text-error tag 0x191 -> 0x190",
    ),
    (
        "E17",
        0x55D6269,
        bytes.fromhex("66c700a201"),
        bytes.fromhex("66c700a301"),
        "V46",
        r"movw\s+\$0x1a2,\(%rax\)",
        r"movw\s+\$0x1a3,\(%rax\)",
        "Copy B success return tag 0x1a2 -> 0x1a3",
    ),
    (
        "E18",
        0x5B8249E,
        bytes.fromhex("48c746f800000000"),
        bytes.fromhex("48c746f801000000"),
        "V23",
        r"movq\s+\$0x0,-0x8\(%rsi\)",
        r"movq\s+\$0x1,-0x8\(%rsi\)",
        "Collect_AB canonical loser fraction +0.0 -> 0x1 (5e-324)",
    ),
    (
        "E19",
        0x2B7F41D,
        bytes.fromhex("48c746f800000000"),
        bytes.fromhex("48c746f801000000"),
        "V71",
        r"movq\s+\$0x0,-0x8\(%rsi\)",
        r"movq\s+\$0x1,-0x8\(%rsi\)",
        "Chain::fold_C canonical loser fraction +0.0 -> 0x1 (5e-324)",
    ),
]

RUST_MUTANTS: list[tuple[str, str, str, str]] = [
    (
        "R01",
        "pub const QUESTION_SETTLEMENT_MISSING_QUESTION_TAG: u16 = 0x193;",
        "pub const QUESTION_SETTLEMENT_MISSING_QUESTION_TAG: u16 = 0x192;",
        "corrupt missing-question tag 0x193 -> 0x192",
    ),
    (
        "R02",
        "pub const QUESTION_SETTLEMENT_MISSING_QUESTION_SUBCODE: u8 = 0x08;",
        "pub const QUESTION_SETTLEMENT_MISSING_QUESTION_SUBCODE: u8 = 0x09;",
        "corrupt missing-question subcode 0x08 -> 0x09",
    ),
    (
        "R03",
        "if !question.remaining_outcomes.contains(&outcome_id) {",
        "if question.remaining_outcomes.contains(&outcome_id) {",
        "invert remaining_outcomes containment check",
    ),
    (
        "R04",
        "if winner.is_some() {\n                return Err(QuestionSettlementError::DuplicateWinner);\n            }",
        "let _ = &winner;",
        "allow duplicate winners without DuplicateWinner error",
    ),
    (
        "R05",
        "} else if fraction == 0.0 {",
        "} else if fraction <= 0.0 {",
        "accept negative fractions as losers (<= 0.0 instead of == 0.0)",
    ),
    (
        "R06",
        "} else if fraction == 0.0 {",
        "} else if fraction.to_bits() == 0 {",
        "reject -0.0 loser fraction (require bit-zero instead of IEEE == 0.0)",
    ),
    (
        "R07",
        "let Some((winner_outcome, winner_desc)) = winner else {\n        return Err(QuestionSettlementError::MissingWinner);\n    };",
        "let Some((winner_outcome, winner_desc)) = winner else {\n        return Err(QuestionSettlementError::IncompleteOutcomes);\n    };",
        "return IncompleteOutcomes instead of MissingWinner",
    ),
    (
        "R08",
        "if losers.len().wrapping_add(1) != question.remaining_outcomes.len() {",
        "if losers.len() != question.remaining_outcomes.len() {",
        "omit +1 for winner in remaining_outcomes count check",
    ),
    (
        "R09",
        "    let to_settle: Vec<(u64, f64, String)> = losers\n        .into_iter()\n        .map(|(outcome_id, description)| (outcome_id, 0.0_f64, description))\n        .chain(std::iter::once((winner_outcome, 1.0_f64, winner_desc)))\n        .collect();",
        "    let to_settle: Vec<(u64, f64, String)> = std::iter::once((winner_outcome, 1.0_f64, winner_desc))\n        .chain(losers.into_iter().map(|(outcome_id, description)| (outcome_id, 0.0_f64, description)))\n        .collect();",
        "settle winner before losers instead of losers first",
    ),
    (
        "R10",
        ".chain(std::iter::once((winner_outcome, 1.0_f64, winner_desc)))",
        ".chain(std::iter::once((winner_outcome, 0.0_f64, winner_desc)))",
        "pass 0.0 instead of 1.0 for winner settlement",
    ),
    (
        "R11",
        "            return Err(QuestionSettlementError::SettleOutcomeFailed { tag, raw });",
        "            let _ = (tag, raw);",
        "swallow settle_outcome failure instead of short-circuiting",
    ),
    (
        "R12",
        "pub const QUESTION_SETTLEMENT_SETTLE_OUTCOME_CALLEES: [u64; 3] = [0x55d4420, 0x55d4150, 0x2c5bac0];",
        "pub const QUESTION_SETTLEMENT_SETTLE_OUTCOME_CALLEES: [u64; 3] = [0x55d4420, 0x55d4150, 0x55d4420];",
        "corrupt Copy C settle_outcome callee constant",
    ),
]


def verify_static_facts(image: x.Image) -> None:
    print(f"binary sha256={x.SHA256} ok")

    # 1. Verify ALL FDE extents via BOTH tools/x86_115.py AND GNU readelf -wf.
    readelf = find_gnu_tool("readelf")
    rf = subprocess.run([readelf, "-wf", str(x.BINARY)], capture_output=True, text=True, check=True)
    readelf_fdes: dict[int, int] = {}
    for m in re.finditer(r"pc=([0-9a-f]+)\.\.([0-9a-f]+)", rf.stdout):
        s, e = int(m.group(1), 16), int(m.group(2), 16)
        readelf_fdes[s] = max(readelf_fdes.get(s, 0), e)

    for start, (end, desc) in FDES.items():
        require(image.exact_fde(start) == (start, end), f"x86_115 FDE mismatch for {start:#x} ({desc})")
        require(readelf_fdes.get(start) == end, f"GNU readelf -wf FDE mismatch for {start:#x} ({desc})")
    print(
        f"fdes verified={len(FDES)} (x86_115+readelf) "
        f"copy_a={COPY_A:#x}..{COPY_A + TRIPLET_SIZE:#x} "
        f"copy_b={COPY_B:#x}..{COPY_B + TRIPLET_SIZE:#x} "
        f"copy_c={COPY_C:#x}..{COPY_C + TRIPLET_SIZE:#x} ({TRIPLET_SIZE} B x3) ok"
    )

    # 2. Verify exact 3-copy structural identity and diff counts across A, B, and C.
    insns = {k: x.decode_range(image, int(COPIES[k]["entry"]), int(COPIES[k]["entry"]) + TRIPLET_SIZE) for k in ("A", "B", "C")}  # type: ignore[arg-type]
    raws = {
        k: bytes(image.blob[image.offset(int(COPIES[k]["entry"])):image.offset(int(COPIES[k]["entry"])) + TRIPLET_SIZE])  # type: ignore[arg-type]
        for k in ("A", "B", "C")
    }
    for k in ("A", "B", "C"):
        require(len(insns[k]) == TRIPLET_INSNS, f"copy {k}: expected {TRIPLET_INSNS} insns, got {len(insns[k])}")

    diff_ab_bytes = sum(1 for p, q in zip(raws["A"], raws["B"]) if p != q)
    diff_ac_bytes = sum(1 for p, q in zip(raws["A"], raws["C"]) if p != q)
    diff_bc_bytes = sum(1 for p, q in zip(raws["B"], raws["C"]) if p != q)
    require((diff_ab_bytes, diff_ac_bytes, diff_bc_bytes) == (102, 191, 191),
            f"unexpected raw diff bytes: {(diff_ab_bytes, diff_ac_bytes, diff_bc_bytes)}")

    diff_insns = 0
    settle_call_off = None
    for ia, ib, ic in zip(insns["A"], insns["B"], insns["C"]):
        off = ia.va - COPY_A
        require(
            ia.op == ib.op == ic.op
            and ia.size == ib.size == ic.size
            and off == (ib.va - COPY_B) == (ic.va - COPY_C),
            f"structural triplet diff at +{off:#x}",
        )
        if ia.data != ib.data or ia.data != ic.data or ib.data != ic.data:
            require(
                ia.op == "call" or ia.rip_at is not None,
                f"non-positional triplet diff at +{off:#x}: op={ia.op}",
            )
            diff_insns += 1
        if ia.op == "call" and ia.target == 0x55D4420:
            require(ib.target == 0x55D4150 and ic.target == 0x2C5BAC0, "settle_outcome target mismatch")
            settle_call_off = off
    require(diff_insns == 51 and settle_call_off == 0xB07, f"triplet diff mismatch: {diff_insns}, {settle_call_off}")

    # Verify caller call sites for A, B, and C.
    mach = x.Machine(image)
    for k in ("A", "B", "C"):
        csite = int(COPIES[k]["caller_site"])  # type: ignore[arg-type]
        entry = int(COPIES[k]["entry"])  # type: ignore[arg-type]
        row = x.decode(mach.read_code, csite)
        require(row.op == "call" and row.target == entry, f"caller site {csite:#x} does not call {entry:#x}")

    print(
        f"triplet_diff insns={TRIPLET_INSNS} diff_insns={diff_insns} "
        f"diff_bytes=(AB:{diff_ab_bytes},AC:{diff_ac_bytes},BC:{diff_bc_bytes}) "
        f"pos_only=51/51 settle_call=+0xb07 callers=(0x55d3e67,0x55d1d07,0x2c5b7d7) ok"
    )

    # 3. Verify RELATIVE GOT slots, Location records, f64 1.0 constant, and BOTH .rodata string tables.
    rel = image.relative()
    for slot, target in RELATIVE_SLOTS.items():
        require(rel.get(slot) == target, f"RELATIVE {slot:#x} expected {target:#x}, got {rel.get(slot)}")

    for loc_va, expected_loc in LOCATION_RECORDS.items():
        got = image.location(loc_va, rel)
        require(got == expected_loc, f"Location {loc_va:#x}: got {got}, expected {expected_loc}")

    one_bits, = struct.unpack_from("<Q", image.blob, image.offset(RODATA_ONE_F64_VA))
    require(one_bits == F64_ONE, f"rodata 1.0 mismatch at {RODATA_ONE_F64_VA:#x}: {one_bits:#x}")

    for base in (0x92A433, 0x60E819):
        for rel_off, expected_bytes in RODATA_STRINGS:
            va = base + rel_off
            actual = bytes(image.blob[image.offset(va):image.offset(va) + len(expected_bytes)])
            require(actual == expected_bytes, f"rodata string mismatch at {va:#x}: {actual!r}")

    print(
        f"anchors relative={len(RELATIVE_SLOTS)} locations={len(LOCATION_RECORDS)} "
        f"rodata_one={RODATA_ONE_F64_VA:#x} rodata_tables=(0x92a433,0x60e819) strings={len(RODATA_STRINGS)*2} ok"
    )


def in_unreachable_niche(off: int) -> bool:
    return any(lo <= off < hi for lo, hi in UNREACHABLE_NICHE_OFFSET_RANGES)


def verify_instruction_coverage(image: x.Image, all_seen: set[int]) -> tuple[int, int, int]:
    """Assert 100% of reachable non-pad/non-unwind instructions executed in ALL 3 triplet copies."""
    counts = []
    for k in ("A", "B", "C"):
        base = int(COPIES[k]["entry"])  # type: ignore[arg-type]
        rows = x.decode_range(image, base, base + TRIPLET_SIZE)
        reachable = []
        nops = 0
        tail = 0
        unreach = 0
        for r in rows:
            off = r.va - base
            if r.op == "nop" or (r.op == "xchg" and r.data == b"\x66\x90"):
                nops += 1
                continue
            if off >= PANIC_UNWIND_START_OFFSET:
                tail += 1
                continue
            if in_unreachable_niche(off):
                unreach += 1
                continue
            reachable.append(r.va)
        missed = [va for va in reachable if va not in all_seen]
        require(
            not missed,
            f"copy_{k}: {len(missed)} reachable instructions not executed: {[hex(v) for v in missed[:15]]}",
        )
        require(
            nops == TRIPLET_NOPS
            and tail == TRIPLET_TAIL_INSNS
            and unreach == TRIPLET_UNREACH_NICHE_INSNS
            and len(reachable) == REACHABLE_NORMAL_INSNS,
            f"copy_{k}: partition mismatch nops={nops} tail={tail} unreach={unreach} reach={len(reachable)}",
        )
        counts.append(len(reachable))
    return counts[0], counts[1], counts[2]


def verify_poison_independence(image: x.Image, rows: list[dict[str, object]]) -> None:
    """Confirm identical semantic outputs across 0xA5, 0x00, 0xCC caller-buffer fills for ALL vectors."""
    sem_keys = (
        "expected_status",
        "expected_tag",
        "expected_subcode",
        "expected_message",
        "expected_raw_hex",
        "expected_settle_calls",
    )
    for row in rows:
        base_sem = {k: row[k] for k in sem_keys if k in row}
        for fill in (0x00, 0xCC):
            got, _, _ = emulate_vector(image, row, poison_byte=fill)
            got_sem = {k: got[k] for k in sem_keys if k in got}
            require(
                got_sem == base_sem,
                f"{row['id']}: poison divergence at fill={fill:#04x}: {got_sem} != {base_sem}",
            )
    print(f"poison_independence fills=(0xA5,0x00,0xCC) vectors={len(rows)}/{len(rows)} copies=(A,B,C) ok")


def verify_panic_and_unwind_paths(image: x.Image, rows_by_id: dict[str, dict[str, object]]) -> None:
    """Exercise hashbrown bounds panic (0x647a850), triplet bounds panic (0x6493b30), and native unwind drops."""
    # 1. Corrupted hashbrown bucket index >= entries.len -> indexmap/src/map/core.rs:59:35 (0x647a850).
    for label, vid in (("copy_a", "V23"), ("copy_b", "V47"), ("copy_c", "V71")):
        try:
            emulate_vector(image, rows_by_id[vid], corrupt_oob_index=True)
        except x.Panicked as exc:
            require("loc=0x647a850" in str(exc), f"{label} hashbrown panic wrong loc: {exc}")
        else:
            require(False, f"{label} hashbrown bounds panic did not fire")

    # 2. Triplet bounds panic at +0x85 -> indexmap/src/map.rs:762:26 (0x6493b30).
    for label, vid in (("copy_a", "V23"), ("copy_b", "V47"), ("copy_c", "V71")):
        try:
            emulate_vector(image, rows_by_id[vid], force_oob_return=True)
        except x.Panicked as exc:
            require("loc=0x6493b30" in str(exc), f"{label} triplet bounds panic wrong loc: {exc}")
        else:
            require(False, f"{label} triplet bounds panic did not fire")

    # 3. Native unwind drop glue for A/B (0x56285c0, 0x5625490) and C (0x2c8c8d0, 0x2c893c0).
    rel = image.relative()
    freed_total = 0
    for grp, drop_sm, dying, drop_vec in (
        ("AB", 0x56285C0, 0x51E06D0, 0x5625490),
        ("C", 0x2C8C8D0, 0x2444FA0, 0x2C893C0),
    ):
        # 3a. drop_in_place::<SmallMap<u64, (f64, String)>> on height-1 BTreeMap.
        m = x.Machine(image)
        m.real = frozenset({dying})
        m.memory.reset()
        alloc = HeapAllocator()
        entries = [
            {"outcome_id": i, "fraction_bits": f"{F64_POS_ZERO:#018x}", "desc": "" if i % 2 == 0 else f"u{i}"}
            for i in range(1, 15)
        ]
        map_ptr, owned = build_smallmap_input(m.memory, alloc, "large", entries, 0xA5)
        freed_here = 0

        def make_free():
            def _f(mach: x.Machine) -> None:
                nonlocal freed_here
                alloc.free(mach.regs[x.RDI], expected_size=mach.regs[x.RSI])
                freed_here += 1
            return _f

        m.memory.statics[0x64DF4A0] = rel[0x64DF4A0]
        m.slots[rel[0x64DF4A0]] = make_free()
        m.run(drop_sm, {x.RDI: map_ptr})
        require(freed_here == len(owned) and set(alloc.live.keys()) == {map_ptr},
                f"unwind drop_smallmap {grp} leaked: freed={freed_here}/{len(owned)}")
        freed_total += freed_here

        # 3b. drop_in_place::<Vec<(u64, String)>> on losers vec.
        m2 = x.Machine(image)
        m2.memory.reset()
        alloc2 = HeapAllocator()
        vec_hdr = alloc2.alloc(24, align=8, mem=m2.memory, fill=0xA5)
        buf = alloc2.alloc(4 * 32, align=8, mem=m2.memory, fill=0xA5)
        c1, p1, l1 = alloc_rust_string(m2.memory, alloc2, "loser_u1", 0xA5)
        c2, p2, l2 = alloc_rust_string(m2.memory, alloc2, "", 0xA5)
        c3, p3, l3 = alloc_rust_string(m2.memory, alloc2, "loser_u3", 0xA5)
        m2.memory.put_bytes(buf + 0, struct.pack("<QQQQ", 1, c1, p1, l1))
        m2.memory.put_bytes(buf + 32, struct.pack("<QQQQ", 2, c2, p2, l2))
        m2.memory.put_bytes(buf + 64, struct.pack("<QQQQ", 3, c3, p3, l3))
        m2.memory.put_bytes(vec_hdr, struct.pack("<QQQ", 4, buf, 3))
        freed2 = 0

        def _f2(mach: x.Machine) -> None:
            nonlocal freed2
            alloc2.free(mach.regs[x.RDI], expected_size=mach.regs[x.RSI])
            freed2 += 1

        m2.memory.statics[0x64DF4A0] = rel[0x64DF4A0]
        m2.slots[rel[0x64DF4A0]] = _f2
        m2.run(drop_vec, {x.RDI: vec_hdr})
        require(freed2 == 3 and set(alloc2.live.keys()) == {vec_hdr},
                f"unwind drop_losers {grp} leaked: freed={freed2}/3")
        freed_total += freed2

    print(
        f"panic_and_unwind hashbrown_loc=0x647a850 triplet_bounds_loc=0x6493b30 (A+B+C) "
        f"native_unwind_drops=(0x56285c0,0x5625490,0x2c8c8d0,0x2c893c0) freed={freed_total} ok"
    )


def disassemble_insn_with_objdump(objdump: str, raw_bytes: bytes, va: int) -> str:
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
        tf.write(raw_bytes)
        tmp_path = tf.name
    try:
        proc = subprocess.run(
            [objdump, "-D", "-b", "binary", "-m", "i386:x86-64", f"--adjust-vma={va:#x}", tmp_path],
            capture_output=True,
            text=True,
            check=True,
        )
    finally:
        os.unlink(tmp_path)
    lines = [ln for ln in proc.stdout.splitlines() if re.match(rf"^\s*{va:x}:", ln)]
    require(len(lines) == 1, f"objdump failed to decode single insn at {va:#x}: {proc.stdout}")
    return lines[0]


def verify_elf_mutants(image: x.Image, rows_by_id: dict[str, dict[str, object]]) -> None:
    objdump = find_gnu_tool("objdump")
    sem_keys = (
        "expected_status",
        "expected_tag",
        "expected_subcode",
        "expected_message",
        "expected_raw_hex",
        "expected_settle_calls",
    )
    fault_kills = 0
    objdump_verified = 0

    for mid, va, orig, patch, vid, orig_re, mut_re, desc in ELF_MUTANTS:
        require(len(orig) == len(patch) and orig != patch, f"{mid}: invalid patch lengths")
        off = image.offset(va)
        actual = bytes(image.blob[off:off + len(orig)])
        require(actual == orig, f"{mid}: ELF bytes at {va:#x} are {actual.hex()}, expected {orig.hex()}")

        orig_asm = disassemble_insn_with_objdump(objdump, orig, va)
        mut_asm = disassemble_insn_with_objdump(objdump, patch, va)
        require(re.search(orig_re, orig_asm) is not None, f"{mid}: orig objdump mismatch: {orig_asm}")
        require(re.search(mut_re, mut_asm) is not None, f"{mid}: mut objdump mismatch: {mut_asm}")
        objdump_verified += 1

        patches = {va + i: patch[i] for i in range(len(patch))}
        vec = rows_by_id[vid]
        expected = {k: vec[k] for k in sem_keys if k in vec}
        try:
            mutated_raw, _, _ = emulate_vector(image, vec, patches=patches)
        except Exception as exc:
            fault_kills += 1
            require(False, f"{mid}: ELF mutant faulted instead of semantic kill: {exc}")
        mutated = {k: mutated_raw[k] for k in sem_keys if k in mutated_raw}
        require(mutated != expected, f"{mid}: ELF mutant did not change semantic output on {vid}")
        print(f"elf_mutant {mid} va={va:#x} vector={vid} killed=semantic objdump=ok ({desc})")

    require(fault_kills == 0, f"expected fault_kills=0, got {fault_kills}")
    print(
        f"elf_mutants killed={len(ELF_MUTANTS)}/{len(ELF_MUTANTS)} "
        f"fault_kills={fault_kills} objdump_verified={objdump_verified}/{len(ELF_MUTANTS)} ok"
    )


def verify_rust_mutants() -> None:
    """Run baseline + 12 surgical Rust mutants on an isolated tempdir copy of src/exchange."""
    src_file = CRATE_DIR / "src" / "question_settlement.rs"
    orig_src = src_file.read_text(encoding="utf-8")

    with tempfile.TemporaryDirectory(prefix="exchange-qsettle-rust-mut-") as tmp:
        tmp_root = pathlib.Path(tmp)
        iso_crate = tmp_root / "exchange"
        shutil.copytree(CRATE_DIR, iso_crate, ignore=shutil.ignore_patterns("target"))

        cargo_toml = iso_crate / "Cargo.toml"
        toml_text = cargo_toml.read_text(encoding="utf-8")
        toml_text = toml_text.replace('path = "../', f'path = "{(ROOT / "src").as_posix()}/')
        cargo_toml.write_text(toml_text, encoding="utf-8")

        iso_test = iso_crate / "tests" / f"{RUST_TEST_NAME}.rs"
        test_text = iso_test.read_text(encoding="utf-8")
        test_text = test_text.replace(
            '"../../../research/work-items/RE-008-i3919-question-settlement-triplet-115/vectors.jsonl"',
            f'"{VECTORS_PATH.as_posix()}"',
        )
        iso_test.write_text(test_text, encoding="utf-8")

        shared_target_dir = tmp_root / "target"
        base_cmd = [
            "cargo", "test",
            "--manifest-path", str(iso_crate / "Cargo.toml"),
            "--test", RUST_TEST_NAME,
            "--offline", "--locked",
            "--target-dir", str(shared_target_dir),
        ]
        base = subprocess.run(base_cmd, capture_output=True, text=True)
        require(base.returncode == 0, f"isolated Rust baseline failed: rc={base.returncode}\n{base.stdout}\n{base.stderr}")
        require("test result: ok." in base.stdout, "isolated Rust baseline missing 'test result: ok.'")
        print(f"rust_baseline isolated_test={RUST_TEST_NAME} rc=0 ok")

        mut_file = iso_crate / "src" / "question_settlement.rs"
        for mid, target, repl, desc in RUST_MUTANTS:
            require(orig_src.count(target) == 1, f"{mid}: target snippet must occur once in question_settlement.rs")
            mutated_src = orig_src.replace(target, repl, 1)
            require(mutated_src != orig_src, f"{mid}: mutation produced no diff")
            mut_file.write_text(mutated_src, encoding="utf-8")
            try:
                proc = subprocess.run(base_cmd, capture_output=True, text=True)
            finally:
                mut_file.write_text(orig_src, encoding="utf-8")
            combined = proc.stdout + "\n" + proc.stderr
            require(proc.returncode == 101, f"{mid}: expected rc=101, got rc={proc.returncode}\n{combined}")
            require("test result: FAILED." in combined, f"{mid}: missing 'test result: FAILED.'\n{combined}")
            print(f"rust_mutant {mid} rc=101 killed ok ({desc})")
    print(f"rust_mutants killed={len(RUST_MUTANTS)}/{len(RUST_MUTANTS)} ok")


def generate_rows(image: x.Image) -> tuple[list[dict[str, object]], set[int], set[int]]:
    specs = build_vector_specs()
    rows: list[dict[str, object]] = []
    all_seen: set[int] = set()
    hit_fdes: set[int] = set()
    for spec in specs:
        res, steps, seen = emulate_vector(image, spec)
        all_seen.update(seen)
        for pc in seen:
            for start, (end, _) in FDES.items():
                if start <= pc < end:
                    hit_fdes.add(start)
                    break
        row = dict(spec)
        row.update(res)
        row["emulated_steps"] = steps
        rows.append(row)
    return rows, all_seen, hit_fdes


def format_jsonl(rows: list[dict[str, object]]) -> str:
    return "".join(json.dumps(row, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n" for row in rows)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RE-008 #3919 offline #115 Question Settlement Triplet verifier")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="verify FDEs, coverage, vectors, poison, ELF & Rust mutants")
    mode.add_argument("--write", action="store_true", help="regenerate vectors.jsonl from #115 emulation")
    args = parser.parse_args(argv)

    self_test_require()
    image = x.load_image()
    verify_static_facts(image)

    rows, all_seen, hit_fdes = generate_rows(image)
    require(
        hit_fdes == set(EXECUTED_NORMAL_FDES),
        f"executed FDE set mismatch: extra={[hex(v) for v in hit_fdes - EXECUTED_NORMAL_FDES]} "
        f"missing={[hex(v) for v in EXECUTED_NORMAL_FDES - hit_fdes]}",
    )
    cov_a, cov_b, cov_c = verify_instruction_coverage(image, all_seen)
    rendered = format_jsonl(rows)

    if args.write:
        VECTORS_PATH.write_text(rendered, encoding="utf-8")
        digest = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
        print(
            f"wrote {VECTORS_PATH.name} vectors={len(rows)} "
            f"cov_a={cov_a}/{REACHABLE_NORMAL_INSNS} cov_b={cov_b}/{REACHABLE_NORMAL_INSNS} "
            f"cov_c={cov_c}/{REACHABLE_NORMAL_INSNS} sha256={digest}"
        )
        return 0

    require(VECTORS_PATH.is_file(), f"missing {VECTORS_PATH}")
    on_disk = VECTORS_PATH.read_text(encoding="utf-8")
    require(on_disk == rendered, "vectors.jsonl drifted from #115 offline emulation")
    digest = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
    total_steps = sum(int(r["emulated_steps"]) for r in rows)  # type: ignore[arg-type]
    print(
        f"vectors verified={len(rows)} executed_fdes={len(hit_fdes)}/{len(EXECUTED_NORMAL_FDES)} "
        f"cov_a={cov_a}/{REACHABLE_NORMAL_INSNS} cov_b={cov_b}/{REACHABLE_NORMAL_INSNS} "
        f"cov_c={cov_c}/{REACHABLE_NORMAL_INSNS} total_steps={total_steps} sha256={digest} ok"
    )

    verify_poison_independence(image, rows)
    rows_by_id = {str(r["id"]): r for r in rows}
    verify_panic_and_unwind_paths(image, rows_by_id)
    verify_elf_mutants(image, rows_by_id)
    verify_rust_mutants()
    print(
        f"summary status=PASS vectors={len(rows)} "
        f"cov_a={cov_a}/{REACHABLE_NORMAL_INSNS} cov_b={cov_b}/{REACHABLE_NORMAL_INSNS} "
        f"cov_c={cov_c}/{REACHABLE_NORMAL_INSNS} "
        f"elf_mutants={len(ELF_MUTANTS)} fault_kills=0 objdump_verified={len(ELF_MUTANTS)}/{len(ELF_MUTANTS)} "
        f"rust_mutants={len(RUST_MUTANTS)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
