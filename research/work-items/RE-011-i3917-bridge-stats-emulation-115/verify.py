#!/usr/bin/env python3
"""RE-011 #3917: offline #115 emulation of Bridge2 deposit statistics twins 0x5afedf0 / 0x5aff7c0.

Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is NEVER executed; it is read purely as ELF data and
interpreted via `tools/x86_115.py`.

Both twins (`0x5afedf0..0x5aff7bd` and `0x5aff7c0..0x5b0018d`, 2,509 B / 518 insns
each) are monomorphizations of the same generic `l1/src/bridge2.rs:477` function,
differing only in the 4th-argument context's `IndexMap<H160, Val>` offset (`+0x14d8`
vs `+0x968`) and the closure monomorphization passed to `SmallMap::retain`
(`0x4de2a50` vs `0x4de15e0`).

Usage:
    python3 -Bu research/work-items/RE-011-i3917-bridge-stats-emulation-115/verify.py --check
    python3 -Bu research/work-items/RE-011-i3917-bridge-stats-emulation-115/verify.py --write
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

if not __debug__:
    raise SystemExit("verify.py refuses to run under python -O (assertions disabled)")

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

VECTORS_PATH = HERE / "vectors.jsonl"
CRATE_DIR = ROOT / "src" / "bridge"
RUST_TEST_NAME = "bridge_stats_emulation_115"

TWIN_A = 0x5AFEDF0
TWIN_B = 0x5AFF7C0
TWIN_SIZE = 0x9CD  # 2509 B
TWIN_DELTA = TWIN_B - TWIN_A  # 0x9D0

# Exact .eh_frame FDE half-open extents [start, end).
FDES: dict[int, tuple[int, str]] = {
    0x5AFEDF0: (0x5AFF7BD, "bridge2_update_deposit_validator_stats (Twin A, ctx+0x14d8)"),
    0x5AFF7C0: (0x5B0018D, "bridge2_update_deposit_validator_stats (Twin B, ctx+0x968)"),
    0x4EF4560: (0x4EF46CB, "indexmap SipHash-1-3 over H160 ([u8; 20])"),
    0x4ECEAD0: (0x4ECECA7, "SipHasher13::write"),
    0x4EFF000: (0x4EFF13C, "hashbrown RawTable::find for IndexMap<H160, Val>"),
    0x51DC470: (0x51DC81A, "BTreeSet::<H160>::IntoIter::dying_next"),
    0x5242510: (0x524259B, "drop_in_place::<BTreeSet<H160>> (unwind path)"),
    0x4DE2A50: (0x4DE2DF9, "SmallMap::<H160, DvsValue>::retain (Twin A closure)"),
    0x4DE15E0: (0x4DE1989, "SmallMap::<H160, DvsValue>::retain (Twin B closure)"),
    0x57F2610: (0x57F2826, "Bridge2::pop_matured_dvp"),
    0x53758A0: (0x5375F9C, "DepositTracker::take_matured_signers (#[track_caller])"),
    0x4DC7930: (0x4DC7D7F, "SmallMap::<H160, DvsValue>::entry"),
    0x4DA4470: (0x4DA4591, "SmallMap::Entry::<H160, DvsValue>::or_default"),
    0x54A9C70: (0x54B66A2, "Twin A caller (call site 0x54b3e09)"),
    0x54B66B0: (0x54C2AE8, "Twin B caller (call site 0x54c03d3)"),
}

EXECUTED_NORMAL_FDES = (0x5AFEDF0, 0x5AFF7C0, 0x4EF4560, 0x4ECEAD0, 0x4EFF000, 0x51DC470)

# GOT & RELATIVE slots verified statically against .rela.dyn.
RELATIVE_SLOTS: dict[int, int] = {
    0x64DF4A0: 0x635DE30,  # sdallocx / __rust_dealloc
    0x64DF4C0: 0x1680CAB,  # panic_in_cleanup
    0x64DF520: 0x1681DA0,  # hashbrown overflow/probe panic
    0x64DF620: 0x1680CBF,  # slice/index bounds-check panic
    0x64DF830: 0x1680C10,  # btree navigate unwrap panic
    0x64E0F70: 0x15ED960,  # 0x57f2610 duration helper
    0x64E0F78: 0x162A9A0,  # 0x57f2610 NaiveTime helper
    0x64E0AA0: 0x16290D0,  # 0x57f2610 NaiveDate helper
}

GLOB_DAT_MEMCMP_SLOT = 0x64DFB50

LOCATION_RECORDS: dict[int, tuple[str, int, int]] = {
    0x64BC8A8: ("l1/src/bridge2.rs", 477, 60),
    0x649E930: ("/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map.rs", 820, 30),
    0x64A2068: ("library/alloc/src/collections/btree/navigate.rs", 161, 36),
    0x64A3718: ("library/alloc/src/collections/btree/navigate.rs", 534, 47),
    0x649E948: ("/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map/core.rs", 59, 35),
}

# Rodata anchor inside 0x57f2610: NaiveDateTime::MAX (packed_date, secs, nanos).
RODATA_NAIVE_DATETIME_MAX_VA = 0x4679D0
RODATA_NAIVE_DATETIME_MAX = (2147473118, 86399, 999999999)

# Expected context field offsets differing between Twin A and Twin B.
EXPECTED_CTX_OFFSET_DIFFS = [
    (0x97, 0x14E0, 0x970),
    (0xA3, 0x14E8, 0x978),
    (0xAA, 0x1510, 0x9A0),
    (0xB9, 0x1518, 0x9A8),
    (0xC8, 0x14F0, 0x980),
]

# Provably-unreachable invariant-guarded jumps in Twin A (and +0x9d0 in Twin B):
# - 0x5aff0f4 / 0x5aff444: reached only if leftmost leaf of a non-empty B-tree has len == 0.
# - 0x5aff2cf / 0x5aff68d / 0x5aff69f: LLVM mod-8 unroll guards where count != 0 and (count & 7) == 0 => count >= 8.
UNREACHABLE_INVARIANT_OFFSETS_A = frozenset({
    0x5AFF0F4 - TWIN_A,
    0x5AFF2CF - TWIN_A,
    0x5AFF444 - TWIN_A,
    0x5AFF68D - TWIN_A,
    0x5AFF69F - TWIN_A,
})
# Panic/unwind instructions in Twin A (and +0x9d0 in Twin B):
# - 0x5aff2a3: `jmp 0x5aff785` (IndexMap bounds-check panic jump into cold tail)
# - 0x5aff758..0x5aff7bd: 23-instruction cold panic/unwind landing-pad tail
PANIC_JUMP_OFFSET_A = 0x5AFF2A3 - TWIN_A
PANIC_UNWIND_START_OFFSET = 0x5AFF758 - TWIN_A  # 0x968..0x9cd (23 insns)
REACHABLE_NORMAL_INSNS = 464

# Heap layout constants for offline emulation.
BRIDGE_ADDR = x.HEAP_BASE + 0x1000   # Bridge2 struct (size >= 0x200)
CUR_TIME_ADDR = x.HEAP_BASE + 0x1400  # &BridgeTime (12 bytes)
ARG_ADDR = x.HEAP_BASE + 0x1500       # &Arg { all_members: *const BTreeSet<H160> }
ALL_SET_ADDR = x.HEAP_BASE + 0x1600   # BTreeSet<H160> header (root, height, len)
CTX_ADDR = x.HEAP_BASE + 0x2000       # Ctx struct (size >= 0x1600)
DYN_HEAP_START = x.HEAP_BASE + 0x4000

# BTreeSet<[u8; 20]> node geometry (B = 6, capacity = 11 keys, 12 edges).
BT_LEAF_SIZE = 0xE8
BT_INTERNAL_SIZE = 0x148
BT_KEYS_OFF = 0x08
BT_PIDX_OFF = 0xE4
BT_LEN_OFF = 0xE6
BT_EDGES_OFF = 0xE8

# IndexMap<H160, Val> bucket geometry.
IM_BUCKET_STRIDE = 0x60
IM_COUNTER_OFF = 0x10
IM_KEY_OFF = 0x48


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise SystemExit(f"FAIL: {msg}")


def self_test_require() -> None:
    try:
        require(False, "self-test")
    except SystemExit:
        return
    raise SystemExit("FAIL: require() failed to raise SystemExit")


def find_gnu_tool(name: str) -> str:
    env_path = f"/opt/homebrew/opt/binutils/bin:{os.environ.get('PATH', '')}"
    found = shutil.which(name, path=env_path)
    require(found is not None, f"GNU {name} not found (install binutils)")
    assert found is not None
    return found


def pack_date(year: int, month: int, day: int) -> int:
    """Chrono 0.4.38 NaiveDate packed i32 representation (matches dvs.rs / dvp.rs)."""
    leap = (year % 4 == 0) and (year % 100 != 0 or year % 400 == 0)
    starts = (
        [0, 31, 60, 91, 121, 152, 182, 213, 244, 274, 305, 335, 366]
        if leap
        else [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334, 365]
    )
    ordinal = starts[month - 1] + day
    flags = 0 if leap else 8
    val = (year << 13) | (ordinal << 4) | flags
    # Signed 32-bit value
    return val if val < 0x80000000 else val - 0x100000000


def addr_of(seed: int) -> str:
    """Deterministic 20-byte address hex string (sorted order increases with seed)."""
    b = bytearray(20)
    b[0] = (seed >> 8) & 0xFF
    b[1] = seed & 0xFF
    for i in range(2, 20):
        b[i] = ((seed * 37 + i * 13) ^ (seed >> 1)) & 0xFF
    return b.hex()


def tx_hash_of(seed: int) -> str:
    return hashlib.sha256(f"bridge-stats-115-tx-{seed}".encode()).hexdigest()


def siphash13_native(image: x.Image, k0: int, k1: int, key20: bytes) -> int:
    """Compute SipHash-1-3 over a 20-byte key using #115's own 0x4ef4560 + 0x4ecead0."""
    m = x.Machine(image)
    m.real = frozenset({0x4ECEAD0})
    m.memory.reset(0x2000)
    key_ptr = x.HEAP_BASE + 0x100
    m.memory.put_bytes(key_ptr, key20)
    return m.run(0x4EF4560, {x.RDI: k0, x.RSI: k1, x.RDX: key_ptr})


class HeapAllocator:
    def __init__(self, start: int = DYN_HEAP_START) -> None:
        self.cursor = start
        self.live: dict[int, int] = {}

    def alloc(self, size: int, align: int = 16) -> int:
        self.cursor = (self.cursor + align - 1) & ~(align - 1)
        ptr = self.cursor
        self.cursor += size
        require(self.cursor <= x.HEAP_BASE + x.HEAP_SIZE, "emulator heap exhausted")
        self.live[ptr] = size
        return ptr

    def free(self, ptr: int, size: int) -> None:
        require(ptr in self.live, f"free of unknown/double-freed pointer {ptr:#x}")
        actual = self.live.pop(ptr)
        require(actual == size, f"free size mismatch at {ptr:#x}: got {size:#x}, expected {actual:#x}")


def build_btreeset(
    mem: x.Memory,
    alloc: HeapAllocator,
    keys_hex: list[str],
    height: int,
    poison_byte: int,
) -> tuple[int, int, int, set[int]]:
    """Build a valid Rust BTreeSet<[u8; 20]> in emulator memory of exact `height`.

    Returns (root_ptr, height, length, set_of_node_ptrs).
    """
    keys = sorted(bytes.fromhex(k) for k in keys_hex)
    require(len(keys) == len(set(keys)), "duplicate keys in BTreeSet")
    n = len(keys)
    if n == 0:
        return 0, 0, 0, set()

    nodes: set[int] = set()

    def make_node(node_keys: list[bytes], internal: bool) -> int:
        sz = BT_INTERNAL_SIZE if internal else BT_LEAF_SIZE
        ptr = alloc.alloc(sz, align=8)
        nodes.add(ptr)
        mem.put_bytes(ptr, bytes([poison_byte]) * sz)
        mem.write(ptr, 8, 0)  # parent = null
        mem.write(ptr + BT_PIDX_OFF, 2, 0)
        mem.write(ptr + BT_LEN_OFF, 2, len(node_keys))
        for i, k in enumerate(node_keys):
            mem.put_bytes(ptr + BT_KEYS_OFF + 20 * i, k)
        return ptr

    def link(parent: int, idx: int, child: int) -> None:
        mem.write(parent + BT_EDGES_OFF + 8 * idx, 8, child)
        mem.write(child, 8, parent)
        mem.write(child + BT_PIDX_OFF, 2, idx)

    if height == 0:
        require(n <= 11, f"height=0 leaf supports <=11 keys, got {n}")
        root = make_node(keys, internal=False)
        return root, 0, n, nodes

    def build_level(sub_keys: list[bytes], h: int) -> int:
        if h == 0:
            require(1 <= len(sub_keys) <= 11, f"leaf key count {len(sub_keys)} out of 1..=11")
            return make_node(sub_keys, internal=False)
        if h == 1:
            # Split into 2 or 3 leaves if possible, exercising multi-key internal nodes too.
            if len(sub_keys) >= 5:
                # 2 separator keys, 3 leaves
                c0 = sub_keys[0:1]
                s0 = sub_keys[1]
                c1 = sub_keys[2:3]
                s1 = sub_keys[3]
                c2 = sub_keys[4:]
                require(len(c2) <= 11, "right leaf overflow")
                parent = make_node([s0, s1], internal=True)
                for idx, chunk in enumerate((c0, c1, c2)):
                    link(parent, idx, make_node(chunk, internal=False))
                return parent
            # 1 separator key, 2 leaves
            require(len(sub_keys) >= 3, f"height=1 needs >=3 keys, got {len(sub_keys)}")
            mid = len(sub_keys) // 2
            parent = make_node([sub_keys[mid]], internal=True)
            link(parent, 0, make_node(sub_keys[:mid], internal=False))
            link(parent, 1, make_node(sub_keys[mid + 1:], internal=False))
            return parent
        # For height h >= 2, wrap the left and right leaves in (h - 1) single-edge
        # internal spine nodes (len == 0, edge[0] = child) below a 1-key root.
        # This compact 2*h + 1 node tree exercises full-height descent, full-height
        # ascent through edge[0], B-tree search descent (0x5aff630), and native
        # dying_next teardown (0x51dc470) across heights 2, 8, and 9.
        require(len(sub_keys) >= 3, f"height={h} needs >=3 keys, got {len(sub_keys)}")
        mid = len(sub_keys) // 2
        left_leaf = make_node(sub_keys[:mid], internal=False)
        right_leaf = make_node(sub_keys[mid + 1:], internal=False)

        def wrap_spine(child: int, depth: int) -> int:
            cur = child
            for _ in range(depth):
                spine = make_node([], internal=True)
                link(spine, 0, cur)
                cur = spine
            return cur

        root = make_node([sub_keys[mid]], internal=True)
        link(root, 0, wrap_spine(left_leaf, h - 1))
        link(root, 1, wrap_spine(right_leaf, h - 1))
        return root

    root = build_level(keys, height)
    return root, height, n, nodes


def build_indexmap(
    image: x.Image,
    mem: x.Memory,
    alloc: HeapAllocator,
    entries_list: list[dict[str, object]],
    k0: int,
    k1: int,
    base_addr: int,
    poison_byte: int,
    corrupt_oob_index: bool = False,
) -> int:
    """Populate a real indexmap 2.10.0 + hashbrown 0.15.2 IndexMap<H160, Val> in memory."""
    n = len(entries_list)
    entries_cap = max(n, 1) if n > 0 else 0
    if entries_cap > 0:
        entries_ptr = alloc.alloc(entries_cap * IM_BUCKET_STRIDE, align=16)
        mem.put_bytes(entries_ptr, bytes([poison_byte]) * (entries_cap * IM_BUCKET_STRIDE))
    else:
        entries_ptr = 0x8  # NonNull::dangling()

    # hashbrown RawTable layout:
    # buckets = power of 2 >= 16 (so 16-byte SIMD group reads stay inside allocated ctrl+group padding)
    # In memory: [bucket_{buckets-1}, ..., bucket_0] followed immediately by [ctrl_0..ctrl_{buckets-1}, clone_0..clone_15]
    # Note: hashbrown addresses bucket i as `ctrl - (i + 1) * 8` (`mov -0x8(%r14), %rdi` where `r14 = ctrl - i * 8`).
    buckets = 16
    while buckets < n * 2:
        buckets *= 2
    bucket_mask = buckets - 1

    table_bytes = buckets * 8 + buckets + 16
    table_raw = alloc.alloc(table_bytes, align=16)
    ctrl_ptr = table_raw + buckets * 8
    # Initialize all ctrl bytes to EMPTY (0xFF)
    mem.put_bytes(table_raw, bytes([poison_byte]) * (buckets * 8))
    ctrl = bytearray([0xFF] * (buckets + 16))

    for idx, item in enumerate(entries_list):
        key20 = bytes.fromhex(str(item["addr"]))
        counter = int(item["counter"])  # type: ignore[arg-type]
        h = siphash13_native(image, k0, k1, key20)
        b_addr = entries_ptr + idx * IM_BUCKET_STRIDE
        mem.write(b_addr + 0x00, 8, h)
        mem.write(b_addr + IM_COUNTER_OFF, 8, counter)
        mem.put_bytes(b_addr + IM_KEY_OFF, key20)

        # Insert `idx` into hashbrown RawTable using quadratic group probing (matching 0x4eff000).
        h2 = (h >> 57) & 0x7F
        pos = h & bucket_mask
        stride = 0
        placed = False
        while not placed:
            for lane in range(16):
                slot = (pos + lane) & bucket_mask
                if ctrl[slot] == 0xFF:
                    ctrl[slot] = h2
                    if slot < 16:
                        ctrl[buckets + slot] = h2
                    stored_idx = (n + 5) if corrupt_oob_index else idx
                    mem.write(ctrl_ptr - (slot + 1) * 8, 8, stored_idx)
                    placed = True
                    break
            if not placed:
                stride += 16
                pos = (pos + stride) & bucket_mask

    mem.put_bytes(ctrl_ptr, bytes(ctrl))

    # Write IndexMap struct at base_addr:
    # +0x00: entries.cap
    # +0x08: entries.ptr
    # +0x10: entries.len
    # +0x18: indices.ctrl
    # +0x20: indices.bucket_mask
    # +0x28: indices.growth_left
    # +0x30: indices.items
    # +0x38: hash_builder.k0
    # +0x40: hash_builder.k1
    mem.write(base_addr + 0x00, 8, entries_cap)
    mem.write(base_addr + 0x08, 8, entries_ptr)
    mem.write(base_addr + 0x10, 8, n)
    mem.write(base_addr + 0x18, 8, ctrl_ptr)
    mem.write(base_addr + 0x20, 8, bucket_mask)
    mem.write(base_addr + 0x28, 8, buckets - n)
    mem.write(base_addr + 0x30, 8, n)
    mem.write(base_addr + 0x38, 8, k0)
    mem.write(base_addr + 0x40, 8, k1)
    return entries_ptr


def encode_eth_event_id(ev: dict[str, object]) -> bytes:
    """Encode 64-byte #115 EthEventId (matches 0x57f2610 / 0x5afef23 layout)."""
    tx_hash = bytes.fromhex(str(ev["tx_hash"]))
    require(len(tx_hash) == 32, "tx_hash must be 32 bytes")
    # 0x00: block_number (8), 0x08: t (8), 0x10: log_index (8), 0x18: tx_hash (32), 0x38: event_tag (1 + 7 pad)
    # Note: 0x5afee56 tests byte at +0x48 of the 80-byte (Ts (16B) + EthEventId (64B)) slot,
    # i.e. offset +0x38 within EthEventId!
    return struct.pack("<QQQ", int(ev["block_number"]), int(ev["t"]), int(ev["log_index"])) + tx_hash + struct.pack(
        "<B7x", int(ev["event_tag"])
    )


def emulate_vector(
    image: x.Image,
    spec: dict[str, object],
    patches: dict[int, int] | None = None,
    corrupt_oob_index: bool = False,
    force_twin_oob_return: bool = False,
) -> tuple[dict[str, object], int, set[int]]:
    """Run Twin A (0x5afedf0) or Twin B (0x5aff7c0) natively through tools/x86_115.py."""
    twin = str(spec["twin"])
    require(twin in ("A", "B"), f"invalid twin {twin}")
    entry_va = TWIN_A if twin == "A" else TWIN_B
    ctx_im_off = 0x14D8 if twin == "A" else 0x968
    prune_va = 0x4DE2A50 if twin == "A" else 0x4DE15E0
    poison_byte = int(spec["poison_byte"])  # type: ignore[arg-type]

    m = x.Machine(image, patches=patches)
    m.real = frozenset({0x4EF4560, 0x4ECEAD0, 0x4EFF000, 0x51DC470, 0x5242510})
    mem = m.memory
    mem.fresh = (bytes([poison_byte]) * x.STACK_SIZE, bytes([poison_byte]) * x.HEAP_SIZE)
    mem.reset()

    alloc = HeapAllocator()

    # Initialize Bridge2 struct (`self`) with poison, then set initial `lfd` at +0x1d8.
    mem.put_bytes(BRIDGE_ADDR, bytes([poison_byte]) * 0x200)
    init_lfd = spec["initial_lfd"]
    if init_lfd is None:
        mem.put_bytes(BRIDGE_ADDR + 0x1D8, struct.pack("<iII", 0, 0, 0))
    else:
        d, s, ns = init_lfd  # type: ignore[misc]
        mem.put_bytes(BRIDGE_ADDR + 0x1D8, struct.pack("<iII", int(d), int(s), int(ns)))

    # cur_time at CUR_TIME_ADDR
    mem.put_bytes(CUR_TIME_ADDR, struct.pack("<iII", pack_date(2026, 6, 1), 43200, 0))

    # Build `all_members` BTreeSet<[u8; 20]> in heap memory.
    all_members_list = [str(a) for a in spec["all_members"]]  # type: ignore[attr-defined]
    all_root, all_height, all_len, _ = build_btreeset(
        mem, alloc, all_members_list, int(spec["all_members_height"]), poison_byte  # type: ignore[arg-type]
    )
    mem.put_bytes(ALL_SET_ADDR, struct.pack("<QQQ", all_root, all_height, all_len))
    mem.write(ARG_ADDR, 8, ALL_SET_ADDR)

    # Build `ctx` with IndexMap<H160, Val> at ctx + ctx_im_off.
    mem.put_bytes(CTX_ADDR, bytes([poison_byte]) * 0x1600)
    k0, k1 = spec["hash_keys"]  # type: ignore[misc]
    init_ctx_vals = list(spec["initial_ctx_vals"])  # type: ignore[arg-type]
    entries_ptr = build_indexmap(
        image,
        mem,
        alloc,
        init_ctx_vals,
        int(k0),
        int(k1),
        CTX_ADDR + ctx_im_off,
        poison_byte,
        corrupt_oob_index=corrupt_oob_index,
    )

    # Heap-backed `dvs` store: maps 20-byte key -> heap pointer to 32-byte DvsValue.
    dvs_ptrs: dict[bytes, int] = {}
    for row in spec["initial_dvs"]:  # type: ignore[attr-defined]
        k = bytes.fromhex(str(row["addr"]))
        slot_ptr = alloc.alloc(32, align=8)
        nv, ne = int(row["nv"]), int(row["ne"])
        ms = row["ms"]
        if ms is None:
            ms_bytes = struct.pack("<iII", 0, 0x11111111, 0x22222222)
        else:
            ms_bytes = struct.pack("<iII", int(ms[0]), int(ms[1]), int(ms[2]))
        mem.put_bytes(slot_ptr, struct.pack("<QQ", nv, ne) + ms_bytes + bytes([poison_byte]) * 4)
        dvs_ptrs[k] = slot_ptr

    baseline_live = set(alloc.live.keys())

    # Event queue & call counters.
    events_queue = list(spec["events"])  # type: ignore[arg-type]
    ev_index = [0]
    last_event_idx = [-1]
    counters = {"prune": 0, "dvp_pop": 0, "take_signers": 0}

    def read_btreeset_keys(set_ptr: int) -> set[bytes]:
        root = mem.read(set_ptr, 8)
        height = mem.read(set_ptr + 8, 8)
        length = mem.read(set_ptr + 16, 8)
        if root == 0 or length == 0:
            return set()
        out: set[bytes] = set()

        def walk(node: int, h: int) -> None:
            nkeys = mem.read(node + BT_LEN_OFF, 2)
            for i in range(nkeys):
                if h > 0:
                    walk(mem.read(node + BT_EDGES_OFF + 8 * i, 8), h - 1)
                out.add(mem.bytes_at(node + BT_KEYS_OFF + 20 * i, 20))
            if h > 0:
                walk(mem.read(node + BT_EDGES_OFF + 8 * nkeys, 8), h - 1)

        walk(root, height)
        require(len(out) == length, f"BTreeSet len mismatch: walked {len(out)}, header {length}")
        return out

    def hook_prune(mach: x.Machine) -> None:
        require(mach.regs[x.RDI] == BRIDGE_ADDR + 0x180, f"prune rdi={mach.regs[x.RDI]:#x}")
        require(mach.regs[x.RSI] == ALL_SET_ADDR, f"prune rsi={mach.regs[x.RSI]:#x}")
        keep = read_btreeset_keys(mach.regs[x.RSI])
        for k in list(dvs_ptrs.keys()):
            if k not in keep:
                del dvs_ptrs[k]
        counters["prune"] += 1

    def hook_dvp_pop(mach: x.Machine) -> None:
        out_slot = mach.regs[x.RDI]
        require(mach.regs[x.RSI] == BRIDGE_ADDR + 0x60, f"dvp_pop rsi={mach.regs[x.RSI]:#x}")
        require(mach.regs[x.RDX] == BRIDGE_ADDR + 0x1C0, f"dvp_pop rdx={mach.regs[x.RDX]:#x}")
        require(mach.regs[x.RCX] == CUR_TIME_ADDR, f"dvp_pop rcx={mach.regs[x.RCX]:#x}")
        counters["dvp_pop"] += 1
        idx = ev_index[0]
        if idx >= len(events_queue):
            # Write niche tag 6 at +0x48 for None
            mem.put_bytes(out_slot, bytes([poison_byte]) * 80)
            mem.write(out_slot + 0x48, 1, 6)
        else:
            ev = events_queue[idx]
            ev_index[0] = idx + 1
            last_event_idx[0] = idx
            d, s, ns = ev["ts"]
            ts_bytes = struct.pack("<iII", int(d), int(s), int(ns)) + bytes([poison_byte]) * 4
            ev_bytes = encode_eth_event_id(ev)
            mem.put_bytes(out_slot, ts_bytes + ev_bytes)
        mach.regs[x.RAX] = out_slot

    def hook_take_signers(mach: x.Machine) -> None:
        out_opt = mach.regs[x.RDI]
        require(mach.regs[x.RSI] == BRIDGE_ADDR + 0x18, f"take_signers rsi={mach.regs[x.RSI]:#x}")
        require(mach.regs[x.RCX] == ARG_ADDR, f"take_signers rcx={mach.regs[x.RCX]:#x}")
        require(mach.regs[x.R8] == 0x64BC8A8, f"take_signers loc={mach.regs[x.R8]:#x}")
        ev = events_queue[last_event_idx[0]]
        got_ev_bytes = mem.bytes_at(mach.regs[x.RDX], 64)
        require(got_ev_bytes == encode_eth_event_id(ev), "take_signers event copy mismatch")
        counters["take_signers"] += 1
        signers = ev["signers"]
        if signers is None:
            mem.put_bytes(out_opt, struct.pack("<QQQQ", 0, 0, 0, 0))
        else:
            s_root, s_height, s_len, _ = build_btreeset(
                mem, alloc, [str(s) for s in signers], int(ev["signers_height"]), poison_byte
            )
            mem.put_bytes(out_opt, struct.pack("<QQQQ", 1, s_root, s_height, s_len))
        mach.regs[x.RAX] = out_opt

    def hook_dvs_entry(mach: x.Machine) -> None:
        out_entry = mach.regs[x.RDI]
        require(mach.regs[x.RSI] == BRIDGE_ADDR + 0x180, f"dvs_entry rsi={mach.regs[x.RSI]:#x}")
        key20 = mem.bytes_at(mach.regs[x.RDX], 20)
        # Store key bytes inside the caller's stack Entry buffer (size >= 0x40 at 0xc8(%rsp)).
        mem.put_bytes(out_entry, key20)
        mach.regs[x.RAX] = out_entry

    def hook_dvs_or_default(mach: x.Machine) -> None:
        entry_ptr = mach.regs[x.RDI]
        key20 = mem.bytes_at(entry_ptr, 20)
        slot_ptr = dvs_ptrs.get(key20)
        if slot_ptr is None:
            slot_ptr = alloc.alloc(32, align=8)
            baseline_live.add(slot_ptr)  # owned by self.dvs after return
            mem.put_bytes(slot_ptr, struct.pack("<QQiII", 0, 0, 0, 0, 0) + bytes([poison_byte]) * 4)
            dvs_ptrs[key20] = slot_ptr
        mach.regs[x.RAX] = slot_ptr

    def hook_memcmp(mach: x.Machine) -> None:
        a = mem.bytes_at(mach.regs[x.RDI], mach.regs[x.RDX])
        b = mem.bytes_at(mach.regs[x.RSI], mach.regs[x.RDX])
        res = -1 if a < b else (1 if a > b else 0)
        mach.regs[x.RAX] = res & 0xFFFFFFFF

    def hook_sdallocx(mach: x.Machine) -> None:
        ptr = mach.regs[x.RDI]
        size = mach.regs[x.RSI]
        flags = mach.regs[x.RDX]
        require(flags == 0, f"sdallocx flags={flags}")
        alloc.free(ptr, size)

    def hook_panic_bounds(mach: x.Machine) -> None:
        raise x.Panicked(f"bounds_check idx={mach.regs[x.RDI]} len={mach.regs[x.RSI]} loc={mach.regs[x.RDX]:#x}")

    def hook_panic_loc(mach: x.Machine) -> None:
        raise x.Panicked(f"panic loc={mach.regs[x.RDI]:#x}")

    m.calls[prune_va] = hook_prune
    m.calls[0x57F2610] = hook_dvp_pop
    m.calls[0x53758A0] = hook_take_signers
    m.calls[0x4DC7930] = hook_dvs_entry
    m.calls[0x4DA4470] = hook_dvs_or_default

    if force_twin_oob_return:
        oob_slot = alloc.alloc(16, align=8)
        mem.write(oob_slot, 8, len(init_ctx_vals) + 7)
        m.real = m.real - {0x4EFF000}

        def hook_oob_find(mach: x.Machine) -> None:
            mach.regs[x.RAX] = oob_slot + 8

        m.calls[0x4EFF000] = hook_oob_find

    MEMCMP_TARGET = x.MARK_BASE + 0x100
    mem.statics[GLOB_DAT_MEMCMP_SLOT] = MEMCMP_TARGET
    mem.statics[0x64DF4A0] = RELATIVE_SLOTS[0x64DF4A0]
    mem.statics[0x64DF620] = RELATIVE_SLOTS[0x64DF620]
    mem.statics[0x64DF830] = RELATIVE_SLOTS[0x64DF830]
    mem.statics[0x64DF520] = RELATIVE_SLOTS[0x64DF520]
    mem.statics[0x64DF4C0] = RELATIVE_SLOTS[0x64DF4C0]

    m.slots[MEMCMP_TARGET] = hook_memcmp
    m.slots[RELATIVE_SLOTS[0x64DF4A0]] = hook_sdallocx
    m.slots[RELATIVE_SLOTS[0x64DF620]] = hook_panic_bounds
    m.slots[RELATIVE_SLOTS[0x64DF830]] = hook_panic_loc
    m.slots[RELATIVE_SLOTS[0x64DF520]] = hook_panic_loc
    m.slots[RELATIVE_SLOTS[0x64DF4C0]] = hook_panic_loc

    m.run(entry_va, {x.RDI: BRIDGE_ADDR, x.RSI: CUR_TIME_ADDR, x.RDX: ARG_ADDR, x.RCX: CTX_ADDR})

    # Verify zero leaked BTreeSet signer nodes (native 0x51dc470 freed every allocated signer node!).
    require(set(alloc.live.keys()) == baseline_live, f"leaked signer allocations: {set(alloc.live) ^ baseline_live}")

    # Read resulting lfd from Bridge2 + 0x1d8.
    lfd_d, lfd_s, lfd_ns = struct.unpack("<iII", mem.bytes_at(BRIDGE_ADDR + 0x1D8, 12))
    out_lfd = None if lfd_d == 0 else [lfd_d, lfd_s, lfd_ns]

    # Read resulting dvs in sorted key order.
    out_dvs = []
    for k in sorted(dvs_ptrs.keys()):
        raw = mem.bytes_at(dvs_ptrs[k], 28)
        nv, ne, ms_d, ms_s, ms_ns = struct.unpack("<QQiII", raw)
        out_dvs.append({
            "addr": k.hex(),
            "nv": nv,
            "ne": ne,
            "ms": None if ms_d == 0 else [ms_d, ms_s, ms_ns],
        })

    # Read resulting ctx IndexMap counters in insertion order.
    out_ctx_vals = []
    for idx, item in enumerate(init_ctx_vals):
        b_addr = entries_ptr + idx * IM_BUCKET_STRIDE
        got_key = mem.bytes_at(b_addr + IM_KEY_OFF, 20).hex()
        require(got_key == str(item["addr"]), "IndexMap key mutated")
        out_ctx_vals.append({
            "addr": got_key,
            "counter": mem.read(b_addr + IM_COUNTER_OFF, 8),
        })

    # Sanity check all_members was never modified.
    require(read_btreeset_keys(ALL_SET_ADDR) == {bytes.fromhex(a) for a in all_members_list}, "all_members mutated")

    result = {
        "expected_lfd": out_lfd,
        "expected_dvs": out_dvs,
        "expected_ctx_vals": out_ctx_vals,
        "expected_prune_calls": counters["prune"],
        "expected_dvp_pop_calls": counters["dvp_pop"],
        "expected_take_signers_calls": counters["take_signers"],
    }
    return result, m.steps, m.seen


def build_vector_specs() -> list[dict[str, object]]:
    """Comprehensive deterministic vector suite across BOTH twins (A & B), all branches & poison bytes."""
    t1 = [pack_date(2025, 1, 10), 1000, 111]
    t2 = [pack_date(2025, 1, 10), 2000, 222]
    t3 = [pack_date(2025, 1, 11), 3000, 333]
    t4 = [pack_date(2025, 1, 12), 4000, 444]
    t0 = [pack_date(2024, 12, 31), 86399, 999999999]

    # Addresses including a pair differing ONLY in byte 19 (kills memcmp len 20->19 & SipHash len 20->19!)
    a0 = addr_of(1)
    a1 = addr_of(2)
    a2 = addr_of(3)
    a3 = addr_of(4)
    a4 = addr_of(5)
    a5 = addr_of(6)
    a_lastbyte_lo = "0010" + "22" * 17 + "01"
    a_lastbyte_hi = "0010" + "22" * 17 + "02"
    a_first16_diff = "0011" + "22" * 17 + "01"
    a_stale = addr_of(99)
    a_extra_signer = addr_of(100)

    def ev(seed: int, ts: list[int], tag: int, signers: list[str] | None, height: int = 0) -> dict[str, object]:
        return {
            "ts": ts,
            "block_number": 10000 + seed,
            "t": 500 + seed,
            "event_tag": tag,
            "log_index": seed,
            "tx_hash": tx_hash_of(seed),
            "signers": signers,
            "signers_height": height,
        }

    # Base scenario templates (instantiated for BOTH Twin A and Twin B).
    templates: list[tuple[str, dict[str, object]]] = [
        ("empty-dvp-prunes-dvs", {
            "poison_byte": 0xA5,
            "initial_lfd": t0,
            "initial_dvs": [
                {"addr": a0, "nv": 3, "ne": 5, "ms": None},
                {"addr": a_stale, "nv": 9, "ne": 9, "ms": t0},
            ],
            "all_members": [a0, a1],
            "all_members_height": 0,
            "initial_ctx_vals": [{"addr": a0, "counter": 10}],
            "hash_keys": [0x1122334455667788, 0x99AABBCCDDEEFF00],
            "events": [],
        }),
        ("event-none-updates-lfd-only", {
            "poison_byte": 0x00,
            "initial_lfd": None,
            "initial_dvs": [{"addr": a0, "nv": 2, "ne": 4, "ms": t0}],
            "all_members": [a0, a1],
            "all_members_height": 0,
            "initial_ctx_vals": [{"addr": a0, "counter": 7}, {"addr": a1, "counter": 5}],
            "hash_keys": [0x0102030405060708, 0x0F0E0D0C0B0A0908],
            "events": [ev(1, t1, 0, None)],
        }),
        ("empty-signers-all-miss", {
            "poison_byte": 0xCC,
            "initial_lfd": None,
            "initial_dvs": [
                {"addr": a0, "nv": 1, "ne": 1, "ms": None},
                {"addr": a1, "nv": 0, "ne": 2, "ms": t0},
            ],
            "all_members": [a0, a1, a2],
            "all_members_height": 0,
            "initial_ctx_vals": [{"addr": a0, "counter": 4}, {"addr": a1, "counter": 4}],
            "hash_keys": [0xDEADBEEFCAFEBABE, 0x0123456789ABCDEF],
            "events": [ev(2, t1, 0, [])],
        }),
        ("empty-all-members-decrements-ctx", {
            "poison_byte": 0xA5,
            "initial_lfd": None,
            "initial_dvs": [{"addr": a_stale, "nv": 4, "ne": 4, "ms": None}],
            "all_members": [],
            "all_members_height": 0,
            "initial_ctx_vals": [{"addr": a0, "counter": 5}, {"addr": a1, "counter": 1}],
            "hash_keys": [0x4242424242424242, 0x2424242424242424],
            "events": [ev(3, t1, 1, [a0, a1])],
        }),
        ("ctx-len-0-skip", {
            "poison_byte": 0x00,
            "initial_lfd": None,
            "initial_dvs": [],
            "all_members": [a0, a1],
            "all_members_height": 0,
            "initial_ctx_vals": [],
            "hash_keys": [0x1, 0x2],
            "events": [ev(4, t1, 2, [a0])],
        }),
        ("ctx-len-1-fastpath-hit-and-miss", {
            "poison_byte": 0xCC,
            "initial_lfd": None,
            "initial_dvs": [],
            "all_members": [a_lastbyte_lo, a_lastbyte_hi, a_first16_diff],
            "all_members_height": 0,
            "initial_ctx_vals": [{"addr": a_lastbyte_lo, "counter": 10}],
            "hash_keys": [0xAAAA5555AAAA5555, 0x5555AAAA5555AAAA],
            "events": [
                # First event: signers miss on byte 19 AND on first 16 bytes
                ev(5, t1, 0, [a_lastbyte_hi, a_first16_diff]),
                # Second event: signer hits exact len==1 entry
                ev(6, t2, 0, [a_lastbyte_lo]),
            ],
        }),
        ("ctx-len-2plus-siphash-and-lastbyte-distinction", {
            "poison_byte": 0xA5,
            "initial_lfd": None,
            "initial_dvs": [],
            "all_members": [a_lastbyte_lo, a_lastbyte_hi, a2],
            "all_members_height": 0,
            "initial_ctx_vals": [
                {"addr": a_lastbyte_lo, "counter": 9},
                {"addr": a_lastbyte_hi, "counter": 11},
                {"addr": a2, "counter": 2},
            ],
            "hash_keys": [0x13579BDF2468ACE0, 0xFEDCBA9876543210],
            "events": [ev(7, t1, 3, [a_lastbyte_hi, a_extra_signer])],
        }),
        ("counter-saturation-0-1-2-3-max", {
            "poison_byte": 0x00,
            "initial_lfd": None,
            "initial_dvs": [],
            "all_members": [a0, a1, a2, a3, a4],
            "all_members_height": 0,
            "initial_ctx_vals": [
                {"addr": a0, "counter": 0},
                {"addr": a1, "counter": 1},
                {"addr": a2, "counter": 2},
                {"addr": a3, "counter": 3},
                {"addr": a4, "counter": (1 << 64) - 1},
            ],
            "hash_keys": [0xABCDEF0123456789, 0x9876543210FEDCBA],
            "events": [ev(8, t1, 4, [a0, a1, a2, a3, a4])],
        }),
        ("dvs-nv-ne-saturation-and-ms-preserve-clear", {
            "poison_byte": 0xCC,
            "initial_lfd": t0,
            "initial_dvs": [
                {"addr": a0, "nv": (1 << 64) - 1, "ne": (1 << 64) - 1, "ms": t0},
                {"addr": a1, "nv": 5, "ne": (1 << 64) - 1, "ms": t0},
                {"addr": a2, "nv": 0, "ne": 0, "ms": None},
            ],
            "all_members": [a0, a1, a2, a3],
            "all_members_height": 0,
            "initial_ctx_vals": [{"addr": a0, "counter": 6}, {"addr": a3, "counter": 4}],
            "hash_keys": [0x7777777777777777, 0x8888888888888888],
            "events": [ev(9, t2, 5, [a0, a3])],
        }),
        ("multi-event-sequence-mixed-none-and-recovery", {
            "poison_byte": 0xA5,
            "initial_lfd": None,
            "initial_dvs": [
                {"addr": a0, "nv": 1, "ne": 2, "ms": t0},
                {"addr": a_stale, "nv": 10, "ne": 10, "ms": None},
            ],
            "all_members": [a0, a1, a2],
            "all_members_height": 0,
            "initial_ctx_vals": [
                {"addr": a0, "counter": 5},
                {"addr": a1, "counter": 3},
                {"addr": a2, "counter": 2},
            ],
            "hash_keys": [0x3141592653589793, 0x2718281828459045],
            "events": [
                ev(10, t1, 0, [a0]),
                ev(11, t2, 0, None),
                ev(12, t3, 0, [a2]),
                ev(13, t4, 0, [a1, a2]),
            ],
        }),
        ("btree-height-1-multi-leaf-and-contains-descent", {
            "poison_byte": 0x00,
            "initial_lfd": None,
            "initial_dvs": [],
            "all_members": [a0, a1, a2, a3, a4, a5, addr_of(7), addr_of(8), addr_of(9)],
            "all_members_height": 1,
            "initial_ctx_vals": [
                {"addr": addr_of(k), "counter": 20 + k} for k in range(1, 20)
            ],
            "hash_keys": [0x1020304050607080, 0x8070605040302010],
            "events": [
                # Signers height=1 with 5 distinct keys (3 leaves), missing a0 (< leftmost), a2/addr_of(7) (mid), addr_of(9) (> rightmost)
                ev(14, t1, 0, [a1, a3, a4, a5, addr_of(8)], height=1),
            ],
        }),
        ("btree-height-2-remainder-descent", {
            "poison_byte": 0xCC,
            "initial_lfd": None,
            "initial_dvs": [],
            "all_members": [a0, a1, a2, a3, a4],
            "all_members_height": 2,
            "initial_ctx_vals": [{"addr": a0, "counter": 8}, {"addr": a2, "counter": 8}, {"addr": a4, "counter": 8}],
            "hash_keys": [0xCAFE0000BABE0000, 0x0000CAFE0000BABE],
            "events": [ev(15, t1, 0, [a0, a2, a4], height=2)],
        }),
        ("btree-height-8-exact-unroll-8x", {
            "poison_byte": 0xA5,
            "initial_lfd": None,
            "initial_dvs": [],
            "all_members": [a0, a1, a2, a3],
            "all_members_height": 8,
            "initial_ctx_vals": [{"addr": a0, "counter": 10}, {"addr": a1, "counter": 10}, {"addr": a3, "counter": 10}],
            "hash_keys": [0x8888111122223333, 0x4444555566667777],
            "events": [ev(16, t1, 0, [a0, a1, a3], height=8)],
        }),
        ("btree-height-9-remainder-plus-unroll-8x", {
            "poison_byte": 0x00,
            "initial_lfd": None,
            "initial_dvs": [],
            "all_members": [a0, a1, a2, a3],
            "all_members_height": 9,
            "initial_ctx_vals": [{"addr": a1, "counter": 12}, {"addr": a2, "counter": 12}, {"addr": a3, "counter": 12}],
            "hash_keys": [0x9999111122223333, 0x4444555566668888],
            "events": [ev(17, t1, 0, [a1, a2, a3], height=9)],
        }),
        ("large-indexmap-34-entries-multigroup-probe", {
            "poison_byte": 0xCC,
            "initial_lfd": None,
            "initial_dvs": [],
            "all_members": [addr_of(k) for k in range(1, 9)],
            "all_members_height": 1,
            "initial_ctx_vals": [{"addr": addr_of(k), "counter": 100 + k} for k in range(1, 35)],
            "hash_keys": [0x55AA33CC11EE7799, 0x9977EE11CC33AA55],
            "events": [ev(18, t1, 0, [addr_of(1), addr_of(4), addr_of(8), addr_of(25), addr_of(34), addr_of(99)], height=1)],
        }),
    ]

    # Poison-independence triplet on the richest scenario for Twin A & Twin B.
    poison_check_base = templates[9][1]
    specs: list[dict[str, object]] = []
    idx = 1
    for twin in ("A", "B"):
        entry_va = TWIN_A if twin == "A" else TWIN_B
        ctx_off = 0x14D8 if twin == "A" else 0x968
        for name, cfg in templates:
            specs.append({
                "id": f"V{idx:02d}",
                "twin": twin,
                "entry_va": f"{entry_va:#x}",
                "ctx_indexmap_offset": f"{ctx_off:#x}",
                "desc": f"twin_{twin}_{name}",
                **cfg,
            })
            idx += 1
        # Add 0x00 and 0xCC poison twins of scenario 9 (which already ran with 0xA5)
        for pb in (0x00, 0xCC):
            c = dict(poison_check_base)
            c["poison_byte"] = pb
            specs.append({
                "id": f"V{idx:02d}",
                "twin": twin,
                "entry_va": f"{entry_va:#x}",
                "ctx_indexmap_offset": f"{ctx_off:#x}",
                "desc": f"twin_{twin}_poison_check_0x{pb:02x}",
                **c,
            })
            idx += 1
    return specs


# Surgical ELF mutants: EVERY mutant is verified by GNU objdump before & after patching
# and MUST be killed PURELY SEMANTICALLY (fault_kills == 0).
ELF_MUTANTS: list[tuple[str, int, bytes, bytes, str, str, str, str]] = [
    # (id, va, orig, patch, vector_id, expect_orig_re, expect_mut_re, desc)
    (
        "E01", 0x5AFF012, bytes.fromhex("4883e902"), bytes.fromhex("4883e901"), "V08",
        r"sub\s+\$0x2,%rcx", r"sub\s+\$0x1,%rcx",
        "Twin A signer counter decrement 2 -> 1",
    ),
    (
        "E02", 0x5AFF9E2, bytes.fromhex("4883e902"), bytes.fromhex("4883e903"), "V25",
        r"sub\s+\$0x2,%rcx", r"sub\s+\$0x3,%rcx",
        "Twin B signer counter decrement 2 -> 3",
    ),
    (
        "E03", 0x5AFF01B, bytes.fromhex("480f43d1"), bytes.fromhex("480f42d1"), "V08",
        r"cmovae\s+%rcx,%rdx", r"cmovb\s+%rcx,%rdx",
        "Twin A counter saturating_sub cmovae -> cmovb",
    ),
    (
        "E04", 0x5AFF9EB, bytes.fromhex("480f43d1"), bytes.fromhex("480f42d1"), "V25",
        r"cmovae\s+%rcx,%rdx", r"cmovb\s+%rcx,%rdx",
        "Twin B counter saturating_sub cmovae -> cmovb",
    ),
    (
        "E05", 0x5AFF57E, bytes.fromhex("48c7c1ffffffff"), bytes.fromhex("48c7c100000000"), "V09",
        r"mov\s+\$0xffffffffffffffff,%rcx", r"mov\s+\$0x0,%rcx",
        "Twin A dvs.ne saturation clamp u64::MAX -> 0",
    ),
    (
        "E06", 0x5AFF32B, bytes.fromhex("48c7c1ffffffff"), bytes.fromhex("48c7c100000000"), "V09",
        r"mov\s+\$0xffffffffffffffff,%rcx", r"mov\s+\$0x0,%rcx",
        "Twin A dvs.nv saturation clamp u64::MAX -> 0",
    ),
    (
        "E07", 0x5AFF33E, bytes.fromhex("c7421000000000"), bytes.fromhex("c7421001000000"), "V09",
        r"movl\s+\$0x0,0x10\(%rdx\)", r"movl\s+\$0x1,0x10\(%rdx\)",
        "Twin A signed clears dvs.ms 0 -> 1",
    ),
    (
        "E08", 0x5AFFD0E, bytes.fromhex("c7421000000000"), bytes.fromhex("c7421001000000"), "V26",
        r"movl\s+\$0x0,0x10\(%rdx\)", r"movl\s+\$0x1,0x10\(%rdx\)",
        "Twin B signed clears dvs.ms 0 -> 1",
    ),
    (
        "E09", 0x5AFF659, bytes.fromhex("0f85e6fcffff"), bytes.fromhex("0f84e6fcffff"), "V09",
        r"jne\s+0x5aff345", r"je\s+0x5aff345",
        "Twin A missed dvs.ms.is_none() branch jne -> je",
    ),
    (
        "E10", 0x5B00029, bytes.fromhex("0f85e6fcffff"), bytes.fromhex("0f84e6fcffff"), "V26",
        r"jne\s+0x5affd15", r"je\s+0x5affd15",
        "Twin B missed dvs.ms.is_none() branch jne -> je",
    ),
    (
        "E11", 0x5AFF225, bytes.fromhex("3dffff0000"), bytes.fromhex("3dfe000000"), "V06",
        r"cmp\s+\$0xffff,%eax", r"cmp\s+\$0xfe,%eax",
        "Twin A IndexMap len==1 SIMD mask 0xffff -> 0xfe",
    ),
    (
        "E12", 0x5AFF5E9, bytes.fromhex("ba14000000"), bytes.fromhex("ba13000000"), "V07",
        r"mov\s+\$0x14,%edx", r"mov\s+\$0x13,%edx",
        "Twin A signers.contains memcmp len 20 -> 19",
    ),
    (
        "E13", 0x4EF45CC, bytes.fromhex("ba14000000"), bytes.fromhex("ba13000000"), "V07",
        r"mov\s+\$0x14,%edx", r"mov\s+\$0x13,%edx",
        "SipHash H160 byte length 20 -> 19",
    ),
    (
        "E14", 0x5AFEE56, bytes.fromhex("80bc249801000006"), bytes.fromhex("80bc249801000000"), "V02",
        r"cmpb\s+\$0x6,0x198\(%rsp\)", r"cmpb\s+\$0x0,0x198\(%rsp\)",
        "Twin A initial dvp None niche tag 6 -> 0",
    ),
]

RUST_MUTANTS: list[tuple[str, str, str, str]] = [
    (
        "R01",
        "    dvs.retain(|addr, _| all_members.contains(addr));\n",
        "    // mutated: omit dvs.retain\n",
        "omit initial dvs.retain prune before dvp loop",
    ),
    (
        "R02",
        "        let signers_opt = take_deposit_signers(&event);\n        *lfd = Some(ts);\n\n        if let Some(signers) = signers_opt {\n",
        "        let signers_opt = take_deposit_signers(&event);\n\n        if let Some(signers) = signers_opt {\n            *lfd = Some(ts);\n",
        "skip lfd update when take_deposit_signers returns None",
    ),
    (
        "R03",
        "pub const BRIDGE_STATS_SIGNER_COUNTER_DECREMENT: u64 = 2;",
        "pub const BRIDGE_STATS_SIGNER_COUNTER_DECREMENT: u64 = 1;",
        "change signer counter decrement 2 -> 1",
    ),
    (
        "R04",
        "*counter = counter.saturating_sub(BRIDGE_STATS_SIGNER_COUNTER_DECREMENT);",
        "*counter = counter.wrapping_sub(BRIDGE_STATS_SIGNER_COUNTER_DECREMENT);",
        "replace saturating_sub with wrapping_sub on validator counter",
    ),
    (
        "R05",
        "entry.ne = entry.ne.saturating_add(1);",
        "entry.ne = entry.ne.wrapping_add(1);",
        "replace saturating_add with wrapping_add on dvs.ne",
    ),
    (
        "R06",
        "entry.nv = entry.nv.saturating_add(1);",
        "entry.nv = entry.nv.wrapping_add(1);",
        "replace saturating_add with wrapping_add on dvs.nv",
    ),
    (
        "R07",
        "entry.ms = None;",
        "let _ = &mut entry.ms;",
        "omit clearing dvs.ms when member signed",
    ),
    (
        "R08",
        "                } else if entry.ms.is_none() {\n                    entry.ms = Some(ts);\n                }",
        "                } else {\n                    entry.ms = Some(ts);\n                }",
        "overwrite existing dvs.ms on subsequent misses",
    ),
    (
        "R09",
        "if signers.contains(&addr) {",
        "if !signers.contains(&addr) {",
        "invert signers.contains polarity in dvs update",
    ),
    (
        "R10",
        "pub const BRIDGE_STATS_CTX_INDEXMAP_OFFSET_B: usize = 0x968;",
        "pub const BRIDGE_STATS_CTX_INDEXMAP_OFFSET_B: usize = 0x14d8;",
        "corrupt Twin B context IndexMap offset 0x968 -> 0x14d8",
    ),
]


def verify_static_facts(image: x.Image) -> None:
    print(f"binary sha256={x.SHA256} ok")

    # 1. Verify ALL 15 FDE extents via BOTH tools/x86_115.py AND GNU readelf -wf.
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
        f"twin_a={TWIN_A:#x}..{TWIN_A + TWIN_SIZE:#x} ({TWIN_SIZE} B) "
        f"twin_b={TWIN_B:#x}..{TWIN_B + TWIN_SIZE:#x} ({TWIN_SIZE} B) ok"
    )

    # 2. Verify Twin A vs Twin B instruction-level structural identity & exact 5 ctx offsets.
    insns_a = x.decode_range(image, TWIN_A, TWIN_A + TWIN_SIZE)
    insns_b = x.decode_range(image, TWIN_B, TWIN_B + TWIN_SIZE)
    require(len(insns_a) == 518 and len(insns_b) == 518, f"expected 518 insns, got {len(insns_a)}/{len(insns_b)}")

    raw_a = bytes(image.blob[image.offset(TWIN_A):image.offset(TWIN_A) + TWIN_SIZE])
    raw_b = bytes(image.blob[image.offset(TWIN_B):image.offset(TWIN_B) + TWIN_SIZE])
    diff_bytes = sum(1 for p, q in zip(raw_a, raw_b) if p != q)
    require(diff_bytes == 60, f"expected 60 differing bytes between twins, got {diff_bytes}")

    ctx_diffs = []
    pos_only = 0
    for ia, ib in zip(insns_a, insns_b):
        require(ia.op == ib.op and ia.size == ib.size and (ia.va - TWIN_A) == (ib.va - TWIN_B),
                f"twin shape mismatch at +{ia.va - TWIN_A:#x}")
        if ia.data == ib.data:
            continue
        if ia.op in ("call", "jmp", "jcc") or ia.rip_at is not None:
            pos_only += 1
            continue
        # Must be one of the 5 context IndexMap offset instructions (disp or imm).
        if ia.b and ia.b[0] == "m" and ib.b and ib.b[0] == "m" and ia.b[4] != ib.b[4]:
            ctx_diffs.append((ia.va - TWIN_A, ia.b[4], ib.b[4]))
        elif ia.b and ia.b[0] == "i" and ib.b and ib.b[0] == "i" and ia.b[1] != ib.b[1]:
            ctx_diffs.append((ia.va - TWIN_A, ia.b[1], ib.b[1]))
        else:
            require(False, f"unexplained twin diff at +{ia.va - TWIN_A:#x}: {ia.op} {ia.data.hex()} vs {ib.data.hex()}")
    require(ctx_diffs == EXPECTED_CTX_OFFSET_DIFFS, f"ctx offset diffs mismatch: {ctx_diffs}")

    # Verify caller call sites: 0x54b3e09 -> Twin A, 0x54c03d3 -> Twin B.
    mach = x.Machine(image)
    call_a = x.decode(mach.read_code, 0x54B3E09)
    call_b = x.decode(mach.read_code, 0x54C03D3)
    require(call_a.op == "call" and call_a.target == TWIN_A, "caller A call site mismatch")
    require(call_b.op == "call" and call_b.target == TWIN_B, "caller B call site mismatch")

    # Verify retain twins 0x4de2a50 vs 0x4de15e0 (937 B, 201 insns, differing only in call targets).
    ra = x.decode_range(image, 0x4DE2A50, 0x4DE2DF9)
    rb = x.decode_range(image, 0x4DE15E0, 0x4DE1989)
    require(len(ra) == 201 and len(rb) == 201, "retain twin insn count mismatch")
    for ia, ib in zip(ra, rb):
        require(ia.op == ib.op and ia.size == ib.size, "retain twin shape mismatch")
        if ia.data != ib.data:
            require(ia.op == "call", f"unexpected retain diff op={ia.op} at {ia.va:#x}")
    print(
        f"twin_diff insns=518 diff_bytes={diff_bytes} pos_only={pos_only} "
        f"ctx_offsets={len(ctx_diffs)} callers=(0x54b3e09,0x54c03d3) retain_twins=201/201 ok"
    )

    # 3. Verify RELATIVE slots, GLOB_DAT memcmp, Location records, and rodata anchor.
    rel = image.relative()
    for slot, target in RELATIVE_SLOTS.items():
        require(rel.get(slot) == target, f"RELATIVE {slot:#x} expected {target:#x}, got {rel.get(slot)}")

    dynsym = image.named[".dynsym"]
    dynstr = image.named[".dynstr"]
    memcmp_ok = False
    for slot, kind, _add, sym_idx in image.relocations():
        if slot == GLOB_DAT_MEMCMP_SLOT and kind == 6:
            st_name, = struct.unpack_from("<I", image.blob, dynsym["offset"] + sym_idx * 24)
            end = image.blob.index(0, dynstr["offset"] + st_name)
            name = image.blob[dynstr["offset"] + st_name:end].decode()
            memcmp_ok = name == "memcmp"
            break
    require(memcmp_ok, f"GLOB_DAT slot {GLOB_DAT_MEMCMP_SLOT:#x} is not memcmp")

    for loc_va, expected_loc in LOCATION_RECORDS.items():
        got = image.location(loc_va, rel)
        require(got == expected_loc, f"Location {loc_va:#x}: got {got}, expected {expected_loc}")

    got_max = struct.unpack_from("<iII", image.blob, image.offset(RODATA_NAIVE_DATETIME_MAX_VA))
    require(got_max == RODATA_NAIVE_DATETIME_MAX, f"rodata NaiveDateTime::MAX mismatch: {got_max}")
    print(
        f"anchors relative={len(RELATIVE_SLOTS)} got_memcmp={GLOB_DAT_MEMCMP_SLOT:#x} "
        f"locations={len(LOCATION_RECORDS)} rodata_max={RODATA_NAIVE_DATETIME_MAX_VA:#x} ok"
    )


def verify_instruction_coverage(image: x.Image, all_seen: set[int]) -> tuple[int, int]:
    """Assert 100% of reachable non-pad/non-unwind instructions executed in BOTH twins."""
    counts = []
    for label, base in (("twin_a", TWIN_A), ("twin_b", TWIN_B)):
        rows = x.decode_range(image, base, base + TWIN_SIZE)
        reachable = []
        nops = 0
        tail = 0
        inv_unreach = 0
        for r in rows:
            off = r.va - base
            if r.op == "nop" or (r.op == "xchg" and r.data == b"\x66\x90"):
                nops += 1
                continue
            if off >= PANIC_UNWIND_START_OFFSET or off == PANIC_JUMP_OFFSET_A:
                tail += 1
                continue
            if off in UNREACHABLE_INVARIANT_OFFSETS_A:
                inv_unreach += 1
                continue
            reachable.append(r.va)
        missed = [va for va in reachable if va not in all_seen]
        require(
            not missed,
            f"{label}: {len(missed)} reachable instructions not executed: {[hex(v) for v in missed[:10]]}",
        )
        require(nops == 25 and tail == 24 and inv_unreach == 5 and len(reachable) == REACHABLE_NORMAL_INSNS,
                f"{label}: unexpected partition nops={nops} tail={tail} inv={inv_unreach} reach={len(reachable)}")
        counts.append(len(reachable))
    return counts[0], counts[1]


def verify_poison_independence(rows: list[dict[str, object]]) -> None:
    """Confirm identical semantic outputs across 0xA5, 0x00, 0xCC caller-buffer fills for BOTH twins."""
    by_desc = {str(r["desc"]): r for r in rows}
    keys = ("expected_lfd", "expected_dvs", "expected_ctx_vals", "expected_prune_calls",
            "expected_dvp_pop_calls", "expected_take_signers_calls")
    for twin in ("A", "B"):
        base = by_desc[f"twin_{twin}_multi-event-sequence-mixed-none-and-recovery"]
        p00 = by_desc[f"twin_{twin}_poison_check_0x00"]
        pcc = by_desc[f"twin_{twin}_poison_check_0xcc"]
        require(base["poison_byte"] == 0xA5 and p00["poison_byte"] == 0x00 and pcc["poison_byte"] == 0xCC,
                "poison_byte tagging mismatch")
        for k in keys:
            require(base[k] == p00[k] == pcc[k], f"twin_{twin} poison divergence on {k}")
    print("poison_independence fills=(0xA5,0x00,0xCC) twins=(A,B) ok")


def verify_panic_and_unwind_paths(image: x.Image, rows_by_id: dict[str, dict[str, object]]) -> None:
    """Exercise hashbrown bounds-check panic (0x649e948), twin bounds-check panic (0x649e930), and unwind drop."""
    # 1. Corrupted hashbrown bucket index >= entries.len -> panic at indexmap/src/map/core.rs:59:35 (0x649e948).
    for label, vid in (("twin_a", "V07"), ("twin_b", "V24")):
        try:
            emulate_vector(image, rows_by_id[vid], corrupt_oob_index=True)
        except x.Panicked as exc:
            msg = str(exc)
            require("loc=0x649e948" in msg, f"{label} hashbrown bounds panic wrong location: {msg}")
        else:
            require(False, f"{label} hashbrown bounds panic did not fire")

    # 2. Twin bounds-check panic at 0x5aff2a3->0x5aff785 / 0x5affc73->0x5b00155 -> indexmap/src/map.rs:820:30 (0x649e930).
    for label, vid in (("twin_a", "V07"), ("twin_b", "V24")):
        try:
            emulate_vector(image, rows_by_id[vid], force_twin_oob_return=True)
        except x.Panicked as exc:
            msg = str(exc)
            require("loc=0x649e930" in msg, f"{label} twin bounds panic wrong location: {msg}")
        else:
            require(False, f"{label} twin bounds panic did not fire")

    # 3. Native unwind cleanup: drop_in_place::<BTreeSet<H160>> (0x5242510) frees multi-level BTreeSet cleanly.
    m = x.Machine(image)
    m.real = frozenset({0x51DC470})
    m.memory.reset()
    alloc = HeapAllocator()
    keys = [addr_of(k) for k in range(1, 7)]
    root, height, length, nodes = build_btreeset(m.memory, alloc, keys, height=2, poison_byte=0xA5)
    set_ptr = x.HEAP_BASE + 0x200
    m.memory.put_bytes(set_ptr, struct.pack("<QQQ", root, height, length))
    freed = []

    def hook_free(mach: x.Machine) -> None:
        freed.append((mach.regs[x.RDI], mach.regs[x.RSI]))
        alloc.free(mach.regs[x.RDI], mach.regs[x.RSI])

    m.memory.statics[0x64DF4A0] = RELATIVE_SLOTS[0x64DF4A0]
    m.slots[RELATIVE_SLOTS[0x64DF4A0]] = hook_free
    m.run(0x5242510, {x.RDI: set_ptr})
    require(len(alloc.live) == 0 and len(freed) == len(nodes),
            f"unwind drop leaked nodes: live={len(alloc.live)} freed={len(freed)}/{len(nodes)}")
    print(
        f"panic_and_unwind hashbrown_loc=0x649e948 twin_bounds_loc=0x649e930 (A+B) "
        f"native_drop=0x5242510 freed={len(freed)}/{len(nodes)} ok"
    )


def disassemble_insn_with_objdump(objdump: str, raw_bytes: bytes, va: int) -> str:
    """Disassemble a single raw x86-64 instruction via GNU objdump -D -b binary -m i386:x86-64."""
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
    sem_keys = ("expected_lfd", "expected_dvs", "expected_ctx_vals", "expected_prune_calls",
                "expected_dvp_pop_calls", "expected_take_signers_calls")
    fault_kills = 0
    objdump_verified = 0

    for mid, va, orig, patch, vid, orig_re, mut_re, desc in ELF_MUTANTS:
        require(len(orig) == len(patch) and orig != patch, f"{mid}: invalid patch lengths")
        off = image.offset(va)
        actual = bytes(image.blob[off:off + len(orig)])
        require(actual == orig, f"{mid}: ELF bytes at {va:#x} are {actual.hex()}, expected {orig.hex()}")

        # Verify exact instruction disassembly BEFORE and AFTER patching with GNU objdump.
        orig_asm = disassemble_insn_with_objdump(objdump, orig, va)
        mut_asm = disassemble_insn_with_objdump(objdump, patch, va)
        require(re.search(orig_re, orig_asm) is not None, f"{mid}: orig objdump mismatch: {orig_asm}")
        require(re.search(mut_re, mut_asm) is not None, f"{mid}: mut objdump mismatch: {mut_asm}")
        objdump_verified += 1

        patches = {va + i: patch[i] for i in range(len(patch))}
        vec = rows_by_id[vid]
        expected = {k: vec[k] for k in sem_keys}
        try:
            mutated, _, _ = emulate_vector(image, vec, patches=patches)
        except Exception as exc:
            fault_kills += 1
            require(False, f"{mid}: ELF mutant faulted instead of semantic kill: {exc}")
        require(mutated != expected, f"{mid}: ELF mutant did not change semantic output on {vid}")
        print(f"elf_mutant {mid} va={va:#x} vector={vid} killed=semantic objdump=ok ({desc})")

    require(fault_kills == 0, f"expected fault_kills=0, got {fault_kills}")
    print(
        f"elf_mutants killed={len(ELF_MUTANTS)}/{len(ELF_MUTANTS)} "
        f"fault_kills={fault_kills} objdump_verified={objdump_verified}/{len(ELF_MUTANTS)} ok"
    )


def verify_rust_mutants() -> None:
    """Run baseline + 10 surgical Rust mutants on an isolated tempdir copy of src/bridge."""
    src_stats = CRATE_DIR / "src" / "stats.rs"
    orig_src = src_stats.read_text(encoding="utf-8")

    with tempfile.TemporaryDirectory(prefix="bridge-stats-rust-mut-") as tmp:
        tmp_root = pathlib.Path(tmp)
        iso_crate = tmp_root / "bridge"
        shutil.copytree(CRATE_DIR, iso_crate)

        # Rewrite relative path deps in Cargo.toml & include_str! in test so the isolated copy
        # compiles cleanly against the workspace crates and packet vectors.jsonl.
        cargo_toml = iso_crate / "Cargo.toml"
        toml_text = cargo_toml.read_text(encoding="utf-8")
        toml_text = toml_text.replace('path = "../', f'path = "{(ROOT / "src").as_posix()}/')
        cargo_toml.write_text(toml_text, encoding="utf-8")

        iso_test = iso_crate / "tests" / f"{RUST_TEST_NAME}.rs"
        test_text = iso_test.read_text(encoding="utf-8")
        test_text = test_text.replace(
            '"../../../research/work-items/RE-011-i3917-bridge-stats-emulation-115/vectors.jsonl"',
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

        mut_file = iso_crate / "src" / "stats.rs"
        for mid, target, repl, desc in RUST_MUTANTS:
            require(orig_src.count(target) == 1, f"{mid}: target snippet must occur once in stats.rs")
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
    parser = argparse.ArgumentParser(description="RE-011 #3917 offline #115 Bridge2 statistics twins verifier")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="verify FDEs, coverage, vectors, ELF & Rust mutants")
    mode.add_argument("--write", action="store_true", help="regenerate vectors.jsonl from #115 emulation")
    args = parser.parse_args(argv)

    self_test_require()
    image = x.load_image()
    verify_static_facts(image)

    rows, all_seen, hit_fdes = generate_rows(image)
    require(hit_fdes == set(EXECUTED_NORMAL_FDES), f"executed FDE set mismatch: {hit_fdes ^ set(EXECUTED_NORMAL_FDES)}")
    cov_a, cov_b = verify_instruction_coverage(image, all_seen)
    rendered = format_jsonl(rows)

    if args.write:
        VECTORS_PATH.write_text(rendered, encoding="utf-8")
        digest = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
        print(
            f"wrote {VECTORS_PATH.name} vectors={len(rows)} "
            f"cov_a={cov_a}/{REACHABLE_NORMAL_INSNS} cov_b={cov_b}/{REACHABLE_NORMAL_INSNS} sha256={digest}"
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
        f"total_steps={total_steps} sha256={digest} ok"
    )

    verify_poison_independence(rows)
    rows_by_id = {str(r["id"]): r for r in rows}
    verify_panic_and_unwind_paths(image, rows_by_id)
    verify_elf_mutants(image, rows_by_id)
    verify_rust_mutants()
    print(
        f"summary status=PASS vectors={len(rows)} "
        f"cov_a={cov_a}/{REACHABLE_NORMAL_INSNS} cov_b={cov_b}/{REACHABLE_NORMAL_INSNS} "
        f"elf_mutants={len(ELF_MUTANTS)} fault_kills=0 objdump_verified={len(ELF_MUTANTS)}/{len(ELF_MUTANTS)} "
        f"rust_mutants={len(RUST_MUTANTS)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
