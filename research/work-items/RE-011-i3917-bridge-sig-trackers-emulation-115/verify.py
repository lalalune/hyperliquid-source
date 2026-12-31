#!/usr/bin/env python3
"""Offline #115 emulation & parity verifier for the Bridge Signature Tracker Pair:

- Entry A: 0x368b9d0 [0x368b9d0, 0x368c5ab) (3,035 B) — Epoch signature tracker (owner +0x128)
- Entry B: 0x368c5b0 [0x368c5b0, 0x368d379) (3,529 B) — Withdrawal signature tracker (owner +0xb8)

Never executes the target ELF. Interprets real #115 x86-64 machine code via tools/x86_115.py.
"""

from __future__ import annotations

if not __debug__:
    raise SystemExit("verify.py must not be run with -O / PYTHONOPTIMIZE")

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

PACKET_DIR = pathlib.Path(__file__).resolve().parent
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

VECTORS_PATH = PACKET_DIR / "vectors.jsonl"
CRATE_DIR = ROOT / "src" / "bridge"
RUST_TEST_NAME = "bridge_sig_trackers_emulation_115"

# ---------------------------------------------------------------------------
# Verified #115 addresses, FDE extents, and anchors
# ---------------------------------------------------------------------------

ENTRY_A = 0x368B9D0
ENTRY_A_END = 0x368C5AB  # 3,035 B
ENTRY_B = 0x368C5B0
ENTRY_B_END = 0x368D379  # 3,529 B

TREE_TAG = 0x8000000000000000
NO_DECISION_SENTINEL = 0x8000000000000001

# Verified against BOTH tools/x86_115.py AND GNU readelf -wf.
FDES: dict[int, tuple[int, str]] = {
    # Primary targets (natively executed)
    0x368B9D0: (0x368C5AB, "Entry A: Epoch signature tracker (u64 -> (), owner+0x128)"),
    0x368C5B0: (0x368D379, "Entry B: Withdrawal signature tracker (BridgeRequestKey -> [u8;32], owner+0xb8)"),
    # Natively executed search, clone, and outstanding-vote helpers
    0x4551810: (0x455192B, "flat VecDeque binary_search u64 epoch in staking history"),
    0x4559A60: (0x4559C27, "flat VecDeque binary_search [u8;32] voter key in epoch snapshot"),
    0x45596D0: (0x4559807, "flat VecDeque binary_search u64 key in Entry A outer map"),
    0x4557CC0: (0x4557FA3, "flat VecDeque binary_search BridgeRequestKey in Entry B outer map"),
    0x35BE450: (0x35BE560, "BTree search BridgeRequestKey in Entry B outer map"),
    0x455B110: (0x455B30D, "flat VecDeque binary_search [u8;32] voted value in Entry B inner map"),
    0x458AC40: (0x458AC63, "flat NoVoter empty-map clone (ud2 if len != 0)"),
    0x4352850: (0x4352BC9, "Entry A outstanding-vote counter (saturating_add, skips decided)"),
    0x4351F60: (0x43523CE, "Entry B outstanding-vote counter (saturating_add, skips decided)"),
    0x35BD570: (0x35BD653, "BTree search [u8;32] voter key in Set1"),
    0x4552770: (0x455293B, "flat VecDeque binary_search [u8;32] voter key in Set1"),
    0x37CA060: (0x37CA274, "BTree iter::next for Entry A outer map"),
    0x37C5300: (0x37C5529, "BTree iter::next for Entry B outer map"),
    0x37C7030: (0x37C7251, "BTree iter::next for Entry A inner map"),
    0x37C8780: (0x37C89AA, "BTree iter::next for Entry B inner map"),
    # Unwind drop helper (executed natively in unwind check)
    0x36CD770: (0x36CD80B, "drop_in_place::<SmallMap<[u8;32], ()>>"),
    # Shared quorum wrapper & boundary helpers
    0x36872C0: (0x36874D1, "shared quorum wrapper (0x36c7f70 + NoVoter ud2 guard)"),
    0x36DAE30: (0x36DB17A, "missing-epoch 0x9b diagnostic reporter"),
    0x3CCEF30: (0x3CCF376, "Entry A outer SmallMap::entry"),
    0x3F14910: (0x3F14A4B, "Entry A outer Entry::or_default"),
    0x3CCF380: (0x3CCF5C2, "Entry A inner SmallMap::entry"),
    0x3F17F20: (0x3F1807A, "Entry A inner Entry::or_default"),
    0x3CD0480: (0x3CD094D, "Entry B outer SmallMap::entry"),
    0x3F161E0: (0x3F163A3, "Entry B outer Entry::or_default"),
    0x3CD29B0: (0x3CD2DCA, "Entry B inner SmallMap::entry"),
    0x3F17320: (0x3F174B7, "Entry B inner Entry::or_default"),
    0x3CDF6B0: (0x3CDFA94, "Set1 SmallMap<[u8;32], ()>::insert"),
    0x391E790: (0x391EB36, "Set1 BTree clone"),
    0x4586260: (0x458670C, "Set1 flat VecDeque clone"),
    0x391CA70: (0x391CC03, "Set2 NoVoter BTree clone"),
    0x3DC7F10: (0x3DC8252, "Entry A post-loop take(10).collect::<Vec<_>>()"),
    0x3DBACC0: (0x3DBB002, "Entry B post-loop take(10).collect::<Vec<_>>()"),
    0x36D18E0: (0x36D1A2A, "Entry A decision drop helper"),
    0x36D3A40: (0x36D3B8A, "Entry B decision drop helper"),
    # Static caller wrappers
    0x3F0E920: (0x3F0EB08, "Caller A wrapper (owner+0x128 -> call 0x368b9d0 at 0x3f0e952)"),
    0x3F0EB10: (0x3F0ED7A, "Caller B wrapper (owner+0xb8 -> call 0x368c5b0 at 0x3f0eb42)"),
}

EXECUTED_NORMAL_FDES: tuple[int, ...] = (
    0x368B9D0,
    0x368C5B0,
    0x4551810,
    0x4559A60,
    0x45596D0,
    0x4557CC0,
    0x35BE450,
    0x455B110,
    0x458AC40,
    0x4352850,
    0x4351F60,
    0x35BD570,
    0x4552770,
    0x37CA060,
    0x37C5300,
    0x37C7030,
    0x37C8780,
)

RELATIVE_SLOTS: dict[int, int] = {
    0x64DF4A0: 0x635DE30,  # sdallocx / jemalloc sized free
    0x64DF4C0: 0x1680CAB,  # panic-in-cleanup abort
    0x64DF830: 0x1680C10,  # unwrap panic handler
    0x64DF520: 0x1681DA0,  # outstanding counter panic slot 1
    0x64DF848: 0x1681E40,  # outstanding counter panic slot 2
}

GLOB_DAT_MEMCMP_SLOT = 0x64DFB50

LOCATION_RECORDS: dict[int, tuple[str, int, int]] = {
    0x6468B38: ("l1/src/raw_signature_tracker.rs", 231, 9),
    0x646F278: ("library/alloc/src/collections/btree/map.rs", 306, 46),
}

# Provably-unreachable non-pad, non-tail instructions (documented in README.md):
# Entry A (0x368b9d0..0x368c5ab, 50 insns total = 9 + 8 + 8 + 3 + 7 + 12 + 3):
#   - 0x368beaa..0x368becf (9 insns) & 0x368c078..0x368c09d (8 insns): flat binary-search loop for
#     SmallMap<(), V> with len >= 2 (impossible because unit type () has at most 1 distinct key).
#   - 0x368befa..0x368bf26 (8 insns): BTree descent on non-null root with len == 0 (violates BTreeMap
#     invariant that every non-null root has len >= 1).
#   - 0x368c1c1..0x368c1d9 (3 insns): empty-Tree Set1 clone right after inserting voter (len >= 1).
#   - 0x368c21c..0x368c237 (7 insns): non-empty Tree Set2 clone (uninhabited NoVoter; 0x36872c0 traps ud2).
#   - 0x368c380..0x368c3be (12 insns): drop previous decision in 2nd loop iteration (0xf(%rsp) hardcoded 0).
#   - 0x368c451..0x368c455 (3 insns): post-loop flat len == 0 after len <= 0x44c already skipped.
UNREACHABLE_INVARIANT_A: frozenset[int] = frozenset({
    # SmallMap<(), V> flat len >= 2 (unit key has cardinality 1)
    0x368BEAA, 0x368BEAD, 0x368BEB0, 0x368BEC0, 0x368BEC3, 0x368BEC6, 0x368BEC9, 0x368BECD, 0x368BECF,
    0x368C078, 0x368C07C, 0x368C07F, 0x368C090, 0x368C093, 0x368C096, 0x368C099, 0x368C09D,
    # BTree non-null root with len == 0
    0x368BEFA, 0x368BEFE, 0x368BF10, 0x368BF13, 0x368BF15, 0x368BF1C, 0x368BF24, 0x368BF26,
    # Empty Tree Set1 after Set1::insert
    0x368C1C1, 0x368C1CD, 0x368C1D9,
    # Non-empty Tree Set2 (uninhabited NoVoter)
    0x368C21C, 0x368C220, 0x368C223, 0x368C229, 0x368C22D, 0x368C232, 0x368C237,
    # Drop previous decision in 2nd iteration (chained 2nd Option hardcoded None)
    0x368C380, 0x368C385, 0x368C38D, 0x368C392, 0x368C396, 0x368C39E,
    0x368C3A6, 0x368C3AE, 0x368C3B2, 0x368C3B6, 0x368C3B9, 0x368C3BE,
    # Post-loop flat len == 0 (already skipped at 0x368c3ea)
    0x368C451, 0x368C453, 0x368C455,
})

# Entry B (0x368c5b0..0x368d379):
#   - 0x368cf11..0x368cf29 (3 insns): empty-Tree Set1 clone right after inserting voter (len >= 1).
#   - 0x368cf6c..0x368cf87 (7 insns): non-empty Tree Set2 clone (uninhabited NoVoter).
#   - 0x368d140..0x368d19a (16 insns): drop previous decision in 2nd loop iteration (0x7(%rsp) hardcoded 0).
#   - 0x368d21e..0x368d222 (3 insns): post-loop flat len == 0 after len <= 0x44c already skipped.
UNREACHABLE_INVARIANT_B: frozenset[int] = frozenset({
    # Empty Tree Set1 after Set1::insert
    0x368CF11, 0x368CF1D, 0x368CF29,
    # Non-empty Tree Set2 (uninhabited NoVoter)
    0x368CF6C, 0x368CF70, 0x368CF73, 0x368CF79, 0x368CF7D, 0x368CF82, 0x368CF87,
    # Drop previous decision in 2nd iteration (chained 2nd Option hardcoded None)
    0x368D140, 0x368D145, 0x368D14D, 0x368D152, 0x368D156, 0x368D15E,
    0x368D162, 0x368D16B, 0x368D174, 0x368D17C, 0x368D184, 0x368D188,
    0x368D18C, 0x368D191, 0x368D195, 0x368D19A,
    # Post-loop flat len == 0 (already skipped at 0x368d1c1)
    0x368D21E, 0x368D220, 0x368D222,
})

PANIC_UNWIND_START_A = 0x368C544
PANIC_UNWIND_START_B = 0x368D312


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise SystemExit(f"VERIFY FAILED: {msg}")


def self_test_require() -> None:
    try:
        require(False, "self-test")
    except SystemExit:
        return
    raise RuntimeError("require() failed to abort")


def find_gnu_tool(name: str) -> str:
    for prefix in ("/opt/homebrew/opt/binutils/bin", "/usr/local/opt/binutils/bin"):
        cand = os.path.join(prefix, name)
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    found = shutil.which(name)
    require(found is not None, f"missing GNU tool {name}")
    assert found is not None
    return found


# ---------------------------------------------------------------------------
# Deterministic key/value encodings shared with Rust test suite
# ---------------------------------------------------------------------------

def vkey_bytes(vid: int) -> bytes:
    buf = bytearray([0x5A] * 32)
    buf[0] = (vid >> 8) & 0xFF
    buf[31] = vid & 0xFF
    return bytes(buf)


def vkey_id(raw: bytes) -> int:
    require(len(raw) == 32, f"vkey_id bad len {len(raw)}")
    return (raw[0] << 8) | raw[31]


def val_bytes(vid: int) -> bytes:
    hi = (vid >> 8) & 0xFF
    lo = vid & 0xFF
    return bytes([hi] * 31 + [lo])


def val_id(raw: bytes) -> int:
    require(len(raw) == 32, f"val_id bad len {len(raw)}")
    return (raw[0] << 8) | raw[31]


def addr_bytes(aid: int) -> bytes:
    hi = (aid >> 8) & 0xFF
    lo = aid & 0xFF
    return bytes([hi] * 19 + [lo])


def wkey_bytes(addr_id: int, word: int) -> bytes:
    # Native BridgeRequestKey (32 B): +0x00 u64 word, +0x08..+0x1c [u8;20] address, +0x1c..+0x20 pad
    return struct.pack("<Q", word) + addr_bytes(addr_id) + b"\x00\x00\x00\x00"


def wkey_sort_key(addr_id: int, word: int) -> tuple[bytes, int]:
    return (addr_bytes(addr_id), word)


def unpack_wkey(raw: bytes) -> tuple[bytes, int]:
    word = struct.unpack_from("<Q", raw, 0)[0]
    addr = raw[8:28]
    return (addr, word)


# ---------------------------------------------------------------------------
# Native heap allocator + SmallMap (VecDeque / BTreeMap) builders & readers
# ---------------------------------------------------------------------------

class HeapAllocator:
    def __init__(self, base: int = x.HEAP_BASE + 0x10000, limit: int = x.HEAP_BASE + x.HEAP_SIZE):
        self.cursor = base
        self.limit = limit
        self.live: dict[int, int] = {}

    def alloc(self, size: int, align: int = 16, mem: x.Memory | None = None, fill: int = 0) -> int:
        size = max(size, 1)
        addr = (self.cursor + align - 1) & ~(align - 1)
        require(addr + size <= self.limit, f"heap exhausted at {addr:#x} + {size:#x}")
        self.cursor = addr + size
        self.live[addr] = size
        if mem is not None:
            mem.put_bytes(addr, bytes([fill]) * size)
        return addr

    def free(self, ptr: int, size: int) -> None:
        require(ptr in self.live, f"free of unknown/already-freed ptr {ptr:#x} (size={size})")
        expected = self.live.pop(ptr)
        require(expected == size, f"sized free mismatch at {ptr:#x}: got {size}, expected {expected}")


def build_flat_vecdeque(
    mem: x.Memory,
    alloc: HeapAllocator,
    rows: list[bytes],
    stride: int,
    wrapped: bool = False,
    poison_byte: int = 0xA5,
) -> bytes:
    """Build a 32-byte native SmallMap::Flat(VecDeque) descriptor {cap, ptr, head, len}."""
    n = len(rows)
    if n == 0:
        # Empty flat VecDeque: cap=0, ptr=dangling non-null, head=0, len=0
        return struct.pack("<QQQQ", 0, 8, 0, 0)
    if wrapped:
        cap = max(n + 2, 4)
        head = cap - max(1, n // 2)
    else:
        cap = max(n + 2, 4)
        head = 0
    buf = alloc.alloc(cap * stride, align=16, mem=mem, fill=poison_byte)
    for i, row in enumerate(rows):
        require(len(row) == stride, f"flat row len {len(row)} != stride {stride}")
        phys = (head + i) % cap
        mem.put_bytes(buf + phys * stride, row)
    return struct.pack("<QQQQ", cap, buf, head, n)


def build_btree_nodes(
    mem: x.Memory,
    alloc: HeapAllocator,
    items: list[tuple[bytes, bytes]],
    *,
    keys_off: int,
    key_stride: int,
    vals_off: int | None,
    val_stride: int,
    parent_off: int,
    pidx_off: int,
    len_off: int,
    edges_off: int,
    force_height_1: bool = False,
    poison_byte: int = 0xA5,
) -> tuple[int, int, int]:
    """Build a valid Rust BTreeMap (height 0 or height 1) and return (root_ptr, height, length)."""
    n = len(items)
    if n == 0:
        return (0, 0, 0)

    leaf_size = edges_off
    internal_size = edges_off + 12 * 8

    def write_node(
        entries: list[tuple[bytes, bytes]],
        children: list[int] | None,
        parent: int,
        pidx: int,
    ) -> int:
        require(1 <= len(entries) <= 11, f"invalid BTree node entry count {len(entries)}")
        sz = internal_size if children is not None else leaf_size
        ptr = alloc.alloc(sz, align=16, mem=mem, fill=poison_byte)
        mem.put_bytes(ptr + parent_off, struct.pack("<Q", parent))
        mem.put_bytes(ptr + pidx_off, struct.pack("<H", pidx))
        mem.put_bytes(ptr + len_off, struct.pack("<H", len(entries)))
        for idx, (kb, vb) in enumerate(entries):
            if key_stride > 0:
                mem.put_bytes(ptr + keys_off + idx * key_stride, kb)
            if vals_off is not None and val_stride > 0:
                mem.put_bytes(ptr + vals_off + idx * val_stride, vb)
        if children is not None:
            require(len(children) == len(entries) + 1, "BTree internal children count mismatch")
            for cidx, cptr in enumerate(children):
                mem.put_bytes(ptr + edges_off + cidx * 8, struct.pack("<Q", cptr))
                # Patch child's parent & parent_idx
                mem.put_bytes(cptr + parent_off, struct.pack("<Q", ptr))
                mem.put_bytes(cptr + pidx_off, struct.pack("<H", cidx))
        return ptr

    if n <= 11 and not force_height_1:
        root = write_node(items, None, 0, 0)
        return (root, 0, n)

    # Bottom-up B-tree builder: guarantees 1..=11 keys per node and len(children) == len(keys) + 1.
    # Choose leaf chunk size so n >= 3 with force_height_1 produces at least 2 leaves (1+ root sep).
    leaf_chunk = 1 if (n <= 11 and force_height_1) else 11
    nodes: list[int] = []
    seps: list[tuple[bytes, bytes]] = []
    pos = 0
    while pos < n:
        rem = n - pos
        if rem <= leaf_chunk or (leaf_chunk == 1 and rem == 2) or (len(nodes) > 0 and rem <= 11 and not force_height_1):
            nodes.append(write_node(items[pos:], None, 0, 0))
            pos = n
        elif rem == leaf_chunk + 1:
            # leaf_chunk >= 2 here: take leaf_chunk - 1 items, 1 sep, leaving 1 item for final leaf
            take = leaf_chunk - 1
            nodes.append(write_node(items[pos:pos + take], None, 0, 0))
            seps.append(items[pos + take])
            pos += take + 1
        else:
            nodes.append(write_node(items[pos:pos + leaf_chunk], None, 0, 0))
            seps.append(items[pos + leaf_chunk])
            pos += leaf_chunk + 1
    require(len(seps) == len(nodes) - 1, f"BTree leaf/sep mismatch: {len(nodes)} leaves, {len(seps)} seps")

    height = 0
    while len(nodes) > 1:
        height += 1
        next_nodes: list[int] = []
        next_seps: list[tuple[bytes, bytes]] = []
        gpos = 0
        total_c = len(nodes)
        while gpos < total_c:
            rem_c = total_c - gpos
            if rem_c <= 12:
                take_c = rem_c
            elif rem_c == 13:
                # Split 13 children into 7 + 6 so neither group has 1 child
                take_c = 7
            else:
                take_c = 12
            grp_children = nodes[gpos:gpos + take_c]
            grp_keys = seps[gpos:gpos + take_c - 1]
            next_nodes.append(write_node(grp_keys, grp_children, 0, 0))
            gpos += take_c
            if gpos < total_c:
                next_seps.append(seps[gpos - 1])
        nodes = next_nodes
        seps = next_seps

    return (nodes[0], height, n)


def build_set1_desc(
    mem: x.Memory,
    alloc: HeapAllocator,
    voters: list[int],
    layout: str,
    poison_byte: int,
) -> bytes:
    """Build 32-byte SmallMap<[u8;32], ()> descriptor."""
    sorted_keys = sorted((vkey_bytes(v) for v in set(voters)))
    if layout == "tree":
        if not sorted_keys:
            return struct.pack("<QQQQ", TREE_TAG, 0, 0, 0)
        root, h, ln = build_btree_nodes(
            mem, alloc, [(k, b"") for k in sorted_keys],
            keys_off=0x00, key_stride=0x20, vals_off=None, val_stride=0,
            parent_off=0x160, pidx_off=0x168, len_off=0x16A, edges_off=0x170,
            force_height_1=(len(sorted_keys) >= 3),
            poison_byte=poison_byte,
        )
        return struct.pack("<QQQQ", TREE_TAG, root, h, ln)
    return build_flat_vecdeque(
        mem, alloc, sorted_keys, stride=0x20,
        wrapped=(layout == "flat_wrapped"), poison_byte=poison_byte,
    )


def build_set2_desc(layout: str) -> bytes:
    """Build 32-byte empty SmallMap<NoVoter, ()> descriptor."""
    if layout == "tree":
        return struct.pack("<QQQQ", TREE_TAG, 0, 0, 0)
    return struct.pack("<QQQQ", 0, 1, 0, 0)


def read_set1_keys(mem: x.Memory, desc_addr: int) -> list[bytes]:
    """Read all 32-byte validator keys from a native SmallMap<[u8;32], ()> at desc_addr."""
    tag, ptr, head_or_h, length = struct.unpack("<QQQQ", mem.bytes_at(desc_addr, 32))
    if length == 0:
        return []
    if tag == TREE_TAG:
        out: list[bytes] = []

        def walk(node: int, height: int) -> None:
            n = struct.unpack("<H", mem.bytes_at(node + 0x16A, 2))[0]
            for i in range(n):
                if height > 0:
                    child = struct.unpack("<Q", mem.bytes_at(node + 0x170 + i * 8, 8))[0]
                    walk(child, height - 1)
                out.append(mem.bytes_at(node + i * 0x20, 32))
            if height > 0:
                child = struct.unpack("<Q", mem.bytes_at(node + 0x170 + n * 8, 8))[0]
                walk(child, height - 1)

        if ptr != 0:
            walk(ptr, head_or_h)
        require(len(out) == length, f"Set1 tree len mismatch {len(out)} != {length}")
        return out
    cap = tag
    head = head_or_h
    out = []
    for i in range(length):
        phys = (head + i) % cap
        out.append(mem.bytes_at(ptr + phys * 0x20, 32))
    return out


def build_history(
    mem: x.Memory,
    alloc: HeapAllocator,
    active_epoch: int,
    history_layout: str,
    epochs_spec: list[dict[str, object]],
    poison_byte: int,
) -> int:
    """Build StakingHistory in emulated heap: +0x00 SmallMap<u64, Snapshot>, +0x58 active_epoch."""
    hist_ptr = alloc.alloc(0x60, align=16, mem=mem, fill=poison_byte)
    sorted_eps = sorted(epochs_spec, key=lambda e: int(e["epoch"]))  # type: ignore[arg-type]

    snap_items: list[tuple[int, bytes]] = []
    for ep in sorted_eps:
        ep_num = int(ep["epoch"])  # type: ignore[arg-type]
        vlayout = str(ep["voter_layout"])
        vkeys = sorted(vkey_bytes(int(v["id"])) for v in ep["voters"])  # type: ignore[index,attr-defined]
        if vlayout == "tree_empty":
            vmap_desc = struct.pack("<QQQQ", TREE_TAG, 0, 0, 0)
        elif vlayout == "tree":
            root, h, ln = build_btree_nodes(
                mem, alloc, [(k, b"") for k in vkeys],
                keys_off=0x00, key_stride=0x20, vals_off=None, val_stride=0,
                parent_off=0x478, pidx_off=0x480, len_off=0x482, edges_off=0x488,
                force_height_1=(len(vkeys) >= 3),
                poison_byte=poison_byte,
            )
            vmap_desc = struct.pack("<QQQQ", TREE_TAG, root, h, ln)
        else:
            # Flat voter map row stride is 0x68 (104 B), key at +0x00
            rows = [k + bytes([poison_byte]) * (0x68 - 32) for k in vkeys]
            vmap_desc = build_flat_vecdeque(
                mem, alloc, rows, stride=0x68,
                wrapped=(vlayout == "flat_wrapped"), poison_byte=poison_byte,
            )
        # Snapshot is 48 B (0x30): +0x00..+0x20 voter_map + 16 B trailing fields
        snap_bytes = vmap_desc + bytes([poison_byte]) * 16
        snap_items.append((ep_num, snap_bytes))

    if history_layout == "tree_empty":
        outer_desc = struct.pack("<QQQQ", TREE_TAG, 0, 0, 0)
    elif history_layout == "tree":
        root, h, ln = build_btree_nodes(
            mem, alloc,
            [(struct.pack("<Q", ep), sb) for ep, sb in snap_items],
            keys_off=0x218, key_stride=8, vals_off=0x00, val_stride=0x30,
            parent_off=0x210, pidx_off=0x270, len_off=0x272, edges_off=0x278,
            force_height_1=(len(snap_items) >= 3),
            poison_byte=poison_byte,
        )
        outer_desc = struct.pack("<QQQQ", TREE_TAG, root, h, ln)
    else:
        # Flat history row stride is 0x38 (56 B): +0x00 u64 epoch, +0x08..+0x38 Snapshot (48 B)
        rows = [struct.pack("<Q", ep) + sb for ep, sb in snap_items]
        outer_desc = build_flat_vecdeque(
            mem, alloc, rows, stride=0x38,
            wrapped=(history_layout == "flat_wrapped"), poison_byte=poison_byte,
        )

    mem.put_bytes(hist_ptr + 0x00, outer_desc)
    mem.put_bytes(hist_ptr + 0x58, struct.pack("<Q", active_epoch))
    return hist_ptr


def build_entry_a_bytes(
    mem: x.Memory,
    alloc: HeapAllocator,
    ent: dict[str, object],
    poison_byte: int,
) -> bytes:
    """Build 40-byte (0x28) EntryA: +0x00..+0x20 InnerMapA, +0x20 decided_tag (0=Some, 1=None)."""
    ilayout = str(ent["inner_layout"])
    votes = list(ent["votes"])  # type: ignore[arg-type]
    decided = bool(ent["decided"])
    if ilayout == "tree_empty":
        inner_desc = struct.pack("<QQQQ", TREE_TAG, 0, 0, 0)
    elif ilayout == "tree":
        if not votes:
            inner_desc = struct.pack("<QQQQ", TREE_TAG, 0, 0, 0)
        else:
            vrec = votes[0]
            s1 = build_set1_desc(mem, alloc, vrec["voters"], str(vrec["set1_layout"]), poison_byte)
            s2 = build_set2_desc(str(vrec["set2_layout"]))
            root, h, ln = build_btree_nodes(
                mem, alloc, [(b"", s1 + s2)],
                keys_off=0, key_stride=0, vals_off=0x00, val_stride=0x40,
                parent_off=0x2C0, pidx_off=0x2C8, len_off=0x2CA, edges_off=0x2D0,
                poison_byte=poison_byte,
            )
            inner_desc = struct.pack("<QQQQ", TREE_TAG, root, h, ln)
    else:
        rows = []
        for vrec in votes:
            s1 = build_set1_desc(mem, alloc, vrec["voters"], str(vrec["set1_layout"]), poison_byte)
            s2 = build_set2_desc(str(vrec["set2_layout"]))
            rows.append(s1 + s2)
        inner_desc = build_flat_vecdeque(
            mem, alloc, rows, stride=0x40,
            wrapped=(ilayout == "flat_wrapped"), poison_byte=poison_byte,
        )
    dec_byte = 0 if decided else 1
    return inner_desc + bytes([dec_byte]) + bytes([poison_byte]) * 7


def build_entry_b_bytes(
    mem: x.Memory,
    alloc: HeapAllocator,
    ent: dict[str, object],
    poison_byte: int,
) -> bytes:
    """Build 72-byte (0x48) EntryB: +0x00..+0x20 InnerMapB, +0x20 decided_tag, +0x21..+0x41 val."""
    ilayout = str(ent["inner_layout"])
    votes = sorted(ent["votes"], key=lambda r: val_bytes(int(r["val"])))  # type: ignore[arg-type,index]
    dec_val = ent["decided_val"]
    if ilayout == "tree_empty":
        inner_desc = struct.pack("<QQQQ", TREE_TAG, 0, 0, 0)
    elif ilayout == "tree":
        if not votes:
            inner_desc = struct.pack("<QQQQ", TREE_TAG, 0, 0, 0)
        else:
            items = []
            for vrec in votes:
                kb = val_bytes(int(vrec["val"]))
                s1 = build_set1_desc(mem, alloc, vrec["voters"], str(vrec["set1_layout"]), poison_byte)
                s2 = build_set2_desc(str(vrec["set2_layout"]))
                items.append((kb, s1 + s2))
            root, h, ln = build_btree_nodes(
                mem, alloc, items,
                keys_off=0x2C0, key_stride=0x20, vals_off=0x00, val_stride=0x40,
                parent_off=0x420, pidx_off=0x428, len_off=0x42A, edges_off=0x430,
                force_height_1=(len(items) >= 3),
                poison_byte=poison_byte,
            )
            inner_desc = struct.pack("<QQQQ", TREE_TAG, root, h, ln)
    else:
        rows = []
        for vrec in votes:
            kb = val_bytes(int(vrec["val"]))
            s1 = build_set1_desc(mem, alloc, vrec["voters"], str(vrec["set1_layout"]), poison_byte)
            s2 = build_set2_desc(str(vrec["set2_layout"]))
            rows.append(kb + s1 + s2)
        inner_desc = build_flat_vecdeque(
            mem, alloc, rows, stride=0x60,
            wrapped=(ilayout == "flat_wrapped"), poison_byte=poison_byte,
        )
    if dec_val is None:
        tail = bytes([1]) + bytes([poison_byte]) * 39
    else:
        tail = bytes([0]) + val_bytes(int(dec_val)) + bytes([poison_byte]) * 7
    return inner_desc + tail


# ---------------------------------------------------------------------------
# Mutable in-memory tracker model synchronized with native heap descriptors
# ---------------------------------------------------------------------------

def insert_into_native_set1(
    mem: x.Memory,
    alloc: HeapAllocator,
    set1_addr: int,
    voter_bytes: bytes,
    poison_byte: int,
) -> None:
    """Native-faithful boundary implementation of 0x3cdf6b0 (Set1::insert)."""
    tag, ptr, head_or_h, length = struct.unpack("<QQQQ", mem.bytes_at(set1_addr, 32))
    existing = read_set1_keys(mem, set1_addr)
    if voter_bytes in existing:
        return
    updated = sorted(existing + [voter_bytes])
    if tag == TREE_TAG:
        root, h, ln = build_btree_nodes(
            mem, alloc, [(k, b"") for k in updated],
            keys_off=0x00, key_stride=0x20, vals_off=None, val_stride=0,
            parent_off=0x160, pidx_off=0x168, len_off=0x16A, edges_off=0x170,
            poison_byte=poison_byte,
        )
        mem.put_bytes(set1_addr, struct.pack("<QQQQ", TREE_TAG, root, h, ln))
    else:
        desc = build_flat_vecdeque(mem, alloc, updated, stride=0x20, wrapped=False, poison_byte=poison_byte)
        mem.put_bytes(set1_addr, desc)


def locate_or_insert_outer_a(
    mem: x.Memory,
    alloc: HeapAllocator,
    outer_map_addr: int,
    key_u64: int,
    poison_byte: int,
) -> int:
    """Return address of EntryA (40 B) for key_u64 inside OuterMapA, inserting default if absent."""
    tag, ptr, head_or_h, length = struct.unpack("<QQQQ", mem.bytes_at(outer_map_addr, 32))

    # First check if already present and return its exact in-place address!
    if tag == TREE_TAG:
        if ptr != 0:
            cur = ptr
            h = head_or_h
            while True:
                n = struct.unpack("<H", mem.bytes_at(cur + 0x21A, 2))[0]
                idx = 0
                while idx < n:
                    k = struct.unpack("<Q", mem.bytes_at(cur + 0x08 + idx * 8, 8))[0]
                    if key_u64 == k:
                        return cur + 0x60 + idx * 0x28
                    if key_u64 < k:
                        break
                    idx += 1
                if h == 0:
                    break
                cur = struct.unpack("<Q", mem.bytes_at(cur + 0x220 + idx * 8, 8))[0]
                h -= 1
    else:
        for i in range(length):
            phys = (head_or_h + i) % tag
            row_addr = ptr + phys * 0x30
            k = struct.unpack("<Q", mem.bytes_at(row_addr, 8))[0]
            if k == key_u64:
                return row_addr + 8

    # Absent: extract all existing (key, entry_bytes), insert default EntryA, rebuild map!
    default_entry = struct.pack("<QQQQ", 0, 8, 0, 0) + bytes([1]) + bytes([poison_byte]) * 7
    items: list[tuple[int, bytes]] = []
    if tag == TREE_TAG and ptr != 0:
        def walk(node: int, height: int) -> None:
            n = struct.unpack("<H", mem.bytes_at(node + 0x21A, 2))[0]
            for i in range(n):
                if height > 0:
                    walk(struct.unpack("<Q", mem.bytes_at(node + 0x220 + i * 8, 8))[0], height - 1)
                k = struct.unpack("<Q", mem.bytes_at(node + 0x08 + i * 8, 8))[0]
                v = mem.bytes_at(node + 0x60 + i * 0x28, 0x28)
                items.append((k, v))
            if height > 0:
                walk(struct.unpack("<Q", mem.bytes_at(node + 0x220 + n * 8, 8))[0], height - 1)
        walk(ptr, head_or_h)
    elif tag != TREE_TAG:
        for i in range(length):
            phys = (head_or_h + i) % tag
            row = mem.bytes_at(ptr + phys * 0x30, 0x30)
            items.append((struct.unpack_from("<Q", row, 0)[0], row[8:48]))
    items.append((key_u64, default_entry))
    items.sort(key=lambda pair: pair[0])

    if tag == TREE_TAG:
        root, h, ln = build_btree_nodes(
            mem, alloc, [(struct.pack("<Q", k), v) for k, v in items],
            keys_off=0x08, key_stride=8, vals_off=0x60, val_stride=0x28,
            parent_off=0x00, pidx_off=0x218, len_off=0x21A, edges_off=0x220,
            poison_byte=poison_byte,
        )
        mem.put_bytes(outer_map_addr, struct.pack("<QQQQ", TREE_TAG, root, h, ln))
    else:
        rows = [struct.pack("<Q", k) + v for k, v in items]
        desc = build_flat_vecdeque(mem, alloc, rows, stride=0x30, wrapped=False, poison_byte=poison_byte)
        mem.put_bytes(outer_map_addr, desc)
    return locate_or_insert_outer_a(mem, alloc, outer_map_addr, key_u64, poison_byte)


def locate_or_insert_inner_a(
    mem: x.Memory,
    alloc: HeapAllocator,
    inner_map_addr: int,
    poison_byte: int,
) -> int:
    """Return address of (Set1, Set2) (64 B) inside InnerMapA, inserting default if absent."""
    tag, ptr, head_or_h, length = struct.unpack("<QQQQ", mem.bytes_at(inner_map_addr, 32))
    if length > 0:
        if tag == TREE_TAG:
            cur = ptr
            while True:
                n = struct.unpack("<H", mem.bytes_at(cur + 0x2CA, 2))[0]
                if n > 0:
                    return cur + 0x00
                cur = struct.unpack("<Q", mem.bytes_at(cur + 0x2D0, 8))[0]
        phys = head_or_h % tag
        return ptr + phys * 0x40
    # Default (Set1, Set2): both empty flat maps
    default_pair = struct.pack("<QQQQ", 0, 1, 0, 0) + struct.pack("<QQQQ", 0, 1, 0, 0)
    if tag == TREE_TAG:
        root, h, ln = build_btree_nodes(
            mem, alloc, [(b"", default_pair)],
            keys_off=0, key_stride=0, vals_off=0x00, val_stride=0x40,
            parent_off=0x2C0, pidx_off=0x2C8, len_off=0x2CA, edges_off=0x2D0,
            poison_byte=poison_byte,
        )
        mem.put_bytes(inner_map_addr, struct.pack("<QQQQ", TREE_TAG, root, h, ln))
        return root + 0x00
    desc = build_flat_vecdeque(mem, alloc, [default_pair], stride=0x40, wrapped=False, poison_byte=poison_byte)
    mem.put_bytes(inner_map_addr, desc)
    _, new_ptr, new_head, _ = struct.unpack("<QQQQ", desc)
    return new_ptr + new_head * 0x40


def locate_or_insert_outer_b(
    mem: x.Memory,
    alloc: HeapAllocator,
    outer_map_addr: int,
    key_raw: bytes,
    poison_byte: int,
) -> int:
    """Return address of EntryB (72 B) for key_raw inside OuterMapB, inserting default if absent."""
    target = unpack_wkey(key_raw)
    tag, ptr, head_or_h, length = struct.unpack("<QQQQ", mem.bytes_at(outer_map_addr, 32))
    if tag == TREE_TAG:
        if ptr != 0:
            cur = ptr
            h = head_or_h
            while True:
                n = struct.unpack("<H", mem.bytes_at(cur + 0x482, 2))[0]
                idx = 0
                while idx < n:
                    k = unpack_wkey(mem.bytes_at(cur + idx * 0x20, 32))
                    if target == k:
                        return cur + 0x168 + idx * 0x48
                    if target < k:
                        break
                    idx += 1
                if h == 0:
                    break
                cur = struct.unpack("<Q", mem.bytes_at(cur + 0x488 + idx * 8, 8))[0]
                h -= 1
    else:
        for i in range(length):
            phys = (head_or_h + i) % tag
            row_addr = ptr + phys * 0x68
            if unpack_wkey(mem.bytes_at(row_addr, 32)) == target:
                return row_addr + 0x20

    default_entry = struct.pack("<QQQQ", 0, 8, 0, 0) + bytes([1]) + bytes([poison_byte]) * 39
    items: list[tuple[bytes, bytes]] = []
    if tag == TREE_TAG and ptr != 0:
        def walk(node: int, height: int) -> None:
            n = struct.unpack("<H", mem.bytes_at(node + 0x482, 2))[0]
            for i in range(n):
                if height > 0:
                    walk(struct.unpack("<Q", mem.bytes_at(node + 0x488 + i * 8, 8))[0], height - 1)
                kb = mem.bytes_at(node + i * 0x20, 32)
                vb = mem.bytes_at(node + 0x168 + i * 0x48, 0x48)
                items.append((kb, vb))
            if height > 0:
                walk(struct.unpack("<Q", mem.bytes_at(node + 0x488 + n * 8, 8))[0], height - 1)
        walk(ptr, head_or_h)
    elif tag != TREE_TAG:
        for i in range(length):
            phys = (head_or_h + i) % tag
            row = mem.bytes_at(ptr + phys * 0x68, 0x68)
            items.append((row[:32], row[32:104]))
    items.append((key_raw, default_entry))
    items.sort(key=lambda pair: unpack_wkey(pair[0]))

    if tag == TREE_TAG:
        root, h, ln = build_btree_nodes(
            mem, alloc, items,
            keys_off=0x00, key_stride=0x20, vals_off=0x168, val_stride=0x48,
            parent_off=0x160, pidx_off=0x480, len_off=0x482, edges_off=0x488,
            poison_byte=poison_byte,
        )
        mem.put_bytes(outer_map_addr, struct.pack("<QQQQ", TREE_TAG, root, h, ln))
    else:
        rows = [kb + vb for kb, vb in items]
        desc = build_flat_vecdeque(mem, alloc, rows, stride=0x68, wrapped=False, poison_byte=poison_byte)
        mem.put_bytes(outer_map_addr, desc)
    return locate_or_insert_outer_b(mem, alloc, outer_map_addr, key_raw, poison_byte)


def locate_or_insert_inner_b(
    mem: x.Memory,
    alloc: HeapAllocator,
    inner_map_addr: int,
    val_raw: bytes,
    poison_byte: int,
) -> int:
    """Return address of (Set1, Set2) (64 B) for val_raw inside InnerMapB, inserting default if absent."""
    tag, ptr, head_or_h, length = struct.unpack("<QQQQ", mem.bytes_at(inner_map_addr, 32))
    if tag == TREE_TAG:
        if ptr != 0:
            cur = ptr
            h = head_or_h
            while True:
                n = struct.unpack("<H", mem.bytes_at(cur + 0x42A, 2))[0]
                idx = 0
                while idx < n:
                    k = mem.bytes_at(cur + 0x2C0 + idx * 0x20, 32)
                    if val_raw == k:
                        return cur + idx * 0x40
                    if val_raw < k:
                        break
                    idx += 1
                if h == 0:
                    break
                cur = struct.unpack("<Q", mem.bytes_at(cur + 0x430 + idx * 8, 8))[0]
                h -= 1
    else:
        for i in range(length):
            phys = (head_or_h + i) % tag
            row_addr = ptr + phys * 0x60
            if mem.bytes_at(row_addr, 32) == val_raw:
                return row_addr + 0x20

    default_pair = struct.pack("<QQQQ", 0, 1, 0, 0) + struct.pack("<QQQQ", 0, 1, 0, 0)
    items: list[tuple[bytes, bytes]] = []
    if tag == TREE_TAG and ptr != 0:
        def walk(node: int, height: int) -> None:
            n = struct.unpack("<H", mem.bytes_at(node + 0x42A, 2))[0]
            for i in range(n):
                if height > 0:
                    walk(struct.unpack("<Q", mem.bytes_at(node + 0x430 + i * 8, 8))[0], height - 1)
                kb = mem.bytes_at(node + 0x2C0 + i * 0x20, 32)
                vb = mem.bytes_at(node + i * 0x40, 0x40)
                items.append((kb, vb))
            if height > 0:
                walk(struct.unpack("<Q", mem.bytes_at(node + 0x430 + n * 8, 8))[0], height - 1)
        walk(ptr, head_or_h)
    elif tag != TREE_TAG:
        for i in range(length):
            phys = (head_or_h + i) % tag
            row = mem.bytes_at(ptr + phys * 0x60, 0x60)
            items.append((row[:32], row[32:96]))
    items.append((val_raw, default_pair))
    items.sort(key=lambda pair: pair[0])

    if tag == TREE_TAG:
        root, h, ln = build_btree_nodes(
            mem, alloc, items,
            keys_off=0x2C0, key_stride=0x20, vals_off=0x00, val_stride=0x40,
            parent_off=0x420, pidx_off=0x428, len_off=0x42A, edges_off=0x430,
            poison_byte=poison_byte,
        )
        mem.put_bytes(inner_map_addr, struct.pack("<QQQQ", TREE_TAG, root, h, ln))
    else:
        rows = [kb + vb for kb, vb in items]
        desc = build_flat_vecdeque(mem, alloc, rows, stride=0x60, wrapped=False, poison_byte=poison_byte)
        mem.put_bytes(inner_map_addr, desc)
    return locate_or_insert_inner_b(mem, alloc, inner_map_addr, val_raw, poison_byte)


# ---------------------------------------------------------------------------
# Core emulation runner (executes real #115 machine code)
# ---------------------------------------------------------------------------

def emulate_vector(
    image: x.Image,
    spec: dict[str, object],
    *,
    poison_override: int | None = None,
    patches: dict[int, int] | None = None,
    corrupt_tree_null_root: str | None = None,
) -> tuple[dict[str, object], int, set[int]]:
    tracker_kind = str(spec["tracker"])
    poison = int(spec["poison_byte"]) if poison_override is None else poison_override
    active_epoch = int(spec["active_epoch"])
    epochs_spec = list(spec["epochs"])  # type: ignore[arg-type]

    # Build stakes lookup for quorum wrapper hook (exact strict 3*signed > 2*total)
    active_stakes: dict[bytes, int] | None = None
    for ep in epochs_spec:
        if int(ep["epoch"]) == active_epoch:
            active_stakes = {vkey_bytes(int(v["id"])): int(v["stake"]) for v in ep["voters"]}
            break

    m = x.Machine(image)
    m.real = frozenset(EXECUTED_NORMAL_FDES)
    if patches:
        m.patches = dict(patches)
    m.memory.reset()
    # Poison stack with the requested poison fill to verify caller-buffer/stack independence!
    m.memory.put_bytes(x.STACK_TOP - x.STACK_SIZE, bytes([poison]) * x.STACK_SIZE)

    alloc = HeapAllocator()

    # Build StakingHistory
    hist_ptr = build_history(
        m.memory, alloc, active_epoch, str(spec["history_layout"]), epochs_spec, poison
    )

    # Build Tracker (outer map at tracker + 0x18)
    tracker_ptr = alloc.alloc(0x40, align=16, mem=m.memory, fill=poison)
    tlayout = str(spec["tracker_layout"])
    filler = spec["filler_entries"]

    if tracker_kind == "epoch":
        items_a: list[tuple[int, bytes]] = []
        for ent in spec["entries"]:  # type: ignore[attr-defined]
            items_a.append((int(ent["key"]), build_entry_a_bytes(m.memory, alloc, ent, poison)))
        if filler is not None:
            fc = int(filler["count"])  # type: ignore[index]
            fstart = int(filler["start_key"])  # type: ignore[index]
            fv = int(filler["voter"])  # type: ignore[index]
            fdec = bool(filler["decided"])  # type: ignore[index]
            # Share one read-only flat Set1 + InnerMapA allocation across filler entries!
            shared_s1 = build_set1_desc(m.memory, alloc, [fv], "flat", poison)
            shared_s2 = build_set2_desc("flat")
            shared_inner = build_flat_vecdeque(m.memory, alloc, [shared_s1 + shared_s2], stride=0x40, poison_byte=poison)
            shared_ent = shared_inner + bytes([0 if fdec else 1]) + bytes([poison]) * 7
            for i in range(fc):
                items_a.append((fstart + i, shared_ent))
        items_a.sort(key=lambda pair: pair[0])

        if tlayout == "tree_empty":
            outer_desc = struct.pack("<QQQQ", TREE_TAG, 0, 0, 0)
        elif tlayout == "tree":
            root, h, ln = build_btree_nodes(
                m.memory, alloc, [(struct.pack("<Q", k), v) for k, v in items_a],
                keys_off=0x08, key_stride=8, vals_off=0x60, val_stride=0x28,
                parent_off=0x00, pidx_off=0x218, len_off=0x21A, edges_off=0x220,
                force_height_1=(3 <= len(items_a) <= 143),
                poison_byte=poison,
            )
            outer_desc = struct.pack("<QQQQ", TREE_TAG, root, h, ln)
        else:
            rows = [struct.pack("<Q", k) + v for k, v in items_a]
            outer_desc = build_flat_vecdeque(
                m.memory, alloc, rows, stride=0x30,
                wrapped=(tlayout == "flat_wrapped"), poison_byte=poison,
            )
        m.memory.put_bytes(tracker_ptr + 0x18, outer_desc)
    else:
        items_b: list[tuple[bytes, bytes]] = []
        for ent in spec["entries"]:  # type: ignore[attr-defined]
            kb = wkey_bytes(int(ent["key_addr"]), int(ent["key_word"]))
            items_b.append((kb, build_entry_b_bytes(m.memory, alloc, ent, poison)))
        if filler is not None:
            fc = int(filler["count"])  # type: ignore[index]
            fstart = int(filler["start_key"])  # type: ignore[index]
            fv = int(filler["voter"])  # type: ignore[index]
            fdec = bool(filler["decided"])  # type: ignore[index]
            fval = int(filler["val"])  # type: ignore[index]
            fval_b = val_bytes(fval)
            shared_s1 = build_set1_desc(m.memory, alloc, [fv], "flat", poison)
            shared_s2 = build_set2_desc("flat")
            shared_inner = build_flat_vecdeque(
                m.memory, alloc, [fval_b + shared_s1 + shared_s2], stride=0x60, poison_byte=poison
            )
            tail = (bytes([0]) + fval_b + bytes([poison]) * 7) if fdec else (bytes([1]) + bytes([poison]) * 39)
            shared_ent = shared_inner + tail
            for i in range(fc):
                items_b.append((wkey_bytes(0x7070, fstart + i), shared_ent))
        items_b.sort(key=lambda pair: unpack_wkey(pair[0]))

        if tlayout == "tree_empty":
            outer_desc = struct.pack("<QQQQ", TREE_TAG, 0, 0, 0)
        elif tlayout == "tree":
            root, h, ln = build_btree_nodes(
                m.memory, alloc, items_b,
                keys_off=0x00, key_stride=0x20, vals_off=0x168, val_stride=0x48,
                parent_off=0x160, pidx_off=0x480, len_off=0x482, edges_off=0x488,
                force_height_1=(3 <= len(items_b) <= 143),
                poison_byte=poison,
            )
            outer_desc = struct.pack("<QQQQ", TREE_TAG, root, h, ln)
        else:
            rows = [kb + vb for kb, vb in items_b]
            outer_desc = build_flat_vecdeque(
                m.memory, alloc, rows, stride=0x68,
                wrapped=(tlayout == "flat_wrapped"), poison_byte=poison,
            )
        m.memory.put_bytes(tracker_ptr + 0x18, outer_desc)

    # Prepare call arguments in poisoned caller buffers
    call = spec["call"]
    assert isinstance(call, dict)
    out_size = 64 if tracker_kind == "epoch" else 96
    out_ptr = alloc.alloc(out_size, align=16, mem=m.memory, fill=poison)
    voter_ptr = alloc.alloc(0x30, align=16, mem=m.memory, fill=poison)
    cv = call["voter"]
    if cv is None:
        m.memory.put_bytes(voter_ptr, bytes([0]))
    elif isinstance(cv, int):
        m.memory.put_bytes(voter_ptr, bytes([1]) + vkey_bytes(cv))
    else:
        assert isinstance(cv, dict)
        m.memory.put_bytes(voter_ptr, bytes([int(cv["tag"])]) + vkey_bytes(int(cv["id"])))

    # Observable trace captured from boundary hooks + native counters
    missing_epoch_reports: list[int] = []
    quorum_checks = 0
    outstanding_checked: int | None = None
    post_loop_triggered = False
    post_loop_sampled = 0
    post_loop_freed_bytes = 0
    inserted_voter = False
    early_quorum_before = False
    early_quorum_after = False
    entry_was_decided_before_insert = False
    outer_lookup_entered_or_default = False

    # GOT & RELATIVE slots
    for slot, target in RELATIVE_SLOTS.items():
        m.memory.statics[slot] = target
    MEMCMP_SLOT_ADDR = 0x7700001000
    m.memory.statics[GLOB_DAT_MEMCMP_SLOT] = MEMCMP_SLOT_ADDR

    def hook_memcmp(mach: x.Machine) -> None:
        a = mach.memory.bytes_at(mach.regs[x.RDI], mach.regs[x.RDX])
        b = mach.memory.bytes_at(mach.regs[x.RSI], mach.regs[x.RDX])
        if a < b:
            mach.regs[x.RAX] = 0xFFFFFFFF  # -1 as i32
        elif a > b:
            mach.regs[x.RAX] = 1
        else:
            mach.regs[x.RAX] = 0

    def hook_sdallocx(mach: x.Machine) -> None:
        nonlocal post_loop_freed_bytes
        ptr_f = mach.regs[x.RDI]
        sz_f = mach.regs[x.RSI]
        require(mach.regs[x.RDX] == 0, f"sdallocx flags expected 0, got {mach.regs[x.RDX]}")
        alloc.free(ptr_f, sz_f)
        post_loop_freed_bytes += sz_f

    def hook_panic_unwrap(mach: x.Machine) -> None:
        raise x.Panicked(f"unwrap panic loc={mach.regs[x.RDI]:#x}")

    m.slots[MEMCMP_SLOT_ADDR] = hook_memcmp
    m.slots[RELATIVE_SLOTS[0x64DF4A0]] = hook_sdallocx
    m.slots[RELATIVE_SLOTS[0x64DF830]] = hook_panic_unwrap

    # Hook 0x36dae30: missing epoch diagnostic
    def hook_missing_epoch(mach: x.Machine) -> None:
        code = struct.unpack("<H", mach.memory.bytes_at(mach.regs[x.RDI], 2))[0]
        missing_epoch_reports.append(code)

    m.calls[0x36DAE30] = hook_missing_epoch

    # Hook 0x36872c0: shared quorum wrapper (reads real Set1/Set2 in emulated heap!)
    def hook_quorum(mach: x.Machine) -> None:
        nonlocal quorum_checks, early_quorum_before, early_quorum_after
        quorum_checks += 1
        pair_ptr = mach.regs[x.RDI]
        # Verify Set2 (+0x20) is empty (NoVoter invariant)
        _, _, _, s2_len = struct.unpack("<QQQQ", mach.memory.bytes_at(pair_ptr + 0x20, 32))
        require(s2_len == 0, f"Set2 non-empty in quorum wrapper: len={s2_len}")
        keys = read_set1_keys(mach.memory, pair_ptr)
        if active_stakes is None:
            res = False
        else:
            total = sum(active_stakes.values())
            signed = sum(active_stakes.get(k, 0) for k in set(keys))
            res = signed * 3 > total * 2
        if quorum_checks == 1:
            early_quorum_before = res
        elif quorum_checks == 2:
            early_quorum_after = res
            if corrupt_tree_null_root == "set1":
                # Corrupt Set1 to Tree {len=1, root=0} right before clone to hit 0x368c544 / 0x368d312!
                mach.memory.put_bytes(pair_ptr, struct.pack("<QQQQ", TREE_TAG, 0, 0, 1))
        mach.regs[x.RAX] = 1 if res else 0

    m.calls[0x36872C0] = hook_quorum

    # Entry A map entry / or_default hooks (0x3ccef30 / 0x3f14910 / 0x3ccf380 / 0x3f17f20)
    def hook_outer_entry_a(mach: x.Machine) -> None:
        # rdi = Entry out slot, rsi = &mut OuterMapA, rdx = u64 key
        mach.memory.put_bytes(mach.regs[x.RDI], struct.pack("<QQ", mach.regs[x.RSI], mach.regs[x.RDX]))

    def hook_outer_or_default_a(mach: x.Machine) -> None:
        nonlocal outer_lookup_entered_or_default, entry_was_decided_before_insert
        outer_lookup_entered_or_default = True
        map_ptr, key_u64 = struct.unpack("<QQ", mach.memory.bytes_at(mach.regs[x.RDI], 16))
        ent_addr = locate_or_insert_outer_a(mach.memory, alloc, map_ptr, key_u64, poison)
        entry_was_decided_before_insert = mach.memory.bytes_at(ent_addr + 0x20, 1)[0] == 0
        mach.regs[x.RAX] = ent_addr

    def hook_inner_entry_a(mach: x.Machine) -> None:
        mach.memory.put_bytes(mach.regs[x.RDI], struct.pack("<Q", mach.regs[x.RSI]))

    def hook_inner_or_default_a(mach: x.Machine) -> None:
        inner_ptr = struct.unpack("<Q", mach.memory.bytes_at(mach.regs[x.RDI], 8))[0]
        pair_addr = locate_or_insert_inner_a(mach.memory, alloc, inner_ptr, poison)
        mach.regs[x.RAX] = pair_addr

    # Entry B map entry / or_default hooks (0x3cd0480 / 0x3f161e0 / 0x3cd29b0 / 0x3f17320)
    def hook_outer_entry_b(mach: x.Machine) -> None:
        # rdi = Entry out slot, rsi = &mut OuterMapB, rdx = &BridgeRequestKey (32 B)
        key_raw = mach.memory.bytes_at(mach.regs[x.RDX], 32)
        mach.memory.put_bytes(mach.regs[x.RDI], struct.pack("<Q", mach.regs[x.RSI]) + key_raw)

    def hook_outer_or_default_b(mach: x.Machine) -> None:
        nonlocal outer_lookup_entered_or_default, entry_was_decided_before_insert
        outer_lookup_entered_or_default = True
        slot = mach.memory.bytes_at(mach.regs[x.RDI], 40)
        map_ptr = struct.unpack_from("<Q", slot, 0)[0]
        key_raw = slot[8:40]
        ent_addr = locate_or_insert_outer_b(mach.memory, alloc, map_ptr, key_raw, poison)
        entry_was_decided_before_insert = mach.memory.bytes_at(ent_addr + 0x20, 1)[0] == 0
        mach.regs[x.RAX] = ent_addr

    def hook_inner_entry_b(mach: x.Machine) -> None:
        # rdi = Entry out slot, rsi = &mut InnerMapB, rdx = &[u8; 32] val
        val_raw = mach.memory.bytes_at(mach.regs[x.RDX], 32)
        mach.memory.put_bytes(mach.regs[x.RDI], struct.pack("<Q", mach.regs[x.RSI]) + val_raw)

    def hook_inner_or_default_b(mach: x.Machine) -> None:
        slot = mach.memory.bytes_at(mach.regs[x.RDI], 40)
        inner_ptr = struct.unpack_from("<Q", slot, 0)[0]
        val_raw = slot[8:40]
        pair_addr = locate_or_insert_inner_b(mach.memory, alloc, inner_ptr, val_raw, poison)
        mach.regs[x.RAX] = pair_addr

    def hook_set1_insert(mach: x.Machine) -> None:
        nonlocal inserted_voter
        inserted_voter = True
        pair_ptr = mach.regs[x.RDI]
        vbytes = mach.memory.bytes_at(mach.regs[x.RSI], 32)
        insert_into_native_set1(mach.memory, alloc, pair_ptr, vbytes, poison)

    def hook_set1_tree_clone(mach: x.Machine) -> None:
        # rdi = out 24 B {root, height, len}, rsi = root, rdx = height
        out_p = mach.regs[x.RDI]
        src_root = mach.regs[x.RSI]
        src_h = mach.regs[x.RDX]
        # Walk keys from src_root and build a freshly allocated tree clone
        keys: list[bytes] = []

        def walk(node: int, height: int) -> None:
            n = struct.unpack("<H", mach.memory.bytes_at(node + 0x16A, 2))[0]
            for i in range(n):
                if height > 0:
                    walk(struct.unpack("<Q", mach.memory.bytes_at(node + 0x170 + i * 8, 8))[0], height - 1)
                keys.append(mach.memory.bytes_at(node + i * 0x20, 32))
            if height > 0:
                walk(struct.unpack("<Q", mach.memory.bytes_at(node + 0x170 + n * 8, 8))[0], height - 1)

        walk(src_root, src_h)
        new_root, new_h, new_len = build_btree_nodes(
            mach.memory, alloc, [(k, b"") for k in keys],
            keys_off=0x00, key_stride=0x20, vals_off=None, val_stride=0,
            parent_off=0x160, pidx_off=0x168, len_off=0x16A, edges_off=0x170,
            poison_byte=poison,
        )
        mach.memory.put_bytes(out_p, struct.pack("<QQQ", new_root, new_h, new_len))
        if corrupt_tree_null_root == "set2":
            # Now corrupt the active pair's Set2 (+0x20 from r13/rbx) to Tree{root=0, len=1}
            pair_reg = x.R13 if tracker_kind == "epoch" else x.RBX
            mach.memory.put_bytes(mach.regs[pair_reg] + 0x20, struct.pack("<QQQQ", TREE_TAG, 0, 0, 1))

    def hook_set1_flat_clone(mach: x.Machine) -> None:
        # rdi = out 32 B {cap, ptr, head, len}, rsi = &Set1
        out_p = mach.regs[x.RDI]
        src_p = mach.regs[x.RSI]
        keys = read_set1_keys(mach.memory, src_p)
        desc = build_flat_vecdeque(mach.memory, alloc, keys, stride=0x20, wrapped=False, poison_byte=poison)
        mach.memory.put_bytes(out_p, desc)
        if corrupt_tree_null_root == "set2":
            pair_reg = x.R13 if tracker_kind == "epoch" else x.RBX
            mach.memory.put_bytes(mach.regs[pair_reg] + 0x20, struct.pack("<QQQQ", TREE_TAG, 0, 0, 1))

    def hook_post_loop_collect(mach: x.Machine) -> None:
        nonlocal post_loop_triggered, post_loop_sampled
        post_loop_triggered = True
        out_vec_ptr = mach.regs[x.RDI]
        iter_ptr = mach.regs[x.RSI]
        # Verify the native iterator constructed by 0x368b9d0/0x368c5b0!
        # iter layout: +0x00 tag (0=empty tree, 1=non-empty tree, 2=flat), +0x08..+0x40 slice/tree state,
        # +0x40 remaining_len, +0x48 take_limit (0xa == 10!)
        tag = struct.unpack("<Q", mach.memory.bytes_at(iter_ptr + 0x00, 8))[0]
        take_limit = struct.unpack("<Q", mach.memory.bytes_at(iter_ptr + 0x48, 8))[0]
        outer_len = struct.unpack("<Q", mach.memory.bytes_at(tracker_ptr + 0x30, 8))[0]
        if tag == 2:
            # Verify flat iterator slices match outer_len!
            p0, e0, p1, e1 = struct.unpack("<QQQQ", mach.memory.bytes_at(iter_ptr + 0x08, 32))
            stride = 0x30 if tracker_kind == "epoch" else 0x68
            cnt = ((e0 - p0) // stride) + ((e1 - p1) // stride)
            require(cnt == outer_len, f"flat post-loop iterator count {cnt} != outer_len {outer_len}")
        elif tag == 1:
            rem = struct.unpack("<Q", mach.memory.bytes_at(iter_ptr + 0x40, 8))[0]
            require(rem == outer_len, f"tree post-loop iterator len {rem} != outer_len {outer_len}")
        else:
            require(False, f"unexpected post-loop iterator tag {tag}")
        sampled = min(outer_len, take_limit)
        post_loop_sampled = sampled
        cap_spec = spec["post_loop_alloc_cap"]
        cap = sampled if cap_spec is None else int(cap_spec)  # type: ignore[arg-type]
        if cap > 0:
            buf = alloc.alloc(cap * 8, align=8, mem=mach.memory, fill=poison)
        else:
            buf = 8
        # Vec<*const K> layout in #115: +0x00 cap, +0x08 ptr, +0x10 len
        mach.memory.put_bytes(out_vec_ptr, struct.pack("<QQQ", cap, buf, sampled))

    m.calls[0x3CCEF30] = hook_outer_entry_a
    m.calls[0x3F14910] = hook_outer_or_default_a
    m.calls[0x3CCF380] = hook_inner_entry_a
    m.calls[0x3F17F20] = hook_inner_or_default_a
    m.calls[0x3CD0480] = hook_outer_entry_b
    m.calls[0x3F161E0] = hook_outer_or_default_b
    m.calls[0x3CD29B0] = hook_inner_entry_b
    m.calls[0x3F17320] = hook_inner_or_default_b
    m.calls[0x3CDF6B0] = hook_set1_insert
    m.calls[0x391E790] = hook_set1_tree_clone
    m.calls[0x4586260] = hook_set1_flat_clone
    m.calls[0x3DC7F10] = hook_post_loop_collect
    m.calls[0x3DBACC0] = hook_post_loop_collect

    # Capture native return value of 0x4352850 / 0x4351f60 at cmp $0x897, %rax!
    orig_step = m.step

    def traced_step(row: x.Insn) -> int:
        nonlocal outstanding_checked
        if row.va == 0x368C023 or row.va == 0x368CC5C:
            outstanding_checked = m.regs[x.RAX]
        return orig_step(row)

    m.step = traced_step  # type: ignore[method-assign]

    # Set initial registers and run native #115 entry point
    if tracker_kind == "epoch":
        key_u64 = int(call["key"])
        init_regs = {
            x.RDI: out_ptr,
            x.RSI: tracker_ptr,
            x.RDX: key_u64,
            x.RCX: voter_ptr,
            x.R8: hist_ptr,
        }
        entry_va = ENTRY_A
    else:
        key_ptr = alloc.alloc(32, align=16, mem=m.memory, fill=poison)
        val_ptr = alloc.alloc(32, align=16, mem=m.memory, fill=poison)
        m.memory.put_bytes(key_ptr, wkey_bytes(int(call["key_addr"]), int(call["key_word"])))
        m.memory.put_bytes(val_ptr, val_bytes(int(call["val"])))
        init_regs = {
            x.RDI: out_ptr,
            x.RSI: tracker_ptr,
            x.RDX: key_ptr,
            x.RCX: val_ptr,
            x.R8: voter_ptr,
            x.R9: hist_ptr,
        }
        entry_va = ENTRY_B

    # Allow enough steps for native 2,200-entry outstanding scan (~150k-350k insns)
    m.step_limit = 800_000
    m.run(entry_va, init_regs)
    steps = m.steps
    seen = set(m.seen)

    # Read native output buffer
    out_bytes = m.memory.bytes_at(out_ptr, out_size)
    q0 = struct.unpack_from("<Q", out_bytes, 0)[0]
    is_sentinel = q0 == NO_DECISION_SENTINEL

    # Read native outer_len after call
    outer_len_after = struct.unpack("<Q", m.memory.bytes_at(tracker_ptr + 0x30, 8))[0]

    # Classify exact step taken by native code
    if not is_sentinel:
        step_label = "Decided"
        dec_voters = [vkey_id(k) for k in read_set1_keys(m.memory, out_ptr)]
        # Verify cloned Set2 in result buffer (+0x20) is empty
        _, _, _, res_s2_len = struct.unpack("<QQQQ", out_bytes[32:64])
        require(res_s2_len == 0, f"cloned Set2 non-empty: {res_s2_len}")
        dec_val_out = None if tracker_kind == "epoch" else val_id(out_bytes[64:96])
        decision_obj: dict[str, object] | None = {"voters": dec_voters, "value": dec_val_out}
    else:
        decision_obj = None
        if (0x368BB26 not in seen) and (0x368C726 not in seen):
            step_label = "MissingVoter"
        elif missing_epoch_reports:
            step_label = "MissingEpoch"
        elif (0x368BCA7 not in seen) and (0x368C8D7 not in seen):
            step_label = "NotMember"
        elif not outer_lookup_entered_or_default:
            if outstanding_checked is not None:
                step_label = "OutstandingLimit"
            else:
                step_label = "ConflictsWithDecided"
        elif entry_was_decided_before_insert:
            step_label = "LateVote"
        elif early_quorum_before:
            step_label = "AlreadyQuorate"
        else:
            require(inserted_voter and not early_quorum_after, "unexpected undecided terminal state")
            step_label = "Pending"

    # Read post-call entry state directly from native tracker heap
    entry_decided_out: object = None
    entry_voters_out: list[int] = []
    if tracker_kind == "epoch":
        target_k = int(call["key"])
        tag, ptr, head_or_h, length = struct.unpack("<QQQQ", m.memory.bytes_at(tracker_ptr + 0x18, 32))
        ent_addr = None
        if tag == TREE_TAG and ptr != 0:
            cur, h = ptr, head_or_h
            while True:
                n = struct.unpack("<H", m.memory.bytes_at(cur + 0x21A, 2))[0]
                idx = 0
                while idx < n:
                    k = struct.unpack("<Q", m.memory.bytes_at(cur + 0x08 + idx * 8, 8))[0]
                    if target_k == k:
                        ent_addr = cur + 0x60 + idx * 0x28
                        break
                    if target_k < k:
                        break
                    idx += 1
                if ent_addr is not None or h == 0:
                    break
                cur = struct.unpack("<Q", m.memory.bytes_at(cur + 0x220 + idx * 8, 8))[0]
                h -= 1
        elif tag != TREE_TAG:
            for i in range(length):
                phys = (head_or_h + i) % tag
                ra = ptr + phys * 0x30
                if struct.unpack("<Q", m.memory.bytes_at(ra, 8))[0] == target_k:
                    ent_addr = ra + 8
                    break
        if ent_addr is not None:
            dtag = m.memory.bytes_at(ent_addr + 0x20, 1)[0]
            entry_decided_out = "unit" if dtag == 0 else "none"
            itag, iptr, ih, ilen = struct.unpack("<QQQQ", m.memory.bytes_at(ent_addr, 32))
            if ilen > 0:
                if itag == TREE_TAG:
                    pair_addr = iptr
                else:
                    pair_addr = iptr + (ih % itag) * 0x40
                entry_voters_out = [vkey_id(k) for k in read_set1_keys(m.memory, pair_addr)]
    else:
        target_wk = wkey_sort_key(int(call["key_addr"]), int(call["key_word"]))
        target_val_raw = val_bytes(int(call["val"]))
        tag, ptr, head_or_h, length = struct.unpack("<QQQQ", m.memory.bytes_at(tracker_ptr + 0x18, 32))
        ent_addr = None
        if tag == TREE_TAG and ptr != 0:
            cur, h = ptr, head_or_h
            while True:
                n = struct.unpack("<H", m.memory.bytes_at(cur + 0x482, 2))[0]
                idx = 0
                while idx < n:
                    k = unpack_wkey(m.memory.bytes_at(cur + idx * 0x20, 32))
                    if target_wk == k:
                        ent_addr = cur + 0x168 + idx * 0x48
                        break
                    if target_wk < k:
                        break
                    idx += 1
                if ent_addr is not None or h == 0:
                    break
                cur = struct.unpack("<Q", m.memory.bytes_at(cur + 0x488 + idx * 8, 8))[0]
                h -= 1
        elif tag != TREE_TAG:
            for i in range(length):
                phys = (head_or_h + i) % tag
                ra = ptr + phys * 0x68
                if unpack_wkey(m.memory.bytes_at(ra, 32)) == target_wk:
                    ent_addr = ra + 0x20
                    break
        if ent_addr is not None:
            dtag = m.memory.bytes_at(ent_addr + 0x20, 1)[0]
            entry_decided_out = val_id(m.memory.bytes_at(ent_addr + 0x21, 32)) if dtag == 0 else "none"
            itag, iptr, ih, ilen = struct.unpack("<QQQQ", m.memory.bytes_at(ent_addr, 32))
            pair_addr = None
            if itag == TREE_TAG and iptr != 0:
                cur, h = iptr, ih
                while True:
                    n = struct.unpack("<H", m.memory.bytes_at(cur + 0x42A, 2))[0]
                    idx = 0
                    while idx < n:
                        k = m.memory.bytes_at(cur + 0x2C0 + idx * 0x20, 32)
                        if target_val_raw == k:
                            pair_addr = cur + idx * 0x40
                            break
                        if target_val_raw < k:
                            break
                        idx += 1
                    if pair_addr is not None or h == 0:
                        break
                    cur = struct.unpack("<Q", m.memory.bytes_at(cur + 0x430 + idx * 8, 8))[0]
                    h -= 1
            elif itag != TREE_TAG:
                for i in range(ilen):
                    phys = (ih + i) % itag
                    ra = iptr + phys * 0x60
                    if m.memory.bytes_at(ra, 32) == target_val_raw:
                        pair_addr = ra + 0x20
                        break
            if pair_addr is not None:
                entry_voters_out = [vkey_id(k) for k in read_set1_keys(m.memory, pair_addr)]

    result: dict[str, object] = {
        "expected_step": step_label,
        "expected_decision": decision_obj,
        "expected_result_sentinel": is_sentinel,
        "expected_missing_epoch_reports": missing_epoch_reports,
        "expected_outstanding_checked": outstanding_checked,
        "expected_quorum_checks": quorum_checks,
        "expected_post_loop_triggered": post_loop_triggered,
        "expected_post_loop_sampled": post_loop_sampled,
        "expected_post_loop_freed_bytes": post_loop_freed_bytes,
        "expected_entry_decided": entry_decided_out,
        "expected_entry_voters": entry_voters_out,
        "expected_outer_len": outer_len_after,
    }
    return result, steps, seen


# ---------------------------------------------------------------------------
# Comprehensive vector suite covering 100% of reachable insns in A & B
# ---------------------------------------------------------------------------

def mk_vec(
    vid: str,
    tracker: str,
    desc: str,
    *,
    active_epoch: int = 7,
    history_layout: str = "flat",
    epochs: list[dict[str, object]] | None = None,
    tracker_layout: str = "flat",
    entries: list[dict[str, object]] | None = None,
    filler_entries: dict[str, object] | None = None,
    post_loop_alloc_cap: int | None = None,
    call: dict[str, object],
    poison_byte: int = 0xA5,
) -> dict[str, object]:
    if epochs is None:
        epochs = [
            {
                "epoch": 7,
                "voter_layout": "flat",
                "voters": [
                    {"id": 0x0101, "stake": 1},
                    {"id": 0x0102, "stake": 1},
                    {"id": 0x0103, "stake": 1},
                    {"id": 0x0104, "stake": 1},
                ],
            }
        ]
    return {
        "id": vid,
        "tracker": tracker,
        "desc": desc,
        "poison_byte": poison_byte,
        "active_epoch": active_epoch,
        "history_layout": history_layout,
        "epochs": epochs,
        "tracker_layout": tracker_layout,
        "entries": [] if entries is None else entries,
        "filler_entries": filler_entries,
        "post_loop_alloc_cap": post_loop_alloc_cap,
        "call": call,
    }


def build_vector_specs() -> list[dict[str, object]]:
    # Rich multi-epoch / multi-voter sets to hit BTree height-1 left/middle/right/end edges!
    tree_epochs = [
        {
            "epoch": e,
            "voter_layout": "tree",
            "voters": [
                {"id": 0x0101, "stake": 1},
                {"id": 0x0102, "stake": 1},
                {"id": 0x0103, "stake": 1},
                {"id": 0x0104, "stake": 1},
            ],
        }
        for e in (2, 5, 7, 9, 12)
    ]
    heavy_epoch = [
        {
            "epoch": 7,
            "voter_layout": "flat",
            "voters": [
                {"id": 0x0101, "stake": 10},
                {"id": 0x0102, "stake": 1},
                {"id": 0x0103, "stake": 1},
            ],
        }
    ]

    specs: list[dict[str, object]] = [
        # =====================================================================
        # Entry A (0x368b9d0) — 22 vectors (V01..V21, V47)
        # =====================================================================
        mk_vec("V01", "epoch", "A_missing_voter_tag0", call={"voter": None, "key": 10}),
        mk_vec("V02", "epoch", "A_missing_voter_tag2", call={"voter": {"tag": 2, "id": 0x0101}, "key": 10}),
        mk_vec(
            "V03", "epoch", "A_missing_epoch_flat",
            active_epoch=99, history_layout="flat",
            call={"voter": 0x0101, "key": 10},
        ),
        mk_vec(
            "V04", "epoch", "A_missing_epoch_tree_empty",
            active_epoch=7, history_layout="tree_empty", epochs=[],
            call={"voter": 0x0101, "key": 10},
        ),
        mk_vec(
            "V05", "epoch", "A_missing_epoch_tree_miss_mid_and_end",
            active_epoch=15, history_layout="tree", epochs=tree_epochs,
            call={"voter": 0x0101, "key": 10},
        ),
        mk_vec(
            "V06", "epoch", "A_missing_epoch_tree_miss_lt",
            active_epoch=1, history_layout="tree", epochs=tree_epochs,
            call={"voter": 0x0101, "key": 10},
        ),
        mk_vec(
            "V07", "epoch", "A_not_member_flat_wrapped_history",
            active_epoch=7, history_layout="flat_wrapped",
            epochs=[
                {"epoch": 3, "voter_layout": "flat", "voters": [{"id": 0x0101, "stake": 1}]},
                {"epoch": 5, "voter_layout": "flat", "voters": [{"id": 0x0101, "stake": 1}]},
                {"epoch": 7, "voter_layout": "flat_wrapped", "voters": [
                    {"id": 0x0101, "stake": 1}, {"id": 0x0102, "stake": 1}, {"id": 0x0103, "stake": 1},
                ]},
                {"epoch": 9, "voter_layout": "flat", "voters": [{"id": 0x0101, "stake": 1}]},
            ],
            call={"voter": 0x0109, "key": 10},
        ),
        mk_vec(
            "V08", "epoch", "A_not_member_tree_empty_voters",
            active_epoch=7, history_layout="tree",
            epochs=[{"epoch": 7, "voter_layout": "tree_empty", "voters": []}],
            call={"voter": 0x0101, "key": 10},
        ),
        mk_vec(
            "V09", "epoch", "A_not_member_tree_miss_lt_and_gt",
            active_epoch=7, history_layout="tree", epochs=tree_epochs,
            call={"voter": 0x0100, "key": 10},
        ),
        mk_vec(
            "V10", "epoch", "A_not_member_tree_miss_end",
            active_epoch=7, history_layout="tree", epochs=tree_epochs,
            call={"voter": 0x0105, "key": 10},
        ),
        mk_vec(
            "V11", "epoch", "A_pending_fresh_flat_empty_tracker",
            tracker_layout="flat", entries=[],
            call={"voter": 0x0101, "key": 10},
        ),
        mk_vec(
            "V12", "epoch", "A_pending_fresh_tree_empty_tracker_tree_voter_hit",
            active_epoch=7, history_layout="tree", epochs=tree_epochs,
            tracker_layout="tree_empty", entries=[],
            call={"voter": 0x0102, "key": 10},
        ),
        mk_vec(
            "V13", "epoch", "A_decided_flat_set1_flat_set2_wrapped_outer",
            tracker_layout="flat_wrapped",
            entries=[
                {"key": 5, "inner_layout": "flat", "decided": False, "votes": [
                    {"set1_layout": "flat", "set2_layout": "flat", "voters": [0x0101]}
                ]},
                {"key": 10, "inner_layout": "flat", "decided": False, "votes": [
                    {"set1_layout": "flat", "set2_layout": "flat", "voters": [0x0101, 0x0102]}
                ]},
                {"key": 15, "inner_layout": "flat", "decided": True, "votes": [
                    {"set1_layout": "flat", "set2_layout": "flat", "voters": [0x0101]}
                ]},
            ],
            call={"voter": 0x0103, "key": 10},
        ),
        mk_vec(
            "V14", "epoch", "A_decided_tree_outer_tree_inner_tree_set1_tree_set2",
            tracker_layout="tree",
            entries=[
                {"key": 2, "inner_layout": "tree", "decided": False, "votes": [
                    {"set1_layout": "tree", "set2_layout": "tree", "voters": [0x0101]}
                ]},
                {"key": 5, "inner_layout": "tree", "decided": False, "votes": [
                    {"set1_layout": "tree", "set2_layout": "tree", "voters": [0x0101]}
                ]},
                {"key": 10, "inner_layout": "tree", "decided": False, "votes": [
                    {"set1_layout": "tree", "set2_layout": "tree", "voters": [0x0101, 0x0102]}
                ]},
                {"key": 20, "inner_layout": "tree", "decided": True, "votes": [
                    {"set1_layout": "tree", "set2_layout": "tree", "voters": [0x0101]}
                ]},
            ],
            call={"voter": 0x0103, "key": 10},
        ),
        mk_vec(
            "V15", "epoch", "A_late_vote_already_decided_and_tree_miss_descend",
            tracker_layout="tree",
            entries=[
                {"key": 10, "inner_layout": "flat", "decided": True, "votes": [
                    {"set1_layout": "flat", "set2_layout": "flat", "voters": [0x0101, 0x0102, 0x0103]}
                ]},
                {"key": 20, "inner_layout": "tree_empty", "decided": False, "votes": []},
                {"key": 30, "inner_layout": "flat", "decided": False, "votes": []},
                {"key": 40, "inner_layout": "flat", "decided": False, "votes": [
                    {"set1_layout": "tree", "set2_layout": "flat", "voters": [0x0101]}
                ]},
            ],
            call={"voter": 0x0104, "key": 10},
        ),
        mk_vec(
            "V16", "epoch", "A_already_quorate_latch_records_without_deciding",
            epochs=heavy_epoch,
            tracker_layout="flat",
            entries=[
                {"key": 10, "inner_layout": "flat", "decided": False, "votes": [
                    {"set1_layout": "flat", "set2_layout": "flat", "voters": [0x0101]}
                ]},
            ],
            call={"voter": 0x0102, "key": 10},
        ),
        mk_vec(
            "V17", "epoch", "A_outstanding_tree_and_empty_inner_and_flat_wrapped_count",
            tracker_layout="tree",
            entries=[
                {"key": 10, "inner_layout": "tree_empty", "decided": False, "votes": []},
                {"key": 20, "inner_layout": "flat", "decided": False, "votes": []},
                {"key": 30, "inner_layout": "tree", "decided": False, "votes": [
                    {"set1_layout": "tree", "set2_layout": "flat", "voters": [0x0101, 0x0102, 0x0103]}
                ]},
                {"key": 40, "inner_layout": "flat", "decided": True, "votes": [
                    {"set1_layout": "flat", "set2_layout": "flat", "voters": [0x0101]}
                ]},
            ],
            call={"voter": 0x0101, "key": 50},
        ),
        mk_vec(
            "V18", "epoch", "A_outstanding_at_limit_0x897_admitted_and_postloop_flat_wrapped",
            tracker_layout="flat_wrapped",
            entries=[
                {"key": 1, "inner_layout": "flat", "decided": True, "votes": [
                    {"set1_layout": "flat", "set2_layout": "flat", "voters": [0x0101]}
                ]},
            ],
            filler_entries={"count": 0x897, "start_key": 100, "voter": 0x0101, "decided": False, "val": 0},
            call={"voter": 0x0101, "key": 99999},
        ),
        mk_vec(
            "V19", "epoch", "A_outstanding_over_limit_0x898_rejected_and_postloop_flat_contig_cap0",
            tracker_layout="flat",
            filler_entries={"count": 0x898, "start_key": 100, "voter": 0x0101, "decided": False, "val": 0},
            post_loop_alloc_cap=0,
            call={"voter": 0x0101, "key": 99999},
        ),
        mk_vec(
            "V20", "epoch", "A_postloop_boundary_1100_skips_sample",
            tracker_layout="flat",
            filler_entries={"count": 0x44C, "start_key": 100, "voter": 0x0102, "decided": False, "val": 0},
            call={"voter": 0x0101, "key": 100},
        ),
        mk_vec(
            "V21", "epoch", "A_postloop_boundary_1101_tree_triggers_sample_and_free",
            tracker_layout="tree",
            filler_entries={"count": 0x44D, "start_key": 100, "voter": 0x0102, "decided": False, "val": 0},
            call={"voter": 0x0101, "key": 100},
        ),

        # =====================================================================
        # Entry B (0x368c5b0) — 25 vectors (V22..V46)
        # =====================================================================
        mk_vec("V22", "withdrawal", "B_missing_voter_tag0", call={"voter": None, "key_addr": 0x1111, "key_word": 1, "val": 0xAAAA}),
        mk_vec("V23", "withdrawal", "B_missing_voter_tag2", call={"voter": {"tag": 2, "id": 0x0101}, "key_addr": 0x1111, "key_word": 1, "val": 0xAAAA}),
        mk_vec(
            "V24", "withdrawal", "B_missing_epoch_flat",
            active_epoch=99, history_layout="flat",
            call={"voter": 0x0101, "key_addr": 0x1111, "key_word": 1, "val": 0xAAAA},
        ),
        mk_vec(
            "V25", "withdrawal", "B_missing_epoch_tree_empty",
            active_epoch=7, history_layout="tree_empty", epochs=[],
            call={"voter": 0x0101, "key_addr": 0x1111, "key_word": 1, "val": 0xAAAA},
        ),
        mk_vec(
            "V26", "withdrawal", "B_missing_epoch_tree_miss_gt",
            active_epoch=15, history_layout="tree", epochs=tree_epochs,
            call={"voter": 0x0101, "key_addr": 0x1111, "key_word": 1, "val": 0xAAAA},
        ),
        mk_vec(
            "V27", "withdrawal", "B_missing_epoch_tree_miss_lt",
            active_epoch=1, history_layout="tree", epochs=tree_epochs,
            call={"voter": 0x0101, "key_addr": 0x1111, "key_word": 1, "val": 0xAAAA},
        ),
        mk_vec(
            "V28", "withdrawal", "B_not_member_flat_wrapped_history",
            active_epoch=7, history_layout="flat_wrapped",
            epochs=[
                {"epoch": 3, "voter_layout": "flat", "voters": [{"id": 0x0101, "stake": 1}]},
                {"epoch": 5, "voter_layout": "flat", "voters": [{"id": 0x0101, "stake": 1}]},
                {"epoch": 7, "voter_layout": "flat_wrapped", "voters": [
                    {"id": 0x0101, "stake": 1}, {"id": 0x0102, "stake": 1}, {"id": 0x0103, "stake": 1},
                ]},
                {"epoch": 9, "voter_layout": "flat", "voters": [{"id": 0x0101, "stake": 1}]},
            ],
            call={"voter": 0x0109, "key_addr": 0x1111, "key_word": 1, "val": 0xAAAA},
        ),
        mk_vec(
            "V29", "withdrawal", "B_not_member_tree_empty_voters",
            active_epoch=7, history_layout="tree",
            epochs=[{"epoch": 7, "voter_layout": "tree_empty", "voters": []}],
            call={"voter": 0x0101, "key_addr": 0x1111, "key_word": 1, "val": 0xAAAA},
        ),
        mk_vec(
            "V30", "withdrawal", "B_not_member_tree_miss_lt",
            active_epoch=7, history_layout="tree", epochs=tree_epochs,
            call={"voter": 0x0100, "key_addr": 0x1111, "key_word": 1, "val": 0xAAAA},
        ),
        mk_vec(
            "V31", "withdrawal", "B_not_member_tree_miss_end",
            active_epoch=7, history_layout="tree", epochs=tree_epochs,
            call={"voter": 0x0105, "key_addr": 0x1111, "key_word": 1, "val": 0xAAAA},
        ),
        mk_vec(
            "V32", "withdrawal", "B_pending_fresh_flat_empty",
            tracker_layout="flat", entries=[],
            call={"voter": 0x0101, "key_addr": 0x1111, "key_word": 1, "val": 0xAAAA},
        ),
        mk_vec(
            "V33", "withdrawal", "B_pending_fresh_tree_empty_and_tree_voter_hit",
            active_epoch=7, history_layout="tree", epochs=tree_epochs,
            tracker_layout="tree_empty", entries=[],
            call={"voter": 0x0102, "key_addr": 0x1111, "key_word": 1, "val": 0xAAAA},
        ),
        mk_vec(
            "V34", "withdrawal", "B_conflicts_with_decided_flat_tail_byte_diff",
            tracker_layout="flat_wrapped",
            entries=[
                {"key_addr": 0x1110, "key_word": 1, "inner_layout": "flat", "decided_val": None, "votes": []},
                {"key_addr": 0x1111, "key_word": 1, "inner_layout": "flat", "decided_val": 0xAA01, "votes": [
                    {"val": 0xAA01, "set1_layout": "flat", "set2_layout": "flat", "voters": [0x0101, 0x0102, 0x0103]}
                ]},
                {"key_addr": 0x1112, "key_word": 1, "inner_layout": "flat", "decided_val": None, "votes": []},
            ],
            # Differs ONLY at byte 31 (0xAA01 vs 0xAA02) — kills SIMD mask 0xffff -> 0xfe!
            call={"voter": 0x0104, "key_addr": 0x1111, "key_word": 1, "val": 0xAA02},
        ),
        mk_vec(
            "V35", "withdrawal", "B_conflicts_with_decided_tree_outer",
            tracker_layout="tree",
            entries=[
                {"key_addr": 0x1100, "key_word": 1, "inner_layout": "flat", "decided_val": None, "votes": []},
                {"key_addr": 0x1110, "key_word": 1, "inner_layout": "flat", "decided_val": None, "votes": []},
                {"key_addr": 0x1111, "key_word": 1, "inner_layout": "flat", "decided_val": 0xAA01, "votes": [
                    {"val": 0xAA01, "set1_layout": "flat", "set2_layout": "flat", "voters": [0x0101, 0x0102, 0x0103]}
                ]},
                {"key_addr": 0x1111, "key_word": 2, "inner_layout": "flat", "decided_val": None, "votes": []},
                {"key_addr": 0x1112, "key_word": 1, "inner_layout": "flat", "decided_val": None, "votes": []},
            ],
            call={"voter": 0x0104, "key_addr": 0x1111, "key_word": 1, "val": 0xAA02},
        ),
        mk_vec(
            "V36", "withdrawal", "B_late_vote_matches_decided_flat",
            tracker_layout="flat",
            entries=[
                {"key_addr": 0x1111, "key_word": 1, "inner_layout": "flat", "decided_val": 0xAA01, "votes": [
                    {"val": 0xAA01, "set1_layout": "flat", "set2_layout": "flat", "voters": [0x0101, 0x0102, 0x0103]}
                ]},
            ],
            call={"voter": 0x0104, "key_addr": 0x1111, "key_word": 1, "val": 0xAA01},
        ),
        mk_vec(
            "V37", "withdrawal", "B_decided_flat_set1_flat_set2_known_flat_val",
            tracker_layout="flat_wrapped",
            entries=[
                {"key_addr": 0x1110, "key_word": 1, "inner_layout": "flat", "decided_val": None, "votes": [
                    {"val": 0xAA01, "set1_layout": "flat", "set2_layout": "flat", "voters": [0x0101]}
                ]},
                {"key_addr": 0x1111, "key_word": 1, "inner_layout": "flat", "decided_val": None, "votes": [
                    {"val": 0xAA01, "set1_layout": "flat", "set2_layout": "flat", "voters": [0x0101, 0x0102]},
                    {"val": 0xBB01, "set1_layout": "flat", "set2_layout": "flat", "voters": [0x0104]},
                ]},
                {"key_addr": 0x1112, "key_word": 1, "inner_layout": "flat", "decided_val": None, "votes": []},
            ],
            call={"voter": 0x0103, "key_addr": 0x1111, "key_word": 1, "val": 0xAA01},
        ),
        mk_vec(
            "V38", "withdrawal", "B_decided_tree_outer_tree_inner_tree_set1_tree_set2",
            tracker_layout="tree",
            entries=[
                {"key_addr": 0x1101, "key_word": 1, "inner_layout": "tree", "decided_val": None, "votes": [
                    {"val": 0x1001, "set1_layout": "tree", "set2_layout": "tree", "voters": [0x0101]}
                ]},
                {"key_addr": 0x1102, "key_word": 1, "inner_layout": "tree", "decided_val": None, "votes": [
                    {"val": 0x1001, "set1_layout": "tree", "set2_layout": "tree", "voters": [0x0104]},
                    {"val": 0x2001, "set1_layout": "tree", "set2_layout": "tree", "voters": [0x0101, 0x0102]},
                    {"val": 0x3001, "set1_layout": "tree", "set2_layout": "tree", "voters": [0x0104]},
                    {"val": 0x4001, "set1_layout": "tree", "set2_layout": "tree", "voters": [0x0104]},
                ]},
                {"key_addr": 0x1102, "key_word": 2, "inner_layout": "tree", "decided_val": None, "votes": [
                    {"val": 0x1001, "set1_layout": "tree", "set2_layout": "tree", "voters": [0x0101]}
                ]},
                {"key_addr": 0x1103, "key_word": 1, "inner_layout": "tree", "decided_val": None, "votes": [
                    {"val": 0x1001, "set1_layout": "tree", "set2_layout": "tree", "voters": [0x0101]}
                ]},
            ],
            # Tests BridgeRequestKey 20-byte address tie-break & BTree inner hit!
            call={"voter": 0x0103, "key_addr": 0x1102, "key_word": 1, "val": 0x2001},
        ),
        mk_vec(
            "V39", "withdrawal", "B_already_quorate_latch",
            epochs=heavy_epoch,
            tracker_layout="flat",
            entries=[
                {"key_addr": 0x1111, "key_word": 1, "inner_layout": "flat", "decided_val": None, "votes": [
                    {"val": 0xAA01, "set1_layout": "flat", "set2_layout": "flat", "voters": [0x0101]}
                ]},
            ],
            call={"voter": 0x0102, "key_addr": 0x1111, "key_word": 1, "val": 0xAA01},
        ),
        mk_vec(
            "V40", "withdrawal", "B_tree_inner_miss_lt_and_tree_outstanding_scan",
            tracker_layout="tree",
            entries=[
                {"key_addr": 0x1101, "key_word": 1, "inner_layout": "tree_empty", "decided_val": None, "votes": []},
                {"key_addr": 0x1102, "key_word": 1, "inner_layout": "tree", "decided_val": None, "votes": [
                    {"val": 0x2001, "set1_layout": "tree", "set2_layout": "flat", "voters": [0x0101, 0x0102, 0x0103]},
                    {"val": 0x3001, "set1_layout": "flat", "set2_layout": "flat", "voters": [0x0101]},
                    {"val": 0x4001, "set1_layout": "flat", "set2_layout": "flat", "voters": [0x0102]},
                    {"val": 0x5001, "set1_layout": "flat", "set2_layout": "flat", "voters": [0x0103]},
                ]},
                {"key_addr": 0x1103, "key_word": 1, "inner_layout": "flat", "decided_val": 0x2001, "votes": [
                    {"val": 0x2001, "set1_layout": "flat", "set2_layout": "flat", "voters": [0x0101]},
                ]},
            ],
            # Val 0x1001 misses inner BTree on left branch (< 0x2001) both pre-entry and post-or_default!
            call={"voter": 0x0101, "key_addr": 0x1102, "key_word": 1, "val": 0x1001},
        ),
        mk_vec(
            "V41", "withdrawal", "B_tree_inner_miss_gt_end_and_flat_inner_miss",
            tracker_layout="tree",
            entries=[
                {"key_addr": 0x1101, "key_word": 1, "inner_layout": "tree", "decided_val": None, "votes": [
                    {"val": 0x1001, "set1_layout": "flat", "set2_layout": "flat", "voters": [0x0101]},
                    {"val": 0x2001, "set1_layout": "flat", "set2_layout": "flat", "voters": [0x0101]},
                    {"val": 0x3001, "set1_layout": "flat", "set2_layout": "flat", "voters": [0x0102]},
                    {"val": 0x4001, "set1_layout": "flat", "set2_layout": "flat", "voters": [0x0103]},
                ]},
                {"key_addr": 0x1102, "key_word": 1, "inner_layout": "flat", "decided_val": None, "votes": [
                    {"val": 0x1001, "set1_layout": "flat", "set2_layout": "flat", "voters": [0x0101]},
                ]},
                {"key_addr": 0x1103, "key_word": 1, "inner_layout": "tree_empty", "decided_val": None, "votes": []},
            ],
            # Val 0x9001 misses inner BTree past end (> 0x4001) both pre-entry and post-or_default!
            call={"voter": 0x0101, "key_addr": 0x1101, "key_word": 1, "val": 0x9001},
        ),
        mk_vec(
            "V42", "withdrawal", "B_tree_outer_empty_inner_hit_and_post_or_default_flat_miss",
            tracker_layout="flat",
            entries=[
                {"key_addr": 0x1102, "key_word": 1, "inner_layout": "flat", "decided_val": None, "votes": [
                    {"val": 0x1001, "set1_layout": "flat", "set2_layout": "flat", "voters": [0x0101]},
                ]},
            ],
            call={"voter": 0x0101, "key_addr": 0x1102, "key_word": 1, "val": 0x2001},
        ),
        mk_vec(
            "V43", "withdrawal", "B_outstanding_at_limit_0x897_admitted_and_postloop_flat_wrapped",
            tracker_layout="flat_wrapped",
            entries=[
                {"key_addr": 0x0101, "key_word": 1, "inner_layout": "flat", "decided_val": 0xAA01, "votes": [
                    {"val": 0xAA01, "set1_layout": "flat", "set2_layout": "flat", "voters": [0x0101]},
                ]},
            ],
            filler_entries={"count": 0x897, "start_key": 100, "voter": 0x0101, "decided": False, "val": 0xAA01},
            call={"voter": 0x0101, "key_addr": 0x9999, "key_word": 99999, "val": 0xBB01},
        ),
        mk_vec(
            "V44", "withdrawal", "B_outstanding_over_limit_0x898_rejected_and_postloop_flat_contig_cap0",
            tracker_layout="flat",
            filler_entries={"count": 0x898, "start_key": 100, "voter": 0x0101, "decided": False, "val": 0xAA01},
            post_loop_alloc_cap=0,
            call={"voter": 0x0101, "key_addr": 0x9999, "key_word": 99999, "val": 0xBB01},
        ),
        mk_vec(
            "V45", "withdrawal", "B_postloop_boundary_1100_skips_sample",
            tracker_layout="flat",
            filler_entries={"count": 0x44C, "start_key": 100, "voter": 0x0102, "decided": False, "val": 0xAA01},
            call={"voter": 0x0101, "key_addr": 0x7070, "key_word": 100, "val": 0xAA01},
        ),
        mk_vec(
            "V46", "withdrawal", "B_postloop_boundary_1101_tree_triggers_sample_and_free",
            tracker_layout="tree",
            filler_entries={"count": 0x44D, "start_key": 100, "voter": 0x0102, "decided": False, "val": 0xAA01},
            call={"voter": 0x0101, "key_addr": 0x7070, "key_word": 100, "val": 0xAA01},
        ),
        mk_vec(
            "V47", "epoch", "A_tree_outer_miss_lt_leaf_key",
            tracker_layout="tree",
            entries=[
                {"key": 10, "inner_layout": "flat", "decided": False, "votes": [
                    {"set1_layout": "flat", "set2_layout": "flat", "voters": [0x0101]}
                ]},
                {"key": 20, "inner_layout": "flat", "decided": False, "votes": []},
                {"key": 30, "inner_layout": "flat", "decided": False, "votes": []},
                {"key": 40, "inner_layout": "flat", "decided": False, "votes": []},
            ],
            call={"voter": 0x0101, "key": 5},
        ),
    ]
    return specs


# ---------------------------------------------------------------------------
# Surgical ELF mutants (18 mutants across Entry A, Entry B, and 0x35be450)
# Every mutant MUST be verified with GNU objdump before/after AND killed purely
# semantically (fault_kills == 0).
# ---------------------------------------------------------------------------

ELF_MUTANTS: list[tuple[str, int, bytes, bytes, str, str, str, str]] = [
    (
        "E01", 0x368BA11, bytes.fromhex("3c01"), bytes.fromhex("3c00"), "V01",
        r"cmp\s+\$0x1,%al", r"cmp\s+\$0x0,%al",
        "Entry A voter tag check cmp 1 -> 0",
    ),
    (
        "E02", 0x368C5FC, bytes.fromhex("3c01"), bytes.fromhex("3c00"), "V22",
        r"cmp\s+\$0x1,%al", r"cmp\s+\$0x0,%al",
        "Entry B voter tag check cmp 1 -> 0",
    ),
    (
        "E03", 0x368BAB0, bytes.fromhex("66c74424409b00"), bytes.fromhex("66c74424409c00"), "V03",
        r"movw\s+\$0x9b,0x40\(%rsp\)", r"movw\s+\$0x9c,0x40\(%rsp\)",
        "Entry A missing-epoch diagnostic 0x9b -> 0x9c",
    ),
    (
        "E04", 0x368C690, bytes.fromhex("66c74424309b00"), bytes.fromhex("66c74424309c00"), "V24",
        r"movw\s+\$0x9b,0x30\(%rsp\)", r"movw\s+\$0x9c,0x30\(%rsp\)",
        "Entry B missing-epoch diagnostic 0x9b -> 0x9c",
    ),
    (
        "E05", 0x368BDA9, bytes.fromhex("ba20000000"), bytes.fromhex("ba1f000000"), "V10",
        r"mov\s+\$0x20,%edx", r"mov\s+\$0x1f,%edx",
        "Entry A BTree voter key memcmp len 32 -> 31",
    ),
    (
        "E06", 0x368C999, bytes.fromhex("ba20000000"), bytes.fromhex("ba1f000000"), "V31",
        r"mov\s+\$0x20,%edx", r"mov\s+\$0x1f,%edx",
        "Entry B BTree voter key memcmp len 32 -> 31",
    ),
    (
        "E07", 0x368CA8F, bytes.fromhex("3dffff0000"), bytes.fromhex("3dfe000000"), "V36",
        r"cmp\s+\$0xffff,%eax", r"cmp\s+\$0xfe,%eax",
        "Entry B SIMD decided-value mask 0xffff -> 0xfe",
    ),
    (
        "E08", 0x368C023, bytes.fromhex("483d97080000"), bytes.fromhex("483d96080000"), "V18",
        r"cmp\s+\$0x897,%rax", r"cmp\s+\$0x896,%rax",
        "Entry A outstanding vote limit 0x897 -> 0x896",
    ),
    (
        "E09", 0x368CC5C, bytes.fromhex("483d97080000"), bytes.fromhex("483d96080000"), "V43",
        r"cmp\s+\$0x897,%rax", r"cmp\s+\$0x896,%rax",
        "Entry B outstanding vote limit 0x897 -> 0x896",
    ),
    (
        "E10", 0x368C106, bytes.fromhex("0f85b5f9ffff"), bytes.fromhex("0f84b5f9ffff"), "V16",
        r"jne\s+0x368bac1", r"je\s+0x368bac1",
        "Entry A already-quorate latch branch jne -> je",
    ),
    (
        "E11", 0x368CE32, bytes.fromhex("0f8569f8ffff"), bytes.fromhex("0f8469f8ffff"), "V39",
        r"jne\s+0x368c6a1", r"je\s+0x368c6a1",
        "Entry B already-quorate latch branch jne -> je",
    ),
    (
        "E12", 0x368C121, bytes.fromhex("c6452000"), bytes.fromhex("c6452001"), "V13",
        r"movb\s+\$0x0,0x20\(%rbp\)", r"movb\s+\$0x1,0x20\(%rbp\)",
        "Entry A decided tag store 0 -> 1",
    ),
    (
        "E13", 0x368CE4D, bytes.fromhex("41c6472000"), bytes.fromhex("41c6472001"), "V37",
        r"movb\s+\$0x0,0x20\(%r15\)", r"movb\s+\$0x1,0x20\(%r15\)",
        "Entry B decided tag store 0 -> 1",
    ),
    (
        "E14", 0x368C3DE, bytes.fromhex("4881fa99080000"), bytes.fromhex("4881fa97080000"), "V20",
        r"cmp\s+\$0x899,%rdx", r"cmp\s+\$0x897,%rdx",
        "Entry A post-loop double bound 0x899 -> 0x897",
    ),
    (
        "E15", 0x368D1B5, bytes.fromhex("4881fa99080000"), bytes.fromhex("4881fa97080000"), "V45",
        r"cmp\s+\$0x899,%rdx", r"cmp\s+\$0x897,%rdx",
        "Entry B post-loop double bound 0x899 -> 0x897",
    ),
    (
        "E16", 0x368C4BC, bytes.fromhex("48c78424880000000a000000"), bytes.fromhex("48c784248800000009000000"), "V21",
        r"movq\s+\$0xa,0x88\(%rsp\)", r"movq\s+\$0x9,0x88\(%rsp\)",
        "Entry A post-loop sample limit 10 -> 9",
    ),
    (
        "E17", 0x368D275, bytes.fromhex("48c74424780a000000"), bytes.fromhex("48c744247809000000"), "V46",
        r"movq\s+\$0xa,0x78\(%rsp\)", r"movq\s+\$0x9,0x78\(%rsp\)",
        "Entry B post-loop sample limit 10 -> 9",
    ),
    (
        "E18", 0x35BE4BD, bytes.fromhex("ba14000000"), bytes.fromhex("ba13000000"), "V35",
        r"mov\s+\$0x14,%edx", r"mov\s+\$0x13,%edx",
        "BTree BridgeRequestKey address memcmp len 20 -> 19",
    ),
]

RUST_MUTANTS: list[tuple[str, str, str, str]] = [
    (
        "R01",
        "pub const SIG_TRACKER_MISSING_EPOCH_CODE: u16 = 0x009b;",
        "pub const SIG_TRACKER_MISSING_EPOCH_CODE: u16 = 0x009c;",
        "missing-epoch code 0x009b -> 0x009c",
    ),
    (
        "R02",
        "pub const SIG_TRACKER_OUTSTANDING_VOTE_LIMIT: u64 = 0x0897;",
        "pub const SIG_TRACKER_OUTSTANDING_VOTE_LIMIT: u64 = 0x0896;",
        "outstanding vote limit 0x0897 -> 0x0896",
    ),
    (
        "R03",
        "pub const SIG_TRACKER_POST_LOOP_DOUBLE_BOUND: u64 = 0x0899;",
        "pub const SIG_TRACKER_POST_LOOP_DOUBLE_BOUND: u64 = 0x0897;",
        "post-loop double bound 0x0899 -> 0x0897",
    ),
    (
        "R04",
        "pub const SIG_TRACKER_POST_LOOP_SAMPLE_LIMIT: usize = 10;",
        "pub const SIG_TRACKER_POST_LOOP_SAMPLE_LIMIT: usize = 9;",
        "post-loop sample limit 10 -> 9",
    ),
    (
        "R05",
        "pub const SIG_TRACKER_NO_DECISION_SENTINEL: u64 = 0x8000_0000_0000_0001;",
        "pub const SIG_TRACKER_NO_DECISION_SENTINEL: u64 = 0x8000_0000_0000_0000;",
        "no-decision sentinel 2^63+1 -> 2^63",
    ),
    (
        "R06",
        "entry.decided.as_ref() != Some(*val) && set.contains(voter)",
        "set.contains(voter)",
        "count decided values as outstanding votes",
    ),
    (
        "R07",
        "if !known {",
        "if true {",
        "always run outstanding-vote limit even on known (key, value)",
    ),
    (
        "R08",
        "if *decided != value {",
        "if *decided == value {",
        "invert decided-value conflict check polarity",
    ),
    (
        "R09",
        "        if entry.decided.is_some() {\n            set.insert(voter);\n            return SigTrackerStep::LateVote;\n        }",
        "        if entry.decided.is_some() {\n            return SigTrackerStep::LateVote;\n        }",
        "omit recording voter on LateVote",
    ),
    (
        "R10",
        "        if before {\n            return SigTrackerStep::AlreadyQuorate;\n        }",
        "        if !before && false {\n            return SigTrackerStep::AlreadyQuorate;\n        }",
        "omit already-quorate latch guard",
    ),
    (
        "R11",
        "entry.decided = Some(value.clone());",
        "let _ = &value;",
        "omit storing entry.decided on Decided",
    ),
    (
        "R12",
        "let freed_bytes = if cap != 0 { cap.wrapping_shl(3) } else { 0 };",
        "let freed_bytes = if cap != 0 { cap.wrapping_shl(2) } else { 0 };",
        "corrupt post-loop freed-bytes element shift 3 -> 2",
    ),
]


# ---------------------------------------------------------------------------
# Verification passes
# ---------------------------------------------------------------------------

def verify_static_facts(image: x.Image) -> None:
    print(f"binary sha256={x.SHA256} ok")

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
        f"entry_a={ENTRY_A:#x}..{ENTRY_A_END:#x} ({ENTRY_A_END - ENTRY_A} B) "
        f"entry_b={ENTRY_B:#x}..{ENTRY_B_END:#x} ({ENTRY_B_END - ENTRY_B} B) ok"
    )

    # Verify caller call sites: 0x3f0e952 -> 0x368b9d0, 0x3f0eb42 -> 0x368c5b0
    mach = x.Machine(image)
    call_a = x.decode(mach.read_code, 0x3F0E952)
    call_b = x.decode(mach.read_code, 0x3F0EB42)
    require(call_a.op == "call" and call_a.target == ENTRY_A, "caller A call site mismatch")
    require(call_b.op == "call" and call_b.target == ENTRY_B, "caller B call site mismatch")

    # Verify RELATIVE slots, GLOB_DAT memcmp, and Location records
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

    print(
        f"anchors callers=(0x3f0e952,0x3f0eb42) relative={len(RELATIVE_SLOTS)} "
        f"got_memcmp={GLOB_DAT_MEMCMP_SLOT:#x} locations={len(LOCATION_RECORDS)} ok"
    )


def decode_range_insns(image: x.Image, start: int, end: int) -> list[tuple[x.Insn, bytes]]:
    text_va, text = image.text_bytes()

    def rc(va: int, n: int) -> bytes:
        o = va - text_va
        return text[o:o + n]

    rows: list[tuple[x.Insn, bytes]] = []
    va = start
    while va < end:
        ins = x.decode(rc, va)
        rows.append((ins, rc(va, ins.size)))
        va = ins.next
    require(va == end, f"decode_range end mismatch {va:#x} != {end:#x}")
    return rows


def verify_instruction_coverage(image: x.Image, all_seen: set[int]) -> tuple[int, int, int, int]:
    """Assert 100% of reachable non-pad/non-unwind instructions executed in BOTH Entry A & Entry B."""
    out: list[tuple[int, int]] = []
    for label, start, end, tail_start, inv_set in (
        ("entry_a", ENTRY_A, ENTRY_A_END, PANIC_UNWIND_START_A, UNREACHABLE_INVARIANT_A),
        ("entry_b", ENTRY_B, ENTRY_B_END, PANIC_UNWIND_START_B, UNREACHABLE_INVARIANT_B),
    ):
        rows = decode_range_insns(image, start, end)
        reachable: list[int] = []
        nops = 0
        tail = 0
        inv = 0
        for ins, raw in rows:
            if ins.op == "nop" or (ins.op == "xchg" and raw == b"\x66\x90"):
                nops += 1
                continue
            if ins.va >= tail_start:
                tail += 1
                continue
            if ins.va in inv_set:
                inv += 1
                continue
            reachable.append(ins.va)
        missed = [va for va in reachable if va not in all_seen]
        require(
            not missed,
            f"{label}: {len(missed)} reachable instructions not executed: {[hex(v) for v in missed[:20]]}",
        )
        require(inv == len(inv_set), f"{label}: inv set mismatch {inv} != {len(inv_set)}")
        out.append((len(reachable), len(rows)))
    return out[0][0], out[0][1], out[1][0], out[1][1]


def verify_poison_independence(image: x.Image, rows: list[dict[str, object]]) -> None:
    """Re-emulate EVERY SINGLE VECTOR under 0xA5, 0x00, and 0xCC fills and assert identical semantics."""
    sem_keys = (
        "expected_step",
        "expected_decision",
        "expected_result_sentinel",
        "expected_missing_epoch_reports",
        "expected_outstanding_checked",
        "expected_quorum_checks",
        "expected_post_loop_triggered",
        "expected_post_loop_sampled",
        "expected_post_loop_freed_bytes",
        "expected_entry_decided",
        "expected_entry_voters",
        "expected_outer_len",
    )
    for row in rows:
        expected = {k: row[k] for k in sem_keys}
        for fill in (0xA5, 0x00, 0xCC):
            got, _, _ = emulate_vector(image, row, poison_override=fill)
            require(got == expected, f"{row['id']}: poison divergence under fill={fill:#04x}")
    print(f"poison_independence fills=(0xA5,0x00,0xCC) vectors={len(rows)}/{len(rows)} ok")


def verify_panic_and_unwind_paths(image: x.Image, rows_by_id: dict[str, dict[str, object]]) -> None:
    """Verify BTree null-root panics (0x646f278 in A+B), flat NoVoter ud2 (0x458ac61), and unwind drop 0x36cd770."""
    # 1. Entry A & B BTree len!=0 && root==0 panics (both Set1 and Set2 sites -> 0x646f278)
    for vid in ("V14", "V38"):
        for which in ("set1", "set2"):
            try:
                emulate_vector(image, rows_by_id[vid], corrupt_tree_null_root=which)
            except x.Panicked as exc:
                require("loc=0x646f278" in str(exc), f"{vid}/{which}: wrong panic loc: {exc}")
            else:
                require(False, f"{vid}/{which}: expected BTree null-root panic did not fire")

    # 2. Native 0x458ac40 ud2 trap when flat NoVoter len != 0
    m = x.Machine(image)
    m.memory.reset()
    src = x.HEAP_BASE + 0x100
    dst = x.HEAP_BASE + 0x200
    m.memory.put_bytes(src, struct.pack("<QQQQ", 4, x.HEAP_BASE + 0x300, 0, 1))
    trapped = False
    try:
        m.run(0x458AC40, {x.RDI: dst, x.RSI: src})
    except (x.Halt, x.EvidenceError) as exc:
        trapped = "ud2" in str(exc).lower() or "0x458ac61" in str(exc).lower()
    require(trapped, "0x458ac40 did not trap on non-empty flat NoVoter")

    # 3. Native unwind drop 0x36cd770 on flat Set1 -> frees cap << 5 bytes via sdallocx (0x64df4a0)
    m2 = x.Machine(image)
    m2.memory.reset()
    alloc = HeapAllocator()
    buf = alloc.alloc(4 * 32, align=16, mem=m2.memory, fill=0xA5)
    desc_ptr = alloc.alloc(32, align=16, mem=m2.memory, fill=0xA5)
    m2.memory.put_bytes(desc_ptr, struct.pack("<QQQQ", 4, buf, 0, 2))
    freed: list[tuple[int, int]] = []

    def hook_free(mach: x.Machine) -> None:
        freed.append((mach.regs[x.RDI], mach.regs[x.RSI]))
        alloc.free(mach.regs[x.RDI], mach.regs[x.RSI])

    m2.memory.statics[0x64DF4A0] = RELATIVE_SLOTS[0x64DF4A0]
    m2.slots[RELATIVE_SLOTS[0x64DF4A0]] = hook_free
    m2.run(0x36CD770, {x.RDI: desc_ptr})
    require(freed == [(buf, 128)], f"0x36cd770 unexpected free: {freed}")
    print("panic_and_unwind btree_loc=0x646f278 (A+B set1+set2) novoter_ud2=0x458ac61 unwind_drop=0x36cd770 ok")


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
        "expected_step",
        "expected_decision",
        "expected_result_sentinel",
        "expected_missing_epoch_reports",
        "expected_outstanding_checked",
        "expected_quorum_checks",
        "expected_post_loop_triggered",
        "expected_post_loop_sampled",
        "expected_post_loop_freed_bytes",
        "expected_entry_decided",
        "expected_entry_voters",
        "expected_outer_len",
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
    """Run baseline + 12 surgical Rust mutants on an isolated tempdir copy of src/bridge."""
    src_mod = CRATE_DIR / "src" / "sig_trackers_115.rs"
    orig_src = src_mod.read_text(encoding="utf-8")

    with tempfile.TemporaryDirectory(prefix="bridge-sigs-rust-mut-") as tmp:
        tmp_root = pathlib.Path(tmp)
        iso_crate = tmp_root / "bridge"
        shutil.copytree(CRATE_DIR, iso_crate)

        cargo_toml = iso_crate / "Cargo.toml"
        toml_text = cargo_toml.read_text(encoding="utf-8")
        toml_text = toml_text.replace('path = "../', f'path = "{(ROOT / "src").as_posix()}/')
        cargo_toml.write_text(toml_text, encoding="utf-8")

        iso_test = iso_crate / "tests" / f"{RUST_TEST_NAME}.rs"
        test_text = iso_test.read_text(encoding="utf-8")
        test_text = test_text.replace(
            '"../../../research/work-items/RE-011-i3917-bridge-sig-trackers-emulation-115/vectors.jsonl"',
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

        mut_file = iso_crate / "src" / "sig_trackers_115.rs"
        for mid, target, repl, desc in RUST_MUTANTS:
            require(orig_src.count(target) == 1, f"{mid}: target snippet must occur once in sig_trackers_115.rs")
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
    parser = argparse.ArgumentParser(description="RE-011 #3917 offline #115 Bridge Signature Tracker Pair verifier")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="verify FDEs, coverage, vectors, ELF & Rust mutants")
    mode.add_argument("--write", action="store_true", help="regenerate vectors.jsonl from #115 emulation")
    args = parser.parse_args(argv)

    self_test_require()
    image = x.load_image()
    verify_static_facts(image)

    rows, all_seen, hit_fdes = generate_rows(image)
    require(hit_fdes == set(EXECUTED_NORMAL_FDES), f"executed FDE set mismatch: {hit_fdes ^ set(EXECUTED_NORMAL_FDES)}")
    cov_a, tot_a, cov_b, tot_b = verify_instruction_coverage(image, all_seen)
    rendered = format_jsonl(rows)

    if args.write:
        VECTORS_PATH.write_text(rendered, encoding="utf-8")
        digest = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
        print(
            f"wrote {VECTORS_PATH.name} vectors={len(rows)} "
            f"cov_a={cov_a}/{cov_a} (total={tot_a}) cov_b={cov_b}/{cov_b} (total={tot_b}) sha256={digest}"
        )
        return 0

    require(VECTORS_PATH.is_file(), f"missing {VECTORS_PATH}")
    on_disk = VECTORS_PATH.read_text(encoding="utf-8")
    require(on_disk == rendered, "vectors.jsonl drifted from #115 offline emulation")
    digest = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
    total_steps = sum(int(r["emulated_steps"]) for r in rows)  # type: ignore[arg-type]
    print(
        f"vectors verified={len(rows)} executed_fdes={len(hit_fdes)}/{len(EXECUTED_NORMAL_FDES)} "
        f"cov_a={cov_a}/{cov_a} cov_b={cov_b}/{cov_b} total_steps={total_steps} sha256={digest} ok"
    )

    verify_poison_independence(image, rows)
    rows_by_id = {str(r["id"]): r for r in rows}
    verify_panic_and_unwind_paths(image, rows_by_id)
    verify_elf_mutants(image, rows_by_id)
    verify_rust_mutants()
    print(
        f"summary status=PASS vectors={len(rows)} "
        f"cov_a={cov_a}/{cov_a} cov_b={cov_b}/{cov_b} "
        f"elf_mutants={len(ELF_MUTANTS)} fault_kills=0 objdump_verified={len(ELF_MUTANTS)}/{len(ELF_MUTANTS)} "
        f"rust_mutants={len(RUST_MUTANTS)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
