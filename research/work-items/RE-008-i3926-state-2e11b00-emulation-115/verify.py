#!/usr/bin/env python3
"""RE-008 #3926: offline #115 emulation of consensus state.rs core body 0x2e11b00 (8,506 B).

Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is NEVER executed; it is read purely as ELF data and
interpreted via `tools/x86_115.py`.

Direct disassembly and offline x86-64 emulation prove that `0x2e11b00..0x2e13c3a`
(8,506 B, 1,652 instructions; `node/src/consensus/state.rs:495`) is the consensus
`ExpensiveStatus` / validator-connectivity monitor that:
  1. Captures start monotonic `Instant` (`0x5c842e0(1)`).
  2. Queries `jailed_validators(last_commit_round)` (`0x64e8738` -> `0x595c3a0`),
     dropping any `Err` and normalizing it to `None`.
  3. Queries `validators(last_commit_round)` (`0x64e8708` -> `0x595c270`),
     returning `Err` immediately to `sret` (`0x2e12be4`) without writing or metrics.
  4. Scans `(dest, source)` pairs across active validators, tracking
     `validators_missing_heartbeat`, mutating `peer_last_rounds[dest]` via
     `entry(source).or_default()`, flagging unjailed pairs with
     `round.checked_sub(last_round) >= Some(30_000)` (`0x7530`), tracking
     `affected_validators`, and isolating pairs touching `home_validator`.
  5. Enforces `AwsName::assert_non_local_chain` (`aws_name.rs:213:29`) when
     `disconnected_validators` or the low-heartbeat filter (`0x4d55cc0`) is non-empty,
     and emits `state.rs:495:13` alert when `home_disconnected_validators` is non-empty.
  6. Collects 20 (`0x14`) saturating upcoming proposers (`0x64e86f0` -> `0x595cb30`).
  7. Computes `final_until = max(validator_set_round +| 2000, execution_round +| 200 +| 1)`
     and `horizon_margin = min(final_until, i64::MAX) - min(schedule_round, i64::MAX)`.
  8. Queries `current_stakes` (`0x64e64b0` -> `0x595e5c0`), builds `heartbeat_statuses`
     (`0x4d54540`), rotates/writes/optionally extra-flushes `DailyLiner` (`state+0x488`),
     and records elapsed monotonic seconds under metric `0x16` (`"ExpensiveStatus"`).

Usage:
    python3 -Bu research/work-items/RE-008-i3926-state-2e11b00-emulation-115/verify.py --check
    python3 -Bu research/work-items/RE-008-i3926-state-2e11b00-emulation-115/verify.py --write
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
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
CRATE_DIR = ROOT / "src" / "node115-consensus"
RUST_TEST_NAME = "state_2e11b00_emulation_115"

TARGET_VA = 0x2E11B00
TARGET_END = 0x2E13C3A
UNWIND_START = 0x2E13A53
UD2_VA = 0x2E13A51

# Primary target + native timespec helper + every referenced callee FDE [start, end).
FDES: dict[int, tuple[int, str]] = {
    0x2E11B00: (0x2E13C3A, "consensus::state::write_expensive_status (state.rs:495)"),
    0x5C84210: (0x5C842D6, "std::sys::pal::unix::time::Timespec::sub_timespec"),
    0x5C842E0: (0x5C843A9, "std::sys::pal::unix::time::Timespec::now"),
    0x595C3A0: (0x595C5F3, "ValidatorSetHistory::jailed_validators"),
    0x595C270: (0x595C3A0, "ValidatorSetHistory::validators"),
    0x595CB30: (0x595E5B8, "ValidatorSetHistory::proposer"),
    0x595E5C0: (0x595E80A, "ValidatorSetHistory::stakes"),
    0x57E73D0: (0x57E7715, "ConsensusMetrics::record (metric 0x16 = ExpensiveStatus)"),
    0x5962A10: (0x5962A74, "RawVec::<Option<Address>>::grow_one"),
    0x4D55CC0: (0x4D55E2A, "collect_low_heartbeat_validators (count <= 100)"),
    0x4D54540: (0x4D546B3, "collect_heartbeat_statuses"),
    0x25EF620: (0x25EF85C, "DailyLiner::write_json::<(NaiveDateTime, ExpensiveStatus)>"),
    0x2E13C40: (0x2E13E9F, "<ExpensiveStatus as Serialize>::serialize"),
    0x2786E90: (0x2786FAC, "<HorizonStatus as Serialize>::serialize"),
    0x1546570: (0x15466F3, "DailyLiner::rotation"),
    0x14C3B30: (0x14C3C86, "RecordWriter::open"),
    0x2DF6940: (0x2DF6A15, "drop_in_place::<Option<RecordWriter>>"),
    0x14C3950: (0x14C3AB2, "RecordWriter::buf_writer_mut"),
    0x1533E80: (0x1533FDA, "BufWriter::flush"),
    0x14C4D00: (0x14C4DD1, "drop_in_place::<io::Error>"),
    0x2E04460: (0x2E04643, "drop_in_place::<ExpensiveStatus>"),
    0x1629690: (0x1629795, "chrono::Utc::now / Time::now"),
    0x150B310: (0x150BAAF, "state.rs:495:13 disconnected home validator logger"),
    0x5BB59D0: (0x5BB606D, "parking_lot::RawMutex::lock_slow"),
    0x5BB5650: (0x5BB59C5, "parking_lot::RawMutex::unlock_slow"),
    0x5C87D50: (0x5C87F6C, "std::sync::Once::call_once_slow"),
    0x24C55A0: (0x24C5767, "VecDeque::<(Address, L1Map)>::binary_search_by_key"),
    0x2DB38B0: (0x2DB3C88, "L1Map::<Address, L1Map<Address, u64>>::entry"),
    0x2DBAB40: (0x2DBAF8F, "L1Map::<Address, u64>::entry"),
    0x2421F40: (0x242203F, "l1_map::Entry::<Address, u64>::or_default"),
    0x24222D0: (0x242241C, "l1_map::Entry::<Address, L1Map>::or_default"),
    0x26DE060: (0x26DE175, "BTreeSet::<Address>::insert_vacant"),
    0x26DEDF0: (0x26DEF17, "BTreeMap::<Address, u64>::insert_vacant"),
    0x24BD080: (0x24BD17E, "VecDeque::<(Address, u64)>::insert"),
    0x2447F90: (0x244833A, "BTreeSet::<Address>::into_iter_next_drop"),
    0x2470AC0: (0x2470E0D, "drop_in_place::<BTreeMap<Address, HeartbeatMetric>>"),
    0x247D7D0: (0x247DBF9, "drop_in_place::<BTreeMap<Address, L1Map<Address, u64>>>"),
    0x24AE4A0: (0x24AE5D4, "drop_in_place::<[(Address, L1Map<Address, u64>)]>"),
    0x635DE30: (0x635DED5, "_rjem_sdallocx"),
}

RELATIVE_SLOTS: dict[int, int] = {
    0x64DF4A0: 0x635DE30,  # _rjem_sdallocx
    0x64DF4C0: 0x1680CAB,  # panic_in_cleanup
    0x64DF730: 0x1680E60,  # core::panicking::panic ("not implemented")
    0x64DF770: 0x1680BD0,  # core::panicking::panic_str ("Out of bounds access")
    0x64DF830: 0x1680C10,  # core::option::unwrap_failed (btree navigate)
    0x64DF9F0: 0x5C87D50,  # Once::call_once_slow
    0x64E0020: 0x14C3B30,  # RecordWriter::open
    0x64E01F8: 0x5BB59D0,  # parking_lot lock_slow
    0x64E0918: 0x64F06C0,  # STATIC_CONFIG LazyLock
    0x64E0990: 0x1629690,  # Time::now
    0x64E0B18: 0x150B310,  # crit/error log sink
    0x64E0F38: 0x5BB5650,  # parking_lot unlock_slow
    0x64E0F80: 0x1546570,  # DailyLiner::rotation
    0x64E0F88: 0x64FFE50,  # EXTRA_FLUSH AtomicBool
    0x64E64B0: 0x595E5C0,  # ValidatorSetHistory::stakes
    0x64E86F0: 0x595CB30,  # ValidatorSetHistory::proposer
    0x64E8708: 0x595C270,  # ValidatorSetHistory::validators
    0x64E8728: 0x57E73D0,  # ConsensusMetrics::record
    0x64E8738: 0x595C3A0,  # ValidatorSetHistory::jailed_validators
    0x64E8790: 0x5962A10,  # RawVec::grow_one
}

LOCATIONS: dict[int, tuple[str, int, int]] = {
    0x6451B70: ("node/src/consensus/state.rs", 495, 13),
    0x6411208: ("global_constants/src/aws_name.rs", 213, 29),
    0x6411248: ("library/std/src/sync/once.rs", 219, 20),
    0x642FAF0: ("base/src/l1_map/entry.rs", 64, 17),
    0x642FBC0: ("library/alloc/src/collections/btree/navigate.rs", 534, 47),
}

RODATA_ANCHORS: dict[int, bytes] = {
    0x616FB5: b"wfound disconnected validator pairs (dest -> source -> last_round) where either source or destination is home validator\n",
    0x442416: b"\xc0\x11 @@ [self.round: \xc0\x1a] @ [affected_validators: \xc0\x01]\x00",
    0x458D50: struct.pack("<d", 1e9),
    0x459010: struct.pack("<d", float("inf")),
    0x450170: struct.pack("<QQ", 0x4330000000000000, 0x4530000000000000),
    0x451210: struct.pack("<Q", 0x4530000043300000),
}

MEMCPY_SLOT = 0x64DF508
MEMCMP_SLOT = 0x64DFB50
MEMCPY_MARK = x.MARK_BASE + 0x500
MEMCMP_MARK = x.MARK_BASE + 0x510

NICHE_OK = 0x2E
L1MAP_BTREE_TAG = 0x8000000000000000

SRET_ADDR = x.HEAP_BASE + 0x1000
STATE_ADDR = x.HEAP_BASE + 0x2000
METRICS_ARC_ADDR = x.HEAP_BASE + 0x3800
STATIC_CFG_ADDR = x.HEAP_BASE + 0x4000
EXTRA_FLUSH_ADDR = x.HEAP_BASE + 0x4200
ARENA_START = x.HEAP_BASE + 0x10000

BINUTILS_BIN = "/opt/homebrew/opt/binutils/bin"


def tool_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PATH"] = f"{BINUTILS_BIN}:{env.get('PATH', '')}"
    return env


def require(condition: bool, message: str) -> None:
    if type(condition) is not bool:
        raise ValueError("requirement condition must be exact bool")
    if type(message) is not str:
        raise ValueError("requirement message must be exact str")
    if not condition:
        raise ValueError(message)


def self_test_require() -> None:
    for bad_cond in (1, 0, "yes", None, [True]):
        raised = False
        try:
            require(bad_cond, "msg")  # type: ignore[arg-type]
        except ValueError as exc:
            raised = "exact bool" in str(exc)
        require(raised, f"require() must reject non-bool condition {bad_cond!r}")
    for bad_msg in (123, None, b"msg"):
        raised = False
        try:
            require(True, bad_msg)  # type: ignore[arg-type]
        except ValueError as exc:
            raised = "exact str" in str(exc)
        require(raised, f"require() must reject non-str message {bad_msg!r}")
    require(True, "exact bool true passes")
    failed = False
    try:
        require(False, "expected failure")
    except ValueError as exc:
        failed = str(exc) == "expected failure"
    require(failed, "require(False, ...) must raise ValueError with exact message")


class PanicSignal(Exception):
    def __init__(self, kind: str, loc_va: int, msg: str = ""):
        super().__init__(f"{kind}(loc={loc_va:#x}, msg={msg!r})")
        self.kind = kind
        self.loc_va = loc_va
        self.msg = msg


def addr_from_hex(s: str) -> bytes:
    b = bytes.fromhex(s)
    require(len(b) == 20, f"address must be 20 bytes, got {len(b)}")
    return b


def addr_hex(b: bytes) -> str:
    return b.hex()


class Arena:
    def __init__(self, mem: x.Memory, start: int = ARENA_START):
        self.mem = mem
        self.ptr = start

    def alloc(self, size: int, align: int = 16) -> int:
        mask = align - 1
        self.ptr = (self.ptr + mask) & ~mask
        out = self.ptr
        self.ptr += max(size, align)
        self.mem.put_bytes(out, b"\x00" * max(size, align))
        return out


# ---- Binary-accurate Rust container builders & readers ----

def build_btreeset_addr(arena: Arena, keys: list[bytes], force_height: int = 0) -> tuple[int, int, int]:
    """Build a Rust std BTreeSet<[u8; 20]> in emulator memory.

    Node layout verified in 0x2e11b00:
      +0x00: parent (*mut Node)
      +0x08: keys ([Address; 11], 220 B)
      +0xe4: parent_idx (u16)
      +0xe6: len (u16)
      +0xe8: edges ([*mut Node; 12], 96 B, internal nodes only)
    """
    sorted_keys = sorted(set(keys))
    if not sorted_keys:
        return (0, 0, 0)

    def make_leaf(chunk: list[bytes], parent: int = 0, parent_idx: int = 0) -> int:
        node = arena.alloc(0xF0, 16)
        arena.mem.write(node, 8, parent)
        for i, k in enumerate(chunk):
            arena.mem.put_bytes(node + 8 + i * 20, k)
        arena.mem.write(node + 0xE4, 2, parent_idx)
        arena.mem.write(node + 0xE6, 2, len(chunk))
        return node

    def make_internal(chunk: list[bytes], children: list[int], parent: int = 0, parent_idx: int = 0) -> int:
        require(len(children) == len(chunk) + 1, "BTree internal node children mismatch")
        node = arena.alloc(0x150, 16)
        arena.mem.write(node, 8, parent)
        for i, k in enumerate(chunk):
            arena.mem.put_bytes(node + 8 + i * 20, k)
        arena.mem.write(node + 0xE4, 2, parent_idx)
        arena.mem.write(node + 0xE6, 2, len(chunk))
        for idx, ch in enumerate(children):
            arena.mem.write(node + 0xE8 + idx * 8, 8, ch)
            arena.mem.write(ch, 8, node)
            arena.mem.write(ch + 0xE4, 2, idx)
        return node

    # Build real multi-level tree if len > 11 or force_height > 0.
    if len(sorted_keys) <= 11 and force_height == 0:
        return (make_leaf(sorted_keys), 0, len(sorted_keys))

    if force_height > 0 and len(sorted_keys) >= 2:
        # Build exact-height tree with real keys at internal & leaf levels to exercise
        # both remainder loops and 8x-unrolled descent loops in 0x2e11b00.
        # Put keys[0] in leftmost leaf, keys[1] in root (split), remaining keys in right subtree.
        left_cur = make_leaf([sorted_keys[0]])
        right_cur = make_leaf(sorted_keys[2:])
        for _ in range(force_height - 1):
            # Single-child wrapper internal nodes (len=0, edge[0]=child) for deep descent.
            # Wait: Rust BTree internal nodes with len=0 have 1 edge (edge[0]).
            # Check 0x2e11dd8..0x2e11f77: descent follows 0xe8(%r8) = edge[0],
            # ascent checks cmp 0xe6(%rcx), %dx (parent_idx < len)! With len=0, 0 >= 0 so it
            # ascends cleanly all the way up to root where len >= 1!
            left_cur = make_internal([], [left_cur])
            right_cur = make_internal([], [right_cur])
        root = make_internal([sorted_keys[1]], [left_cur, right_cur])
        return (root, force_height, len(sorted_keys))

    # Multi-leaf standard 2-level BTree (height = 1)
    leaves = []
    seps = []
    i = 0
    while i < len(sorted_keys):
        chunk = sorted_keys[i : i + 6]
        i += 6
        leaves.append(make_leaf(chunk))
        if i < len(sorted_keys):
            seps.append(sorted_keys[i])
            i += 1
    if len(leaves) == len(seps):
        leaves.append(make_leaf([]))
    root = make_internal(seps, leaves)
    return (root, 1, len(sorted_keys))


def read_btreeset_addr(mem: x.Memory, set_addr: int) -> list[bytes]:
    root = mem.read(set_addr, 8)
    height = mem.read(set_addr + 8, 8)
    length = mem.read(set_addr + 16, 8)
    if root == 0 or length == 0:
        return []
    out: list[bytes] = []

    def walk(node: int, h: int) -> None:
        n = mem.read(node + 0xE6, 2)
        if h == 0:
            for i in range(n):
                out.append(mem.bytes_at(node + 8 + i * 20, 20))
        else:
            for i in range(n):
                walk(mem.read(node + 0xE8 + i * 8, 8), h - 1)
                out.append(mem.bytes_at(node + 8 + i * 20, 20))
            walk(mem.read(node + 0xE8 + n * 8, 8), h - 1)

    walk(root, height)
    require(len(out) == length, f"BTreeSet len mismatch: walked {len(out)} vs stored {length}")
    return out


def build_btreemap_u64(arena: Arena, items: list[tuple[bytes, int]]) -> tuple[int, int, int]:
    """Build BTreeMap<Address, u64> (used inside L1Map<Address, u64>).

    Layout verified at 0x2e12214 / 0x2e126ae / 0x2421fb6:
      +0x00: parent (*mut Node)
      +0x08: vals ([u64; 11], 88 B -> +0x60)
      +0x60: keys ([Address; 11], 220 B -> +0x13c)
      +0x13c: parent_idx (u16), +0x13e: len (u16)
      +0x140: edges ([*mut Node; 12])
    """
    sorted_items = sorted(dict(items).items())
    if not sorted_items:
        return (0, 0, 0)
    require(len(sorted_items) <= 11, "single-leaf BTreeMap<Address, u64> helper supports <= 11")
    node = arena.alloc(0x140, 16)
    for i, (k, v) in enumerate(sorted_items):
        arena.mem.write(node + 8 + i * 8, 8, v & x.MASK[8])
        arena.mem.put_bytes(node + 0x60 + i * 20, k)
    arena.mem.write(node + 0x13E, 2, len(sorted_items))
    return (node, 0, len(sorted_items))


def write_l1map_u64(arena: Arena, dest: int, items: list[tuple[bytes, int]], mode: str = "vecdeque",
                    head: int = 0, cap: int = 0) -> None:
    """Write 32B L1Map<Address, u64> into `dest`."""
    sorted_items = sorted(dict(items).items())
    if mode == "btree":
        root, height, length = build_btreemap_u64(arena, sorted_items)
        arena.mem.write(dest, 8, L1MAP_BTREE_TAG)
        arena.mem.write(dest + 8, 8, root)
        arena.mem.write(dest + 16, 8, height)
        arena.mem.write(dest + 24, 8, length)
        return
    n = len(sorted_items)
    real_cap = max(cap, n)
    if real_cap == 0:
        arena.mem.write(dest, 8, 0)
        arena.mem.write(dest + 8, 8, 8)
        arena.mem.write(dest + 16, 8, 0)
        arena.mem.write(dest + 24, 8, 0)
        return
    buf = arena.alloc(real_cap * 0x20, 16)
    h = head % real_cap
    for i, (k, v) in enumerate(sorted_items):
        slot = (h + i) % real_cap
        arena.mem.put_bytes(buf + slot * 0x20, k)
        arena.mem.write(buf + slot * 0x20 + 0x18, 8, v & x.MASK[8])
    arena.mem.write(dest, 8, real_cap)
    arena.mem.write(dest + 8, 8, buf)
    arena.mem.write(dest + 16, 8, h)
    arena.mem.write(dest + 24, 8, n)


def read_l1map_u64(mem: x.Memory, addr: int) -> dict[bytes, int]:
    tag = mem.read(addr, 8)
    if tag == L1MAP_BTREE_TAG:
        root = mem.read(addr + 8, 8)
        height = mem.read(addr + 16, 8)
        length = mem.read(addr + 24, 8)
        if root == 0 or length == 0:
            return {}
        out: dict[bytes, int] = {}

        def walk(node: int, h: int) -> None:
            n = mem.read(node + 0x13E, 2)
            for i in range(n):
                if h > 0:
                    walk(mem.read(node + 0x140 + i * 8, 8), h - 1)
                k = mem.bytes_at(node + 0x60 + i * 20, 20)
                v = mem.read(node + 8 + i * 8, 8)
                out[k] = v
            if h > 0:
                walk(mem.read(node + 0x140 + n * 8, 8), h - 1)

        walk(root, height)
        require(len(out) == length, f"inner BTreeMap len mismatch: {len(out)} vs {length}")
        return out
    cap = tag
    buf = mem.read(addr + 8, 8)
    head = mem.read(addr + 16, 8)
    length = mem.read(addr + 24, 8)
    out = {}
    for i in range(length):
        slot = (head + i) % cap
        k = mem.bytes_at(buf + slot * 0x20, 20)
        v = mem.read(buf + slot * 0x20 + 0x18, 8)
        out[k] = v
    return out


def write_l1map_nested(arena: Arena, dest: int, nested: dict[bytes, dict[bytes, int]],
                       outer_mode: str = "vecdeque", inner_mode: str = "vecdeque",
                       outer_head: int = 0, outer_cap: int = 0,
                       inner_head: int = 0, inner_cap: int = 0,
                       outer_height: int = 0) -> None:
    """Write 32B L1Map<Address, L1Map<Address, u64>> into `dest`."""
    sorted_outer = sorted(nested.items())
    if outer_mode == "btree":
        if not sorted_outer:
            arena.mem.write(dest, 8, L1MAP_BTREE_TAG)
            arena.mem.write(dest + 8, 8, 0)
            arena.mem.write(dest + 16, 8, 0)
            arena.mem.write(dest + 24, 8, 0)
            return

        def make_outer_leaf(chunk: list[tuple[bytes, dict[bytes, int]]]) -> int:
            node = arena.alloc(0x250, 16)
            for i, (k, inner) in enumerate(chunk):
                write_l1map_u64(arena, node + i * 0x20, list(inner.items()),
                                mode=inner_mode, head=inner_head, cap=inner_cap)
                arena.mem.put_bytes(node + 0x168 + i * 20, k)
            arena.mem.write(node + 0x246, 2, len(chunk))
            return node

        if outer_height >= 1 and len(sorted_outer) >= 2:
            # 2-level BTreeMap<Address, L1Map<Address, u64>> so internal descent executes!
            mid = len(sorted_outer) // 2
            left_ch = make_outer_leaf(sorted_outer[:mid])
            right_ch = make_outer_leaf(sorted_outer[mid + 1:])
            root = arena.alloc(0x2B0, 16)
            k_mid, inner_mid = sorted_outer[mid]
            write_l1map_u64(arena, root, list(inner_mid.items()),
                            mode=inner_mode, head=inner_head, cap=inner_cap)
            arena.mem.put_bytes(root + 0x168, k_mid)
            arena.mem.write(root + 0x246, 2, 1)
            arena.mem.write(root + 0x248, 8, left_ch)
            arena.mem.write(root + 0x250, 8, right_ch)
            arena.mem.write(left_ch + 0x160, 8, root)
            arena.mem.write(left_ch + 0x244, 2, 0)
            arena.mem.write(right_ch + 0x160, 8, root)
            arena.mem.write(right_ch + 0x244, 2, 1)
            height = 1
        else:
            root = make_outer_leaf(sorted_outer)
            height = 0
        arena.mem.write(dest, 8, L1MAP_BTREE_TAG)
        arena.mem.write(dest + 8, 8, root)
        arena.mem.write(dest + 16, 8, height)
        arena.mem.write(dest + 24, 8, len(sorted_outer))
        return

    # VecDeque variant (entry stride 0x38: 20B key + 4B pad + 32B inner L1Map)
    n = len(sorted_outer)
    real_cap = max(outer_cap, n)
    if real_cap == 0:
        arena.mem.write(dest, 8, 0)
        arena.mem.write(dest + 8, 8, 8)
        arena.mem.write(dest + 16, 8, 0)
        arena.mem.write(dest + 24, 8, 0)
        return
    buf = arena.alloc(real_cap * 0x38, 16)
    h = outer_head % real_cap
    for i, (k, inner) in enumerate(sorted_outer):
        slot = (h + i) % real_cap
        arena.mem.put_bytes(buf + slot * 0x38, k)
        write_l1map_u64(arena, buf + slot * 0x38 + 0x18, list(inner.items()),
                        mode=inner_mode, head=inner_head, cap=inner_cap)
    arena.mem.write(dest, 8, real_cap)
    arena.mem.write(dest + 8, 8, buf)
    arena.mem.write(dest + 16, 8, h)
    arena.mem.write(dest + 24, 8, n)


def read_l1map_nested(mem: x.Memory, addr: int) -> dict[bytes, dict[bytes, int]]:
    tag = mem.read(addr, 8)
    if tag == L1MAP_BTREE_TAG:
        root = mem.read(addr + 8, 8)
        height = mem.read(addr + 16, 8)
        length = mem.read(addr + 24, 8)
        if root == 0 or length == 0:
            return {}
        out: dict[bytes, dict[bytes, int]] = {}

        def walk(node: int, h: int) -> None:
            n = mem.read(node + 0x246, 2)
            for i in range(n):
                if h > 0:
                    walk(mem.read(node + 0x248 + i * 8, 8), h - 1)
                k = mem.bytes_at(node + 0x168 + i * 20, 20)
                out[k] = read_l1map_u64(mem, node + i * 0x20)
            if h > 0:
                walk(mem.read(node + 0x248 + n * 8, 8), h - 1)

        walk(root, height)
        require(len(out) == length, f"outer BTreeMap len mismatch: {len(out)} vs {length}")
        return out
    cap = tag
    buf = mem.read(addr + 8, 8)
    head = mem.read(addr + 16, 8)
    length = mem.read(addr + 24, 8)
    out = {}
    for i in range(length):
        slot = (head + i) % cap
        k = mem.bytes_at(buf + slot * 0x38, 20)
        out[k] = read_l1map_u64(mem, buf + slot * 0x38 + 0x18)
    return out


def nested_to_json(m: dict[bytes, dict[bytes, int]]) -> dict[str, dict[str, int]]:
    return {
        addr_hex(dk): {addr_hex(sk): int(v) for sk, v in sorted(inner.items())}
        for dk, inner in sorted(m.items())
    }


def write_err_payload(mem: x.Memory, arena: Arena, out_addr: int, err_spec: dict[str, object]) -> None:
    """Write a 72-byte ConsensusError Result::Err into `out_addr` (tag 0..=45)."""
    tag = int(err_spec["tag"])  # type: ignore[arg-type]
    require(0 <= tag < NICHE_OK, f"err tag must be 0..45, got {tag}")
    mem.put_bytes(out_addr, b"\x00" * 0x48)
    mem.write(out_addr, 1, tag)
    if tag == 0x10:
        cap1 = int(err_spec.get("cap1", 0))  # type: ignore[arg-type]
        cap2 = int(err_spec.get("cap2", 0))  # type: ignore[arg-type]
        mem.write(out_addr + 0x08, 8, cap1)
        if cap1:
            p1 = arena.alloc(cap1, 8)
            mem.write(out_addr + 0x10, 8, p1)
        mem.write(out_addr + 0x20, 8, cap2)
        if cap2:
            p2 = arena.alloc(cap2, 8)
            mem.write(out_addr + 0x28, 8, p2)
    elif tag in (0x13, 0x20):
        cap1 = int(err_spec.get("cap1", 0))  # type: ignore[arg-type]
        mem.write(out_addr + 0x08, 8, cap1)
        if cap1:
            p1 = arena.alloc(cap1, 8)
            mem.write(out_addr + 0x10, 8, p1)
    else:
        payload = int(err_spec.get("payload_u64", 0))  # type: ignore[arg-type]
        mem.write(out_addr + 0x08, 8, payload)


def encode_sret_err(mem: x.Memory, sret: int) -> dict[str, object]:
    tag = mem.read(sret, 1)
    return {
        "tag": tag,
        "q1": mem.read(sret + 8, 8),
        "q2": mem.read(sret + 16, 8),
    }


class StateMachine(x.Machine):
    """Subclass handling only the single audited 32-bit cvtsi2sdl at 0x2e13631."""

    def step_vector(self, row: x.Insn, op: str) -> None:
        if op == "cvtsi2sd" and row.va == 0x2E13631 and not (self.encoding_rex(row) & 8):
            value = self.get(row.b, 4)
            signed = value - (1 << 32) if value & x.SIGN[4] else value
            self.set_low(row.a[1], x.to_bits(float(signed)))
            return
        super().step_vector(row, op)


def emulate_vector(
    image: x.Image,
    vec: dict[str, object],
    *,
    patches: dict[int, int] | None = None,
    poison_byte: int = 0xA5,
) -> tuple[dict[str, object], int, set[int]]:
    mach = StateMachine(image, patches=patches)
    mem = mach.memory
    arena = Arena(mem)

    # Pre-fill sret and state with poison byte to verify zero uninitialized reads.
    mem.put_bytes(SRET_ADDR, bytes([poison_byte]) * 0x80)
    mem.put_bytes(STATE_ADDR, bytes([poison_byte]) * 0xC00)
    mem.put_bytes(METRICS_ARC_ADDR, bytes([poison_byte]) * 0x80)
    mem.put_bytes(STATIC_CFG_ADDR, b"\x00" * 0x80)
    mem.put_bytes(EXTRA_FLUSH_ADDR, b"\x00" * 0x10)

    # Wire GOT slots in mem.statics for indirect calls and static globals.
    for slot_va, target_va in RELATIVE_SLOTS.items():
        mem.statics[slot_va] = target_va
    mem.statics[MEMCPY_SLOT] = MEMCPY_MARK
    mem.statics[MEMCMP_SLOT] = MEMCMP_MARK
    mem.statics[0x64E0918] = STATIC_CFG_ADDR
    mem.statics[0x64E0F88] = EXTRA_FLUSH_ADDR

    # Initial STATIC_CONFIG Once state at +0x50 (0 = initialized, 3 = uninitialized).
    static_cfg_uninit = bool(vec.get("static_cfg_uninit", False))
    mem.write(STATIC_CFG_ADDR + 0x50, 4, 3 if static_cfg_uninit else 0)
    mem.write(EXTRA_FLUSH_ADDR, 1, 1 if vec.get("global_extra_flush", False) else 0)

    # Initial mutex state at METRICS_ARC_ADDR + 0x10 (0 = unlocked, 1 = contended).
    mutex_contended = bool(vec.get("mutex_contended", False))
    mem.write(METRICS_ARC_ADDR + 0x10, 1, 1 if mutex_contended else 0)

    # Populate ConsensusState fields at STATE_ADDR.
    home_addr = addr_from_hex(str(vec["home_validator"]))
    mem.write(STATE_ADDR + 0x380, 8, int(vec["last_commit_round"]))  # type: ignore[arg-type]
    mem.write(STATE_ADDR + 0x750, 8, int(vec["high_qc_round"]))  # type: ignore[arg-type]
    mem.write(STATE_ADDR + 0x760, 8, int(vec["schedule_round"]))  # type: ignore[arg-type]
    mem.write(STATE_ADDR + 0x7A8, 8, int(vec["validator_set_round"]))  # type: ignore[arg-type]
    mem.write(STATE_ADDR + 0x7E8, 8, int(vec["execution_round"]))  # type: ignore[arg-type]
    mem.write(STATE_ADDR + 0x7F0, 8, int(vec["n_queries_beyond_horizon"]))  # type: ignore[arg-type]
    mem.write(STATE_ADDR + 0xAD0, 8, METRICS_ARC_ADDR)
    mem.write(STATE_ADDR + 0xAE0, 8, int(vec["round"]))  # type: ignore[arg-type]
    mem.put_bytes(STATE_ADDR + 0xBC0, home_addr)
    mem.write(STATE_ADDR + 0xBD5, 1, int(vec["chain_byte"]))  # type: ignore[arg-type]

    # Populate DailyLiner state at STATE_ADDR + 0x488.
    liner_cfg: dict[str, object] = vec["liner"]  # type: ignore[assignment]
    if liner_cfg["stream_open"]:
        mem.put_bytes(STATE_ADDR + 0x4D0, b"\x00" * 0x50)
        mem.write(STATE_ADDR + 0x4D0, 8, 0x1122334455667788)
    else:
        mem.write(STATE_ADDR + 0x4D0, 8, L1MAP_BTREE_TAG)
    mem.write(STATE_ADDR + 0x520, 4, int(liner_cfg["date"]))  # type: ignore[arg-type]
    lt = liner_cfg["last_time"]  # type: ignore[index]
    mem.write(STATE_ADDR + 0x524, 8, int(lt[0]) & x.MASK[8])  # type: ignore[index]
    mem.write(STATE_ADDR + 0x52C, 4, int(lt[1]) & 0xFFFFFFFF)  # type: ignore[index]
    if liner_cfg["hour"] is None:
        mem.write(STATE_ADDR + 0x530, 1, 0)
        mem.write(STATE_ADDR + 0x531, 1, 0)
    else:
        mem.write(STATE_ADDR + 0x530, 1, 1)
        mem.write(STATE_ADDR + 0x531, 1, int(liner_cfg["hour"]))  # type: ignore[arg-type]
    mem.write(STATE_ADDR + 0x532, 1, 1 if liner_cfg["extra_flush"] else 0)

    # Populate state + 0x680 (heartbeat_entries L1Map<Address, HeartbeatEntry>, stride 0x80).
    hb_mode = str(vec.get("hb_entries_mode", "vecdeque_empty"))
    if hb_mode == "btree_empty":
        mem.write(STATE_ADDR + 0x680, 8, L1MAP_BTREE_TAG)
        mem.write(STATE_ADDR + 0x688, 8, 0)
        mem.write(STATE_ADDR + 0x690, 8, 0)
        mem.write(STATE_ADDR + 0x698, 8, 0)
    elif hb_mode == "btree_nonempty":
        hb_root = arena.alloc(0x100, 16)
        mem.write(STATE_ADDR + 0x680, 8, L1MAP_BTREE_TAG)
        mem.write(STATE_ADDR + 0x688, 8, hb_root)
        mem.write(STATE_ADDR + 0x690, 8, 0)
        mem.write(STATE_ADDR + 0x698, 8, 2)
    elif hb_mode == "vecdeque_empty":
        mem.write(STATE_ADDR + 0x680, 8, 0)
        mem.write(STATE_ADDR + 0x688, 8, 8)
        mem.write(STATE_ADDR + 0x690, 8, 0)
        mem.write(STATE_ADDR + 0x698, 8, 0)
    elif hb_mode == "vecdeque_contiguous":
        hb_buf = arena.alloc(4 * 0x80, 16)
        mem.write(STATE_ADDR + 0x680, 8, 4)
        mem.write(STATE_ADDR + 0x688, 8, hb_buf)
        mem.write(STATE_ADDR + 0x690, 8, 1)
        mem.write(STATE_ADDR + 0x698, 8, 2)
    elif hb_mode == "vecdeque_wrapped":
        hb_buf = arena.alloc(4 * 0x80, 16)
        mem.write(STATE_ADDR + 0x680, 8, 4)
        mem.write(STATE_ADDR + 0x688, 8, hb_buf)
        mem.write(STATE_ADDR + 0x690, 8, 3)
        mem.write(STATE_ADDR + 0x698, 8, 3)
    else:
        raise ValueError(f"unknown hb_entries_mode {hb_mode}")

    # Populate state + 0x9a8 (peer_last_rounds L1Map<Address, L1Map<Address, u64>>).
    peer_raw: dict[str, dict[str, int]] = vec["peer_last_rounds"]  # type: ignore[assignment]
    peer_nested = {
        addr_from_hex(dk): {addr_from_hex(sk): int(v) for sk, v in inner.items()}
        for dk, inner in peer_raw.items()
    }
    write_l1map_nested(
        arena,
        STATE_ADDR + 0x9A8,
        peer_nested,
        outer_mode=str(vec.get("peer_outer_mode", "vecdeque")),
        inner_mode=str(vec.get("peer_inner_mode", "vecdeque")),
        outer_head=int(vec.get("peer_outer_head", 0)),  # type: ignore[arg-type]
        outer_cap=int(vec.get("peer_outer_cap", 0)),  # type: ignore[arg-type]
        inner_head=int(vec.get("peer_inner_head", 0)),  # type: ignore[arg-type]
        inner_cap=int(vec.get("peer_inner_cap", 0)),  # type: ignore[arg-type]
        outer_height=int(vec.get("peer_outer_height", 0)),  # type: ignore[arg-type]
    )

    # Trace recorder for every external call & observed argument.
    trace: dict[str, object] = {
        "monotonic_calls": 0,
        "jailed_query_round": None,
        "validators_query_round": None,
        "static_config_forced": 0,
        "home_alert": None,
        "proposer_queries": [],
        "low_heartbeat_called": False,
        "stakes_query_round": None,
        "wall_time_calls": 0,
        "heartbeat_statuses_now": None,
        "rotation_checked": False,
        "opened_writer_path": None,
        "dropped_old_writer": 0,
        "written_snapshot": None,
        "written_time": None,
        "flushed": False,
        "flush_err_dropped": False,
        "dropped_expensive_status": False,
        "metric": None,
        "lock_slow_called": False,
        "unlock_slow_called": False,
        "freed_count": 0,
    }

    monotonic_seq: list[list[int]] = vec["monotonic_times"]  # type: ignore[assignment]
    wall_seq: list[list[int]] = vec["wall_times"]  # type: ignore[assignment]
    proposer_seq: list[object] = vec["proposer_results"]  # type: ignore[assignment]
    disc_inner_mode = str(vec.get("disc_inner_mode", "vecdeque"))
    disc_outer_mode = str(vec.get("disc_outer_mode", "vecdeque"))
    home_disc_mode = str(vec.get("home_disc_mode", "vecdeque"))
    home_disc_head = int(vec.get("home_disc_head", 0))  # type: ignore[arg-type]
    home_disc_cap = int(vec.get("home_disc_cap", 0))  # type: ignore[arg-type]

    # --- Standard libc / allocator hooks ---
    def h_memcpy(m: x.Machine) -> None:
        dst, src, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        if n:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
        m.regs[x.RAX] = dst

    def h_memcmp(m: x.Machine) -> None:
        a = m.memory.bytes_at(m.regs[x.RDI], m.regs[x.RDX])
        b = m.memory.bytes_at(m.regs[x.RSI], m.regs[x.RDX])
        res = -1 if a < b else (1 if a > b else 0)
        m.regs[x.RAX] = res & 0xFFFFFFFF

    def h_sdallocx(m: x.Machine) -> None:
        trace["freed_count"] = int(trace["freed_count"]) + 1  # type: ignore[arg-type]

    # --- Panic / Once / Mutex hooks ---
    def h_panic(m: x.Machine) -> None:
        msg_ptr, msg_len, loc_va = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        msg = m.memory.bytes_at(msg_ptr, min(msg_len, 128)).decode("utf-8", "replace")
        raise PanicSignal("panic", loc_va, msg)

    def h_panic_str(m: x.Machine) -> None:
        msg_ptr, msg_len, loc_va = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        msg = m.memory.bytes_at(msg_ptr, min(msg_len, 128)).decode("utf-8", "replace")
        raise PanicSignal("panic_str", loc_va, msg)

    def h_unwrap_failed(m: x.Machine) -> None:
        raise PanicSignal("unwrap_failed", m.regs[x.RDI], "unwrap_failed")

    def h_once_slow(m: x.Machine) -> None:
        # 0x5c87d50: rdi = STATIC_CFG_ADDR + 0x50, r8 = Location(once.rs:219:20)
        require(m.regs[x.RDI] == STATIC_CFG_ADDR + 0x50, "Once::call_once_slow rdi mismatch")
        require(m.regs[x.R8] == 0x6411248, "Once::call_once_slow loc mismatch")
        m.memory.write(STATIC_CFG_ADDR + 0x50, 4, 0)
        trace["static_config_forced"] = int(trace["static_config_forced"]) + 1  # type: ignore[arg-type]

    def h_lock_slow(m: x.Machine) -> None:
        require(m.regs[x.RDI] == METRICS_ARC_ADDR + 0x10, "lock_slow addr mismatch")
        require(m.regs[x.RDX] == 1_000_000_000, "lock_slow timeout != 1e9")
        trace["lock_slow_called"] = True
        # Leave byte as 2 (LOCKED | PARKED) so unlock takes slow path too!
        m.memory.write(METRICS_ARC_ADDR + 0x10, 1, 2)

    def h_unlock_slow(m: x.Machine) -> None:
        require(m.regs[x.RDI] == METRICS_ARC_ADDR + 0x10, "unlock_slow addr mismatch")
        trace["unlock_slow_called"] = True
        m.memory.write(METRICS_ARC_ADDR + 0x10, 1, 0)

    # --- Clock hooks ---
    def h_timespec_now(m: x.Machine) -> None:
        require(m.regs[x.RDI] == 1, "expected CLOCK_MONOTONIC = 1")
        idx = int(trace["monotonic_calls"])  # type: ignore[arg-type]
        trace["monotonic_calls"] = idx + 1
        secs, nanos = monotonic_seq[idx]
        m.regs[x.RAX] = int(secs) & x.MASK[8]
        m.regs[x.RDX] = int(nanos) & 0xFFFFFFFF
        m.keep_rdx = True

    def h_wall_time_now(m: x.Machine) -> None:
        out = m.regs[x.RDI]
        idx = int(trace["wall_time_calls"])  # type: ignore[arg-type]
        trace["wall_time_calls"] = idx + 1
        secs, nanos = wall_seq[idx]
        m.memory.write(out, 8, int(secs) & x.MASK[8])
        m.memory.write(out + 8, 4, int(nanos) & 0xFFFFFFFF)

    # --- ValidatorSetHistory hooks ---
    def h_jailed_validators(m: x.Machine) -> None:
        out, hist_ptr, qround = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        require(hist_ptr == STATE_ADDR + 0x788, "jailed_validators self+0x788 mismatch")
        trace["jailed_query_round"] = qround
        jcfg = vec["jailed_result"]
        if isinstance(jcfg, dict) and "err" in jcfg:
            write_err_payload(m.memory, arena, out, jcfg["err"])  # type: ignore[arg-type]
            return
        keys = [addr_from_hex(h) for h in jcfg["ok"]]  # type: ignore[index]
        jheight = int(jcfg.get("height", 0))  # type: ignore[union-attr]
        root, h, ln = build_btreeset_addr(arena, keys, force_height=jheight)
        set_box = arena.alloc(0x18, 8)
        m.memory.write(set_box, 8, root)
        m.memory.write(set_box + 8, 8, h)
        m.memory.write(set_box + 16, 8, ln)
        m.memory.write(out, 1, NICHE_OK)
        m.memory.write(out + 8, 8, set_box)

    active_set_triple: list[tuple[int, int, int] | None] = [None]

    def h_active_validators(m: x.Machine) -> None:
        out, hist_ptr, qround = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        require(hist_ptr == STATE_ADDR + 0x788, "validators self+0x788 mismatch")
        trace["validators_query_round"] = qround
        vcfg = vec["validators_result"]
        if isinstance(vcfg, dict) and "err" in vcfg:
            write_err_payload(m.memory, arena, out, vcfg["err"])  # type: ignore[arg-type]
            return
        keys = [addr_from_hex(h) for h in vcfg["ok"]]  # type: ignore[index]
        vheight = int(vcfg.get("height", 0))  # type: ignore[union-attr]
        root, h, ln = build_btreeset_addr(arena, keys, force_height=vheight)
        active_set_triple[0] = (root, h, ln)
        m.memory.write(out, 1, NICHE_OK)
        m.memory.write(out + 8, 8, root)
        m.memory.write(out + 16, 8, h)
        m.memory.write(out + 24, 8, ln)

    def h_proposer(m: x.Machine) -> None:
        out, hist_ptr, qround, sched_round = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX], m.regs[x.RCX]
        require(hist_ptr == STATE_ADDR + 0x788, "proposer self+0x788 mismatch")
        queries: list[list[int]] = trace["proposer_queries"]  # type: ignore[assignment]
        idx = len(queries)
        queries.append([qround, sched_round])
        entry = proposer_seq[idx] if idx < len(proposer_seq) else None
        if isinstance(entry, str):
            m.memory.write(out, 1, NICHE_OK)
            m.memory.put_bytes(out + 1, addr_from_hex(entry))
        elif isinstance(entry, dict) and "err" in entry:
            write_err_payload(m.memory, arena, out, entry["err"])  # type: ignore[arg-type]
        else:
            write_err_payload(m.memory, arena, out, {"tag": 5})

    def h_stakes(m: x.Machine) -> None:
        out, hist_ptr, qround = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        require(hist_ptr == STATE_ADDR + 0x788, "stakes self+0x788 mismatch")
        trace["stakes_query_round"] = qround
        scfg = vec["stakes_result"]
        if isinstance(scfg, dict) and "err" in scfg:
            write_err_payload(m.memory, arena, out, scfg["err"])  # type: ignore[arg-type]
            return
        handle = int(scfg["ok"])  # type: ignore[index]
        m.memory.write(out, 1, NICHE_OK)
        m.memory.write(out + 8, 8, handle)

    # --- Container helpers operating directly on real #115 heap memory ---
    def h_vecdeque_bsearch_outer(m: x.Machine) -> None:
        # 0x24c55a0: binary_search_by_key on VecDeque<(Address, L1Map<Address, u64>)>
        vd_ptr, key_ptr = m.regs[x.RDI], m.regs[x.RSI]
        key = m.memory.bytes_at(key_ptr, 20)
        cap = m.memory.read(vd_ptr, 8)
        buf = m.memory.read(vd_ptr + 8, 8)
        head = m.memory.read(vd_ptr + 16, 8)
        ln = m.memory.read(vd_ptr + 24, 8)
        lo, hi = 0, ln
        while lo < hi:
            mid = (lo + hi) // 2
            slot = (head + mid) % cap
            mk = m.memory.bytes_at(buf + slot * 0x38, 20)
            if mk < key:
                lo = mid + 1
            elif mk > key:
                hi = mid
            else:
                m.regs[x.RAX] = 0  # Result::Ok(idx) -> bit 0 == 0
                m.regs[x.RDX] = mid
                m.keep_rdx = True
                return
        m.regs[x.RAX] = 1  # Result::Err(idx) -> bit 0 == 1
        m.regs[x.RDX] = lo
        m.keep_rdx = True

    def h_btreeset_insert(m: x.Machine) -> None:
        # 0x26de060: insert key into BTreeSet<Address> (rebuilds single/multi-level tree cleanly)
        vac = m.regs[x.RSI]
        set_ptr = m.memory.read(vac, 8)
        key = m.memory.bytes_at(vac + 0x20, 20)
        existing = read_btreeset_addr(m.memory, set_ptr)
        if key not in existing:
            existing.append(key)
        # Keep height=1 when >= 4 keys to exercise internal descent on subsequent searches!
        fh = 1 if len(existing) >= 4 else 0
        root, h, ln = build_btreeset_addr(arena, existing, force_height=fh)
        m.memory.write(set_ptr, 8, root)
        m.memory.write(set_ptr + 8, 8, h)
        m.memory.write(set_ptr + 16, 8, ln)

    def h_l1map_outer_entry(m: x.Machine) -> None:
        # 0x2db38b0: L1Map<Address, L1Map<Address, u64>>::entry
        out, map_ptr, key_ptr = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        key = m.memory.bytes_at(key_ptr, 20)
        tag = m.memory.read(map_ptr, 8)
        m.memory.put_bytes(out, b"\x00" * 0x40)
        # Note: our 0x24222d0 hook immediately resolves this entry!
        # Store map_ptr, key, and mode directly in the entry slot cleanly.
        m.memory.write(out, 4, 0)
        m.memory.write(out + 8, 8, map_ptr)
        m.memory.put_bytes(out + 0x10, key)
        m.memory.write(out + 0x28, 8, tag)

    def h_l1map_outer_or_default(m: x.Machine) -> None:
        # 0x24222d0: Entry<Address, L1Map<Address, u64>>::or_default -> returns &mut L1Map<Address, u64>
        ent = m.regs[x.RDI]
        map_ptr = m.memory.read(ent + 8, 8)
        key = m.memory.bytes_at(ent + 0x10, 20)
        existing = read_l1map_nested(m.memory, map_ptr)
        use_mode = disc_outer_mode
        use_head, use_cap = 0, 0
        if map_ptr == state_home_disc_addr[0]:
            use_mode = home_disc_mode
            use_head, use_cap = home_disc_head, home_disc_cap
        if key not in existing:
            existing[key] = {}
            write_l1map_nested(
                arena, map_ptr, existing,
                outer_mode=use_mode, inner_mode=disc_inner_mode,
                outer_head=use_head, outer_cap=use_cap,
            )
        # Return pointer to the exact inner L1Map<Address, u64> slot in memory!
        tag = m.memory.read(map_ptr, 8)
        if tag == L1MAP_BTREE_TAG:
            root = m.memory.read(map_ptr + 8, 8)
            n = m.memory.read(root + 0x246, 2)
            for i in range(n):
                if m.memory.bytes_at(root + 0x168 + i * 20, 20) == key:
                    m.regs[x.RAX] = root + i * 0x20
                    return
            raise x.Halt("outer BTreeMap key not found after insert")
        cap = tag
        buf = m.memory.read(map_ptr + 8, 8)
        head = m.memory.read(map_ptr + 16, 8)
        ln = m.memory.read(map_ptr + 24, 8)
        for i in range(ln):
            slot = (head + i) % cap
            if m.memory.bytes_at(buf + slot * 0x38, 20) == key:
                m.regs[x.RAX] = buf + slot * 0x38 + 0x18
                return
        raise x.Halt("outer VecDeque key not found after insert")

    def h_l1map_inner_entry(m: x.Machine) -> None:
        # 0x2dbab40: L1Map<Address, u64>::entry -> writes EXACT #115 Entry layout at `out`!
        out, map_ptr, key_ptr = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        key = m.memory.bytes_at(key_ptr, 20)
        tag = m.memory.read(map_ptr, 8)
        m.memory.put_bytes(out, b"\x00" * 0x40)
        if tag == L1MAP_BTREE_TAG:
            root = m.memory.read(map_ptr + 8, 8)
            if root != 0:
                n = m.memory.read(root + 0x13E, 2)
                for i in range(n):
                    k = m.memory.bytes_at(root + 0x60 + i * 20, 20)
                    if k == key:
                        # Occupied BTree: tag=1, +0x08=node, +0x10=0, +0x18=idx
                        m.memory.write(out, 4, 1)
                        m.memory.write(out + 8, 8, root)
                        m.memory.write(out + 16, 8, 0)
                        m.memory.write(out + 24, 8, i)
                        return
            # Vacant BTree: tag=0, +0x08=map_ptr (non-zero!), +0x20=key
            m.memory.write(out, 4, 0)
            m.memory.write(out + 8, 8, map_ptr)
            m.memory.write(out + 16, 8, root)
            m.memory.write(out + 24, 8, 0)
            m.memory.put_bytes(out + 0x20, key)
            return

        # VecDeque variant
        cap = tag
        buf = m.memory.read(map_ptr + 8, 8)
        head = m.memory.read(map_ptr + 16, 8)
        ln = m.memory.read(map_ptr + 24, 8)
        pos = ln
        for i in range(ln):
            slot = (head + i) % cap
            k = m.memory.bytes_at(buf + slot * 0x20, 20)
            if k == key:
                # Occupied VecDeque: tag=1, +0x08=0, +0x10=map_ptr, +0x18=idx
                m.memory.write(out, 4, 1)
                m.memory.write(out + 8, 8, 0)
                m.memory.write(out + 16, 8, map_ptr)
                m.memory.write(out + 24, 8, i)
                return
            if k > key:
                pos = i
                break
        # Vacant VecDeque: tag=0, +0x08=0, +0x10=map_ptr, +0x18=insert_idx, +0x20=key
        m.memory.write(out, 4, 0)
        m.memory.write(out + 8, 8, 0)
        m.memory.write(out + 16, 8, map_ptr)
        m.memory.write(out + 24, 8, pos)
        m.memory.put_bytes(out + 0x20, key)

    def h_l1map_inner_or_default(m: x.Machine) -> None:
        # 0x2421f40: Entry<Address, u64>::or_default -> returns &mut u64
        ent = m.regs[x.RDI]
        tag = m.memory.read(ent, 4)
        node_or_map = m.memory.read(ent + 8, 8)
        vd_or_root = m.memory.read(ent + 16, 8)
        idx = m.memory.read(ent + 24, 8)
        if tag == 1:
            if node_or_map != 0:
                m.regs[x.RAX] = node_or_map + 8 + idx * 8
                return
            cap = m.memory.read(vd_or_root, 8)
            buf = m.memory.read(vd_or_root + 8, 8)
            head = m.memory.read(vd_or_root + 16, 8)
            slot = (head + idx) % cap
            m.regs[x.RAX] = buf + slot * 0x20 + 0x18
            return
        # Vacant -> insert 0u64 and return pointer to inserted value!
        key = m.memory.bytes_at(ent + 0x20, 20)
        if node_or_map != 0:
            existing = read_l1map_u64(m.memory, node_or_map)
            existing[key] = 0
            write_l1map_u64(arena, node_or_map, list(existing.items()), mode="btree")
            root = m.memory.read(node_or_map + 8, 8)
            n = m.memory.read(root + 0x13E, 2)
            for i in range(n):
                if m.memory.bytes_at(root + 0x60 + i * 20, 20) == key:
                    m.regs[x.RAX] = root + 8 + i * 8
                    return
            raise x.Halt("inner BTreeMap insert failed")
        existing = read_l1map_u64(m.memory, vd_or_root)
        existing[key] = 0
        old_cap = m.memory.read(vd_or_root, 8)
        old_head = m.memory.read(vd_or_root + 16, 8)
        new_cap = max(old_cap, len(existing) + 1)
        write_l1map_u64(arena, vd_or_root, list(existing.items()), mode="vecdeque",
                        head=old_head if old_cap else 0, cap=new_cap)
        cap = m.memory.read(vd_or_root, 8)
        buf = m.memory.read(vd_or_root + 8, 8)
        head = m.memory.read(vd_or_root + 16, 8)
        ln = m.memory.read(vd_or_root + 24, 8)
        for i in range(ln):
            slot = (head + i) % cap
            if m.memory.bytes_at(buf + slot * 0x20, 20) == key:
                m.regs[x.RAX] = buf + slot * 0x20 + 0x18
                return
        raise x.Halt("inner VecDeque insert failed")

    def h_btreemap_insert_vacant(m: x.Machine) -> None:
        # 0x26dedf0: BTree VacantEntry::insert(val) -> writes result to `out` (rdi)
        out, vac, val = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        map_ptr = m.memory.read(vac, 8)
        key = m.memory.bytes_at(vac + 0x18, 20)
        existing = read_l1map_u64(m.memory, map_ptr)
        existing[key] = val
        if bool(vec.get("force_btree_insert_promote_to_vd", False)):
            # Exercise the 0x2e12715/0x2e12b51 `cmpq $0, 0x10(%rsp)` == 0 path!
            write_l1map_u64(arena, map_ptr, list(existing.items()), mode="vecdeque", cap=max(4, len(existing)))
            ln = m.memory.read(map_ptr + 24, 8)
            m.memory.write(out, 8, 0)
            m.memory.write(out + 8, 8, map_ptr)
            m.memory.write(out + 16, 8, ln - 1)
            return
        write_l1map_u64(arena, map_ptr, list(existing.items()), mode="btree")
        root = m.memory.read(map_ptr + 8, 8)
        m.memory.write(out, 8, root)  # non-zero -> skips VecDeque bounds check

    def h_vecdeque_insert_u64(m: x.Machine) -> None:
        # 0x24bd080: VecDeque<(Address, u64)>::insert(self=rdi, idx=rsi, elem_ptr=rdx)
        vd_ptr, idx, elem_ptr = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        key = m.memory.bytes_at(elem_ptr, 20)
        val = m.memory.read(elem_ptr + 0x18, 8)
        existing = read_l1map_u64(m.memory, vd_ptr)
        existing[key] = val
        old_cap = m.memory.read(vd_ptr, 8)
        old_head = m.memory.read(vd_ptr + 16, 8)
        new_cap = max(old_cap, len(existing) + 2)
        new_head = old_head if old_cap else (new_cap - 1 if vec.get("wrap_disc_inner", False) else 0)
        write_l1map_u64(arena, vd_ptr, list(existing.items()), mode="vecdeque", head=new_head, cap=new_cap)

    def h_rawvec_grow(m: x.Machine) -> None:
        # 0x5962a10: RawVec::<Option<Address>>::grow_one (elem size = 21 bytes)
        vec_ptr = m.regs[x.RDI]
        old_cap = m.memory.read(vec_ptr, 8)
        old_ptr = m.memory.read(vec_ptr + 8, 8)
        ln = m.memory.read(vec_ptr + 16, 8)
        new_cap = max(4, old_cap * 2)
        new_ptr = arena.alloc(new_cap * 21, 16)
        if old_cap and ln:
            m.memory.put_bytes(new_ptr, m.memory.bytes_at(old_ptr, ln * 21))
        m.memory.write(vec_ptr, 8, new_cap)
        m.memory.write(vec_ptr + 8, 8, new_ptr)

    # --- High-level helper / provider hooks ---
    def h_log_home_disconnected(m: x.Machine) -> None:
        # 0x150b310: rdi=ctx, rsi=0x442416, rdx=&args[3], rcx=0x6451b70
        require(m.regs[x.RSI] == 0x442416, "logger fmt str mismatch")
        require(m.regs[x.RCX] == 0x6451B70, "logger Location != state.rs:495:13")
        args_ptr = m.regs[x.RDX]
        arg0 = m.memory.read(args_ptr, 8)
        arg1 = m.memory.read(args_ptr + 16, 8)
        arg2 = m.memory.read(args_ptr + 32, 8)
        require(m.memory.read(arg0, 8) == 0x616FB5, "alert headline ptr != 0x616fb5")
        pair_ptr = m.memory.read(arg0 + 8, 8)
        home_disc_ptr = m.memory.read(pair_ptr, 8)
        round_ptr = m.memory.read(arg1, 8)
        aff_ptr = m.memory.read(arg2, 8)
        trace["home_alert"] = {
            "round": m.memory.read(round_ptr, 8),
            "affected_validators": [addr_hex(k) for k in read_btreeset_addr(m.memory, aff_ptr)],
            "home_disconnected": nested_to_json(read_l1map_nested(m.memory, home_disc_ptr)),
        }

    def h_collect_low_heartbeat(m: x.Machine) -> None:
        # 0x4d55cc0: rdi=out(0x2c0(%rsp)), rsi=&iter_state (0xf0(%rsp) at 0x2e12f4f..0x2e12fb4)
        out, it_ptr = m.regs[x.RDI], m.regs[x.RSI]
        require(m.memory.read(it_ptr + 0x48, 8) == STATE_ADDR + 0x538, "0x4d55cc0 heartbeat_tracker ptr mismatch")
        triple = active_set_triple[0]
        require(triple is not None, "0x4d55cc0 called without active_validators")
        exp_root, exp_h, exp_ln = triple
        exp_nonempty = 1 if exp_root != 0 else 0
        require(m.memory.read(it_ptr, 8) == exp_nonempty, "0x4d55cc0 active_validators nonempty tag mismatch")
        require(m.memory.read(it_ptr + 0x10, 8) == exp_root, "0x4d55cc0 active_validators root mismatch")
        require(m.memory.read(it_ptr + 0x18, 8) == exp_h, "0x4d55cc0 active_validators height mismatch")
        require(m.memory.read(it_ptr + 0x40, 8) == (exp_ln if exp_nonempty else 0), "0x4d55cc0 active_validators len mismatch")
        trace["low_heartbeat_called"] = True
        mode = str(vec.get("low_hb_mode", "vecdeque_empty"))
        cnt = int(vec.get("low_hb_count", 0))  # type: ignore[arg-type]
        if mode == "btree":
            m.memory.write(out, 8, L1MAP_BTREE_TAG)
            m.memory.write(out + 8, 8, arena.alloc(0x40, 16) if cnt else 0)
            m.memory.write(out + 16, 8, 0)
            m.memory.write(out + 24, 8, cnt)
        elif mode == "vecdeque_nonempty":
            cap = max(cnt, 2)
            m.memory.write(out, 8, cap)
            m.memory.write(out + 8, 8, arena.alloc(cap * 0x30, 16))
            m.memory.write(out + 16, 8, 0)
            m.memory.write(out + 24, 8, cnt)
        else:
            m.memory.write(out, 8, 0)
            m.memory.write(out + 8, 8, 8)
            m.memory.write(out + 16, 8, 0)
            m.memory.write(out + 24, 8, cnt)

    def h_collect_heartbeat_statuses(m: x.Machine) -> None:
        # 0x4d54540: rsi = iterator struct (+0x48 = &now_time, +0x50 = &heartbeat_tracker)
        out, it_ptr = m.regs[x.RDI], m.regs[x.RSI]
        now_ptr = m.memory.read(it_ptr + 0x48, 8)
        hb_tracker_ptr = m.memory.read(it_ptr + 0x50, 8)
        require(hb_tracker_ptr == STATE_ADDR + 0x538, "0x4d54540 heartbeat_tracker ptr mismatch")
        secs = struct.unpack("<q", m.memory.bytes_at(now_ptr, 8))[0]
        nanos = m.memory.read(now_ptr + 8, 4)
        trace["heartbeat_statuses_now"] = [secs, nanos]
        handle = int(vec.get("heartbeat_statuses_handle", 0xCAFE))  # type: ignore[arg-type]
        m.memory.write(out, 8, 0)
        m.memory.write(out + 8, 8, handle)
        m.memory.write(out + 16, 8, 0)
        m.memory.write(out + 24, 8, 0)

    def h_liner_rotation(m: x.Machine) -> None:
        # 0x1546570: rdi=out(0x28B), rsi=STATE+0x488, rdx=&now
        out, liner_ptr, now_ptr = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        require(liner_ptr == STATE_ADDR + 0x488, "rotation liner ptr mismatch")
        rot_secs = struct.unpack("<q", m.memory.bytes_at(now_ptr, 8))[0]
        rot_nanos = m.memory.read(now_ptr + 8, 4)
        require([rot_secs, rot_nanos] == wall_seq[1], f"rotation now mismatch: {[rot_secs, rot_nanos]} != {wall_seq[1]}")
        trace["rotation_checked"] = True
        rot = vec.get("rotation")
        if rot is None:
            m.memory.write(out + 8, 8, L1MAP_BTREE_TAG)
            return
        rdict: dict[str, object] = rot  # type: ignore[assignment]
        m.memory.write(out, 4, int(rdict["date"]))  # type: ignore[arg-type]
        if rdict["hour"] is None:
            m.memory.write(out + 4, 1, 0)
            m.memory.write(out + 5, 1, 0)
        else:
            m.memory.write(out + 4, 1, 1)
            m.memory.write(out + 5, 1, int(rdict["hour"]))  # type: ignore[arg-type]
        path_bytes = str(rdict["path"]).encode("utf-8")
        cap = int(rdict.get("cap", len(path_bytes)))  # type: ignore[arg-type]
        pbuf = arena.alloc(cap, 8) if cap else 1
        if path_bytes:
            m.memory.put_bytes(pbuf, path_bytes)
        m.memory.write(out + 8, 8, cap)
        m.memory.write(out + 16, 8, pbuf)
        m.memory.write(out + 24, 8, len(path_bytes))

    def h_liner_open_writer(m: x.Machine) -> None:
        # 0x14c3b30: rdi=out(0x50B), rsi=&String{cap,ptr,len}
        out, str_ptr = m.regs[x.RDI], m.regs[x.RSI]
        ptr = m.memory.read(str_ptr + 8, 8)
        ln = m.memory.read(str_ptr + 16, 8)
        trace["opened_writer_path"] = m.memory.bytes_at(ptr, ln).decode("utf-8") if ln else ""
        m.memory.put_bytes(out, b"\x00" * 0x50)
        m.memory.write(out, 8, 0x2233445566778899)

    def h_drop_writer(m: x.Machine) -> None:
        require(m.regs[x.RDI] == STATE_ADDR + 0x4D0, "drop_writer addr mismatch")
        trace["dropped_old_writer"] = int(trace["dropped_old_writer"]) + 1  # type: ignore[arg-type]

    def h_liner_write_status(m: x.Machine) -> None:
        # 0x25ef620: rdi=STATE+0x4d0, rsi=&now_copy, rdx=&(now, ExpensiveStatus)
        require(m.regs[x.RDI] == STATE_ADDR + 0x4D0, "write_status stream ptr mismatch")
        now_copy_ptr = m.regs[x.RSI]
        copy_secs = struct.unpack("<q", m.memory.bytes_at(now_copy_ptr, 8))[0]
        copy_nanos = m.memory.read(now_copy_ptr + 8, 4)
        tup = m.regs[x.RDX]
        t_secs = struct.unpack("<q", m.memory.bytes_at(tup, 8))[0]
        t_nanos = m.memory.read(tup + 8, 4)
        require(
            [copy_secs, copy_nanos] == [t_secs, t_nanos] == wall_seq[1],
            f"write_status now_copy mismatch: {[copy_secs, copy_nanos]} vs {[t_secs, t_nanos]} vs {wall_seq[1]}",
        )
        trace["written_time"] = [t_secs, t_nanos]

        st = tup + 0x10  # ExpensiveStatus (0xd0 bytes)
        # Decode next_proposers Vec<Option<Address>> at st+0x00 (cap, ptr, len; stride 21)
        np_ptr = m.memory.read(st + 0x08, 8)
        np_len = m.memory.read(st + 0x10, 8)
        next_proposers: list[str | None] = []
        for i in range(np_len):
            elem = np_ptr + i * 21
            tag = m.memory.read(elem, 1)
            if tag == 1:
                next_proposers.append(addr_hex(m.memory.bytes_at(elem + 1, 20)))
            else:
                require(tag == 0, f"bad Option<Address> tag {tag}")
                next_proposers.append(None)

        disc = read_l1map_nested(m.memory, st + 0x18)
        hb_handle = m.memory.read(st + 0x38 + 8, 8)
        rd = m.memory.read(st + 0x58, 8)
        lcr = m.memory.read(st + 0x60, 8)
        qcr = m.memory.read(st + 0x68, 8)
        exr = m.memory.read(st + 0x70, 8)
        fu = m.memory.read(st + 0x78, 8)
        hm = struct.unpack("<q", m.memory.bytes_at(st + 0x80, 8))[0]
        nq = m.memory.read(st + 0x88, 8)
        stakes_ptr = m.memory.read(st + 0x90, 8)
        jailed_ptr = m.memory.read(st + 0x98, 8)
        jailed_list = (
            [addr_hex(k) for k in read_btreeset_addr(m.memory, jailed_ptr)]
            if jailed_ptr != 0
            else None
        )
        missing_hb = [addr_hex(k) for k in read_btreeset_addr(m.memory, st + 0xA0)]
        hv = addr_hex(m.memory.bytes_at(st + 0xB8, 20))
        trace["written_snapshot"] = {
            "home_validator": hv,
            "round": rd,
            "last_commit_round": lcr,
            "qc_round": qcr,
            "execution_round": exr,
            "final_until": fu,
            "horizon_margin": hm,
            "n_queries_beyond_horizon": nq,
            "current_stakes_handle": stakes_ptr if stakes_ptr != 0 else None,
            "current_jailed_validators": jailed_list,
            "next_proposers": next_proposers,
            "validators_missing_heartbeat": missing_hb,
            "disconnected_validators": nested_to_json(disc),
            "heartbeat_statuses_handle": hb_handle,
        }

    def h_bufwriter_mut(m: x.Machine) -> None:
        require(m.regs[x.RDI] == STATE_ADDR + 0x4D0, "bufwriter_mut addr mismatch")
        m.regs[x.RAX] = STATE_ADDR + 0x4E8

    def h_bufwriter_flush(m: x.Machine) -> None:
        require(m.regs[x.RDI] == STATE_ADDR + 0x4E8, "flush bufwriter addr mismatch")
        trace["flushed"] = True
        m.regs[x.RAX] = 0xDEAD0001 if vec.get("flush_returns_err", False) else 0

    def h_drop_io_err(m: x.Machine) -> None:
        trace["flush_err_dropped"] = True

    def h_drop_expensive_status(m: x.Machine) -> None:
        trace["dropped_expensive_status"] = True

    def h_record_metric(m: x.Machine) -> None:
        require(m.regs[x.RDI] == METRICS_ARC_ADDR + 0x18, "metrics_record self mismatch")
        require(m.memory.read(METRICS_ARC_ADDR + 0x10, 1) != 0, "metrics mutex not held!")
        metric_id = m.regs[x.RSI] & 0xFF
        elapsed_bits = m.xmm[0] & x.MASK[8]
        elapsed_f64 = x.to_float(elapsed_bits)
        trace["metric"] = {
            "id": metric_id,
            "elapsed_bits": f"{elapsed_bits:016x}",
            "elapsed_f64": elapsed_f64,
        }

    def h_drop_noop(m: x.Machine) -> None:
        pass

    def h_btreeset_into_iter_next(m: x.Machine) -> None:
        # 0x2447f90: signals done (0 at out) immediately after 1 call per non-empty set!
        out, it_ptr = m.regs[x.RDI], m.regs[x.RSI]
        rem = m.memory.read(it_ptr + 0x40, 8)
        if rem > 0:
            m.memory.write(it_ptr + 0x40, 8, rem - 1)
            m.memory.write(out, 8, 1)
        else:
            m.memory.write(out, 8, 0)

    # Track stack address of home_disconnected_validators (0x258(%rsp) inside 0x2e11b00).
    # Entry rsp = STACK_TOP - 0x100 - 8 (return sentinel); after 6 pushes (48B) + sub 0x428:
    # rsp_frame = STACK_TOP - 0x100 - 8 - 0x30 - 0x428 = STACK_TOP - 0x560.
    state_home_disc_addr = [x.STACK_TOP - 0x560 + 0x258]

    hooks = {
        MEMCPY_MARK: h_memcpy,
        MEMCMP_MARK: h_memcmp,
        0x635DE30: h_sdallocx,
        0x1680E60: h_panic,
        0x1680BD0: h_panic_str,
        0x1680C10: h_unwrap_failed,
        0x5C87D50: h_once_slow,
        0x5BB59D0: h_lock_slow,
        0x5BB5650: h_unlock_slow,
        0x5C842E0: h_timespec_now,
        0x1629690: h_wall_time_now,
        0x595C3A0: h_jailed_validators,
        0x595C270: h_active_validators,
        0x595CB30: h_proposer,
        0x595E5C0: h_stakes,
        0x24C55A0: h_vecdeque_bsearch_outer,
        0x26DE060: h_btreeset_insert,
        0x2DB38B0: h_l1map_outer_entry,
        0x24222D0: h_l1map_outer_or_default,
        0x2DBAB40: h_l1map_inner_entry,
        0x2421F40: h_l1map_inner_or_default,
        0x26DEDF0: h_btreemap_insert_vacant,
        0x24BD080: h_vecdeque_insert_u64,
        0x5962A10: h_rawvec_grow,
        0x150B310: h_log_home_disconnected,
        0x4D55CC0: h_collect_low_heartbeat,
        0x4D54540: h_collect_heartbeat_statuses,
        0x1546570: h_liner_rotation,
        0x14C3B30: h_liner_open_writer,
        0x2DF6940: h_drop_writer,
        0x25EF620: h_liner_write_status,
        0x14C3950: h_bufwriter_mut,
        0x1533E80: h_bufwriter_flush,
        0x14C4D00: h_drop_io_err,
        0x2E04460: h_drop_expensive_status,
        0x57E73D0: h_record_metric,
        0x2447F90: h_btreeset_into_iter_next,
        0x2470AC0: h_drop_noop,
        0x247D7D0: h_drop_noop,
        0x24AE4A0: h_drop_noop,
    }
    mach.calls = dict(hooks)
    mach.slots = dict(hooks)
    mach.real = frozenset({0x5C84210})

    # Pre-fill stack frame with poison_byte before running!
    mach.memory.put_bytes(x.STACK_TOP - 0x2000, bytes([poison_byte]) * 0x1F00)

    outcome: dict[str, object]
    try:
        ret = mach.run(TARGET_VA, {x.RDI: SRET_ADDR, x.RSI: STATE_ADDR})
        require(ret == SRET_ADDR, f"sret return pointer mismatch: {ret:#x} != {SRET_ADDR:#x}")
        require(mem.read(METRICS_ARC_ADDR + 0x10, 1) == 0, "metrics mutex leaked locked!")
        tag = mem.read(SRET_ADDR, 1)
        if tag == NICHE_OK:
            outcome = {"kind": "ok"}
        else:
            outcome = {"kind": "err", "err": encode_sret_err(mem, SRET_ADDR)}
    except PanicSignal as sig:
        outcome = {"kind": "panic", "panic_kind": sig.kind, "loc_va": f"{sig.loc_va:#x}", "msg": sig.msg}

    # Read post-call mutated state fields!
    final_peer = read_l1map_nested(mem, STATE_ADDR + 0x9A8)
    final_liner = {
        "stream_open": mem.read(STATE_ADDR + 0x4D0, 8) != L1MAP_BTREE_TAG,
        "date": mem.read(STATE_ADDR + 0x520, 4),
        "last_time": [
            struct.unpack("<q", mem.bytes_at(STATE_ADDR + 0x524, 8))[0],
            mem.read(STATE_ADDR + 0x52C, 4),
        ],
        "hour": mem.read(STATE_ADDR + 0x531, 1) if mem.read(STATE_ADDR + 0x530, 1) == 1 else None,
        "extra_flush": mem.read(STATE_ADDR + 0x532, 1) != 0,
    }

    result = {
        "outcome": outcome,
        "final_peer_last_rounds": nested_to_json(final_peer),
        "final_liner": final_liner,
        "trace": trace,
    }
    return result, mach.steps, set(mach.seen)


# ---- Deterministic Vector Suite ----

V1 = "11" * 20
V2 = "22" * 20
V3 = "33" * 20
V4 = "44" * 20
V5 = "55" * 20
V6 = "66" * 20


def base_vec(vid: str, **overrides: object) -> dict[str, object]:
    v: dict[str, object] = {
        "id": vid,
        "home_validator": V1,
        "chain_byte": 1,
        "round": 100_000,
        "last_commit_round": 99_990,
        "high_qc_round": 99_995,
        "schedule_round": 99_998,
        "validator_set_round": 98_500,
        "execution_round": 99_900,
        "n_queries_beyond_horizon": 7,
        "peer_last_rounds": {
            V1: {V1: 100_000, V2: 99_500},
            V2: {V1: 99_900, V2: 100_000},
        },
        "peer_outer_mode": "vecdeque",
        "peer_inner_mode": "vecdeque",
        "jailed_result": {"ok": []},
        "validators_result": {"ok": [V1, V2]},
        "proposer_results": [V1 if i % 2 == 0 else V2 for i in range(20)],
        "low_hb_mode": "vecdeque_empty",
        "low_hb_count": 0,
        "stakes_result": {"ok": 0x600001000},
        "hb_entries_mode": "vecdeque_empty",
        "heartbeat_statuses_handle": 0xBEEF01,
        "liner": {
            "stream_open": True,
            "date": 20261221,
            "last_time": [1_700_000_000, 123_000_000],
            "hour": 16,
            "extra_flush": False,
        },
        "rotation": None,
        "global_extra_flush": False,
        "flush_returns_err": False,
        "static_cfg_uninit": False,
        "mutex_contended": False,
        "monotonic_times": [[1000, 250_000_000], [1000, 750_000_000]],
        "wall_times": [[1_700_000_100, 10_000_000], [1_700_000_101, 20_000_000]],
    }
    v.update(overrides)
    return v


def build_vector_specs() -> list[dict[str, object]]:
    specs: list[dict[str, object]] = [
        # 01: Healthy baseline, all pairs connected, VecDeque peer map, no rotation/flush
        base_vec("v01_healthy_baseline"),

        # 02: Boundary lag = 29_999 (connected) vs 30_000 (disconnected, home touched!) + alert
        base_vec(
            "v02_lag_boundary_30000_home_alert",
            round=100_000,
            peer_last_rounds={
                V1: {V1: 100_000, V2: 70_001, V3: 70_000},  # 29_999 ok, 30_000 disconnected!
                V2: {V1: 100_001, V2: 100_000, V3: 70_000},  # V1>round (underflow guard!), V3 disconnected (non-home)
                V3: {V1: 69_999, V2: 70_001, V3: 100_000},   # V1 disconnected (source==home!)
            },
            validators_result={"ok": [V1, V2, V3]},
        ),

        # 03: Missing heartbeat dest + inner entry(source).or_default() inserts 0u64 mutation!
        base_vec(
            "v03_missing_dest_and_or_default_zero_mutation",
            round=30_000,
            peer_last_rounds={
                V1: {V1: 30_000},  # V2 missing -> entry(V2).or_default() inserts 0 -> gap 30_000 -> disconnected!
                # V2 and V3 missing from outer map -> validators_missing_heartbeat!
            },
            validators_result={"ok": [V1, V2, V3, V4]},
            peer_outer_mode="btree",
            peer_inner_mode="btree",
        ),

        # 04: Jailed filters: source jailed skipped, dest jailed skipped, unjailed kept!
        base_vec(
            "v04_jailed_source_and_dest_filtered",
            round=100_000,
            home_validator=V4,
            peer_last_rounds={
                V1: {V1: 100_000, V2: 10_000, V3: 10_000, V4: 10_000},  # V1 jailed -> dest skipped
                V2: {V1: 10_000, V2: 100_000, V3: 10_000, V4: 10_000},  # V1 source jailed skipped; V3,V4 kept
                V3: {V1: 10_000, V2: 10_000, V3: 100_000, V4: 10_000},
                V4: {V1: 10_000, V2: 10_000, V3: 10_000, V4: 100_000},
            },
            jailed_result={"ok": [V1, V5, V6], "height": 1},
            validators_result={"ok": [V1, V2, V3, V4]},
        ),

        # 05: Validators lookup returns Err -> immediate early return (sret Err, no writes/metrics)
        base_vec(
            "v05_validators_err_early_return",
            validators_result={"err": {"tag": 7, "payload_u64": 0x123456789ABCDEF0}},
        ),

        # 06: Empty active validators set -> skips pair scan completely
        base_vec(
            "v06_empty_active_validators",
            validators_result={"ok": []},
            jailed_result={"ok": [V1]},
        ),

        # 07: Jailed Err(tag=0x10 two heap bufs) + stakes Err(tag=0x10 two heap bufs) + proposer Err mix
        base_vec(
            "v07_error_drops_tag10_13_20_and_unit",
            round=100_000,
            jailed_result={"err": {"tag": 0x10, "cap1": 32, "cap2": 64}},
            stakes_result={"err": {"tag": 0x10, "cap1": 16, "cap2": 48}},
            proposer_results=[
                V1,
                {"err": {"tag": 0x10, "cap1": 16, "cap2": 32}},
                {"err": {"tag": 0x10, "cap1": 0, "cap2": 0}},
                {"err": {"tag": 0x13, "cap1": 24}},
                {"err": {"tag": 0x13, "cap1": 0}},
                {"err": {"tag": 0x20, "cap1": 40}},
                {"err": {"tag": 0x20, "cap1": 0}},
                {"err": {"tag": 4}},
            ] + [V2] * 12,
        ),

        # 08: Jailed Err(tag=0x13) + stakes Err(tag=0x13) + round near u64::MAX saturating proposer loop
        base_vec(
            "v08_round_u64_max_saturation_and_err_13",
            round=(1 << 64) - 5,
            validator_set_round=(1 << 64) - 1000,  # sat_add(2000) -> u64::MAX
            execution_round=(1 << 64) - 150,       # sat_add(200)+1 -> u64::MAX
            schedule_round=(1 << 64) - 10,         # clamped to i64::MAX -> margin = 0!
            peer_last_rounds={
                V1: {V1: (1 << 64) - 5, V2: (1 << 64) - 5},
                V2: {V1: (1 << 64) - 5, V2: (1 << 64) - 5},
            },
            jailed_result={"err": {"tag": 0x13, "cap1": 16}},
            stakes_result={"err": {"tag": 0x13, "cap1": 32}},
        ),

        # 09: Jailed Err(tag=0x20) + stakes Err(tag=0x20) + negative horizon_margin + exec_round wins final_until
        base_vec(
            "v09_negative_horizon_exec_wins_err_20",
            validator_set_round=1_000,   # +2000 = 3_000
            execution_round=5_000,       # +200+1 = 5_201 (wins max!)
            schedule_round=6_000,        # horizon_margin = 5_201 - 6_000 = -799
            jailed_result={"err": {"tag": 0x20, "cap1": 16}},
            stakes_result={"err": {"tag": 0x20, "cap1": 16}},
        ),

        # 10: validator_set_round wins final_until + final_until clamped to i64::MAX while schedule_round small
        base_vec(
            "v10_final_until_i64_max_clamp",
            validator_set_round=(1 << 63) + 500,   # > i64::MAX -> clamped to i64::MAX
            execution_round=100,
            schedule_round=500,                    # margin = i64::MAX - 500
            jailed_result={"err": {"tag": 0x10, "cap1": 0, "cap2": 0}},
            stakes_result={"err": {"tag": 0x10, "cap1": 0, "cap2": 0}},
        ),

        # 11: execution_round exact boundary u64::MAX - 200 -> sat_add(200)=u64::MAX (no overflow), sat_add(1)=u64::MAX
        base_vec(
            "v11_exec_round_u64_max_minus_200",
            validator_set_round=10,
            execution_round=(1 << 64) - 201,
            schedule_round=1000,
            jailed_result={"err": {"tag": 0x05}},
            stakes_result={"err": {"tag": 0x05}},
        ),

        # 12: DailyLiner rotation (hourly) + extra_flush (ok) + STATIC_CONFIG uninit forced on disconnected
        base_vec(
            "v12_liner_rotate_hourly_flush_ok_and_once_init",
            round=100_000,
            peer_last_rounds={
                V1: {V1: 100_000, V2: 50_000},
                V2: {V1: 100_000, V2: 100_000},
            },
            static_cfg_uninit=True,
            liner={
                "stream_open": True,
                "date": 20261221,
                "last_time": [1_700_000_000, 0],
                "hour": 16,
                "extra_flush": True,
            },
            rotation={"date": 20261221, "hour": 17, "path": "/data/status/hourly/20261221/17"},
            global_extra_flush=True,
            hb_entries_mode="vecdeque_contiguous",
        ),

        # 13: DailyLiner rotation (daily hour=None) + extra_flush returns io::Error (silently dropped)
        base_vec(
            "v13_liner_rotate_daily_flush_err_dropped",
            liner={
                "stream_open": True,
                "date": 20261220,
                "last_time": [1_700_000_000, 0],
                "hour": None,
                "extra_flush": True,
            },
            rotation={"date": 20261221, "hour": None, "path": "/data/status/20261221"},
            global_extra_flush=True,
            flush_returns_err=True,
            hb_entries_mode="vecdeque_wrapped",
        ),

        # 14: DailyLiner stream_open=False with rotation Some(cap>0) -> drops path, skips write/flush!
        base_vec(
            "v14_liner_stream_closed_drops_rotation",
            liner={
                "stream_open": False,
                "date": 20261220,
                "last_time": [1_700_000_000, 555],
                "hour": 12,
                "extra_flush": True,
            },
            rotation={"date": 20261221, "hour": 0, "path": "/data/status/20261221"},
            global_extra_flush=True,
            hb_entries_mode="btree_empty",
        ),

        # 15: DailyLiner stream_open=False with rotation None & extra_flush=True but global=False
        base_vec(
            "v15_liner_stream_closed_no_rotation",
            liner={
                "stream_open": False,
                "date": 20261220,
                "last_time": [1_700_000_000, 555],
                "hour": None,
                "extra_flush": True,
            },
            rotation=None,
            hb_entries_mode="btree_nonempty",
        ),

        # 16: extra_flush=True on liner, global_extra_flush=False -> no flush! + stream_closed cap=0
        base_vec(
            "v16_liner_extra_flush_global_disabled",
            liner={
                "stream_open": True,
                "date": 20261221,
                "last_time": [1_700_000_000, 0],
                "hour": 16,
                "extra_flush": True,
            },
            global_extra_flush=False,
            # Contended mutex slow paths (lock_slow + unlock_slow)!
            mutex_contended=True,
            # Monotonic clock goes backward -> elapsed clamped to 0.0!
            monotonic_times=[[2000, 500_000_000], [1999, 900_000_000]],
        ),

        # 17: Low-heartbeat non-empty (0x4d55cc0 BTree) + STATIC_CONFIG uninit forced at 2nd site!
        base_vec(
            "v17_low_heartbeat_btree_forces_once_second_site",
            low_hb_mode="btree",
            low_hb_count=2,
            static_cfg_uninit=True,
            # Cross-second borrow in sub_timespec (end.nanos < start.nanos)
            monotonic_times=[[1000, 900_000_000], [1002, 150_000_000]],
        ),

        # 18: Low-heartbeat non-empty (VecDeque cap>0) + large monotonic elapsed (> 2^32 secs)
        base_vec(
            "v18_low_heartbeat_vecdeque_large_elapsed",
            low_hb_mode="vecdeque_nonempty",
            low_hb_count=3,
            monotonic_times=[[10, 0], [(1 << 33) + 10, 500_000_000]],
        ),

        # 19: Chain::Local (0) panic at 1st site (disconnected_validators non-empty -> aws_name.rs:213)
        base_vec(
            "v19_local_chain_panic_disconnected",
            chain_byte=0,
            static_cfg_uninit=True,
            round=100_000,
            peer_last_rounds={
                V1: {V1: 100_000, V2: 10_000},
                V2: {V1: 100_000, V2: 100_000},
            },
        ),

        # 20: Chain::Local (0) panic at 2nd site (low_heartbeat non-empty -> aws_name.rs:213)
        base_vec(
            "v20_local_chain_panic_low_heartbeat",
            chain_byte=0,
            static_cfg_uninit=True,
            low_hb_mode="vecdeque_nonempty",
            low_hb_count=1,
        ),

        # 21: Deep BTreeSet (height=9 -> exercises BOTH 8x unrolled AND remainder loops in outer+inner!)
        base_vec(
            "v21_deep_btreeset_height_9_and_wrapped_vecdeque",
            round=100_000,
            home_validator=V2,
            validators_result={"ok": [V1, V2, V3], "height": 9},
            peer_last_rounds={
                V1: {V1: 100_000, V2: 50_000, V3: 100_000},
                V2: {V1: 100_000, V2: 100_000, V3: 50_000},
                V3: {V1: 50_000, V2: 100_000, V3: 100_000},
            },
            peer_outer_mode="vecdeque",
            peer_outer_head=3,
            peer_outer_cap=4,
            peer_inner_mode="vecdeque",
            peer_inner_head=2,
            peer_inner_cap=4,
            home_disc_mode="vecdeque",
            home_disc_head=2,
            home_disc_cap=3,
            wrap_disc_inner=True,
        ),

        # 22: Deep BTreeSet (height=8 exact multiple of 8 -> exercises depth%8==0 paths 0x2e12bc0/0x2e12bd2/0x2e12550/0x2e12562!)
        base_vec(
            "v22_deep_btreeset_height_8_and_btree_peer_descent",
            round=100_000,
            home_validator=V3,
            validators_result={"ok": [V1, V2, V3, V4], "height": 8},
            peer_last_rounds={
                V1: {V1: 100_000, V2: 50_000, V3: 50_000, V4: 100_000},
                V2: {V1: 50_000, V2: 100_000, V3: 100_000, V4: 100_000},
                V3: {V1: 100_000, V2: 100_000, V3: 100_000, V4: 50_000},
                # V4 missing from outer BTree -> hits BTree internal miss + validators_missing_heartbeat!
            },
            peer_outer_mode="btree",
            peer_outer_height=1,
            peer_inner_mode="btree",
            disc_outer_mode="btree",
            disc_inner_mode="btree",
            home_disc_mode="btree",
        ),

        # 23: BTree-to-VecDeque vacant insert promotion + occupied update + multi-level missing/affected BTreeSet
        base_vec(
            "v23_btree_insert_promote_and_occupied_updates",
            round=100_000,
            home_validator=V1,
            validators_result={"ok": [V1, V2, V3, V4, V5, V6]},
            peer_last_rounds={
                V1: {V1: 100_000, V2: 10_000, V3: 10_000, V4: 10_000, V5: 10_000, V6: 10_000},
                V2: {V1: 10_000, V2: 100_000, V3: 100_000, V4: 100_000, V5: 100_000, V6: 100_000},
                # V3, V4, V5, V6 missing -> 4 inserts into validators_missing_heartbeat BTreeSet (height=1!)
            },
            disc_outer_mode="btree",
            disc_inner_mode="btree",
            home_disc_mode="btree",
            force_btree_insert_promote_to_vd=True,
        ),

        # 24: Stream closed with rotation cap=0 (empty string path) + jailed_validators empty BTree + stakes Ok
        base_vec(
            "v24_stream_closed_zero_cap_rotation_and_empty_peer_btree",
            peer_last_rounds={},
            peer_outer_mode="btree",
            validators_result={"ok": [V1, V2]},
            liner={
                "stream_open": False,
                "date": 20261221,
                "last_time": [1_700_000_000, 0],
                "hour": 1,
                "extra_flush": False,
            },
            rotation={"date": 20261222, "hour": 0, "path": "", "cap": 0},
        ),

        # 25: Remaining BTree miss/descent & proposer-err-grow branches (closes 100% reachable insns)
        base_vec(
            "v25_btree_less_than_misses_and_proposer_err_grow",
            round=100_000,
            home_validator=V1,
            validators_result={"ok": [V1, V2, V3, V4, V5, V6]},
            jailed_result={"ok": [V5], "height": 0},
            peer_outer_mode="btree",
            peer_outer_height=0,
            peer_inner_mode="vecdeque",
            peer_last_rounds={
                # V1 missing (< V2 in height=0 BTree -> 0x2e1204e)
                # V2 disconnected from V1 (dest=V2 inserted into empty affected, then source=V1 < V2 -> 0x2e129b7;
                #   and V1<V5, V2<V5 in height=0 jailed -> 0x2e12528, 0x2e1262d)
                V2: {V1: 10_000, V2: 100_000, V3: 100_000, V4: 100_000, V5: 100_000, V6: 100_000},
                # V3 disconnected from V4 (dest=V3 > {V1,V2} -> 0x2e12880..0x2e1288e)
                V3: {V1: 100_000, V2: 100_000, V3: 100_000, V4: 10_000, V5: 100_000, V6: 100_000},
                # V4, V5, V6 missing (with V1 = 4 missing, add V1..V6? Wait: 4 missing gives height=1 after 4th!)
            },
            proposer_results=[
                {"err": {"tag": 0x13, "cap1": 16}},  # index 0: len==cap==0 -> grow at 0x2e12ef1!
            ] + [V1] * 19,
        ),

        # 26: 5 missing validators so 5th searches height=1 missing BTreeSet (0x2e121c2..0x2e121ca)
        base_vec(
            "v26_five_missing_validators_btreeset_descent",
            validators_result={"ok": [V1, V2, V3, V4, V5, V6]},
            peer_last_rounds={
                V1: {V1: 100_000, V2: 100_000, V3: 100_000, V4: 100_000, V5: 100_000, V6: 100_000},
            },
        ),
    ]
    return specs


# Exact statically-proven unreachable instructions inside main non-nop (<0x2e13a53):
#   - 45 insns: Occupied-entry overwrite arms of disconnected/home_disconnected maps
#               (unreachable because outer & inner loops iterate a BTreeSet of unique keys)
#   -  7 insns: validators_missing_heartbeat BTreeSet <= existing key (outer BTreeSet is strictly ascending)
#   -  7 insns: LLVM invariant-dead edges (depth!=0 && depth%8==0 && depth<8; empty leaf; loop-body non-empty)
#   - 14 insns: Defensive invariant-violation panics (entry.rs:64, navigate.rs:534) & post-noreturn jmp/ud2
UNREACHABLE_INVARIANT_INSNS: frozenset[int] = frozenset({
    # Occupied overwrite arms of disconnected_validators & home_disconnected_validators (45 insns)
    0x2E121FB, 0x2E12203, 0x2E1220B, 0x2E1220E, 0x2E12214, 0x2E12218, 0x2E1221C, 0x2E12221,
    0x2E12574, 0x2E1257C, 0x2E12580, 0x2E12586, 0x2E1258A, 0x2E1258D, 0x2E12591, 0x2E12594,
    0x2E12599, 0x2E1259D, 0x2E125A0, 0x2E125A4, 0x2E125A7, 0x2E125AB,
    0x2E12695, 0x2E1269D, 0x2E126A5, 0x2E126A8, 0x2E126AE, 0x2E126B2, 0x2E126B6,
    0x2E12730, 0x2E12738, 0x2E1273C, 0x2E12742, 0x2E12746, 0x2E12749, 0x2E1274D, 0x2E12750,
    0x2E12755, 0x2E12759, 0x2E1275C, 0x2E12760, 0x2E12763, 0x2E12767, 0x2E1276C, 0x2E1276F,
    # validators_missing_heartbeat BTreeSet <= existing key (7 insns)
    0x2E12186, 0x2E12189, 0x2E1218B, 0x2E12190, 0x2E12196, 0x2E1219A, 0x2E1219C,
    # LLVM invariant-dead edges (7 insns)
    0x2E11E94, 0x2E120E9, 0x2E12323, 0x2E1255D, 0x2E1256F, 0x2E129D8, 0x2E12BDF,
    # Defensive invariant-violation panics & post-noreturn jmp/ud2 (14 insns)
    0x2E12BB7,
    0x2E13925, 0x2E1392C, 0x2E13933, 0x2E13938, 0x2E1393E,
    0x2E13943, 0x2E1394A, 0x2E13950,
    0x2E139CF, 0x2E139D6, 0x2E139DC,
    0x2E13A36, 0x2E13A51,
})


# ---- Surgical ELF mutants inside 0x2e11b00..0x2e13c3a ----
# Format: (id, va, orig_bytes, patch_bytes, vector_id, orig_asm_substr, patch_asm_substr, desc)
ELF_MUTANTS: list[tuple[str, int, bytes, bytes, str, str, str, str]] = [
    ("E01", 0x2E1246F, b"\x48\x3d\x30\x75\x00\x00", b"\x48\x3d\x31\x75\x00\x00",
     "v02_lag_boundary_30000_home_alert", "cmp    $0x7530,%rax", "cmp    $0x7531,%rax",
     "raise disconnect threshold 30_000 -> 30_001"),
    ("E02", 0x2E12475, b"\x0f\x93\xc0", b"\x0f\x97\xc0",
     "v02_lag_boundary_30000_home_alert", "setae  %al", "seta   %al",
     "tighten disconnect lag check >= -> >"),
    ("E03", 0x2E12DAD, b"\xbd\x14\x00\x00\x00", b"\xbd\x13\x00\x00\x00",
     "v01_healthy_baseline", "mov    $0x14,%ebp", "mov    $0x13,%ebp",
     "shrink next_proposers window 20 -> 19"),
    ("E04", 0x2E1301C, b"\x48\x2d\x30\xf8\xff\xff", b"\x48\x2d\x2f\xf8\xff\xff",
     "v01_healthy_baseline", "sub    $0xfffffffffffff830,%rax", "sub    $0xfffffffffffff82f,%rax",
     "shift validator_set_round finality offset +2000 -> +2001"),
    ("E05", 0x2E13039, b"\x48\x81\xe9\x38\xff\xff\xff", b"\x48\x81\xe9\x37\xff\xff\xff",
     "v09_negative_horizon_exec_wins_err_20", "sub    $0xffffffffffffff38,%rcx", "sub    $0xffffffffffffff37,%rcx",
     "shift execution_round finality offset +200 -> +201"),
    ("E06", 0x2E13086, b"\x4c\x0f\x46\xe0", b"\x4c\x0f\x47\xe0",
     "v09_negative_horizon_exec_wins_err_20", "cmovbe %rax,%r12", "cmova  %rax,%r12",
     "invert max to min in final_until selection"),
    ("E07", 0x2E130AD, b"\x4d\x0f\x42\xec", b"\x4d\x0f\x43\xec",
     "v10_final_until_i64_max_clamp", "cmovb  %r12,%r13", "cmovae %r12,%r13",
     "invert i64::MAX clamp on final_until"),
    ("E08", 0x2E1368D, b"\xbe\x16\x00\x00\x00", b"\xbe\x15\x00\x00\x00",
     "v01_healthy_baseline", "mov    $0x16,%esi", "mov    $0x15,%esi",
     "corrupt metric id 0x16 -> 0x15"),
    ("E09", 0x2E1248A, b"\x0f\x85\xc0\x01\x00\x00", b"\x0f\x84\xc0\x01\x00\x00",
     "v04_jailed_source_and_dest_filtered", "jne", "je",
     "invert jailed_validators present check"),
    ("E10", 0x2E12A76, b"\x74\x3a", b"\x75\x3a",
     "v02_lag_boundary_30000_home_alert", "je", "jne",
     "invert source == home_validator predicate"),
    ("E11", 0x2E11C06, b"\x0f\x85\xd8\x0f\x00\x00", b"\x0f\x84\xd8\x0f\x00\x00",
     "v01_healthy_baseline", "jne", "je",
     "invert validators Ok/Err branch to skip body on Ok"),
    ("E12", 0x2E13582, b"\x74\x37", b"\x75\x37",
     "v12_liner_rotate_hourly_flush_ok_and_once_init", "je", "jne",
     "invert DailyLiner extra_flush guard"),
]

# ---- Isolated Rust source mutants in src/node115-consensus/src/expensive_status.rs ----
RUST_MUTANTS: list[tuple[str, str, str, str]] = [
    ("R01",
     "pub const DISCONNECTED_ROUND_GAP: u64 = 30_000;",
     "pub const DISCONNECTED_ROUND_GAP: u64 = 30_001;",
     "raise DISCONNECTED_ROUND_GAP 30_000 -> 30_001"),
    ("R02",
     "Some(gap) => gap >= DISCONNECTED_ROUND_GAP,",
     "Some(gap) => gap > DISCONNECTED_ROUND_GAP,",
     "tighten disconnect lag check >= -> >"),
    ("R03",
     "pub const NEXT_PROPOSERS_WINDOW: usize = 20;",
     "pub const NEXT_PROPOSERS_WINDOW: usize = 19;",
     "shrink NEXT_PROPOSERS_WINDOW 20 -> 19"),
    ("R04",
     "pub const VALIDATOR_SET_FINAL_OFFSET: u64 = 2_000;",
     "pub const VALIDATOR_SET_FINAL_OFFSET: u64 = 2_001;",
     "corrupt VALIDATOR_SET_FINAL_OFFSET 2_000 -> 2_001"),
    ("R05",
     "pub const EXECUTION_FINAL_OFFSET: u64 = 200;",
     "pub const EXECUTION_FINAL_OFFSET: u64 = 201;",
     "corrupt EXECUTION_FINAL_OFFSET 200 -> 201"),
    ("R06",
     "if from_exec > from_stakes {\n        from_exec\n    } else {\n        from_stakes\n    }",
     "if from_exec < from_stakes {\n        from_exec\n    } else {\n        from_stakes\n    }",
     "flip max to min in compute_final_until"),
    ("R07",
     "pub const EXPENSIVE_STATUS_METRIC_ID: u8 = 0x16;",
     "pub const EXPENSIVE_STATUS_METRIC_ID: u8 = 0x15;",
     "corrupt EXPENSIVE_STATUS_METRIC_ID 0x16 -> 0x15"),
    ("R08",
     "let last_round = *dest_sources.entry(source).or_default();",
     "let last_round = dest_sources.get(&source).copied().unwrap_or(0);",
     "drop peer_last_rounds entry(source).or_default() mutation"),
    ("R09",
     "if source == state.home_validator || dest == state.home_validator {",
     "if source == state.home_validator {",
     "drop dest == home_validator half of home alert check"),
    ("R10",
     "if state.liner.extra_flush && provider.global_extra_flush_enabled() {",
     "if state.liner.extra_flush || provider.global_extra_flush_enabled() {",
     "weaken extra_flush && global_extra_flush to ||"),
    ("R11",
     "query_round = query_round.saturating_add(1);",
     "query_round = query_round.wrapping_add(1);",
     "replace saturating_add with wrapping_add in next_proposers"),
    ("R12",
     "if chain_byte == 0 {",
     "if chain_byte != 0 {",
     "invert Chain::Local guard in check_non_local_chain"),
]


def verify_static_facts(image: x.Image) -> set[int]:
    print(f"binary sha256={x.SHA256} ok")

    # 1. Exact .eh_frame FDEs via x86_115.py
    for start, (end, _) in FDES.items():
        got = image.exact_fde(start)
        require(got == (start, end), f"FDE mismatch for {start:#x}: got {got}, expected {(start, end)}")

    # 2. Cross-check primary FDE against GNU readelf -wf
    readelf_out = subprocess.check_output(
        ["readelf", "-wf", str(x.BINARY)],
        text=True,
        env=tool_env(),
    )
    needle = f"pc={TARGET_VA:016x}..{TARGET_END:016x}"
    require(needle in readelf_out, f"GNU readelf -wf missing exact FDE {needle}")
    print(f"fdes verified={len(FDES)} primary=0x2e11b00..0x2e13c3a (8506 B) readelf_wf=ok")

    # 3. Linear end-to-end decode & instruction partition
    insns = x.decode_range(image, TARGET_VA, TARGET_END)
    require(len(insns) == 1652, f"expected 1652 insns in 0x2e11b00, got {len(insns)}")
    nops = [i for i in insns if i.op == "nop"]
    unwind = [i for i in insns if i.va >= UNWIND_START]
    main_non_nop = [i for i in insns if i.va < UNWIND_START and i.op != "nop"]
    require(len(nops) == 36, f"expected 36 nop pads, got {len(nops)}")
    require(len(unwind) == 116, f"expected 116 unwind insns, got {len(unwind)}")
    require(len(main_non_nop) == 1500, f"expected 1500 main non-nop insns, got {len(main_non_nop)}")
    # Verify zero control transfers from < UNWIND_START into [UNWIND_START, TARGET_END)
    for ins in insns:
        if ins.va < UNWIND_START and ins.target is not None:
            require(
                not (UNWIND_START <= ins.target < TARGET_END),
                f"unexpected branch into unwind block at {ins.va:#x} -> {ins.target:#x}",
            )
    print(
        f"decode insns=1652 main_non_nop=1500 nops=36 unwind=116 "
        f"unwind_start=0x2e13a53 ok"
    )

    # 4. RELATIVE GOT slots, Locations, and .rodata anchors
    relative = image.relative()
    for slot, target in RELATIVE_SLOTS.items():
        require(relative.get(slot) == target, f"RELATIVE {slot:#x} expected {target:#x}, got {relative.get(slot)}")
    for slot, exp_loc in LOCATIONS.items():
        got_loc = image.location(slot, relative)
        require(got_loc == exp_loc, f"Location {slot:#x} mismatch: {got_loc} != {exp_loc}")
    for va, exp_bytes in RODATA_ANCHORS.items():
        off = image.offset(va)
        actual = bytes(image.blob[off : off + len(exp_bytes)])
        require(actual == exp_bytes, f"rodata anchor mismatch at {va:#x}")
    print(
        f"anchors relative={len(RELATIVE_SLOTS)} locations={len(LOCATIONS)} "
        f"rodata={len(RODATA_ANCHORS)} ok"
    )
    return {i.va for i in main_non_nop}


def objdump_single_insn(blob: bytes, va: int, size: int) -> str:
    """Disassemble exact patched bytes with GNU objdump -D -b binary -m i386:x86-64."""
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
        tf.write(blob)
        tmp_path = tf.name
    try:
        out = subprocess.check_output(
            [
                "objdump", "-D", "-b", "binary", "-m", "i386:x86-64",
                f"--adjust-vma={va:#x}", tmp_path,
            ],
            text=True,
            env=tool_env(),
        )
    finally:
        os.unlink(tmp_path)
    lines = [l.strip() for l in out.splitlines() if re.match(r"^\s*[0-9a-f]+:", l)]
    require(len(lines) == 1, f"expected single objdump insn at {va:#x} ({size}B), got {lines}")
    return lines[0]


def verify_elf_mutants(image: x.Image, rows_by_id: dict[str, dict[str, object]]) -> None:
    objdump_ok = 0
    fault_kills = 0
    for mid, va, orig, patch, vid, orig_sub, patch_sub, desc in ELF_MUTANTS:
        require(len(orig) == len(patch) and orig != patch, f"{mid}: invalid patch lengths")
        off = image.offset(va)
        actual = bytes(image.blob[off : off + len(orig)])
        require(actual == orig, f"{mid}: ELF bytes at {va:#x} are {actual.hex()}, expected {orig.hex()}")

        orig_dis = objdump_single_insn(orig, va, len(orig))
        patch_dis = objdump_single_insn(patch, va, len(patch))
        require(orig_sub in orig_dis, f"{mid}: orig objdump '{orig_dis}' missing '{orig_sub}'")
        require(patch_sub in patch_dis, f"{mid}: patch objdump '{patch_dis}' missing '{patch_sub}'")
        objdump_ok += 1

        patches = {va + i: patch[i] for i in range(len(patch))}
        vec = rows_by_id[vid]
        expected = vec["expected"]
        try:
            mutated, _, _ = emulate_vector(image, vec["input"], patches=patches)  # type: ignore[arg-type]
        except Exception as exc:
            fault_kills += 1
            raise ValueError(f"{mid}: killed by fault instead of semantics: {exc}") from exc
        require(mutated != expected, f"{mid}: ELF mutant did not change {vid} semantic output")
        print(f"elf_mutant {mid} va={va:#x} vector={vid} killed=semantic ok ({desc})")
    require(fault_kills == 0, f"expected fault_kills=0, got {fault_kills}")
    print(f"elf_mutants killed={len(ELF_MUTANTS)}/{len(ELF_MUTANTS)} objdump_verified={objdump_ok}/{len(ELF_MUTANTS)} fault_kills=0 ok")


def verify_rust_mutants() -> None:
    src_file = CRATE_DIR / "src" / "expensive_status.rs"
    orig_src = src_file.read_text(encoding="utf-8")
    shared_target_dir = CRATE_DIR / "target"

    with tempfile.TemporaryDirectory(prefix="re008_state_2e11b00_mutants_") as tmp_str:
        tmp = pathlib.Path(tmp_str)
        tmp_src = tmp / "src"
        tmp_src.mkdir()
        (tmp / "research").symlink_to(ROOT / "research")
        for sibling in sorted((ROOT / "src").iterdir()):
            if sibling.name == "node115-consensus":
                continue
            (tmp_src / sibling.name).symlink_to(sibling)

        tmp_crate = tmp_src / "node115-consensus"
        tmp_crate.mkdir()
        for item in sorted(CRATE_DIR.iterdir()):
            if item.name in ("target", "src"):
                continue
            if item.name == "vendor":
                (tmp_crate / item.name).symlink_to(item)
            elif item.is_dir():
                shutil.copytree(item, tmp_crate / item.name)
            else:
                shutil.copy2(item, tmp_crate / item.name)
        shutil.copytree(CRATE_DIR / "src", tmp_crate / "src")
        mut_file = tmp_crate / "src" / "expensive_status.rs"
        manifest = tmp_crate / "Cargo.toml"

        base_cmd = [
            "cargo", "test",
            "--manifest-path", str(manifest),
            "--test", RUST_TEST_NAME,
            "--offline", "--locked",
            "--target-dir", str(shared_target_dir),
        ]
        base = subprocess.run(base_cmd, capture_output=True, text=True)
        require(base.returncode == 0, f"isolated baseline Rust test failed: rc={base.returncode}\n{base.stdout}\n{base.stderr}")
        require("test result: ok." in base.stdout, "isolated baseline missing 'test result: ok.'")
        print(f"rust_baseline isolated_test={RUST_TEST_NAME} rc=0 ok")

        for mid, target, repl, desc in RUST_MUTANTS:
            require(orig_src.count(target) == 1, f"{mid}: target snippet must occur once in expensive_status.rs")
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


def generate_rows(image: x.Image, main_non_nop: set[int]) -> tuple[list[dict[str, object]], set[int]]:
    specs = build_vector_specs()
    rows: list[dict[str, object]] = []
    covered: set[int] = set()
    for spec in specs:
        res_a5, steps, seen_a5 = emulate_vector(image, spec, poison_byte=0xA5)
        res_00, _, _ = emulate_vector(image, spec, poison_byte=0x00)
        res_cc, _, _ = emulate_vector(image, spec, poison_byte=0xCC)
        require(res_a5 == res_00 == res_cc, f"poison dependence detected on {spec['id']}!")
        covered |= (seen_a5 & main_non_nop)
        rows.append({
            "id": spec["id"],
            "input": spec,
            "expected": res_a5,
            "emulated_steps": steps,
        })
    return rows, covered


def format_jsonl(rows: list[dict[str, object]]) -> str:
    return "".join(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n" for row in rows)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RE-008 #3926 offline #115 state.rs 0x2e11b00 verifier")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="verify FDEs, coverage, vectors, ELF and Rust mutants")
    mode.add_argument("--write", action="store_true", help="regenerate vectors.jsonl from #115 emulation")
    parser.add_argument("--report-uncovered", action="store_true", help="print any uncovered main non-nop addresses")
    args = parser.parse_args(argv)

    self_test_require()
    image = x.load_image()
    main_non_nop = verify_static_facts(image)

    rows, covered = generate_rows(image, main_non_nop)
    reachable_main = main_non_nop - UNREACHABLE_INVARIANT_INSNS
    require(UNREACHABLE_INVARIANT_INSNS.issubset(main_non_nop), "invariant-unreachable set must be subset of main_non_nop")
    uncovered = sorted(reachable_main - covered)
    if args.report_uncovered:
        print(f"reachable coverage: {len(covered & reachable_main)}/{len(reachable_main)} ({len(uncovered)} uncovered)")
        for va in uncovered:
            print(f"  uncovered: {va:#x}")
    require(len(uncovered) == 0, f"missing reachable insns ({len(uncovered)}): {[hex(v) for v in uncovered[:10]]}")

    rendered = format_jsonl(rows)
    if args.write:
        VECTORS_PATH.write_text(rendered, encoding="utf-8")
        digest = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
        print(
            f"wrote {VECTORS_PATH.name} vectors={len(rows)} "
            f"reachable_covered={len(covered & reachable_main)}/{len(reachable_main)} "
            f"main_non_nop={len(main_non_nop)} invariant_unreachable={len(UNREACHABLE_INVARIANT_INSNS)} "
            f"sha256={digest}"
        )
        return 0

    require(VECTORS_PATH.is_file(), f"missing {VECTORS_PATH}")
    on_disk = VECTORS_PATH.read_text(encoding="utf-8")
    require(on_disk == rendered, "vectors.jsonl drifted from #115 offline emulation")
    digest = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
    total_steps = sum(int(r["emulated_steps"]) for r in rows)  # type: ignore[arg-type]
    print(
        f"vectors verified={len(rows)} poison_checked=3x(0xA5,0x00,0xCC) "
        f"reachable_covered={len(covered & reachable_main)}/{len(reachable_main)} "
        f"(100.0%, invariant_unreachable={len(UNREACHABLE_INVARIANT_INSNS)}, nops=36, unwind=116) "
        f"total_steps={total_steps} sha256={digest} ok"
    )

    rows_by_id = {str(r["id"]): r for r in rows}
    verify_elf_mutants(image, rows_by_id)
    verify_rust_mutants()
    print(
        f"summary status=PASS vectors={len(rows)} "
        f"reachable_covered={len(covered & reachable_main)}/{len(reachable_main)} "
        f"elf_mutants={len(ELF_MUTANTS)} rust_mutants={len(RUST_MUTANTS)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
