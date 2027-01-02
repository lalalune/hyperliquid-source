#!/usr/bin/env python3
"""RE-009 #3923: Offline #115 emulation of AbciEngine::apply_block core body 0x5a04e40.

Executes pinned Linux x86-64 node #115 machine code inside the shared offline interpreter
tools/x86_115.py (the captured binary is never executed; its bytes are read as data after
SHA-256 authentication):

  - Primary FDE: [0x5a04e40, 0x5a065f8) (6,072 B, 1,183 decoded insns; 27 direct calls)
  - Sibling FDE: [0x5a06600, 0x5a07eb6) (6,326 B, 1,247 decoded insns; anchored for diff)

Usage:
    python3 -B research/work-items/RE-009-i3923-apply-block-emulation-115/verify.py --check
    python3 -B research/work-items/RE-009-i3923-apply-block-emulation-115/verify.py --write
    python3 -B research/work-items/RE-009-i3923-apply-block-emulation-115/verify.py --rust-mutants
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


def require(cond: bool, msg: str) -> None:
    if not isinstance(cond, bool):
        raise TypeError(f"require() expects bool, got {type(cond).__name__}: {msg}")
    if not isinstance(msg, str) or not msg:
        raise TypeError("require() expects non-empty str message")
    if not cond:
        raise AssertionError(msg)


HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as X  # noqa: E402

VECTORS_PATH = HERE / "vectors.jsonl"
APPLY_BLOCK_RS = ROOT / "src" / "node115-abci" / "src" / "apply_block_115.rs"
TEST_RS = ROOT / "src" / "node115-abci" / "tests" / "apply_block_emulation_115.rs"

VA_PRIMARY = 0x5A04E40
VA_SIBLING = 0x5A06600
U64_MAX = (1 << 64) - 1
NICHE_NONE = 1 << 63

# Static globals in .data/.bss referenced by 0x5a04e40
ONCE_RAW_STATE_VA = 0x64F01D8
ONCE_RAW_CLOSURE_VA = 0x64F01C0
ONCE_WARN_STATE_VA = 0x64F01A8
ONCE_WARN_CLOSURE_VA = 0x64F0190
ONCE_WARN_STR_VA = 0x64F0198
ONCE_ARG4_VA = 0x63FE250
ONCE_ARG5_VA = 0x63FE278

# Format templates and .rodata strings
FMT_WARN_QUORUM_VA = 0x444D86
FMT_BAD_DIGEST_VA = 0x44C993
STR_BAD_EVM_DB_VA = 0x93A5DD
STR_BAD_STATE_VA = 0x93A5F8
STR_ASSERT_ROUND_VA = 0x93A61B
STR_ASSERT_FEATURES_VA = 0x93A641
STR_ASSERT_NOT_FROZEN_VA = 0x93A65E
STR_TIME_FMT_VA = 0x93A6A3
STR_QUORUM_WARN_VA = 0x93A6B9
STR_ASSERT_FREEZE_GE_VA = 0x929B14
STATIC_SLICE_STATE_PATH_VA = 0x64B7EA8
STATIC_SLICE_EVM_DB_VA = 0x64B7EB8

# All 45 anchored FDEs (primary, sibling, 26 direct callees with FDEs, 17 GOT targets)
EXPECTED_FDES = (
    ("apply_block_primary", 0x5A04E40, 0x5A065F8),
    ("apply_block_sibling", 0x5A06600, 0x5A07EB6),
    # 26 direct callees of 0x5a04e40 with FDEs (0x63f0a50 is _Unwind_Resume@plt)
    ("tls_block_depth_addr", 0x150BFD0, 0x150BFE1),
    ("map_entry_insert", 0x4DD0010, 0x4DD0519),
    ("split_off_raw_history", 0x4DE4A60, 0x4DE509A),
    ("split_off_digest_history", 0x4DE5AD0, 0x4DE603E),
    ("record_quorum_digest", 0x4E3A020, 0x4E3A1FD),
    ("zip_action_results", 0x4E44EF0, 0x4E44FD0),
    ("save_bad_abci_state", 0x4E4A740, 0x4E4A95A),
    ("btree_into_iter_next", 0x51E06D0, 0x51E0A7A),
    ("begin_block", 0x5483850, 0x5483F43),
    ("apply_actions", 0x5486610, 0x5486717),
    ("end_block", 0x54897E0, 0x548C8E0),
    ("vecdeque_binary_search", 0x57F8BB0, 0x57F8CCC),
    ("drop_payload_iter", 0x59CE450, 0x59CE604),
    ("drop_merged_iter", 0x59D35B0, 0x59D3726),
    ("post_apply_block", 0x5A07EC0, 0x5A0871C),
    ("drop_unwind_98", 0x5A3DD20, 0x5A3DE02),
    ("drop_unwind_outer", 0x5A42240, 0x5A42300),
    ("drop_unwind_260", 0x5A44930, 0x5A44986),
    ("drop_unwind_160", 0x5A45510, 0x5A455F2),
    ("drop_unwind_1c8", 0x5A45790, 0x5A45858),
    ("drop_unwind_f8", 0x5A45F90, 0x5A4603C),
    ("drop_unwind_end_out", 0x5A4DF00, 0x5A4E11D),
    ("drop_unwind_begin_out", 0x5A4EDA0, 0x5A4EE91),
    ("drop_replaced_elem", 0x5B232A0, 0x5B2343A),
    ("after_actions", 0x5B785D0, 0x5B78E3C),
    ("entry_clock_now", 0x5C842E0, 0x5C843A9),
    # 17 GOT R_X86_64_RELATIVE indirect-call targets
    ("got_alloc", 0x6355830, 0x63558F2),
    ("got_handle_alloc_error", 0x141E264, 0x141E279),
    ("got_dealloc", 0x635DE30, 0x635DED5),
    ("got_abort_in_drop", 0x1680CAB, 0x1680CBF),
    ("got_panic_fmt", 0x1680E80, 0x1680EAC),
    ("got_panic_str", 0x1680E60, 0x1680E72),
    ("got_once_call", 0x5C87D50, 0x5C87F6C),
    ("got_assert_eq_usize", 0x167BBB6, 0x167BBEB),
    ("got_utc_now", 0x1629690, 0x1629795),
    ("got_fmt_u64_display", 0x1689420, 0x168952A),
    ("got_warn_log", 0x5C9B830, 0x5C9B8FD),
    ("got_tls_depth_drop", 0x150D9B0, 0x150D9C8),
    ("got_assert_eq_height", 0x167BBEB, 0x167BC20),
    ("got_grow_vec_b", 0x5962770, 0x59627D4),
    ("got_grow_vec_a", 0x59624D0, 0x5962534),
    ("got_assert_eq_round", 0x5A5D384, 0x5A5D3B7),
    ("got_assert_eq_time", 0x5A5D41D, 0x5A5D450),
)

EXPECTED_RELATIVE_SLOTS = (
    ("alloc", 0x64DF480, 0x6355830),
    ("handle_alloc_error", 0x64DF498, 0x141E264),
    ("dealloc", 0x64DF4A0, 0x635DE30),
    ("abort_in_drop", 0x64DF4C0, 0x1680CAB),
    ("panic_fmt", 0x64DF6B8, 0x1680E80),
    ("panic_str", 0x64DF730, 0x1680E60),
    ("once_call", 0x64DF9F0, 0x5C87D50),
    ("assert_eq_usize", 0x64DFA18, 0x167BBB6),
    ("utc_now", 0x64E0990, 0x1629690),
    ("fmt_u64_display", 0x64E0A98, 0x1689420),
    ("warn_log", 0x64E0AE8, 0x5C9B830),
    ("tls_depth_drop", 0x64E0BA8, 0x150D9B0),
    ("assert_eq_height", 0x64E1E68, 0x167BBEB),
    ("grow_vec_b", 0x64E80C8, 0x5962770),
    ("grow_vec_a", 0x64E80D0, 0x59624D0),
    ("assert_eq_round", 0x64E80D8, 0x5A5D384),
    ("assert_eq_time", 0x64E80E0, 0x5A5D41D),
)

EXPECTED_LOCATIONS = (
    (0x64AA278, "l1/src/exchange/exchange.rs", 607, 17),
    (0x64B7F58, "l1/src/abci/engine.rs", 168, 13),
    (0x64B7EE0, "l1/src/abci/engine.rs", 169, 13),
    (0x64B7EF8, "l1/src/abci/engine.rs", 170, 13),
    (0x64B7F10, "l1/src/abci/engine.rs", 171, 13),
    (0x64B7F28, "l1/src/abci/engine.rs", 172, 13),
    (0x64B7F40, "l1/src/abci/engine.rs", 175, 17),
    (0x64B7FB0, "l1/src/abci/engine.rs", 262, 17),
    (0x64B7EC8, "l1/src/abci/engine.rs", 431, 21),
    (0x63FE278, "library/std/src/sync/once.rs", 219, 20),
)

EXPECTED_RODATA_STRINGS = (
    (STR_BAD_EVM_DB_VA, b"/tmp/evm_db_bad_abci_digest"),
    (STR_BAD_STATE_VA, b"/tmp/abci_state_bad_abci_digest.rmp"),
    (STR_ASSERT_ROUND_VA, b"assertion failed: round > parent_round"),
    (STR_ASSERT_FEATURES_VA, b"assertion failed: features_ok"),
    (STR_ASSERT_NOT_FROZEN_VA, b"assertion failed: !self.state.is_frozen()"),
    (STR_TIME_FMT_VA, b"%Y-%m-%dT%H:%M:%S%.3fZ"),
    (STR_QUORUM_WARN_VA, b"new abci digests reached quorum"),
    (STR_ASSERT_FREEZE_GE_VA, b"assertion failed: freeze_height >= self.locus.context.height()"),
    (FMT_WARN_QUORUM_VA, b"\xc0\n WARN >>> \xc0\x04 @@ \xc0\x0e @@ [heights: \xc0\x03]\n\n"),
    (
        FMT_BAD_DIGEST_VA,
        b"\x1fcomputed abci digest at height=\xc0\x01 \xc0\x1d does not match quorum value "
        b"\xc0\x18. Saved state at height=\xc0\x04 to \xc0\x13 and checkpoint to \xc0\x00",
    ),
)

# Provably unreachable instructions in [0x5a04e40, 0x5a065f8) (1,183 total decoded insns):
#   - 140 unwind landing-pad insns in [0x5a0639c, 0x5a065f8)
#   -  10 dead alignment NOPs immediately after unconditional jmp (never a branch target)
#   -  10 post-diverging-call `jmp 0x5a0639a` + `ud2` insns (panics / handle_alloc_error -> !)
#   -   5 provably dead RawVec::grow_one cold-path insns after pre-allocation with cap == n
DEAD_PAD_NOP_VAS = {
    0x5A05137, 0x5A053AA, 0x5A05467, 0x5A056D1, 0x5A05721,
    0x5A05B35, 0x5A05B81, 0x5A05CD2, 0x5A05DCC, 0x5A05DE7,
}
POST_DIVERGE_VAS = {
    0x5A05050, 0x5A05644, 0x5A06218, 0x5A06268, 0x5A0628B,
    0x5A062B1, 0x5A062CF, 0x5A062ED, 0x5A0638A, 0x5A0639A,
}
DEAD_PREALLOC_GROW_VAS = {
    0x5A051F7, 0x5A051FF,  # vec_b grow_one (len < cap == n invariant)
    0x5A05286, 0x5A0528E, 0x5A05294,  # vec_a grow_one (len < cap == n invariant)
}
UNWIND_START_VA = 0x5A0639C


def digest32(seed: int) -> bytes:
    return bytes(((seed * 37 + i * 19 + 7) & 0xFF) for i in range(32))


def meta64(seed: int) -> bytes:
    return bytes(((seed * 23 + i * 13 + 3) & 0xFF) for i in range(64))


def hdr_prefix32(seed: int) -> bytes:
    return bytes(((seed * 41 + i * 11 + 5) & 0xFF) for i in range(32))


def merged_val56(seed: int) -> bytes:
    # Bytes 32..40 form word0 at [elem + 0x28]; keep top bit 0 so it never collides with 1<<63 niche
    raw = bytearray(((seed * 29 + i * 17 + 1) & 0xFF) for i in range(56))
    raw[39] &= 0x7F
    return bytes(raw)


def fixed_bytes(tag: int, length: int) -> bytes:
    return bytes(((tag * 53 + i * 7 + 11) & 0xFF) for i in range(length))


def flip_digest_byte(d: bytes, idx: int, mask: int) -> bytes:
    b = bytearray(d)
    b[idx] ^= mask
    return bytes(b)


def find_gnu_tool(name: str) -> str:
    brew_path = pathlib.Path("/opt/homebrew/opt/binutils/bin") / name
    if brew_path.is_file():
        return str(brew_path)
    found = shutil.which(name)
    require(found is not None, f"GNU {name} not found in PATH or /opt/homebrew/opt/binutils/bin")
    return found


def verify_static_anchors(img: X.Image) -> None:
    rel = img.relative()
    readelf = find_gnu_tool("readelf")

    # 1. Cross-check all 45 FDEs via BOTH tools/x86_115.py AND GNU readelf -wf
    wf_out = subprocess.check_output([readelf, "-wf", str(X.BINARY)], text=True)
    wf_fdes: dict[int, int] = {}
    for m in re.finditer(r"pc=([0-9a-fA-F]+)\.\.([0-9a-fA-F]+)", wf_out):
        s, e = int(m.group(1), 16), int(m.group(2), 16)
        wf_fdes[s] = max(wf_fdes.get(s, 0), e)

    for label, start, end in EXPECTED_FDES:
        s, e = img.exact_fde(start)
        require((s, e) == (start, end), f"x86_115 FDE mismatch for {label}: {hex(s)}..{hex(e)}")
        require(
            wf_fdes.get(start) == end,
            f"GNU readelf -wf FDE mismatch for {label}: {hex(wf_fdes.get(start, 0))} != {hex(end)}",
        )
        raw = img.blob[img.offset(s) : img.offset(s) + (e - s)]
        h = hashlib.sha256(raw).hexdigest()[:16]
        if label in ("apply_block_primary", "apply_block_sibling"):
            print(f"FDE {label:24s} [{hex(s)}, {hex(e)}) {e - s:5d} B sha256={h}")
    print(f"FDES_VERIFIED count={len(EXPECTED_FDES)}/{len(EXPECTED_FDES)} (x86_115 + GNU readelf -wf)")

    # 2. Verify all 17 GOT R_X86_64_RELATIVE slots
    for role, slot, target in EXPECTED_RELATIVE_SLOTS:
        require(
            rel.get(slot) == target,
            f"RELATIVE slot {role} {hex(slot)}: {hex(rel.get(slot, 0))} != {hex(target)}",
        )
    print(f"GOT_RELATIVE verified={len(EXPECTED_RELATIVE_SLOTS)}/{len(EXPECTED_RELATIVE_SLOTS)}")

    # 3. Verify static path slices, .rodata strings, format templates, and 10 Location records
    for va, expected_bytes in EXPECTED_RODATA_STRINGS:
        off = img.offset(va)
        got = img.blob[off : off + len(expected_bytes)]
        require(got == expected_bytes, f".rodata mismatch at {hex(va)}: {got!r} != {expected_bytes!r}")

    require(rel.get(STATIC_SLICE_STATE_PATH_VA) == STR_BAD_STATE_VA, "bad state path slice reloc mismatch")
    require(
        struct.unpack_from("<Q", img.blob, img.offset(STATIC_SLICE_STATE_PATH_VA) + 8)[0] == 0x23,
        "bad state path slice len mismatch",
    )
    require(rel.get(STATIC_SLICE_EVM_DB_VA) == STR_BAD_EVM_DB_VA, "bad evm db path slice reloc mismatch")
    require(
        struct.unpack_from("<Q", img.blob, img.offset(STATIC_SLICE_EVM_DB_VA) + 8)[0] == 0x1B,
        "bad evm db path slice len mismatch",
    )

    for loc_va, exp_path, exp_line, exp_col in EXPECTED_LOCATIONS:
        got = img.location(loc_va, rel)
        require(got == (exp_path, exp_line, exp_col), f"Location {hex(loc_va)} mismatch: {got}")
    print(
        f"RODATA_LOCATIONS strings={len(EXPECTED_RODATA_STRINGS)}/{len(EXPECTED_RODATA_STRINGS)} "
        f"locations={len(EXPECTED_LOCATIONS)}/{len(EXPECTED_LOCATIONS)}"
    )

    # 4. Primary vs sibling structural anchoring (0x5a04e40 vs 0x5a06600)
    r1 = X.decode_range(img, *img.exact_fde(VA_PRIMARY))
    r2 = X.decode_range(img, *img.exact_fde(VA_SIBLING))
    require(len(r1) == 1183, f"expected 1183 decoded insns in 0x5a04e40, got {len(r1)}")
    require(len(r2) == 1247, f"expected 1247 decoded insns in 0x5a06600, got {len(r2)}")
    c1 = {r.target for r in r1 if r.op == "call"}
    c2 = {r.target for r in r2 if r.op == "call"}
    require(len(c1) == 27, f"expected 27 unique direct calls in 0x5a04e40, got {len(c1)}")
    require(len(c1 & c2) == 22, f"expected 22 shared direct calls with sibling, got {len(c1 & c2)}")
    require(
        sorted(c1 - c2) == [0x4E4A740, 0x5483850, 0x5486610, 0x54897E0, 0x5A07EC0],
        f"unexpected primary-only direct calls: {[hex(x) for x in sorted(c1 - c2)]}",
    )
    require(
        sorted(c2 - c1) == [0x4E46E40, 0x5483F50, 0x54864A0, 0x5486720, 0x5A08720, 0x5A3D400, 0x5A4F110, 0x5B2A130],
        f"unexpected sibling-only direct calls: {[hex(x) for x in sorted(c2 - c1)]}",
    )
    print(
        "SIBLING_DIFF 0x5a04e40(6072B,1183insns,27calls)~0x5a06600(6326B,1247insns,30calls): "
        "shared_calls=22 primary_only=5 sibling_only=8"
    )


def build_btree_u64_digest(
    m: X.Machine,
    alloc_fn,
    items: list[tuple[int, bytes]],
    tree_kind: str,
) -> tuple[int, int, int]:
    """Lay out Rust BTreeMap<u64, [u8; 32]> matching 0x5a05d77..0x5a05de5 & 0x5a05ce0..0x5a05ce7.

    Node layout (0x228 B):
      +0x000..+0x160 : 11 values ([u8; 32], stride 0x20)
      +0x160..+0x168 : parent ptr (unused by search)
      +0x168..+0x1c0 : 11 keys (u64, stride 8)
      +0x1c0..+0x1c2 : parent_idx (u16)
      +0x1c2..+0x1c4 : len (u16)
      +0x1c8..+0x228 : 12 child edge pointers (u64, stride 8)
    """
    sorted_items = sorted(items, key=lambda kv: kv[0])

    def write_node(kvs: list[tuple[int, bytes]], edges: list[int]) -> int:
        node = alloc_fn(0x230)
        m.memory.put_bytes(node, bytes(0x230))
        m.memory.write(node + 0x1C2, 2, len(kvs))
        for i, (k, v) in enumerate(kvs):
            require(len(v) == 32, "digest must be 32 bytes")
            m.memory.put_bytes(node + 0x20 * i, v)
            m.memory.write(node + 0x168 + 8 * i, 8, k)
        for i, e in enumerate(edges):
            m.memory.write(node + 0x1C8 + 8 * i, 8, e)
        return node

    if tree_kind == "null":
        require(len(sorted_items) == 0, "null btree must have 0 items")
        return 0, 0, 0
    if tree_kind == "empty_node":
        require(len(sorted_items) == 0, "empty_node btree must have 0 items")
        return write_node([], []), 0, 0
    if tree_kind == "leaf":
        require(len(sorted_items) <= 11, f"leaf btree exceeds 11 items: {len(sorted_items)}")
        return write_node(sorted_items, []), 0, len(sorted_items)

    def split_level(
        seq: list[tuple[int, bytes]], fanout: int
    ) -> tuple[list[tuple[int, bytes]], list[list[tuple[int, bytes]]]]:
        chunks: list[list[tuple[int, bytes]]] = []
        seps: list[tuple[int, bytes]] = []
        i = 0
        while i < len(seq):
            chunks.append(seq[i : i + fanout])
            i += fanout
            if i < len(seq):
                seps.append(seq[i])
                i += 1
        if len(seps) >= len(chunks):
            chunks.append([])
        return seps, chunks

    if tree_kind == "two_level":
        seps, leaves = split_level(sorted_items, 4)
        edges = [write_node(chunk, []) for chunk in leaves]
        root = write_node(seps, edges)
        return root, 1, len(sorted_items)

    if tree_kind == "three_level":
        require(len(sorted_items) == 26, f"three_level expects 26 items, got {len(sorted_items)}")
        root_seps = [sorted_items[8], sorted_items[17]]
        sub_slices = [sorted_items[0:8], sorted_items[9:17], sorted_items[18:26]]
        mid_edges = []
        for sub in sub_slices:
            m_seps = [sub[2], sub[5]]
            l_chunks = [sub[0:2], sub[3:5], sub[6:8]]
            l_edges = [write_node(ch, []) for ch in l_chunks]
            mid_edges.append(write_node(m_seps, l_edges))
        root = write_node(root_seps, mid_edges)
        return root, 2, len(sorted_items)

    raise ValueError(f"unknown tree_kind: {tree_kind}")


def write_history_map(m: X.Machine, alloc_fn, map_va: int, spec: dict, poison: int) -> None:
    """Write a 32-byte L1Map<u64, [u8; 32]> (BTree or VecDeque) at map_va."""
    kind = spec["kind"]
    if kind == "btree":
        items = [(h, bytes.fromhex(dhex)) for h, dhex in spec["entries"]]
        root, height, length = build_btree_u64_digest(m, alloc_fn, items, spec["tree_kind"])
        m.memory.write(map_va + 0x00, 8, NICHE_NONE)
        m.memory.write(map_va + 0x08, 8, root)
        m.memory.write(map_va + 0x10, 8, height)
        m.memory.write(map_va + 0x18, 8, length)
    elif kind == "vecdeque":
        cap = spec["cap"]
        head = spec["head"]
        entries = [(h, bytes.fromhex(dhex)) for h, dhex in spec["entries"]]
        if cap == 0:
            buf = 8
        else:
            buf = alloc_fn(cap * 40)
            m.memory.put_bytes(buf, bytes([poison]) * (cap * 40))
            for idx, (h, d) in enumerate(entries):
                phys = (head + idx) % cap
                slot = buf + phys * 40
                m.memory.write(slot, 8, h)
                m.memory.put_bytes(slot + 8, d)
        m.memory.write(map_va + 0x00, 8, cap)
        m.memory.write(map_va + 0x08, 8, buf)
        m.memory.write(map_va + 0x10, 8, head)
        m.memory.write(map_va + 0x18, 8, len(entries))
    else:
        raise ValueError(f"unknown history map kind: {kind}")


def read_history_map_summary(m: X.Machine, map_va: int) -> dict:
    """Read back a 32-byte L1Map<u64, [u8; 32]> directly from emulated memory."""
    w0 = m.memory.read(map_va + 0x00, 8)
    w1 = m.memory.read(map_va + 0x08, 8)
    w2 = m.memory.read(map_va + 0x10, 8)
    w3 = m.memory.read(map_va + 0x18, 8)
    if w0 == NICHE_NONE:
        root, height, length = w1, w2, w3
        entries: list[list] = []
        if root != 0:
            def walk(node: int, lvl: int) -> None:
                nkeys = m.memory.read(node + 0x1C2, 2)
                for i in range(nkeys):
                    if lvl > 0:
                        walk(m.memory.read(node + 0x1C8 + 8 * i, 8), lvl - 1)
                    k = m.memory.read(node + 0x168 + 8 * i, 8)
                    d = m.memory.bytes_at(node + 0x20 * i, 32).hex()
                    entries.append([k, d])
                if lvl > 0:
                    walk(m.memory.read(node + 0x1C8 + 8 * nkeys, 8), lvl - 1)
            walk(root, height)
        require(len(entries) == length, f"btree len mismatch: walked {len(entries)} != {length}")
        return {"kind": "btree", "has_root": root != 0, "height": height, "entries": entries}
    cap, buf, head, length = w0, w1, w2, w3
    entries = []
    for idx in range(length):
        require(cap != 0, "non-empty vecdeque with cap == 0")
        phys = (head + idx) % cap
        slot = buf + phys * 40
        k = m.memory.read(slot, 8)
        d = m.memory.bytes_at(slot + 8, 32).hex()
        entries.append([k, d])
    return {"kind": "vecdeque", "cap": cap, "head": head, "entries": entries}


def history_map_summary_from_spec(spec: dict) -> dict:
    if spec["kind"] == "btree":
        tk = spec["tree_kind"]
        height = 1 if tk == "two_level" else (2 if tk == "three_level" else 0)
        return {
            "kind": "btree",
            "has_root": tk != "null",
            "height": height,
            "entries": sorted([list(row) for row in spec["entries"]], key=lambda kv: kv[0]),
        }
    return {
        "kind": "vecdeque",
        "cap": spec["cap"],
        "head": spec["head"],
        "entries": [list(row) for row in spec["entries"]],
    }


def run_case(
    img: X.Image,
    rel: dict[int, int],
    case: dict,
    *,
    poison: int = 0xA5,
    patches: dict[int, int] | None = None,
    machine: X.Machine | None = None,
) -> dict:
    """Execute #115 AbciEngine::apply_block (0x5a04e40) inside tools/x86_115.py."""
    m = X.Machine(img, patches=patches) if machine is None else machine
    m.memory.reset()
    m.memory.statics.clear()
    m.slots = {}
    m.calls = {}
    m.real = frozenset({VA_PRIMARY})
    m.step_limit = X.MUTANT_STEP_LIMIT if patches else X.STEP_LIMIT

    # Configure static Once state words (0 = done, 3 = uninitialized)
    m.memory.statics[ONCE_RAW_STATE_VA] = 3 if case["once_raw"] else 0
    m.memory.statics[ONCE_WARN_STATE_VA] = 3 if case["once_warn"] else 0

    heap_ptr = [X.HEAP_BASE + 0x10000]

    def alloc_bytes(size: int) -> int:
        at = (heap_ptr[0] + 15) & ~15
        heap_ptr[0] = at + max(size, 16)
        return at

    # Allocate and poison all caller-owned structs
    out_va = alloc_bytes(0x100)
    engine_va = alloc_bytes(0x480)
    state_va = alloc_bytes(0x1120)
    replay_arc_va = alloc_bytes(0x30)
    outer_va = alloc_bytes(0x40)
    nested_va = alloc_bytes(0x60)
    tls_cell_va = alloc_bytes(0x10)

    for va, sz in (
        (out_va, 0x100),
        (engine_va, 0x480),
        (state_va, 0x1120),
        (replay_arc_va, 0x30),
        (outer_va, 0x40),
        (nested_va, 0x60),
        (tls_cell_va, 0x10),
    ):
        m.memory.put_bytes(va, bytes([poison]) * sz)

    # Populate engine ([r12])
    mode = case["raw_hash_mode"]
    if mode == "none":
        m.memory.write(engine_va + 0x00, 8, 0)
        m.memory.write(engine_va + 0x08, 8, 0)
    elif mode == "replay":
        m.memory.write(engine_va + 0x00, 8, 2)
        m.memory.write(engine_va + 0x08, 8, 0)
    else:
        m.memory.write(engine_va + 0x00, 8, 1)
        m.memory.write(engine_va + 0x08, 8, mode)

    if case["digest_wm"] is None:
        m.memory.write(engine_va + 0x10, 8, 0)
        m.memory.write(engine_va + 0x18, 8, 0)
    else:
        m.memory.write(engine_va + 0x10, 8, 1)
        m.memory.write(engine_va + 0x18, 8, case["digest_wm"])

    m.memory.write(engine_va + 0x450, 8, state_va)
    m.memory.write(engine_va + 0x458, 8, replay_arc_va)
    m.memory.write(replay_arc_va + 0x10, 8, case["replay_counter"])
    m.memory.write(tls_cell_va, 8, case["tls_depth"])

    # Populate state ([engine + 0x450])
    m.memory.write(state_va + 0x18, 8, case["state_time"][0])
    m.memory.write(state_va + 0x20, 8, case["state_time"][1])
    m.memory.write(state_va + 0x28, 8, case["state_height"])
    m.memory.write(state_va + 0x30, 8, case["state_round"])
    m.memory.write(state_va + 0xB9A, 1, case["feature_tag"])
    if case["freeze_height"] is None:
        m.memory.write(state_va + 0x10E8, 8, 0)
        m.memory.write(state_va + 0x10F0, 8, 0)
    else:
        m.memory.write(state_va + 0x10E8, 8, 1)
        m.memory.write(state_va + 0x10F0, 8, case["freeze_height"])

    # Populate raw_history ([engine + 0x3e0]) and digest_history ([engine + 0x400])
    write_history_map(m, alloc_bytes, engine_va + 0x3E0, case["raw_history"], poison)
    write_history_map(m, alloc_bytes, engine_va + 0x400, case["digest_history"], poison)

    # Populate outer_block ([rdx]) and nested_block ([outer + 0x18])
    hdr_rows = case["header_rows"]
    pay_rows = case["payload_rows"]
    hdr_ptr = alloc_bytes(max(len(hdr_rows) * 0x28, 16))
    for i, row in enumerate(hdr_rows):
        base = hdr_ptr + i * 0x28
        m.memory.put_bytes(base, bytes.fromhex(row["prefix"]))
        m.memory.write(base + 0x20, 8, row["arc_ptr"])

    pay_ptr = alloc_bytes(max(len(pay_rows) * 0x18, 16))
    for i, row in enumerate(pay_rows):
        base = pay_ptr + i * 0x18
        if row is None:
            m.memory.write(base + 0x00, 8, NICHE_NONE)
            m.memory.write(base + 0x08, 8, 0)
            m.memory.write(base + 0x10, 8, 0)
        else:
            m.memory.write(base + 0x00, 8, row[0])
            m.memory.write(base + 0x08, 8, row[1])
            m.memory.write(base + 0x10, 8, row[2])

    m.memory.write(outer_va + 0x00, 8, len(pay_rows))
    m.memory.write(outer_va + 0x08, 8, pay_ptr)
    m.memory.write(outer_va + 0x10, 8, case["payload_action_count"])
    m.memory.write(outer_va + 0x18, 8, nested_va)

    m.memory.write(nested_va + 0x08, 8, hdr_ptr)
    m.memory.write(nested_va + 0x10, 8, case["header_action_count"])
    m.memory.write(nested_va + 0x18, 8, case["round"])
    m.memory.write(nested_va + 0x20, 8, case["parent_round"])
    m.memory.write(nested_va + 0x28, 8, case["parent_time"][0])
    m.memory.write(nested_va + 0x30, 8, case["parent_time"][1])
    cw = case["clock_words"]
    m.memory.write(nested_va + 0x38, 4, cw[0])
    m.memory.write(nested_va + 0x3C, 4, cw[1])
    m.memory.write(nested_va + 0x40, 4, cw[2])

    events: list[dict] = []
    alloc_counter = [0]
    tls_phase = [0]  # tracks read vs write pair for 0x150bfd0
    tls_before = [0]
    map_insert_idx = [0]
    raw_drain_left = [0]
    digest_drain_left = [0]
    active_drain = [""]
    alloc_records: dict[int, int] = {}
    replaced_vec_ptrs: dict[int, int] = {}
    warn_str_ptr = [0]
    save_bad_ptr = [0]
    quorum_heights_ptr = [0]
    post_apply_done = [False]
    utc_seq = [0]
    utc_consumed = [True]

    def set_panic(kind: str, detail: dict) -> None:
        raise X.Panicked(json.dumps({"kind": kind, **detail}, sort_keys=True))

    # --- Direct call hooks ---

    def hook_entry_clock(mach: X.Machine) -> None:
        clock_id = mach.regs[X.RDI] & 0xFFFFFFFF
        events.append({"op": "entry_clock", "clock_id": clock_id})
        mach.regs[X.RAX] = 0

    def hook_tls_depth(mach: X.Machine) -> None:
        # Called twice per update: first with rdi == 0 (read), then with rdi != 0 (write).
        # Capture before on the read call and record event when the next phase completes.
        if mach.regs[X.RDI] == 0:
            tls_before[0] = mach.memory.read(tls_cell_va, 8)
            tls_phase[0] += 1
        mach.regs[X.RAX] = tls_cell_va

    def flush_tls_event(op_name: str) -> None:
        after = m.memory.read(tls_cell_va, 8)
        events.append({"op": op_name, "before": tls_before[0], "after": after})

    def hook_begin_block(mach: X.Machine) -> None:
        if tls_phase[0] == 1:
            flush_tls_event("tls_depth_inc")
        sret = mach.regs[X.RDI]
        require(mach.regs[X.RSI] == engine_va + 0x450, "begin_block rsi != &self.state")
        clk_ptr = mach.regs[X.RDX]
        c0 = mach.memory.read(clk_ptr, 4)
        c1 = mach.memory.read(clk_ptr + 4, 4)
        c2 = mach.memory.read(clk_ptr + 8, 4)
        rnd = mach.regs[X.RCX]
        is_replay = bool(mach.regs[X.R8] & 0xFF)
        events.append({"op": "begin_block", "clock_words": [c0, c1, c2], "round": rnd, "is_replay": is_replay})
        if case["begin_set_height"] is not None:
            mach.memory.write(state_va + 0x28, 8, case["begin_set_height"])
        mach.memory.put_bytes(sret, fixed_bytes(0x11, 24))

    def hook_drop_payload_iter(mach: X.Machine) -> None:
        iter_ptr = mach.regs[X.RDI]  # &[rsp + 0x20]
        processed = mach.memory.read(iter_ptr + 0x30, 8)  # [rsp + 0x50]
        events.append({"op": "drop_payload_iter", "processed": processed})

    def hook_apply_actions(mach: X.Machine) -> None:
        sret = mach.regs[X.RDI]
        require(mach.regs[X.RSI] == engine_va + 0x450, "apply_actions rsi != &self.state")
        vec_a_va = mach.regs[X.RDX]
        ptr = mach.memory.read(vec_a_va + 0x08, 8)
        length = mach.memory.read(vec_a_va + 0x10, 8)
        inputs = []
        for i in range(length):
            base = ptr + i * 32
            dptr = mach.memory.read(base, 8)
            w0 = mach.memory.read(base + 8, 8)
            w1 = mach.memory.read(base + 16, 8)
            w2 = mach.memory.read(base + 24, 8)
            inputs.append({"data_ptr": dptr, "payload_words": [w0, w1, w2]})
        events.append({"op": "apply_actions", "inputs": inputs})
        res_len = case["action_result_len"]
        res_ptr = alloc_bytes(max(res_len * 16, 16))
        mach.memory.write(sret + 0x00, 8, res_len)
        mach.memory.write(sret + 0x08, 8, res_ptr)
        mach.memory.write(sret + 0x10, 8, res_len)

    def hook_zip_action_results(mach: X.Machine) -> None:
        sret = mach.regs[X.RDI]
        vec_b_va = mach.regs[X.RSI]
        res_va = mach.regs[X.RDX]
        b_ptr = mach.memory.read(vec_b_va + 0x08, 8)
        b_len = mach.memory.read(vec_b_va + 0x10, 8)
        r_len = mach.memory.read(res_va + 0x10, 8)
        indexed_headers = []
        for i in range(b_len):
            base = b_ptr + i * 40
            idx = mach.memory.read(base, 8)
            pref = mach.memory.bytes_at(base + 8, 32).hex()
            indexed_headers.append({"index": idx, "prefix": pref})
        events.append({"op": "zip_action_results", "indexed_headers": indexed_headers, "result_len": r_len})

        merged = case["merged_items"]
        mlen = len(merged)
        mptr = alloc_bytes(max(mlen * 0x40, 16))
        for i, item in enumerate(merged):
            base = mptr + i * 0x40
            if item is None:
                mach.memory.put_bytes(base, bytes(0x40))
                mach.memory.write(base + 0x28, 8, NICHE_NONE)
            else:
                mach.memory.write(base, 8, item["key"])
                val = bytes.fromhex(item["value"])
                require(len(val) == 56, "merged value must be 56 bytes")
                mach.memory.put_bytes(base + 8, val)
        mach.memory.write(sret + 0x00, 8, mlen)
        mach.memory.write(sret + 0x08, 8, mptr)
        mach.memory.write(sret + 0x10, 8, mlen)

    def hook_map_insert(mach: X.Machine) -> None:
        sret = mach.regs[X.RDI]
        map_va = mach.regs[X.RSI]
        key = mach.regs[X.RDX]
        val_va = mach.regs[X.RCX]
        val_hex = mach.memory.bytes_at(val_va, 56).hex()
        events.append({"op": "map_insert", "key": key, "value": val_hex})

        idx = map_insert_idx[0]
        map_insert_idx[0] += 1
        # Update map_c state according to case["map_c_final"] on last insert
        mc = case["map_c_final"]
        if mc["kind"] == "empty_btree":
            mach.memory.write(map_va + 0x00, 8, NICHE_NONE)
            mach.memory.write(map_va + 0x08, 8, 0)
            mach.memory.write(map_va + 0x10, 8, 0)
            mach.memory.write(map_va + 0x18, 8, 0)
        elif mc["kind"] == "non_empty_btree":
            mach.memory.write(map_va + 0x00, 8, NICHE_NONE)
            mach.memory.write(map_va + 0x08, 8, mc["root"])
            mach.memory.write(map_va + 0x10, 8, mc["height"])
            mach.memory.write(map_va + 0x18, 8, mc["len"])
        elif mc["kind"] == "vecdeque":
            mach.memory.write(map_va + 0x00, 8, mc["cap"])
            mach.memory.write(map_va + 0x08, 8, mc["ptr"])
            mach.memory.write(map_va + 0x10, 8, mc["head"])
            mach.memory.write(map_va + 0x18, 8, mc["len"])

        rep_list = case["replaced_vecs"]
        rep = rep_list[idx] if idx < len(rep_list) else None
        if rep is None:
            mach.memory.write(sret + 0x20, 8, NICHE_NONE)
            mach.memory.write(sret + 0x28, 8, 0)
            mach.memory.write(sret + 0x30, 8, 0)
        else:
            rcap = rep["cap"]
            rlen = rep["len"]
            rptr = alloc_bytes(max(max(rcap, rlen) * 0x40, 16))
            replaced_vec_ptrs[rptr] = rlen
            mach.memory.write(sret + 0x20, 8, rcap)
            mach.memory.write(sret + 0x28, 8, rptr)
            mach.memory.write(sret + 0x30, 8, rlen)

    def hook_drop_replaced_elem(mach: X.Machine) -> None:
        elem_va = mach.regs[X.RDI]
        # Recover index relative to most recently allocated replaced vec base
        found_idx = None
        for base, rlen in replaced_vec_ptrs.items():
            if base <= elem_va < base + rlen * 0x40 and (elem_va - base) % 0x40 == 0:
                found_idx = (elem_va - base) // 0x40
                break
        require(found_idx is not None, f"drop_replaced_elem unexpected ptr {hex(elem_va)}")
        events.append({"op": "drop_replaced_elem", "index": found_idx})

    def hook_drop_merged_iter(mach: X.Machine) -> None:
        iter_va = mach.regs[X.RDI]
        start_ptr = mach.memory.read(iter_va + 0x00, 8)
        cur_ptr = mach.memory.read(iter_va + 0x08, 8)
        require((cur_ptr - start_ptr) % 0x40 == 0, "misaligned merged_iter cursor")
        consumed = (cur_ptr - start_ptr) // 0x40
        events.append({"op": "drop_merged_iter", "consumed": consumed})

    def hook_after_actions(mach: X.Machine) -> None:
        sret = mach.regs[X.RDI]
        arg = mach.regs[X.RSI]
        tag = mach.memory.read(arg + 0x00, 8)
        nested_ptr_ptr = mach.memory.read(arg + 0x50, 8)
        require(mach.memory.read(nested_ptr_ptr, 8) == nested_va, "after_actions nested_ptr mismatch")
        if tag == 0:
            require(mach.memory.read(arg + 0x40, 8) == 0, "empty btree iter len != 0")
            state_desc = {"kind": "empty_btree"}
        elif tag == 1:
            state_desc = {
                "kind": "non_empty_btree",
                "root": mach.memory.read(arg + 0x10, 8),
                "height": mach.memory.read(arg + 0x18, 8),
                "len": mach.memory.read(arg + 0x40, 8),
            }
        elif tag == 2:
            # Note: [arg + 0x40] is dead enum union padding in VecDeque variant; never read it!
            state_desc = {
                "kind": "vecdeque",
                "cap": mach.memory.read(arg + 0x08, 8),
                "ptr": mach.memory.read(arg + 0x10, 8),
                "head": mach.memory.read(arg + 0x18, 8),
                "len": mach.memory.read(arg + 0x20, 8),
            }
        else:
            raise AssertionError(f"unexpected L1MapIntoIter tag: {tag}")
        events.append({"op": "after_actions", "iter_tag": tag, "map_state": state_desc})
        mach.memory.put_bytes(sret, fixed_bytes(0x22, 24))

    def hook_end_block(mach: X.Machine) -> None:
        sret = mach.regs[X.RDI]
        require(mach.regs[X.RSI] == engine_va + 0x450, "end_block rsi != &self.state")
        is_replay = bool(mach.regs[X.RDX] & 0xFF)
        events.append({"op": "end_block", "is_replay": is_replay})

        if case["end_set_height"] is not None:
            mach.memory.write(state_va + 0x28, 8, case["end_set_height"])
        if case["end_reset_tls_depth"] is not None:
            mach.memory.write(tls_cell_va, 8, case["end_reset_tls_depth"])

        raw_q = case["raw_quorum"]
        dig_q = case["digest_quorum"]

        # sret[0..24]: prefix bytes
        mach.memory.put_bytes(sret, fixed_bytes(0x33, 24))

        # sret[24..48]: Vec1 (cap, ptr, len) stride 0x68
        raw_ptr = alloc_bytes(max(len(raw_q) * 0x68, 16))
        for i, q in enumerate(raw_q):
            base = raw_ptr + i * 0x68
            mach.memory.write(base, 8, q["height"])
            mach.memory.put_bytes(base + 0x08, bytes.fromhex(q["metadata"]))
            mach.memory.put_bytes(base + 0x48, bytes.fromhex(q["digest"]))
        mach.memory.write(sret + 0x18, 8, len(raw_q))
        mach.memory.write(sret + 0x20, 8, raw_ptr)
        mach.memory.write(sret + 0x28, 8, len(raw_q))

        # sret[48..72]: Vec2 (cap, ptr, len) stride 0x68
        dig_ptr = alloc_bytes(max(len(dig_q) * 0x68, 16))
        for i, q in enumerate(dig_q):
            base = dig_ptr + i * 0x68
            mach.memory.write(base, 8, q["height"])
            mach.memory.put_bytes(base + 0x08, bytes.fromhex(q["metadata"]))
            mach.memory.put_bytes(base + 0x48, bytes.fromhex(q["digest"]))
        mach.memory.write(sret + 0x30, 8, len(dig_q))
        mach.memory.write(sret + 0x38, 8, dig_ptr)
        mach.memory.write(sret + 0x40, 8, len(dig_q))

    def maybe_flush_tls_dec() -> None:
        if tls_phase[0] == 2:
            flush_tls_event("tls_depth_dec")
            tls_phase[0] = 3

    def hook_record_quorum_digest(mach: X.Machine) -> None:
        maybe_flush_tls_dec()
        require(mach.regs[X.RDI] == engine_va + 0x280, "0x4e3a020 rdi != engine+0x280")
        # Verify call *%r15 (Utc::now at 0x5a05c33) produced a fresh monotonic timestamp at [rsi]
        require(not utc_consumed[0], "0x4e3a020 called without fresh Utc::now timestamp")
        ts_va = mach.regs[X.RSI]
        exp_nanos = 100_000 + utc_seq[0]
        exp_secs = 1_700_000_000 + utc_seq[0]
        require(mach.memory.read(ts_va + 0, 4) == exp_nanos, "0x4e3a020 Utc::now nanos mismatch")
        require(mach.memory.read(ts_va + 4, 8) == exp_secs, "0x4e3a020 Utc::now secs mismatch")
        utc_consumed[0] = True
        rec_va = mach.regs[X.RDX]
        d_hex = mach.memory.bytes_at(rec_va, 32).hex()
        h = mach.memory.read(rec_va + 0x20, 8)
        events.append({"op": "record_quorum_digest", "height": h, "digest": d_hex})

    def hook_vecdeque_search(mach: X.Machine) -> None:
        maybe_flush_tls_dec()
        require(mach.regs[X.RDI] == engine_va + 0x400, "0x57f8bb0 rdi != engine+0x400")
        target_h = mach.memory.read(mach.regs[X.RSI], 8)
        override = case.get("vecdeque_search_override")
        if override is not None and str(target_h) in override:
            res = override[str(target_h)]
        else:
            entries = case["digest_history"]["entries"]
            res = None
            for i, (eh, _) in enumerate(entries):
                if eh == target_h:
                    res = i
                    break
        if res is None:
            events.append({"op": "vecdeque_search", "height": target_h, "found": None})
            mach.regs[X.RAX] = 1
            mach.regs[X.RDX] = 0
            mach.keep_rdx = True
        else:
            events.append({"op": "vecdeque_search", "height": target_h, "found": res})
            mach.regs[X.RAX] = 0
            mach.regs[X.RDX] = res
            mach.keep_rdx = True

    def hook_save_bad_abci_state(mach: X.Machine) -> None:
        maybe_flush_tls_dec()
        sret = mach.regs[X.RDI]
        arg_va = mach.regs[X.RSI]
        flag = mach.regs[X.RDX] & 0xFFFFFFFF
        require(mach.memory.read(arg_va + 0x00, 8) == engine_va + 0x450, "save_bad arg0 != &state")
        evm_slice_va = mach.memory.read(arg_va + 0x08, 8)
        evm_ptr = mach.memory.read(evm_slice_va, 8)
        evm_len = mach.memory.read(evm_slice_va + 8, 8)
        evm_path = mach.memory.bytes_at(evm_ptr, evm_len).decode()
        st_ptr = mach.memory.read(arg_va + 0x10, 8)
        st_len = mach.memory.read(arg_va + 0x18, 8)
        st_path = mach.memory.bytes_at(st_ptr, st_len).decode()
        events.append({"op": "save_bad_abci_state", "evm_db_path": evm_path, "state_path": st_path, "flag": flag})

        cap = case["save_bad_cap"]
        ptr = alloc_bytes(max(cap, 16)) if cap else 8
        save_bad_ptr[0] = ptr
        mach.memory.write(sret + 0x00, 8, cap)
        mach.memory.write(sret + 0x08, 8, ptr)
        mach.memory.write(sret + 0x10, 8, cap)

    def hook_split_off_raw(mach: X.Machine) -> None:
        maybe_flush_tls_dec()
        sret = mach.regs[X.RDI]
        require(mach.regs[X.RSI] == engine_va + 0x3E0, "split_off_raw rsi != engine+0x3e0")
        cutoff = mach.memory.read(mach.regs[X.RDX], 8)
        events.append({"op": "split_off_raw_history", "cutoff": cutoff})
        raw_drain_left[0] = case["raw_btree_drain_steps"]
        active_drain[0] = "raw"
        write_history_map(m, alloc_bytes, sret, case["raw_history_after"], poison)

    def hook_split_off_digest(mach: X.Machine) -> None:
        maybe_flush_tls_dec()
        sret = mach.regs[X.RDI]
        require(mach.regs[X.RSI] == engine_va + 0x400, "split_off_digest rsi != engine+0x400")
        cutoff = mach.memory.read(mach.regs[X.RDX], 8)
        events.append({"op": "split_off_digest_history", "cutoff": cutoff})
        digest_drain_left[0] = case["digest_btree_drain_steps"]
        active_drain[0] = "digest"
        write_history_map(m, alloc_bytes, sret, case["digest_history_after"], poison)

    def hook_btree_into_iter_next(mach: X.Machine) -> None:
        out_va_iter = mach.regs[X.RDI]
        if active_drain[0] == "raw":
            if raw_drain_left[0] > 0:
                raw_drain_left[0] -= 1
                mach.memory.write(out_va_iter, 8, 1)
            else:
                mach.memory.write(out_va_iter, 8, 0)
                events.append({"op": "drain_raw_history_btree", "steps": case["raw_btree_drain_steps"]})
        elif active_drain[0] == "digest":
            if digest_drain_left[0] > 0:
                digest_drain_left[0] -= 1
                mach.memory.write(out_va_iter, 8, 1)
            else:
                mach.memory.write(out_va_iter, 8, 0)
                events.append({"op": "drain_digest_history_btree", "steps": case["digest_btree_drain_steps"]})
        else:
            raise AssertionError("btree_into_iter_next called outside split_off")

    def hook_post_apply_block(mach: X.Machine) -> None:
        maybe_flush_tls_dec()
        sret = mach.regs[X.RDI]
        require(mach.regs[X.RSI] == engine_va, "post_apply_block rsi != engine")
        events.append({"op": "post_apply_block"})
        if case["post_set_freeze"] is not None:
            pf = case["post_set_freeze"]
            if pf == "none":
                mach.memory.write(state_va + 0x10E8, 8, 0)
                mach.memory.write(state_va + 0x10F0, 8, 0)
            else:
                mach.memory.write(state_va + 0x10E8, 8, 1)
                mach.memory.write(state_va + 0x10F0, 8, pf)
        mach.memory.put_bytes(sret, fixed_bytes(0x44, 128))
        post_apply_done[0] = True

    # --- GOT indirect-call hooks ---

    def hook_alloc(mach: X.Machine) -> None:
        maybe_flush_tls_dec()
        sz = mach.regs[X.RDI]
        idx = alloc_counter[0]
        alloc_counter[0] += 1
        events.append({"op": "alloc", "bytes": sz})
        if case["fail_alloc_index"] == idx:
            mach.regs[X.RAX] = 0
            return
        ptr = alloc_bytes(sz)
        mach.memory.put_bytes(ptr, bytes([poison]) * sz)
        alloc_records[ptr] = sz
        if idx == 2 or (case["header_action_count"] == 0 and idx == 0):
            quorum_heights_ptr[0] = ptr
        mach.regs[X.RAX] = ptr

    def hook_handle_alloc_error(mach: X.Machine) -> None:
        align = mach.regs[X.RDI]
        size = mach.regs[X.RSI]
        set_panic("alloc_error", {"align": align, "size": size})

    def hook_dealloc(mach: X.Machine) -> None:
        maybe_flush_tls_dec()
        ptr = mach.regs[X.RDI]
        sz = mach.regs[X.RSI]
        require(mach.regs[X.RDX] == 0, "dealloc align/flag edx != 0")
        if ptr in replaced_vec_ptrs:
            events.append({"op": "dealloc_replaced_vec", "bytes": sz})
        elif ptr == warn_str_ptr[0] and warn_str_ptr[0] != 0:
            events.append({"op": "dealloc_warn_timestamp", "bytes": sz})
        elif ptr == save_bad_ptr[0] and save_bad_ptr[0] != 0:
            events.append({"op": "dealloc_save_bad_result", "bytes": sz})
        elif ptr == quorum_heights_ptr[0] and quorum_heights_ptr[0] != 0:
            events.append({"op": "dealloc_quorum_heights", "bytes": sz})
        elif active_drain[0] == "raw":
            events.append({"op": "dealloc_raw_history_deque", "bytes": sz})
        elif active_drain[0] == "digest":
            events.append({"op": "dealloc_digest_history_deque", "bytes": sz})
        else:
            events.append({"op": "dealloc_other", "bytes": sz})

    def hook_once_call(mach: X.Machine) -> None:
        maybe_flush_tls_dec()
        state_ptr = mach.regs[X.RDI]
        require(mach.regs[X.RSI] == 1, "Once::call_once ignore_poisoning != 1")
        require(mach.regs[X.RCX] == ONCE_ARG4_VA, "Once::call_once arg4 mismatch")
        require(mach.regs[X.R8] == ONCE_ARG5_VA, "Once::call_once loc mismatch")
        if state_ptr == ONCE_RAW_STATE_VA:
            events.append({"op": "once_raw_quorum"})
            mach.memory.statics[ONCE_RAW_STATE_VA] = 0
        elif state_ptr == ONCE_WARN_STATE_VA:
            events.append({"op": "once_warn_logger"})
            mach.memory.statics[ONCE_WARN_STATE_VA] = 0
        else:
            raise AssertionError(f"unexpected Once state_va: {hex(state_ptr)}")

    def hook_utc_now(mach: X.Machine) -> None:
        maybe_flush_tls_dec()
        utc_seq[0] += 1
        utc_consumed[0] = False
        out_t = mach.regs[X.RDI]
        mach.memory.write(out_t + 0, 4, 100_000 + utc_seq[0])
        mach.memory.write(out_t + 4, 8, 1_700_000_000 + utc_seq[0])
        # First call is for the quorum WARN log (0x5a05953); subsequent calls are per-digest (0x5a05c33)
        if utc_seq[0] == 1:
            events.append({"op": "utc_now_warn"})

    def hook_warn_log(mach: X.Machine) -> None:
        maybe_flush_tls_dec()
        require(mach.regs[X.RDI] == FMT_WARN_QUORUM_VA, "warn_log template mismatch")
        args_va = mach.regs[X.RSI]
        # Arg 0: &[rsp + 0x10] (lazy timestamp string buffer)
        ts_buf_va = mach.memory.read(args_va + 0x00, 8)
        require(mach.memory.read(ts_buf_va + 0x20, 8) == STR_TIME_FMT_VA, "time fmt str mismatch")
        require(mach.memory.read(ts_buf_va + 0x28, 8) == 0x16, "time fmt len mismatch")
        require(not utc_consumed[0] and utc_seq[0] == 1, "warn_log missing fresh Utc::now timestamp")
        require(mach.memory.read(ts_buf_va + 0x4C, 4) == 100_001, "warn_log Utc::now nanos mismatch")
        require(mach.memory.read(ts_buf_va + 0x44, 8) == 1_700_000_001, "warn_log Utc::now secs mismatch")
        utc_consumed[0] = True
        # Arg 2: &[rsp + 0xd8] (message string slice)
        msg_va = mach.memory.read(args_va + 0x20, 8)
        require(mach.memory.read(msg_va, 8) == STR_QUORUM_WARN_VA, "warn msg ptr mismatch")
        require(mach.memory.read(msg_va + 8, 8) == 0x3F, "warn msg encoded len mismatch")
        # Arg 3: &[rsp + 0x138] -> &[rsp + 0x140] (Vec<u64> heights)
        hvec_ptr = mach.memory.read(mach.memory.read(args_va + 0x30, 8), 8)
        h_ptr = mach.memory.read(hvec_ptr + 8, 8)
        h_len = mach.memory.read(hvec_ptr + 16, 8)
        heights = [mach.memory.read(h_ptr + 8 * i, 8) for i in range(h_len)]
        events.append({"op": "warn_quorum", "heights": heights})

        wcap = case["warn_alloc_cap"]
        if wcap is not None:
            wptr = alloc_bytes(max(wcap, 16)) if wcap else 8
            warn_str_ptr[0] = wptr
            mach.memory.write(ts_buf_va + 0x00, 8, wcap)
            mach.memory.write(ts_buf_va + 0x08, 8, wptr)

    def hook_panic_str(mach: X.Machine) -> None:
        msg_ptr = mach.regs[X.RDI]
        msg_len = mach.regs[X.RSI]
        loc_va = mach.regs[X.RDX]
        msg = mach.memory.bytes_at(msg_ptr, msg_len).decode()
        path, line, col = img.location(loc_va, rel)
        if msg == "assertion failed: freeze_height >= self.locus.context.height()":
            require((path, line, col) == ("l1/src/exchange/exchange.rs", 607, 17), f"bad loc {path}:{line}:{col}")
            set_panic(
                "freeze_height_below_state",
                {
                    "freeze_height": mach.memory.read(state_va + 0x10F0, 8),
                    "state_height": mach.memory.read(state_va + 0x28, 8),
                },
            )
        elif msg == "assertion failed: !self.state.is_frozen()":
            require((path, line, col) == ("l1/src/abci/engine.rs", 168, 13), f"bad loc {path}:{line}:{col}")
            set_panic("state_frozen", {"height": mach.memory.read(state_va + 0x28, 8)})
        elif msg == "assertion failed: round > parent_round":
            require((path, line, col) == ("l1/src/abci/engine.rs", 169, 13), f"bad loc {path}:{line}:{col}")
            set_panic(
                "non_advancing_round",
                {"round": case["round"], "parent_round": case["parent_round"]},
            )
        elif msg == "assertion failed: features_ok":
            require((path, line, col) == ("l1/src/abci/engine.rs", 175, 17), f"bad loc {path}:{line}:{col}")
            set_panic("features_not_ok", {"actual": mach.memory.read(state_va + 0xB9A, 1)})
        else:
            set_panic("other_panic_str", {"msg": msg, "line": line})

    def hook_assert_eq_round(mach: X.Machine) -> None:
        left = mach.memory.read(mach.regs[X.RSI], 8)
        right = mach.memory.read(mach.regs[X.RDX], 8)
        require(img.location(mach.regs[X.R9], rel) == ("l1/src/abci/engine.rs", 170, 13), "bad loc 170")
        set_panic("parent_round_mismatch", {"state_round": left, "parent_round": right})

    def hook_assert_eq_time(mach: X.Machine) -> None:
        l0 = mach.memory.read(mach.regs[X.RSI], 8)
        l1 = mach.memory.read(mach.regs[X.RSI] + 8, 8)
        r0 = mach.memory.read(mach.regs[X.RDX], 8)
        r1 = mach.memory.read(mach.regs[X.RDX] + 8, 8)
        require(img.location(mach.regs[X.R9], rel) == ("l1/src/abci/engine.rs", 171, 13), "bad loc 171")
        set_panic("parent_time_mismatch", {"state_time": [l0, l1], "parent_time": [r0, r1]})

    def hook_assert_eq_usize(mach: X.Machine) -> None:
        left = mach.memory.read(mach.regs[X.RSI], 8)
        right = mach.memory.read(mach.regs[X.RDX], 8)
        require(img.location(mach.regs[X.R9], rel) == ("l1/src/abci/engine.rs", 172, 13), "bad loc 172")
        set_panic("action_count_mismatch", {"header_actions": left, "payload_actions": right})

    def hook_assert_eq_height(mach: X.Machine) -> None:
        left = mach.memory.read(mach.regs[X.RSI], 8)
        right = mach.memory.read(mach.regs[X.RDX], 8)
        require(img.location(mach.regs[X.R9], rel) == ("l1/src/abci/engine.rs", 262, 17), "bad loc 262")
        set_panic("replay_height_mismatch", {"state_height": left, "replay_counter": right})

    def hook_panic_fmt(mach: X.Machine) -> None:
        require(mach.regs[X.RDI] == FMT_BAD_DIGEST_VA, "panic_fmt template mismatch")
        require(img.location(mach.regs[X.RDX], rel) == ("l1/src/abci/engine.rs", 431, 21), "bad loc 431")
        args_va = mach.regs[X.RSI]
        # Verify all 6 format argument pointers and formatters (0x5a06172..0x5a06212)
        require(mach.memory.read(args_va + 0x08, 8) == 0x5616370, "panic_fmt arg0 fmt fn mismatch")
        require(mach.memory.read(args_va + 0x18, 8) == 0x5AAA250, "panic_fmt arg1 fmt fn mismatch")
        require(mach.memory.read(args_va + 0x28, 8) == 0x5B08940, "panic_fmt arg2 fmt fn mismatch")
        require(mach.memory.read(args_va + 0x38, 8) == rel[0x64E0A98], "panic_fmt arg3 fmt fn mismatch")
        require(mach.memory.read(args_va + 0x48, 8) == 0x5616320, "panic_fmt arg4 fmt fn mismatch")
        require(mach.memory.read(args_va + 0x58, 8) == 0x5616320, "panic_fmt arg5 fmt fn mismatch")
        # Arg 0: &[rsp + 0x138] -> r13 (quorum entry ptr, height at +0x00)
        entry_ptr = mach.memory.read(mach.memory.read(args_va + 0x00, 8), 8)
        q_height = mach.memory.read(entry_ptr, 8)
        # Arg 1: &[rsp + 0x140] (computed 32-byte digest)
        comp_digest = mach.memory.bytes_at(mach.memory.read(args_va + 0x10, 8), 32).hex()
        # Arg 2: &[rsp + 0x228] -> r13 + 8 (HashHardQuorum; quorum digest at +0x40 == r13 + 0x48)
        quorum_val_ptr = mach.memory.read(mach.memory.read(args_va + 0x20, 8), 8)
        require(quorum_val_ptr == entry_ptr + 8, "panic_fmt arg2 != r13 + 8")
        q_digest = mach.memory.bytes_at(quorum_val_ptr + 0x40, 32).hex()
        # Arg 3: &[rsp + 0x1c0] (state height)
        st_height = mach.memory.read(mach.memory.read(args_va + 0x30, 8), 8)
        # Args 4 & 5: static slices for state_path and evm_db_path
        require(mach.memory.read(args_va + 0x40, 8) == STATIC_SLICE_STATE_PATH_VA, "panic_fmt state path slice")
        require(mach.memory.read(args_va + 0x50, 8) == STATIC_SLICE_EVM_DB_VA, "panic_fmt evm db path slice")
        set_panic(
            "digest_mismatch",
            {
                "quorum_height": q_height,
                "computed_digest": comp_digest,
                "quorum_digest": q_digest,
                "state_height": st_height,
            },
        )

    m.calls = {
        0x5C842E0: hook_entry_clock,
        0x150BFD0: hook_tls_depth,
        0x5483850: hook_begin_block,
        0x59CE450: hook_drop_payload_iter,
        0x5486610: hook_apply_actions,
        0x4E44EF0: hook_zip_action_results,
        0x4DD0010: hook_map_insert,
        0x5B232A0: hook_drop_replaced_elem,
        0x59D35B0: hook_drop_merged_iter,
        0x5B785D0: hook_after_actions,
        0x54897E0: hook_end_block,
        0x4E3A020: hook_record_quorum_digest,
        0x57F8BB0: hook_vecdeque_search,
        0x4E4A740: hook_save_bad_abci_state,
        0x4DE4A60: hook_split_off_raw,
        0x4DE5AD0: hook_split_off_digest,
        0x51E06D0: hook_btree_into_iter_next,
        0x5A07EC0: hook_post_apply_block,
    }

    # Map every GOT slot's relative addend (which x86_115 reads from .got as target VA?
    # Note: in ELF, .got slot contains 0 in file bytes; populate m.memory.statics[slot] = addend!)
    slot_hooks = {
        0x64DF480: hook_alloc,
        0x64DF498: hook_handle_alloc_error,
        0x64DF4A0: hook_dealloc,
        0x64DF6B8: hook_panic_fmt,
        0x64DF730: hook_panic_str,
        0x64DF9F0: hook_once_call,
        0x64DFA18: hook_assert_eq_usize,
        0x64E0990: hook_utc_now,
        0x64E0AE8: hook_warn_log,
        0x64E1E68: hook_assert_eq_height,
        0x64E80D8: hook_assert_eq_round,
        0x64E80E0: hook_assert_eq_time,
    }
    for slot, fn in slot_hooks.items():
        target = rel[slot]
        m.memory.statics[slot] = target
        m.slots[target] = fn
    # Also populate 0x64e0a98 (read as a function pointer value into panic_fmt arg array, never called)
    m.memory.statics[0x64E0A98] = rel[0x64E0A98]

    outcome = "ok"
    panic_obj = None
    halt_err = None
    try:
        m.run(VA_PRIMARY, {X.RDI: out_va, X.RSI: engine_va, X.RDX: outer_va})
    except X.Panicked as exc:
        outcome = "panicked"
        panic_obj = json.loads(str(exc))
    except X.Halt as exc:
        outcome = "halt"
        halt_err = str(exc)

    # Read complete post-state (all 11 ApplyBlockEngine115 fields)
    post_raw_tag = m.memory.read(engine_va + 0x00, 8)
    post_raw_val = m.memory.read(engine_va + 0x08, 8)
    post_raw_mode = "none" if post_raw_tag == 0 else ("replay" if post_raw_tag == 2 else post_raw_val)
    post_dig_tag = m.memory.read(engine_va + 0x10, 8)
    post_dig_val = m.memory.read(engine_va + 0x18, 8)
    post_dig_wm = None if post_dig_tag == 0 else post_dig_val
    post_state_height = m.memory.read(state_va + 0x28, 8)
    post_state_round = m.memory.read(state_va + 0x30, 8)
    post_state_time = [m.memory.read(state_va + 0x18, 8), m.memory.read(state_va + 0x20, 8)]
    post_freeze_tag = m.memory.read(state_va + 0x10E8, 8)
    post_freeze_height = None if post_freeze_tag == 0 else m.memory.read(state_va + 0x10F0, 8)
    post_feature_tag = m.memory.read(state_va + 0xB9A, 1)
    post_tls = m.memory.read(tls_cell_va, 8)
    post_replay_ctr = m.memory.read(replay_arc_va + 0x10, 8)
    post_raw_history = read_history_map_summary(m, engine_va + 0x3E0)
    post_digest_history = read_history_map_summary(m, engine_va + 0x400)

    if outcome == "ok":
        # Verify caller-buffer tail bytes [out+0xf9..+0x100] remained untouched at poison
        require(
            m.memory.bytes_at(out_va + 0xF9, 7) == bytes([poison]) * 7,
            "bytes past 249-byte return struct were clobbered",
        )
        ret_obj = {
            "begin_block_out": m.memory.bytes_at(out_va + 0x00, 24).hex(),
            "action_summary_out": m.memory.bytes_at(out_va + 0x18, 24).hex(),
            "end_block_prefix": m.memory.bytes_at(out_va + 0x30, 24).hex(),
            "end_block_raw_quorum_len": m.memory.read(out_va + 0x58, 8),
            "end_block_digest_quorum_len": m.memory.read(out_va + 0x70, 8),
            "post_apply_out": m.memory.bytes_at(out_va + 0x78, 128).hex(),
            "freeze_changed": bool(m.memory.read(out_va + 0xF8, 1)),
        }
    elif outcome == "panicked":
        # On panic/OOM, [out] must never be touched
        require(
            m.memory.bytes_at(out_va, 0x100) == bytes([poison]) * 0x100,
            "out buffer was modified before panic/OOM",
        )
        ret_obj = None
    else:
        ret_obj = None

    return {
        "outcome": outcome,
        "panic": panic_obj,
        "halt": halt_err,
        "ret": ret_obj,
        "post_raw_hash_mode": post_raw_mode,
        "post_digest_wm": post_dig_wm,
        "post_state_height": post_state_height,
        "post_state_round": post_state_round,
        "post_state_time": post_state_time,
        "post_freeze_height": post_freeze_height,
        "post_feature_tag": post_feature_tag,
        "post_tls_depth": post_tls,
        "post_replay_counter": post_replay_ctr,
        "post_raw_history": post_raw_history,
        "post_digest_history": post_digest_history,
        "events": events,
    }


def make_quorum_entries(heights: list[int], digest_override: dict[int, bytes] | None = None) -> list[dict]:
    out = []
    for i, h in enumerate(heights):
        d = digest_override[h] if (digest_override and h in digest_override) else digest32(h & 0xFFFF)
        out.append({"height": h, "metadata": meta64(i + 1).hex(), "digest": d.hex()})
    return out


def make_btree_map(heights: list[int], tree_kind: str, digest_override: dict[int, bytes] | None = None) -> dict:
    entries = []
    for h in sorted(heights):
        d = digest_override[h] if (digest_override and h in digest_override) else digest32(h & 0xFFFF)
        entries.append([h, d.hex()])
    return {"kind": "btree", "tree_kind": tree_kind, "entries": entries}


def make_deque_map(
    cap: int,
    head: int,
    heights: list[int],
    digest_override: dict[int, bytes] | None = None,
) -> dict:
    entries = []
    for h in heights:
        d = digest_override[h] if (digest_override and h in digest_override) else digest32(h & 0xFFFF)
        entries.append([h, d.hex()])
    return {"kind": "vecdeque", "cap": cap, "head": head, "entries": entries}


def build_cases() -> list[dict]:
    cases: list[dict] = []

    def add(
        cid: str,
        *,
        raw_hash_mode="none",
        digest_wm=None,
        state_height=100,
        state_round=10,
        state_time=(1000, 2000),
        freeze_height=None,
        feature_tag=3,
        replay_counter=100,
        tls_depth=0,
        round_val=11,
        parent_round=10,
        parent_time=(1000, 2000),
        clock_words=(20261221, 3600, 500_000_000),
        header_action_count=None,
        payload_action_count=None,
        header_rows=None,
        payload_rows=None,
        action_result_len=0,
        merged_items=None,
        map_c_final=None,
        replaced_vecs=None,
        begin_set_height=None,
        end_set_height=None,
        end_reset_tls_depth=None,
        raw_quorum=None,
        digest_quorum=None,
        once_raw=False,
        once_warn=False,
        warn_alloc_cap=None,
        fail_alloc_index=None,
        raw_history=None,
        raw_history_after=None,
        raw_btree_drain_steps=0,
        digest_history=None,
        digest_history_after=None,
        digest_btree_drain_steps=0,
        vecdeque_search_override=None,
        save_bad_cap=0,
        post_set_freeze=None,
    ) -> None:
        if header_rows is None:
            header_rows = []
        if payload_rows is None:
            payload_rows = []
        if header_action_count is None:
            header_action_count = len(header_rows)
        if payload_action_count is None:
            payload_action_count = len(payload_rows)
        if merged_items is None:
            merged_items = []
        if map_c_final is None:
            map_c_final = {"kind": "vecdeque", "cap": 0, "ptr": 8, "head": 0, "len": 0}
        if replaced_vecs is None:
            replaced_vecs = []
        if raw_quorum is None:
            raw_quorum = []
        if digest_quorum is None:
            digest_quorum = []
        if raw_history is None:
            raw_history = make_btree_map([], "null")
        if raw_history_after is None:
            raw_history_after = make_btree_map([], "null")
        if digest_history is None:
            digest_history = make_btree_map([], "null")
        if digest_history_after is None:
            digest_history_after = make_btree_map([], "null")
        cases.append(
            {
                "id": cid,
                "raw_hash_mode": raw_hash_mode,
                "digest_wm": digest_wm,
                "state_height": state_height,
                "state_round": state_round,
                "state_time": list(state_time),
                "freeze_height": freeze_height,
                "feature_tag": feature_tag,
                "replay_counter": replay_counter,
                "tls_depth": tls_depth,
                "round": round_val,
                "parent_round": parent_round,
                "parent_time": list(parent_time),
                "clock_words": list(clock_words),
                "header_action_count": header_action_count,
                "payload_action_count": payload_action_count,
                "header_rows": header_rows,
                "payload_rows": payload_rows,
                "action_result_len": action_result_len,
                "merged_items": merged_items,
                "map_c_final": map_c_final,
                "replaced_vecs": replaced_vecs,
                "begin_set_height": begin_set_height,
                "end_set_height": end_set_height,
                "end_reset_tls_depth": end_reset_tls_depth,
                "raw_quorum": raw_quorum,
                "digest_quorum": digest_quorum,
                "once_raw": once_raw,
                "once_warn": once_warn,
                "warn_alloc_cap": warn_alloc_cap,
                "fail_alloc_index": fail_alloc_index,
                "raw_history": raw_history,
                "raw_history_after": raw_history_after,
                "raw_btree_drain_steps": raw_btree_drain_steps,
                "digest_history": digest_history,
                "digest_history_after": digest_history_after,
                "digest_btree_drain_steps": digest_btree_drain_steps,
                "vecdeque_search_override": vecdeque_search_override,
                "save_bad_cap": save_bad_cap,
                "post_set_freeze": post_set_freeze,
            }
        )

    def make_hdrs(n: int, base_ptr: int = 0x70000000) -> list[dict]:
        return [{"prefix": hdr_prefix32(i + 1).hex(), "arc_ptr": (base_ptr + i * 0x100) & U64_MAX} for i in range(n)]

    def make_pays(n: int, sentinel_at: int | None = None) -> list:
        rows = []
        for i in range(n):
            if sentinel_at == i:
                rows.append(None)
            else:
                rows.append([0x1000 + i, 0x2000 + i, 0x3000 + i])
        return rows

    def make_merged(keys: list[int | None]) -> list:
        out = []
        for i, k in enumerate(keys):
            if k is None:
                out.append(None)
            else:
                out.append({"key": k, "value": merged_val56(i + 1).hex()})
        return out

    # --- Group A: 6 Ordered Pre-Execution Guards & Precedence ---
    add("a01_guard_freeze_below_state", state_height=100, freeze_height=99)
    add("a02_guard_freeze_below_unsigned", state_height=(1 << 63) + 5, freeze_height=100)
    add("a03_guard_state_frozen_eq", state_height=100, freeze_height=100, round_val=10)
    add("a04_guard_freeze_above_passes", state_height=100, freeze_height=101)
    add("a05_guard_round_eq_parent", round_val=10, parent_round=10, state_round=99)
    add("a06_guard_round_lt_parent", round_val=9, parent_round=10)
    add("a07_guard_round_unsigned_high_passes", round_val=(1 << 63) + 5, parent_round=10)
    add("a08_guard_parent_round_mismatch", state_round=9, parent_round=10, round_val=11, parent_time=(1, 2))
    add("a09_guard_parent_time_w0_mismatch", state_time=(1000, 2000), parent_time=(1001, 2000))
    add("a10_guard_parent_time_w1_mismatch", state_time=(1000, 2000), parent_time=(1000, 2001))
    add("a11_guard_action_count_mismatch", header_action_count=2, payload_action_count=3, feature_tag=0)
    add("a12_guard_features_tag0", feature_tag=0)
    add("a13_guard_features_tag2", feature_tag=2)
    add("a14_guard_features_tag4", feature_tag=4)

    # --- Group B: TLS Block-Depth, Action Zip/Sentinel, OOM, Map Merge/Drop & L1MapIntoIter ---
    add("b01_empty_block_normal", tls_depth=0)
    add("b02_one_action_arc_wrap", header_rows=[{"prefix": hdr_prefix32(1).hex(), "arc_ptr": U64_MAX - 5}], payload_rows=[[7, 8, 9]], action_result_len=1)
    add("b03_three_actions_full", header_rows=make_hdrs(3), payload_rows=make_pays(3), action_result_len=3)
    add("b04_payload_sentinel_at_0", header_rows=make_hdrs(3), payload_rows=make_pays(3, sentinel_at=0))
    add("b05_payload_sentinel_at_1_of_3", header_rows=make_hdrs(3), payload_rows=make_pays(3, sentinel_at=1))
    add("b06_oom_vec_a", header_rows=make_hdrs(2), payload_rows=make_pays(2), fail_alloc_index=0)
    add("b07_oom_vec_b", header_rows=make_hdrs(2), payload_rows=make_pays(2), fail_alloc_index=1)
    add("b08_merged_sentinel_at_0", merged_items=make_merged([None, 5]))
    add("b09_merged_sentinel_at_1_of_3", merged_items=make_merged([10, None, 30]))
    add(
        "b10_merged_replaced_drops_and_dealloc",
        merged_items=make_merged([1, 2, 3, 4]),
        replaced_vecs=[None, {"cap": 0, "len": 0}, {"cap": 0, "len": 2}, {"cap": 4, "len": 3}],
        map_c_final={"kind": "vecdeque", "cap": 8, "ptr": 0x600050000, "head": 2, "len": 4},
    )
    add("b11_map_c_empty_btree_iter", merged_items=make_merged([1]), map_c_final={"kind": "empty_btree"})
    add(
        "b12_map_c_non_empty_btree_iter",
        merged_items=make_merged([1, 2]),
        map_c_final={"kind": "non_empty_btree", "root": 0x600060000, "height": 2, "len": 7},
    )
    add("b13_tls_depth_saturates_u64max", tls_depth=U64_MAX)
    add("b14_tls_depth_saturates_zero_on_dec", tls_depth=0, end_reset_tls_depth=0)
    add("b15_tls_depth_nested_5", tls_depth=5)

    # --- Group C: Replay Mode (raw_hash_mode == Replay) ---
    add("c01_replay_ok_match", raw_hash_mode="replay", state_height=100, end_set_height=101, replay_counter=100, tls_depth=7)
    add(
        "c02_replay_skips_quorum_and_prune",
        raw_hash_mode="replay",
        digest_wm=50,
        state_height=100,
        end_set_height=101,
        replay_counter=100,
        raw_quorum=make_quorum_entries([200, 300]),
        digest_quorum=make_quorum_entries([200, 300]),
    )
    add("c03_replay_counter_wraps_u64max", raw_hash_mode="replay", state_height=100, end_set_height=0, replay_counter=U64_MAX)
    add("c04_replay_height_mismatch_panics", raw_hash_mode="replay", state_height=100, end_set_height=105, replay_counter=100)
    add("c05_replay_freeze_changed", raw_hash_mode="replay", state_height=100, end_set_height=101, replay_counter=100, post_set_freeze=500)

    # --- Group D: Watermarks 1 & 2 (4x-Unroll, Scalar Tail, Unsigned Max, Once, WARN Dealloc, OOM) ---
    add("d01_raw_q_len1_updates_from_none", raw_quorum=make_quorum_entries([42]))
    add("d02_raw_q_len2_ascending", raw_quorum=make_quorum_entries([10, 20]))
    add("d03_raw_q_len4_descending", raw_quorum=make_quorum_entries([40, 30, 20, 10]))
    add("d04_raw_q_len5_unroll_asc", raw_quorum=make_quorum_entries([10, 20, 30, 40, 50]))
    add("d05_raw_q_len6_unroll_desc_rem1", raw_quorum=make_quorum_entries([60, 50, 40, 30, 20, 10]))
    add("d06_raw_q_len9_unroll_zigzag_all_branches", raw_quorum=make_quorum_entries([50, 20, 80, 10, 90, 30, 70, 95, 40]))
    add("d07_raw_q_len9_unroll_alt2", raw_quorum=make_quorum_entries([50, 60, 10, 20, 30, 80, 40, 90, 100]))
    add("d08_raw_q_unsigned_beats_prev", raw_hash_mode=100, raw_quorum=make_quorum_entries([(1 << 63) + 5]))
    add("d09_raw_q_unsigned_preserves_prev", raw_hash_mode=(1 << 63) + 5, raw_quorum=make_quorum_entries([100]))
    add("d10_dig_q_len1_once_both_warn_cap64", raw_quorum=make_quorum_entries([5]), digest_quorum=make_quorum_entries([15]), once_raw=True, once_warn=True, warn_alloc_cap=64)
    add("d11_dig_q_len2_warn_cap0", digest_quorum=make_quorum_entries([10, 20]), warn_alloc_cap=0)
    add("d12_dig_q_len4_copy_unroll_no_rem", digest_quorum=make_quorum_entries([40, 30, 20, 10]))
    add("d13_dig_q_len5_unroll_asc", digest_quorum=make_quorum_entries([10, 20, 30, 40, 50]))
    add("d14_dig_q_len9_unroll_zigzag_all_branches", digest_quorum=make_quorum_entries([50, 20, 80, 10, 90, 30, 70, 95, 40]))
    add("d15_dig_q_len9_unroll_alt2", digest_quorum=make_quorum_entries([50, 60, 10, 20, 30, 80, 40, 90, 100]))
    add("d16_dig_q_unsigned_beats_prev", digest_wm=100, digest_quorum=make_quorum_entries([(1 << 63) + 9]))
    add("d17_dig_q_unsigned_preserves_prev", digest_wm=(1 << 63) + 9, digest_quorum=make_quorum_entries([100]))
    add("d18_dig_q_heights_oom", digest_quorum=make_quorum_entries([10, 20]), fail_alloc_index=0)

    # --- Group E: Local Digest Verification (BTreeMap & VecDeque) + SSE 32-Byte Mismatch ---
    add("e01_btree_null_root_skips", digest_quorum=make_quorum_entries([50]), digest_history=make_btree_map([], "null"))
    add("e02_btree_empty_node_skips", digest_quorum=make_quorum_entries([50]), digest_history=make_btree_map([], "empty_node"))
    add("e03_btree_leaf1_hit_and_misses", digest_quorum=make_quorum_entries([10, 50, 90]), digest_history=make_btree_map([50], "leaf"))
    leaf11 = [10 * i for i in range(1, 12)]
    add("e04_btree_leaf11_first_mid_last_misses", digest_quorum=make_quorum_entries([5, 10, 60, 110, 120]), digest_history=make_btree_map(leaf11, "leaf"))
    m29 = [10 * i for i in range(1, 30)]
    add(
        "e05_btree_2lvl_left_sep_mid_rightmost_misses",
        digest_quorum=make_quorum_entries([5, m29[0], m29[4], m29[12], m29[24], m29[28], 500]),
        digest_history=make_btree_map(m29, "two_level"),
    )
    m26 = [10 * i for i in range(2, 28)]
    add(
        "e06_btree_3lvl_rootsep_midsep_deepleft_deepright_misses",
        digest_quorum=make_quorum_entries([5, m26[0], m26[8], m26[11], m26[25], 500]),
        digest_history=make_btree_map(m26, "three_level"),
    )
    add("e07_vecdeque_not_found", digest_quorum=make_quorum_entries([999]), digest_history=make_deque_map(4, 0, [10, 20, 30]))
    add(
        "e08_vecdeque_oob_idx_ignored",
        digest_quorum=make_quorum_entries([20]),
        digest_history=make_deque_map(4, 0, [10, 20]),
        vecdeque_search_override={"20": 2},
    )
    add("e09_vecdeque_hit_no_wrap", digest_quorum=make_quorum_entries([20]), digest_history=make_deque_map(4, 1, [10, 20, 30]))
    add("e10_vecdeque_hit_wrap_around", digest_quorum=make_quorum_entries([30]), digest_history=make_deque_map(4, 3, [10, 20, 30]))
    # SSE 32-byte mismatch across low/high lanes + save_bad_cap == 0 and != 0
    base_d = digest32(50)
    add(
        "e11_mismatch_byte0_cap0",
        digest_quorum=make_quorum_entries([50], {50: flip_digest_byte(base_d, 0, 0x80)}),
        digest_history=make_btree_map([50], "leaf"),
        save_bad_cap=0,
    )
    add(
        "e12_mismatch_byte15_cap48",
        digest_quorum=make_quorum_entries([50], {50: flip_digest_byte(base_d, 15, 0x01)}),
        digest_history=make_btree_map([50], "leaf"),
        save_bad_cap=48,
    )
    add(
        "e13_mismatch_byte16_high_lane",
        digest_quorum=make_quorum_entries([50], {50: flip_digest_byte(base_d, 16, 0x40)}),
        digest_history=make_deque_map(4, 3, [40, 50, 60]),
        save_bad_cap=32,
    )
    add(
        "e14_mismatch_byte31_high_lane",
        digest_quorum=make_quorum_entries([50], {50: flip_digest_byte(base_d, 31, 0x01)}),
        digest_history=make_btree_map([50], "leaf"),
    )

    # --- Group F: History Pruning (BTree null/non-null & VecDeque cap 0/non-zero) + freeze_changed 5-Cell Matrix ---
    add(
        "f01_prune_both_btree_nonnull_multi_drain",
        raw_hash_mode=50,
        digest_wm=60,
        raw_history=make_btree_map([10, 20], "leaf"),
        raw_history_after=make_btree_map([55, 65], "leaf"),
        raw_btree_drain_steps=3,
        digest_history=make_btree_map([10, 20, 30], "leaf"),
        digest_history_after=make_btree_map([70, 80], "leaf"),
        digest_btree_drain_steps=2,
    )
    add(
        "f02_prune_both_btree_null_root",
        raw_hash_mode=50,
        digest_wm=60,
        raw_history=make_btree_map([], "null"),
        raw_history_after=make_deque_map(4, 1, [51]),
        digest_history=make_btree_map([], "null"),
        digest_history_after=make_deque_map(4, 2, [61]),
    )
    add(
        "f03_prune_both_vecdeque_cap0_no_dealloc",
        raw_hash_mode=50,
        digest_wm=60,
        raw_history=make_deque_map(0, 0, []),
        digest_history=make_deque_map(0, 0, []),
    )
    add(
        "f04_prune_both_vecdeque_nonzero_dealloc",
        raw_hash_mode=50,
        digest_wm=60,
        raw_history=make_deque_map(7, 0, [10]),
        raw_history_after=make_deque_map(5, 3, [52, 53]),
        digest_history=make_deque_map(9, 0, [20]),
        digest_history_after=make_deque_map(6, 4, [62, 63]),
    )
    add(
        "f05_prune_u64max_saturating_cutoff",
        raw_hash_mode=U64_MAX,
        digest_wm=U64_MAX,
        raw_history=make_btree_map([], "null"),
        digest_history=make_btree_map([], "null"),
    )
    add("f06_freeze_none_to_none", freeze_height=None, post_set_freeze=None)
    add("f07_freeze_none_to_some", freeze_height=None, post_set_freeze=500)
    add("f08_freeze_some_to_none", freeze_height=500, post_set_freeze="none")
    add("f09_freeze_some_to_same", freeze_height=500, post_set_freeze=500)
    add("f10_freeze_some_to_diff", freeze_height=500, post_set_freeze=600)

    return cases


def reference_model(case: dict) -> dict:
    """Independent Python oracle matching src/node115-abci/src/apply_block_115.rs."""
    events: list[dict] = [{"op": "entry_clock", "clock_id": 1}]
    raw_mode = case["raw_hash_mode"]
    dig_wm = case["digest_wm"]
    st_h = case["state_height"]
    st_r = case["state_round"]
    st_t = list(case["state_time"])
    init_freeze = case["freeze_height"]
    cur_freeze = init_freeze
    replay_ctr = case["replay_counter"]
    tls = case["tls_depth"]
    cur_raw_hist = history_map_summary_from_spec(case["raw_history"])
    cur_dig_hist = history_map_summary_from_spec(case["digest_history"])

    def panicked(kind: str, detail: dict) -> dict:
        return {
            "outcome": "panicked",
            "panic": {"kind": kind, **detail},
            "halt": None,
            "ret": None,
            "post_raw_hash_mode": raw_mode,
            "post_digest_wm": dig_wm,
            "post_state_height": st_h,
            "post_state_round": st_r,
            "post_state_time": st_t,
            "post_freeze_height": cur_freeze,
            "post_feature_tag": case["feature_tag"],
            "post_tls_depth": tls,
            "post_replay_counter": replay_ctr,
            "post_raw_history": cur_raw_hist,
            "post_digest_history": cur_dig_hist,
            "events": events,
        }

    # Stage 1: 6 ordered guards
    if init_freeze is not None:
        if init_freeze < st_h:
            return panicked("freeze_height_below_state", {"freeze_height": init_freeze, "state_height": st_h})
        if init_freeze == st_h:
            return panicked("state_frozen", {"height": st_h})
    if case["round"] <= case["parent_round"]:
        return panicked("non_advancing_round", {"round": case["round"], "parent_round": case["parent_round"]})
    if st_r != case["parent_round"]:
        return panicked("parent_round_mismatch", {"state_round": st_r, "parent_round": case["parent_round"]})
    if st_t != case["parent_time"]:
        return panicked("parent_time_mismatch", {"state_time": st_t, "parent_time": case["parent_time"]})
    if case["header_action_count"] != case["payload_action_count"]:
        return panicked(
            "action_count_mismatch",
            {"header_actions": case["header_action_count"], "payload_actions": case["payload_action_count"]},
        )
    if case["feature_tag"] != 3:
        return panicked("features_not_ok", {"actual": case["feature_tag"]})

    # Stage 2: TLS depth & begin_block
    entered_replay = raw_mode == "replay"
    if not entered_replay:
        before = tls
        tls = U64_MAX if tls == U64_MAX else tls + 1
        events.append({"op": "tls_depth_inc", "before": before, "after": tls})
    events.append(
        {
            "op": "begin_block",
            "clock_words": list(case["clock_words"]),
            "round": case["round"],
            "is_replay": entered_replay,
        }
    )
    if case["begin_set_height"] is not None:
        st_h = case["begin_set_height"]

    # Stage 3: Pre-alloc & zip
    n = case["header_action_count"]
    alloc_idx = 0
    if n != 0:
        sz_a = (n << 5) & U64_MAX
        events.append({"op": "alloc", "bytes": sz_a})
        if case["fail_alloc_index"] == alloc_idx:
            return panicked("alloc_error", {"align": 8, "size": sz_a})
        alloc_idx += 1
        sz_b = (n * 40) & U64_MAX
        events.append({"op": "alloc", "bytes": sz_b})
        if case["fail_alloc_index"] == alloc_idx:
            return panicked("alloc_error", {"align": 8, "size": sz_b})
        alloc_idx += 1

    vec_a = []
    vec_b = []
    for i in range(n):
        p = case["payload_rows"][i]
        if p is None:
            break
        h = case["header_rows"][i]
        vec_b.append({"index": i, "prefix": h["prefix"]})
        vec_a.append({"data_ptr": (h["arc_ptr"] + 0x10) & U64_MAX, "payload_words": list(p)})
    events.append({"op": "drop_payload_iter", "processed": len(vec_a)})
    events.append({"op": "apply_actions", "inputs": vec_a})

    # Stage 4: zip_action_results, map_c, after_actions
    events.append({"op": "zip_action_results", "indexed_headers": vec_b, "result_len": case["action_result_len"]})
    map_state = {"kind": "vecdeque", "cap": 0, "ptr": 8, "head": 0, "len": 0}
    consumed = 0
    insert_i = 0
    for item in case["merged_items"]:
        consumed += 1
        if item is None:
            break
        events.append({"op": "map_insert", "key": item["key"], "value": item["value"]})
        map_state = dict(case["map_c_final"])
        rep = case["replaced_vecs"][insert_i] if insert_i < len(case["replaced_vecs"]) else None
        insert_i += 1
        if rep is not None:
            for k in range(rep["len"]):
                events.append({"op": "drop_replaced_elem", "index": k})
            if rep["cap"] != 0:
                events.append({"op": "dealloc_replaced_vec", "bytes": (rep["cap"] << 6) & U64_MAX})
    events.append({"op": "drop_merged_iter", "consumed": consumed})
    tag = 0 if map_state["kind"] == "empty_btree" else (1 if map_state["kind"] == "non_empty_btree" else 2)
    events.append({"op": "after_actions", "iter_tag": tag, "map_state": map_state})

    # Stage 5: end_block & TLS dec
    events.append({"op": "end_block", "is_replay": entered_replay})
    if case["end_set_height"] is not None:
        st_h = case["end_set_height"]
    if case["end_reset_tls_depth"] is not None:
        tls = case["end_reset_tls_depth"]
    if not entered_replay:
        before = tls
        tls = 0 if tls == 0 else tls - 1
        events.append({"op": "tls_depth_dec", "before": before, "after": tls})

    # Stage 6: Replay vs normal quorum/digest/prune
    if entered_replay:
        replay_ctr = (replay_ctr + 1) & U64_MAX
        if st_h != replay_ctr:
            return panicked("replay_height_mismatch", {"state_height": st_h, "replay_counter": replay_ctr})
    else:
        if case["raw_quorum"]:
            if case["once_raw"]:
                events.append({"op": "once_raw_quorum"})
            bmax = max(q["height"] for q in case["raw_quorum"])
            if raw_mode == "none" or bmax >= raw_mode:
                raw_mode = bmax

        if case["digest_quorum"]:
            hbytes = (len(case["digest_quorum"]) << 3) & U64_MAX
            events.append({"op": "alloc", "bytes": hbytes})
            if case["fail_alloc_index"] == alloc_idx:
                return panicked("alloc_error", {"align": 8, "size": hbytes})
            alloc_idx += 1
            heights = [q["height"] for q in case["digest_quorum"]]
            events.append({"op": "utc_now_warn"})
            if case["once_warn"]:
                events.append({"op": "once_warn_logger"})
            events.append({"op": "warn_quorum", "heights": heights})
            if case["warn_alloc_cap"] is not None and case["warn_alloc_cap"] != 0:
                events.append({"op": "dealloc_warn_timestamp", "bytes": case["warn_alloc_cap"]})

            bmax = max(heights)
            if dig_wm is None or bmax >= dig_wm:
                dig_wm = bmax

            for q in case["digest_quorum"]:
                events.append({"op": "record_quorum_digest", "height": q["height"], "digest": q["digest"]})
            events.append({"op": "dealloc_quorum_heights", "bytes": hbytes})

            dh = case["digest_history"]
            dh_map = {h: d for h, d in dh["entries"]}
            for q in case["digest_quorum"]:
                qh = q["height"]
                if dh["kind"] == "btree":
                    local_d = dh_map.get(qh) if dh["tree_kind"] != "null" else None
                else:
                    ov = case.get("vecdeque_search_override")
                    if ov is not None and str(qh) in ov:
                        found = ov[str(qh)]
                    else:
                        found = next((i for i, (eh, _) in enumerate(dh["entries"]) if eh == qh), None)
                    events.append({"op": "vecdeque_search", "height": qh, "found": found})
                    local_d = dh["entries"][found][1] if (found is not None and found < len(dh["entries"])) else None
                if local_d is not None and local_d != q["digest"]:
                    events.append(
                        {
                            "op": "save_bad_abci_state",
                            "evm_db_path": "/tmp/evm_db_bad_abci_digest",
                            "state_path": "/tmp/abci_state_bad_abci_digest.rmp",
                            "flag": 1,
                        }
                    )
                    if case["save_bad_cap"] != 0:
                        events.append({"op": "dealloc_save_bad_result", "bytes": case["save_bad_cap"]})
                    return panicked(
                        "digest_mismatch",
                        {
                            "quorum_height": qh,
                            "computed_digest": local_d,
                            "quorum_digest": q["digest"],
                            "state_height": st_h,
                        },
                    )

        if raw_mode != "none":
            cutoff = U64_MAX if raw_mode == U64_MAX else raw_mode + 1
            events.append({"op": "split_off_raw_history", "cutoff": cutoff})
            if case["raw_history"]["kind"] == "btree":
                events.append({"op": "drain_raw_history_btree", "steps": case["raw_btree_drain_steps"]})
            elif case["raw_history"]["cap"] != 0:
                events.append({"op": "dealloc_raw_history_deque", "bytes": (case["raw_history"]["cap"] * 40) & U64_MAX})
            cur_raw_hist = history_map_summary_from_spec(case["raw_history_after"])

        if dig_wm is not None:
            cutoff = U64_MAX if dig_wm == U64_MAX else dig_wm + 1
            events.append({"op": "split_off_digest_history", "cutoff": cutoff})
            if case["digest_history"]["kind"] == "btree":
                events.append({"op": "drain_digest_history_btree", "steps": case["digest_btree_drain_steps"]})
            elif case["digest_history"]["cap"] != 0:
                events.append(
                    {"op": "dealloc_digest_history_deque", "bytes": (case["digest_history"]["cap"] * 40) & U64_MAX}
                )
            cur_dig_hist = history_map_summary_from_spec(case["digest_history_after"])

    # Stage 7: post_apply_block & freeze_changed
    events.append({"op": "post_apply_block"})
    if case["post_set_freeze"] is not None:
        cur_freeze = None if case["post_set_freeze"] == "none" else case["post_set_freeze"]

    return {
        "outcome": "ok",
        "panic": None,
        "halt": None,
        "ret": {
            "begin_block_out": fixed_bytes(0x11, 24).hex(),
            "action_summary_out": fixed_bytes(0x22, 24).hex(),
            "end_block_prefix": fixed_bytes(0x33, 24).hex(),
            "end_block_raw_quorum_len": len(case["raw_quorum"]),
            "end_block_digest_quorum_len": len(case["digest_quorum"]),
            "post_apply_out": fixed_bytes(0x44, 128).hex(),
            "freeze_changed": init_freeze != cur_freeze,
        },
        "post_raw_hash_mode": raw_mode,
        "post_digest_wm": dig_wm,
        "post_state_height": st_h,
        "post_state_round": st_r,
        "post_state_time": st_t,
        "post_freeze_height": cur_freeze,
        "post_feature_tag": case["feature_tag"],
        "post_tls_depth": tls,
        "post_replay_counter": replay_ctr,
        "post_raw_history": cur_raw_hist,
        "post_digest_history": cur_dig_hist,
        "events": events,
    }


# 22 surgical GNU-objdump-verified ELF byte-patch mutation controls across 0x5a04e40.
# Every single mutant MUST terminate cleanly (outcome in ("ok", "panicked"), fault_kills=0)
# and be killed purely semantically!
ELF_MUTANTS = (
    ("M01_guard_freeze_below_unsigned", 0x5A04EDE, 1, 0x82, 0x8C, "a02_guard_freeze_below_unsigned", "jb", "jl"),
    ("M02_guard_state_frozen_eq",       0x5A04EE4, 1, 0x84, 0x85, "a03_guard_state_frozen_eq", "je", "jne"),
    ("M03_guard_round_gt_parent",       0x5A04EED, 1, 0x86, 0x8E, "a07_guard_round_unsigned_high_passes", "jbe", "jle"),
    ("M04_guard_parent_round_eq",       0x5A04EFF, 1, 0x85, 0x84, "a08_guard_parent_round_mismatch", "jne", "je"),
    ("M05_guard_parent_time_w0",        0x5A04F1A, 1, 0x85, 0x84, "a09_guard_parent_time_w0_mismatch", "jne", "je"),
    ("M06_guard_parent_time_w1",        0x5A04F23, 1, 0x85, 0x84, "a10_guard_parent_time_w1_mismatch", "jne", "je"),
    ("M07_guard_action_count_eq",       0x5A04F4C, 1, 0x85, 0x84, "a11_guard_action_count_mismatch", "jne", "je"),
    ("M08_guard_features_tag_3",        0x5A04F52, 6, 0x03, 0x04, "a14_guard_features_tag4", ",0x3", ",0x4"),
    ("M09_tls_inc_saturating_cmovne",   0x5A04FAB, 2, 0x45, 0x44, "b13_tls_depth_saturates_u64max", "cmovne", "cmove"),
    ("M10_action_arc_offset_0x10",      0x5A05245, 3, 0x10, 0x18, "b02_one_action_arc_wrap", "0x10", "0x18"),
    ("M11_payload_sentinel_je",         0x5A051A6, 1, 0x84, 0x85, "b05_payload_sentinel_at_1_of_3", "je", "jne"),
    ("M12_merged_sentinel_je",          0x5A053D1, 1, 0x84, 0x85, "b09_merged_sentinel_at_1_of_3", "je", "jne"),
    ("M13_replaced_vec_dealloc_gate",   0x5A05489, 1, 0x84, 0x85, "b10_merged_replaced_drops_and_dealloc", "je", "jne"),
    ("M14_map_c_iter_tag_2",            0x5A0550C, 1, 0x02, 0x01, "b01_empty_block_normal", "0x2", "0x1"),
    ("M15_replay_mode_branch_cmp2",     0x5A055F2, 4, 0x02, 0x01, "c01_replay_ok_match", ",0x2", ",0x1"),
    ("M16_replay_height_eq_branch",     0x5A0561D, 1, 0x84, 0x85, "c04_replay_height_mismatch_panics", "je", "jne"),
    ("M17_raw_wm_unsigned_setb",        0x5A0578A, 2, 0x92, 0x9C, "d08_raw_q_unsigned_beats_prev", "setb", "setl"),
    ("M18_dig_wm_unsigned_setb",        0x5A05BF6, 2, 0x92, 0x9C, "d16_dig_q_unsigned_beats_prev", "setb", "setl"),
    ("M19_sse_digest_eq_mask_0xffff",   0x5A05D23, 1, 0xFF, 0xFE, "e03_btree_leaf1_hit_and_misses", "0xffff", "0xfffe"),
    ("M20_vecdeque_wrap_cmovae",        0x5A05E21, 2, 0x43, 0x42, "e10_vecdeque_hit_wrap_around", "cmovae", "cmovb"),
    ("M21_prune_cutoff_sat_add1",       0x5A05827, 2, 0x45, 0x44, "f05_prune_u64max_saturating_cutoff", "cmovne", "cmove"),
    ("M22_freeze_changed_setne",        0x5A05FFA, 1, 0x95, 0x94, "f10_freeze_some_to_diff", "setne", "sete"),
)


def disasm_raw_insn(objdump: str, raw: bytes) -> str:
    with tempfile.NamedTemporaryFile(suffix=".bin") as f:
        f.write(raw)
        f.flush()
        out = subprocess.check_output(
            [objdump, "-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel", "--insn-width=16", f.name],
            text=True,
        )
    insns = [ln.strip() for ln in out.splitlines() if re.match(r"^\s*[0-9a-f]+:\s", ln)]
    require(len(insns) == 1, f"expected single decoded instruction for {raw.hex()}, got {insns}")
    return insns[0]


def run_elf_mutants(
    img: X.Image,
    rel: dict[int, int],
    by_id: dict[str, dict],
    baselines: dict[str, dict],
) -> None:
    objdump = find_gnu_tool("objdump")
    objdump_ok = 0
    semantic_kills = 0
    fault_kills = 0

    for name, insn_va, byte_off, exp_b, pat_b, cid, orig_sub, mut_sub in ELF_MUTANTS:
        insn = X.decode(lambda va, n: img.blob[img.offset(va) : img.offset(va) + n], insn_va)
        raw = bytearray(img.blob[img.offset(insn_va) : img.offset(insn_va) + insn.size])
        patch_va = insn_va + byte_off
        require(raw[byte_off] == exp_b, f"{name}: at {hex(patch_va)} got {raw[byte_off]:02x} != {exp_b:02x}")
        mut_raw = bytearray(raw)
        mut_raw[byte_off] = pat_b

        d_orig = disasm_raw_insn(objdump, bytes(raw))
        d_mut = disasm_raw_insn(objdump, bytes(mut_raw))
        require(orig_sub in d_orig, f"{name}: orig objdump missing {orig_sub!r}: {d_orig}")
        require(mut_sub in d_mut, f"{name}: mut objdump missing {mut_sub!r}: {d_mut}")
        objdump_ok += 1

        case = by_id[cid]
        base = baselines[cid]
        mut_res = run_case(img, rel, case, patches={patch_va: pat_b})
        if mut_res["outcome"] == "halt":
            fault_kills += 1
            raise AssertionError(f"ELF mutant {name} faulted (Halt) instead of semantic kill: {mut_res}")
        require(mut_res != base, f"ELF mutant {name} SURVIVED on witness {cid}!")
        semantic_kills += 1
        print(
            f"ELF_MUTANT {name:34s} va={hex(patch_va)} {exp_b:02x}->{pat_b:02x} "
            f"case={cid} KILLED (semantic)"
        )

    require(fault_kills == 0, f"expected fault_kills=0, got {fault_kills}")
    require(objdump_ok == len(ELF_MUTANTS), f"objdump_verified mismatch: {objdump_ok}/{len(ELF_MUTANTS)}")
    print(
        f"ELF_MUTANTS_OK killed={semantic_kills}/{len(ELF_MUTANTS)} "
        f"fault_kills={fault_kills} objdump_verified={objdump_ok}/{len(ELF_MUTANTS)}"
    )


RUST_MUTANTS = (
    (
        "R01_freeze_below_skips_check",
        "        if freeze_height < engine.state_height {\n",
        "        if false && freeze_height < engine.state_height {\n",
    ),
    (
        "R02_state_frozen_skips_eq",
        "        if freeze_height == engine.state_height {\n",
        "        if false && freeze_height == engine.state_height {\n",
    ),
    (
        "R03_round_ge_instead_of_gt",
        "    if input.round <= input.parent_round {\n",
        "    if input.round < input.parent_round {\n",
    ),
    (
        "R04_features_tag_allows_4",
        "    if engine.feature_tag != REQUIRED_CHAIN_TAG {\n",
        "    if engine.feature_tag != REQUIRED_CHAIN_TAG && engine.feature_tag != 4 {\n",
    ),
    (
        "R05_tls_inc_wrapping",
        "        let after = before.saturating_add(1);\n",
        "        let after = before.wrapping_add(1);\n",
    ),
    (
        "R06_tls_dec_wrapping",
        "        let after = before.saturating_sub(1);\n",
        "        let after = before.wrapping_sub(1);\n",
    ),
    (
        "R07_action_arc_offset_wrong",
        "            data_ptr: hdr.arc_ptr.wrapping_add(ACTION_ARC_DATA_OFFSET),\n",
        "            data_ptr: hdr.arc_ptr.wrapping_add(0x18),\n",
    ),
    (
        "R08_payload_sentinel_continues",
        "        let Some(payload_words) = input.payload_rows[idx] else {\n            break;\n        };\n",
        "        let Some(payload_words) = input.payload_rows[idx] else {\n            continue;\n        };\n",
    ),
    (
        "R09_merged_sentinel_continues",
        "        let Some(entry) = maybe_entry else {\n            break;\n        };\n",
        "        let Some(entry) = maybe_entry else {\n            continue;\n        };\n",
    ),
    (
        "R10_replay_skips_height_assert",
        "        if post_end_height != engine.replay_counter {\n",
        "        if false && post_end_height != engine.replay_counter {\n",
    ),
    (
        "R11_raw_wm_signed_compare",
        "            Self::Some(prev) if batch_max < prev => {}\n",
        "            Self::Some(prev) if (batch_max as i64) < (prev as i64) => {}\n",
    ),
    (
        "R12_digest_mismatch_ignored",
        "                if let Some(computed_digest) = local_digest\n                    && computed_digest != entry.digest\n",
        "                if let Some(computed_digest) = local_digest\n                    && (false && computed_digest != entry.digest)\n",
    ),
    (
        "R13_prune_cutoff_wrapping",
        "            let cutoff = wm.saturating_add(1);\n            events.push(ApplyBlockCallEvent115::SplitOffRawHistory { cutoff });\n",
        "            let cutoff = wm.wrapping_add(1);\n            events.push(ApplyBlockCallEvent115::SplitOffRawHistory { cutoff });\n",
    ),
    (
        "R14_freeze_changed_inverted",
        "    let freeze_changed = initial_freeze != engine.freeze_height;\n",
        "    let freeze_changed = initial_freeze == engine.freeze_height;\n",
    ),
    (
        "R15_raw_history_not_updated",
        "            engine.raw_history = split.kept;\n",
        "            let _ = split.kept;\n",
    ),
    (
        "R16_digest_history_not_updated",
        "            engine.digest_history = split.kept;\n",
        "            let _ = split.kept;\n",
    ),
)


def run_rust_mutants() -> None:
    lib_rs = (ROOT / "src" / "node115-abci" / "src" / "lib.rs").read_text()
    test_rs = TEST_RS.read_text()
    require("#![forbid(unsafe_code)]" in lib_rs, "missing #![forbid(unsafe_code)] in src/node115-abci/src/lib.rs")
    require("#![forbid(unsafe_code)]" in test_rs, f"missing #![forbid(unsafe_code)] in {TEST_RS}")

    orig = APPLY_BLOCK_RS.read_text()
    for name, old, _ in RUST_MUTANTS:
        require(orig.count(old) == 1, f"Rust mutant {name} target not unique (count={orig.count(old)})")

    with tempfile.TemporaryDirectory(prefix="apply_block_mutants_") as td:
        tmp = pathlib.Path(td)
        tmp_src = tmp / "src"
        tmp_src.mkdir()
        tmp_abci = tmp_src / "node115-abci"
        shutil.copytree(
            ROOT / "src" / "node115-abci",
            tmp_abci,
            ignore=shutil.ignore_patterns("target"),
        )
        for entry in sorted((ROOT / "src").iterdir()):
            if entry.name != "node115-abci":
                (tmp_src / entry.name).symlink_to(entry)
        (tmp / "research").symlink_to(ROOT / "research")

        tmp_rs = tmp_abci / "src" / "apply_block_115.rs"
        cmd = [
            "cargo",
            "test",
            "--offline",
            "--locked",
            "--manifest-path",
            str(tmp_abci / "Cargo.toml"),
            "--test",
            "apply_block_emulation_115",
        ]
        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = str(tmp / "target")

        base = subprocess.run(cmd, cwd=tmp, env=env, capture_output=True, text=True)
        require(
            base.returncode == 0 and "test result: ok." in base.stdout,
            f"Baseline Rust test failed: rc={base.returncode}\n{base.stdout}\n{base.stderr}",
        )
        print("RUST_BASELINE rc=0 test result: ok.")

        for name, old, new in RUST_MUTANTS:
            tmp_rs.write_text(orig.replace(old, new, 1))
            proc = subprocess.run(cmd, cwd=tmp, env=env, capture_output=True, text=True)
            combined = proc.stdout + "\n" + proc.stderr
            require(
                proc.returncode == 101 and "test result: FAILED." in combined,
                f"Rust mutant {name} NOT killed properly: rc={proc.returncode}\n{combined}",
            )
            print(f"RUST_MUTANT {name:34s} rc=101 test result: FAILED. KILLED")

    require(APPLY_BLOCK_RS.read_text() == orig, "tracked apply_block_115.rs changed unexpectedly")
    print(f"RUST_MUTANTS_OK {len(RUST_MUTANTS)}/{len(RUST_MUTANTS)} killed")


def main() -> int:
    if not __debug__:
        raise SystemExit("ERROR: run without -O so all verification assertions execute")
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="write vectors.jsonl")
    ap.add_argument("--check", action="store_true", help="verify vectors.jsonl + anchors + ELF & Rust mutants")
    ap.add_argument("--rust-mutants", action="store_true", help="run only isolated Rust mutation controls")
    ap.add_argument("--skip-rust-mutants", action="store_true", help="skip Rust mutation controls during --write/--check")
    args = ap.parse_args()

    if args.rust_mutants:
        run_rust_mutants()
        return 0

    img = X.load_image()
    rel = img.relative()
    print(f"TARGET artifacts/node/115/hl-node sha256={X.SHA256}")
    verify_static_anchors(img)

    cases = build_cases()
    by_id = {c["id"]: c for c in cases}

    mach = X.Machine(img)
    reached: set[int] = set()
    baselines: dict[str, dict] = {}
    lines: list[str] = []
    counts = {"ok": 0, "panicked": 0}
    poison_checked = 0

    for case in cases:
        mach.seen = set()
        r_a5 = run_case(img, rel, case, poison=0xA5, machine=mach)
        reached |= mach.seen
        require(r_a5["outcome"] != "halt", f"Emulator Halt on {case['id']}: {r_a5}")

        # Caller-buffer poison independence across 0xA5 / 0x00 / 0xCC
        r_00 = run_case(img, rel, case, poison=0x00, machine=mach)
        r_cc = run_case(img, rel, case, poison=0xCC, machine=mach)
        require(r_a5 == r_00 == r_cc, f"Poison dependence on {case['id']}:\n  A5={r_a5}\n  00={r_00}\n  CC={r_cc}")
        poison_checked += 1

        want = reference_model(case)
        require(r_a5 == want, f"Mismatch vs reference model on {case['id']}:\n  got ={r_a5}\n  want={want}")

        baselines[case["id"]] = r_a5
        counts[r_a5["outcome"]] += 1
        rec = {"case": case, "observed": r_a5}
        lines.append(json.dumps(rec, sort_keys=True, separators=(",", ":")))

    # Coverage verification: 100% of reachable non-pad/non-unwind insns in 0x5a04e40!
    lo, hi = img.exact_fde(VA_PRIMARY)
    all_insns = X.decode_range(img, lo, hi)
    unwind_vas = {r.va for r in all_insns if r.va >= UNWIND_START_VA}
    excluded = unwind_vas | DEAD_PAD_NOP_VAS | POST_DIVERGE_VAS | DEAD_PREALLOC_GROW_VAS
    reachable = [r.va for r in all_insns if r.va not in excluded]
    hit = [va for va in reachable if va in reached]
    missed = [hex(va) for va in reachable if va not in reached]
    require(len(missed) == 0, f"0x5a04e40 missed reachable insns ({len(missed)}): {missed}")
    print(
        f"COVERAGE primary {hex(VA_PRIMARY)} reachable={len(hit)}/{len(reachable)} "
        f"(total={len(hit)}/{len(all_insns)}, "
        f"excluded={len(unwind_vas)}_unwind+{len(DEAD_PAD_NOP_VAS)}_pad+"
        f"{len(POST_DIVERGE_VAS)}_post_diverge+{len(DEAD_PREALLOC_GROW_VAS)}_dead_grow)"
    )

    print(
        f"EMULATION vectors={len(cases)} ok={counts['ok']} panicked={counts['panicked']} "
        f"poison_independence={poison_checked}/{len(cases)} (0xA5/0x00/0xCC)"
    )

    payload = "\n".join(lines) + "\n"
    vec_sha = hashlib.sha256(payload.encode()).hexdigest()
    if args.write:
        VECTORS_PATH.write_text(payload)
        print(f"WROTE vectors.jsonl sha256={vec_sha}")
    else:
        require(VECTORS_PATH.is_file(), f"missing {VECTORS_PATH}")
        committed = VECTORS_PATH.read_text()
        require(committed == payload, "vectors.jsonl mismatch vs live #115 emulation")
        print(f"VECTORS_OK count={len(cases)} sha256={vec_sha}")

    run_elf_mutants(img, rel, by_id, baselines)
    if not args.skip_rust_mutants:
        run_rust_mutants()
        print(
            f"ALL_OK vectors={len(cases)} elf_mutants={len(ELF_MUTANTS)}/{len(ELF_MUTANTS)} "
            f"fault_kills=0 objdump_verified={len(ELF_MUTANTS)}/{len(ELF_MUTANTS)} "
            f"rust_mutants={len(RUST_MUTANTS)}/{len(RUST_MUTANTS)}"
        )
    else:
        print(
            f"ALL_OK vectors={len(cases)} elf_mutants={len(ELF_MUTANTS)}/{len(ELF_MUTANTS)} "
            f"fault_kills=0 objdump_verified={len(ELF_MUTANTS)}/{len(ELF_MUTANTS)}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
