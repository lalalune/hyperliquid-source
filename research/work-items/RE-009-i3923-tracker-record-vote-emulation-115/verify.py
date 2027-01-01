#!/usr/bin/env python3
"""RE-009 #3923: Offline #115 emulation of tracker_record_vote twins 0x27606d0 / 0x2760bc0.

Executes pinned Linux x86-64 node #115 machine code inside the shared offline interpreter
tools/x86_115.py (the captured binary is never executed; its bytes are read as data after
SHA-256 authentication):

  - Primary twin A:  [0x27606d0, 0x2760bbc) (1,260 B, 260 insns; report code 10)
  - Primary twin B:  [0x2760bc0, 0x27610ac) (1,260 B, 260 insns; report code 11)
  - Companion tail A: [0x27605d0, 0x27606cd) (253 B, 60 insns; watermark/schedule/seal/prune)
  - Companion tail B: [0x27604d0, 0x27605cd) (253 B, 60 insns; watermark/schedule/seal/prune)

Usage:
    python3 -B research/work-items/RE-009-i3923-tracker-record-vote-emulation-115/verify.py --check
    python3 -B research/work-items/RE-009-i3923-tracker-record-vote-emulation-115/verify.py --write
    python3 -B research/work-items/RE-009-i3923-tracker-record-vote-emulation-115/verify.py --rust-mutants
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
RECORD_VOTE_RS = ROOT / "src" / "node115-abci" / "src" / "hash_signature_tracker" / "record_vote.rs"
TEST_RS = ROOT / "src" / "node115-abci" / "tests" / "tracker_record_vote_emulation_115.rs"

VA_TWIN_A = 0x27606D0
VA_TWIN_B = 0x2760BC0
VA_TAIL_A = 0x27605D0
VA_TAIL_B = 0x27604D0

SOURCE_PATH = b"l1/src/abci/hash_signature_tracker.rs"
U64_MAX = (1 << 64) - 1
NONE_PRIOR_NICHE = 1 << 63
NONE_OLD_NICHE = (1 << 63) + 1
OK_TAG = 0x01A2
ERR_TAG = 0x0095
PRUNE_WINDOW = 50_000
ONCE_STATE_VA = 0x64F01D8
ONCE_CLOSURE_VA = 0x64F01C0
ONCE_ARG4_VA = 0x63FE250
ONCE_ARG5_VA = 0x63FE278

EXPECTED_FDES = (
    ("tracker_record_vote_a", 0x27606D0, 0x2760BBC),
    ("tracker_record_vote_b", 0x2760BC0, 0x27610AC),
    ("watermark_step_a", 0x27605D0, 0x27606CD),
    ("watermark_step_b", 0x27604D0, 0x27605CD),
    ("prior_lookup_a", 0x2BAFCE0, 0x2BAFF7A),
    ("prior_lookup_b", 0x2BAFF80, 0x2BB021A),
    ("insert_a", 0x28AEAC0, 0x28B02A9),
    ("insert_b", 0x28B2F10, 0x28B46F9),
    ("drop_check", 0x277E390, 0x277E683),
    ("drop_old", 0x277D220, 0x277D38A),
    ("schedule_insert", 0x2DAF740, 0x2DAFC0D),
    ("prune_a", 0x28AC490, 0x28ACECB),
    ("prune_b", 0x28ACED0, 0x28AD90B),
    ("predicate", 0x3C3A3F0, 0x3C3A6F2),
    ("recover", 0x3C3D240, 0x3C3D47D),
    ("check", 0x36CA5B0, 0x36CA93B),
    ("report", 0x4524E40, 0x4524FB1),
    ("inline_sibling_a", 0x5AFA7F0, 0x5AFADC3),
    ("inline_sibling_b", 0x5AFADD0, 0x5AFB3A3),
)

EXPECTED_RELATIVE_SLOTS = (
    ("predicate", 0x64E6470, 0x3C3A3F0),
    ("recover", 0x64E4F18, 0x3C3D240),
    ("check", 0x64E6478, 0x36CA5B0),
    ("report", 0x64E4EA8, 0x4524E40),
    ("dealloc", 0x64DF4A0, 0x635DE30),
    ("once", 0x64DF9F0, 0x5C87D50),
    ("abort_in_drop", 0x64DF4C0, 0x1680CAB),
)

MEMCMP_GOT_SLOT = 0x64DFB50

EXPECTED_LOCATIONS = (
    (0x643B2C0, "l1/src/abci/hash_signature_tracker.rs", 174, 42),
    (0x643B2D8, "l1/src/abci/hash_signature_tracker.rs", 184, 22),
    (0x643B2F0, "l1/src/abci/hash_signature_tracker.rs", 107, 28),
    (0x643B308, "l1/src/abci/hash_signature_tracker.rs", 123, 32),
)

# Unreachable instructions in each 260-insn twin body:
#   1 alignment nop after unconditional jmp (`0x2760857` / `0x2760d47`)
#  16 unwind landing-pad insns (`[0x2760b7c, 0x2760bbc)` / `[0x276106c, 0x27610ac)`)
TWIN_UNREACHABLE_OFFSETS = {
    0x187,  # alignment nop WORD PTR [rax+rax*1+0x0]
    0x4AC, 0x4AF, 0x4B2, 0x4B4, 0x4B8, 0x4BB, 0x4BE, 0x4C0,
    0x4C6, 0x4C9, 0x4CE, 0x4D1, 0x4D9, 0x4DE, 0x4E1, 0x4E6,
}

# Deterministic fixture values (mirrored verbatim in Rust differential test)
MSG_HASH = bytes((0x31 * i + 5) & 0xFF for i in range(32))
PRESET_BOUNDARY_HASH = bytes((0x67 * i + 0x19) & 0xFF for i in range(32))
CHECK_KEY = bytes((0x9D + 11 * i) & 0xFF for i in range(32))
BLOCK_PAYLOAD_A = bytes((0x21 * i + 1) & 0xFF for i in range(0x48))
BLOCK_PAYLOAD_B = bytes((0x53 * i + 0x17) & 0xFF for i in range(0x48))
SIG_BYTES = bytes((0x5A + 3 * i) & 0xFF for i in range(0x40))


def addr20(n: int) -> bytes:
    return bytes(
        [(0x10 + n * 7) & 0xFF, 0xA0, n & 0xFF]
        + [((n * 13 + j * 29) & 0xFF) for j in range(17)]
    )


def old_hash_for(kind: str) -> bytes:
    if kind == "same":
        return MSG_HASH
    if kind == "diff_b0":
        return bytes([MSG_HASH[0] ^ 0x80]) + MSG_HASH[1:]
    if kind == "diff_b15":
        return MSG_HASH[:15] + bytes([MSG_HASH[15] ^ 0x01]) + MSG_HASH[16:]
    if kind == "diff_b16":
        return MSG_HASH[:16] + bytes([MSG_HASH[16] ^ 0x40]) + MSG_HASH[17:]
    if kind == "diff_b31":
        return MSG_HASH[:31] + bytes([MSG_HASH[31] ^ 0x01])
    raise ValueError(f"unknown old_hash kind: {kind}")


def block_payload_for(kind: str) -> bytes:
    if kind == "a":
        return BLOCK_PAYLOAD_A
    if kind == "b":
        return BLOCK_PAYLOAD_B
    raise ValueError(f"unknown block_payload kind: {kind}")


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

    # 1. Cross-check all 19 FDEs via BOTH tools/x86_115.py AND GNU readelf -wf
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
        print(f"FDE {label:22s} [{hex(s)}, {hex(e)}) {e - s:5d} B sha256={h}")

    # 2. Verify GOT/RELATIVE slots and memcmp GLOB_DAT relocation
    for role, slot, target in EXPECTED_RELATIVE_SLOTS:
        require(rel.get(slot) == target, f"RELATIVE slot {role} {hex(slot)}: {hex(rel.get(slot, 0))} != {hex(target)}")

    memcmp_rel = [
        (slot, kind, addend)
        for slot, kind, addend, _ in img.relocations()
        if slot == MEMCMP_GOT_SLOT
    ]
    require(
        memcmp_rel == [(MEMCMP_GOT_SLOT, 6, 0)],
        f"expected R_X86_64_GLOB_DAT at {hex(MEMCMP_GOT_SLOT)}, got {memcmp_rel}",
    )
    print(f"ANCHORS relative_slots={len(EXPECTED_RELATIVE_SLOTS)}/{len(EXPECTED_RELATIVE_SLOTS)} glob_dat_memcmp={hex(MEMCMP_GOT_SLOT)}")

    # 3. Verify .rodata source string uniqueness and all 4 Location records
    at = img.blob.find(SOURCE_PATH)
    require(at >= 0 and img.blob.find(SOURCE_PATH, at + 1) < 0, "source path string not unique in ELF")
    for loc_va, exp_path, exp_line, exp_col in EXPECTED_LOCATIONS:
        got = img.location(loc_va, rel)
        require(got == (exp_path, exp_line, exp_col), f"Location {hex(loc_va)} mismatch: {got}")
    print(f"LOCATIONS verified={len(EXPECTED_LOCATIONS)}/{len(EXPECTED_LOCATIONS)} rodata_src={SOURCE_PATH.decode()}")

    # 4. Instruction-by-instruction and byte-diff verification for BOTH twin pairs
    ra = X.decode_range(img, *img.exact_fde(VA_TWIN_A))
    rb = X.decode_range(img, *img.exact_fde(VA_TWIN_B))
    require(len(ra) == 260 and len(rb) == 260, f"twin insn count mismatch: {len(ra)} vs {len(rb)}")
    rip_diffs, call_diffs, imm_diffs = 0, [], []
    for ia, ib in zip(ra, rb):
        require(ia.op == ib.op and ia.size == ib.size, f"twin shape mismatch at {hex(ia.va)}")
        if ia.data == ib.data:
            continue
        if ia.op == "call":
            call_diffs.append((hex(ia.va - VA_TWIN_A), hex(ia.target), hex(ib.target)))
        elif ia.op == "mov" and ia.a == ("r", X.RDI) and ia.b and ia.b[0] == "i":
            imm_diffs.append((hex(ia.va - VA_TWIN_A), ia.b[1], ib.b[1]))
        else:
            require(ia.rip_at is not None and ib.rip_at is not None, f"unexpected twin byte diff at {hex(ia.va)}")
            rip_diffs += 1
    require(rip_diffs == 11, f"expected 11 RIP diffs between twins, got {rip_diffs}")
    require(imm_diffs == [("0x296", 10, 11), ("0x440", 10, 11)], f"unexpected report-code diffs: {imm_diffs}")
    require(
        call_diffs
        == [
            ("0x231", "0x277e390", "0x277e390"),
            ("0x272", "0x2bafce0", "0x2baff80"),
            ("0x39d", "0x28aeac0", "0x28b2f10"),
            ("0x45b", "0x27605d0", "0x27604d0"),
            ("0x468", "0x277d220", "0x277d220"),
            ("0x4c9", "0x63f0a50", "0x63f0a50"),
            ("0x4d9", "0x277d220", "0x277d220"),
            ("0x4e1", "0x63f0a50", "0x63f0a50"),
        ],
        f"unexpected twin direct calls: {call_diffs}",
    )
    print(
        "TWIN_DIFF 0x27606d0~0x2760bc0: 260 insns equal, 21 differing insns "
        "(11 RIP slots/locs, 8 rel32 calls [3 monomorphized], 2 report immediates 10 vs 11)"
    )

    ta = X.decode_range(img, *img.exact_fde(VA_TAIL_A))
    tb = X.decode_range(img, *img.exact_fde(VA_TAIL_B))
    require(len(ta) == 60 and len(tb) == 60, f"tail insn count mismatch: {len(ta)} vs {len(tb)}")
    tail_rip, tail_calls = 0, []
    for ia, ib in zip(ta, tb):
        require(ia.op == ib.op and ia.size == ib.size, f"tail shape mismatch at {hex(ia.va)}")
        if ia.data == ib.data:
            continue
        if ia.op == "call":
            tail_calls.append((hex(ia.va - VA_TAIL_A), hex(ia.target), hex(ib.target)))
        else:
            require(ia.rip_at is not None and ib.rip_at is not None, f"unexpected tail diff at {hex(ia.va)}")
            tail_rip += 1
    require(tail_rip == 9, f"expected 9 tail RIP diffs, got {tail_rip}")
    require(
        tail_calls == [("0x52", "0x2daf740", "0x2daf740"), ("0x91", "0x28ac490", "0x28aced0")],
        f"unexpected tail calls: {tail_calls}",
    )
    print(
        "TWIN_DIFF 0x27605d0~0x27604d0: 60 insns equal, 11 differing insns "
        "(9 RIP slots/locs, 2 rel32 calls [prune 0x28ac490 vs 0x28aced0])"
    )


def build_btree_vset(
    m: X.Machine,
    alloc_fn,
    member_ids: list[int],
    tree_kind: str,
) -> tuple[int, int]:
    """Lay out a BTreeSet<[u8; 20]> (keys +0x08 stride 0x14, len u16 +0xe6, edges +0xe8)."""
    keys = sorted(addr20(n) for n in member_ids)

    def write_node(ks: list[bytes], edges: list[int]) -> int:
        node = alloc_fn(0x160)
        m.memory.put_bytes(node, bytes(0x160))
        m.memory.write(node + 0xE6, 2, len(ks))
        for i, k in enumerate(ks):
            m.memory.put_bytes(node + 0x08 + 0x14 * i, k)
        for i, e in enumerate(edges):
            m.memory.write(node + 0xE8 + 8 * i, 8, e)
        return node

    if tree_kind == "null":
        require(len(keys) == 0, "null tree must have empty members")
        return 0, 0
    if tree_kind == "empty_node":
        require(len(keys) == 0, "empty_node tree must have empty members")
        return write_node([], []), 0
    if tree_kind == "leaf":
        require(len(keys) <= 11, f"leaf tree cannot exceed 11 keys, got {len(keys)}")
        return write_node(keys, []), 0

    def split_level(items: list[bytes], fanout: int) -> tuple[list[bytes], list[list[bytes]]]:
        chunks: list[list[bytes]] = []
        seps: list[bytes] = []
        i = 0
        while i < len(items):
            chunks.append(items[i : i + fanout])
            i += fanout
            if i < len(items):
                seps.append(items[i])
                i += 1
        if len(seps) >= len(chunks):
            chunks.append([])
        return seps, chunks

    if tree_kind == "two_level":
        seps, leaves = split_level(keys, 4)
        edges = [write_node(chunk, []) for chunk in leaves]
        root = write_node(seps, edges)
        return root, 1

    if tree_kind == "three_level":
        # Build 3 levels: root (height 2) -> mid internal nodes (height 1) -> leaves (height 0)
        require(len(keys) == 26, f"three_level expects 26 keys, got {len(keys)}")
        # 3 mid subtrees of 8 keys each separated by 2 root keys: 8 + 1 + 8 + 1 + 8 = 26
        root_seps = [keys[8], keys[17]]
        sub_slices = [keys[0:8], keys[9:17], keys[18:26]]
        mid_edges = []
        for sub in sub_slices:
            # Each 8-key subtree: 3 leaves (2, 2, 2) separated by 2 mid keys -> 2+1+2+1+2 = 8
            m_seps = [sub[2], sub[5]]
            l_chunks = [sub[0:2], sub[3:5], sub[6:8]]
            l_edges = [write_node(ch, []) for ch in l_chunks]
            mid_edges.append(write_node(m_seps, l_edges))
        root = write_node(root_seps, mid_edges)
        return root, 2

    raise ValueError(f"unknown tree_kind: {tree_kind}")


def run_case(
    img: X.Image,
    rel: dict[int, int],
    entry: int,
    case: dict,
    *,
    poison: int = 0xA5,
    patches: dict[int, int] | None = None,
    machine: X.Machine | None = None,
) -> dict:
    """Execute #115 tracker_record_vote (0x27606d0 or 0x2760bc0) + native tail (0x27605d0 / 0x27604d0)."""
    is_a = entry == VA_TWIN_A
    tail_va = VA_TAIL_A if is_a else VA_TAIL_B
    prior_va = 0x2BAFCE0 if is_a else 0x2BAFF80
    insert_va = 0x28AEAC0 if is_a else 0x28B2F10
    prune_va = 0x28AC490 if is_a else 0x28ACED0

    m = X.Machine(img, patches=patches) if machine is None else machine
    m.memory.reset()
    m.memory.statics.clear()
    m.slots = {}
    m.calls = {}
    # Execute primary twin AND its companion watermark_step natively from ELF bytes!
    m.real = frozenset({entry, tail_va})
    m.step_limit = X.MUTANT_STEP_LIMIT if patches else X.STEP_LIMIT

    heap_ptr = [X.HEAP_BASE + 0x10000]

    def alloc_bytes(size: int) -> int:
        at = (heap_ptr[0] + 15) & ~15
        heap_ptr[0] = at + max(size, 16)
        return at

    # Allocate caller-owned buffers filled with poison byte
    out_va = alloc_bytes(0x20)
    tracker_va = alloc_bytes(0xC0)
    msg_va = alloc_bytes(0x80)
    block_va = alloc_bytes(0x50)
    ctx_va = alloc_bytes(0x70)
    vset_va = alloc_bytes(0x50)
    arg7_va = alloc_bytes(0x80)

    for va, sz in (
        (out_va, 0x20),
        (tracker_va, 0xC0),
        (msg_va, 0x80),
        (block_va, 0x50),
        (ctx_va, 0x70),
        (vset_va, 0x50),
        (arg7_va, 0x80),
    ):
        m.memory.put_bytes(va, bytes([poison]) * sz)

    # Populate tracker (+0x80 watermark, +0x90 sealed, +0x91..+0xb2 optional boundary_digest)
    m.memory.write(tracker_va + 0x80, 8, case["init_wm"])
    m.memory.write(tracker_va + 0x90, 1, case["sealed"])
    if case["init_boundary_digest"]:
        m.memory.write(tracker_va + 0x91, 1, 1)
        m.memory.put_bytes(tracker_va + 0x92, PRESET_BOUNDARY_HASH)
    else:
        m.memory.write(tracker_va + 0x91, 1, 0)

    # Populate msg (+0 block ptr, +8 height, +0x10 hash, +0x30 sig)
    blk_bytes = block_payload_for(case["block_kind"])
    m.memory.put_bytes(block_va, blk_bytes)
    m.memory.write(msg_va, 8, block_va)
    m.memory.write(msg_va + 8, 8, case["height"])
    m.memory.put_bytes(msg_va + 0x10, MSG_HASH)
    m.memory.put_bytes(msg_va + 0x30, SIG_BYTES)

    # Populate ctx (+0x58 token forwarded to check) and arg7 (+0x10 boundary height, +0x60 schedule clock)
    m.memory.write(ctx_va, 8, 0x7200_0000)
    m.memory.write(ctx_va + 0x58, 8, 0x7200_0058)
    m.memory.write(arg7_va + 0x10, 8, case["boundary"])
    m.memory.put_bytes(arg7_va + 0x60, struct.pack("<QI", 0x6000_1234, 567))

    # Populate vset (+0x30 BTreeSet<[u8; 20]> root, +0x38 height)
    vroot, vheight = build_btree_vset(m, alloc_bytes, case["members"], case["tree_kind"])
    m.memory.write(vset_va + 0x30, 8, vroot)
    m.memory.write(vset_va + 0x38, 8, vheight)

    # Once static state
    m.memory.statics[ONCE_STATE_VA] = case["once"]

    events: list[list] = []
    reports: list[list] = []
    prior_buf_ptr = 0x7300_0000
    prune_buf_ptr = 0x7400_0000

    def bind_slot(slot_va: int, fn, sid: int) -> None:
        tgt = 0xF100_0000 + sid * 0x10
        m.memory.statics[slot_va] = tgt
        m.slots[tgt] = fn

    def h_predicate(mc: X.Machine) -> None:
        require(mc.regs[X.RDI] == vset_va, "predicate rdi != vset_va")
        require(mc.regs[X.RDX] == msg_va + 0x30, "predicate rdx != sig_va")
        flag = mc.regs[X.RSI] & 0xFFFFFFFF
        events.append(["predicate", flag])
        mc.regs[X.RAX] = case["pred"]

    def h_recover(mc: X.Machine) -> None:
        require(mc.regs[X.RSI] == vset_va, "recover rsi != vset_va")
        require(mc.regs[X.RDX] == msg_va + 0x30, "recover rdx != sig_va")
        events.append(["recover"])
        out_p = mc.regs[X.RDI]
        signer_id = case["signer"]
        if signer_id is None:
            mc.memory.write(out_p, 1, 0)
        else:
            mc.memory.write(out_p, 1, 1)
            mc.memory.put_bytes(out_p + 1, addr20(signer_id))

    def h_memcmp(mc: X.Machine) -> None:
        a = mc.memory.bytes_at(mc.regs[X.RDI], mc.regs[X.RDX])
        b = mc.memory.bytes_at(mc.regs[X.RSI], mc.regs[X.RDX])
        diff = 0
        for x_b, y_b in zip(a, b):
            if x_b != y_b:
                diff = (x_b - y_b) & 0xFFFFFFFF
                break
        mc.regs[X.RAX] = diff

    def h_check(mc: X.Machine) -> None:
        require(mc.regs[X.RSI] == ctx_va, "check rsi != ctx_va")
        require(mc.regs[X.RDX] == msg_va + 0x30, "check rdx != sig_va")
        require(mc.regs[X.RCX] == 0x7200_0058, "check rcx != [ctx+0x58]")
        events.append(["check"])
        out_p = mc.regs[X.RDI]
        chk_tag = case["check_tag"]
        mc.memory.write(out_p, 2, chk_tag)
        if chk_tag == OK_TAG:
            mc.memory.put_bytes(out_p + 2, CHECK_KEY)

    def h_drop_check(_mc: X.Machine) -> None:
        events.append(["drop_check"])

    def h_prior(mc: X.Machine) -> None:
        require(mc.regs[X.RSI] == tracker_va, "prior rsi != tracker_va")
        h_val = mc.regs[X.RDX]
        hash_b = mc.memory.bytes_at(mc.regs[X.RCX], 32)
        events.append(["prior", h_val, hash_b.hex()])
        out_p = mc.regs[X.RDI]
        cap = case["prior_cap"]
        mc.memory.write(out_p, 8, NONE_PRIOR_NICHE if cap is None else cap)
        mc.memory.write(out_p + 8, 8, prior_buf_ptr)

    def h_report(mc: X.Machine) -> None:
        code = mc.regs[X.RDI] & 0xFFFFFFFF
        loc_va = mc.regs[X.RSI]
        _, line, _ = img.location(loc_va, rel)
        reports.append([code, line])
        events.append(["report", code, line])

    def h_dealloc(mc: X.Machine) -> None:
        ptr, nbytes, flags = mc.regs[X.RDI], mc.regs[X.RSI], mc.regs[X.RDX]
        require(flags == 0, f"unexpected dealloc flags={flags}")
        if ptr == prior_buf_ptr:
            events.append(["dealloc_prior", nbytes])
        elif ptr == prune_buf_ptr:
            events.append(["dealloc_pruned", nbytes])
        else:
            events.append(["dealloc_other", ptr, nbytes])

    def h_insert(mc: X.Machine) -> None:
        sp = mc.regs[X.RSP]
        require(mc.regs[X.RSI] == tracker_va, "insert rsi != tracker_va")
        h_val = mc.regs[X.RDX]
        hash_b = mc.memory.bytes_at(mc.regs[X.RCX], 32)
        rec_b = mc.memory.bytes_at(mc.regs[X.R8], 54)
        blk_b = mc.memory.bytes_at(mc.regs[X.R9], 0x48)
        arg_ctx = mc.memory.read(sp + 8, 8)
        arg_vset_ptr = mc.memory.read(sp + 16, 8)
        require(arg_ctx == ctx_va, "insert stack arg ctx mismatch")
        require(mc.memory.read(arg_vset_ptr, 8) == vset_va + 0x30, "insert stack arg &vset+0x30 mismatch")
        chk_hex = rec_b[1:33].hex() if rec_b[0] == 1 else None
        who_hex = rec_b[34:54].hex() if rec_b[33] == 1 else None
        events.append(["insert", h_val, hash_b.hex(), rec_b[0], chk_hex, rec_b[33], who_hex, blk_b.hex()])
        out_p = mc.regs[X.RDI]
        old_kind = case["old_kind"]
        if old_kind is None:
            mc.memory.write(out_p, 8, NONE_OLD_NICHE)
        else:
            mc.memory.write(out_p, 8, case["old_word0"])
            mc.memory.put_bytes(out_p + 8, bytes((0x40 + i) & 0xFF for i in range(0x38)))
            mc.memory.put_bytes(out_p + 0x40, old_hash_for(old_kind))

    def h_once(mc: X.Machine) -> None:
        require(mc.regs[X.RDI] == ONCE_STATE_VA, "once rdi mismatch")
        require(mc.regs[X.RSI] == 1, "once rsi != 1")
        require(mc.regs[X.RCX] == ONCE_ARG4_VA, "once rcx mismatch")
        require(mc.regs[X.R8] == ONCE_ARG5_VA, "once r8 mismatch")
        closure_ptr = mc.memory.read(mc.regs[X.RDX], 8)
        require(mc.memory.read(closure_ptr, 8) == ONCE_CLOSURE_VA, "once closure mismatch")
        events.append(["once"])

    def h_schedule_insert(mc: X.Machine) -> None:
        require(mc.regs[X.RSI] == tracker_va + 0x60, "schedule rsi != tracker+0x60")
        h_val = mc.regs[X.RDX]
        require(mc.regs[X.RCX] == arg7_va + 0x60, "schedule rcx != arg7+0x60")
        _, line, _ = img.location(mc.regs[X.R8], rel)
        events.append(["schedule_insert", h_val, line])

    def h_prune(mc: X.Machine) -> None:
        require(mc.regs[X.RSI] == tracker_va, "prune rsi != tracker_va")
        cutoff = mc.regs[X.RDX]
        require(mc.memory.read(mc.regs[X.RCX], 8) == vset_va + 0x30, "prune rcx != &vset+0x30")
        require(mc.regs[X.R8] == 0, "prune r8 != 0")
        loc_va = mc.memory.read(mc.regs[X.RSP] + 8, 8)
        _, line, _ = img.location(loc_va, rel)
        events.append(["prune_below", cutoff, line])
        out_p = mc.regs[X.RDI]
        pcap = case["prune_cap"]
        mc.memory.write(out_p, 8, pcap)
        mc.memory.write(out_p + 8, 8, prune_buf_ptr)
        mc.memory.write(out_p + 16, 8, pcap)

    def h_drop_old(mc: X.Machine) -> None:
        events.append(["drop_old"])

    def h_fail(_mc: X.Machine) -> None:
        raise X.Halt("unexpected abort/panic slot reached")

    bind_slot(0x64E6470, h_predicate, 1)
    bind_slot(0x64E4F18, h_recover, 2)
    bind_slot(0x64E6478, h_check, 3)
    bind_slot(0x64E4EA8, h_report, 4)
    bind_slot(0x64DF4A0, h_dealloc, 5)
    bind_slot(0x64DF9F0, h_once, 6)
    bind_slot(0x64DF4C0, h_fail, 7)
    bind_slot(MEMCMP_GOT_SLOT, h_memcmp, 8)

    m.calls[0x277E390] = h_drop_check
    m.calls[prior_va] = h_prior
    m.calls[insert_va] = h_insert
    m.calls[0x2DAF740] = h_schedule_insert
    m.calls[prune_va] = h_prune
    m.calls[0x277D220] = h_drop_old

    outcome = "ok"
    halt_reason = None
    ret_rax = 0
    try:
        ret_rax = m.run(
            entry,
            {
                X.RDI: out_va,
                X.RSI: tracker_va,
                X.RDX: msg_va,
                X.RCX: case["flag"],
                X.R8: ctx_va,
                X.R9: vset_va,
            },
            stack=(arg7_va,),
        )
    except (X.Halt, X.Panicked, X.EvidenceError) as exc:
        outcome = "fault"
        halt_reason = str(exc)

    if outcome != "ok":
        return {"outcome": outcome, "fault": halt_reason}

    require(ret_rax == out_va, f"sret rax {hex(ret_rax)} != out_va {hex(out_va)}")
    out_word = m.memory.read(out_va, 2)
    out_flag_raw = m.memory.read(out_va + 2, 1)
    # On Err (0x95), #115 must leave out[+2] untouched (still equal to poison); on Ok (0x1a2), out[+2] is 0 or 1.
    out_flag = None if out_word == ERR_TAG else out_flag_raw
    out_flag_untouched = (out_flag_raw == poison) if out_word == ERR_TAG else None

    wm_after = m.memory.read(tracker_va + 0x80, 8)
    sealed_after = m.memory.read(tracker_va + 0x90, 1)
    bd_tag_after = m.memory.read(tracker_va + 0x91, 1)
    bd_digest_after = m.memory.bytes_at(tracker_va + 0x92, 32).hex() if bd_tag_after == 1 else None

    # Verify unused tracker bytes outside +0x80..+0x88 and +0x90..+0xb2 stayed untouched (poison)
    t_bytes = m.memory.bytes_at(tracker_va, 0xC0)
    untouched = (
        all(b == poison for b in t_bytes[:0x80])
        and all(b == poison for b in t_bytes[0x88:0x90])
        and all(b == poison for b in t_bytes[0xB2:])
    )
    require(untouched, "unexpected write outside tracker +0x80..+0x88 / +0x90..+0xb2")

    return {
        "outcome": "ok",
        "out_word": out_word,
        "out_flag": out_flag,
        "out_flag_untouched_on_err": out_flag_untouched,
        "watermark": wm_after,
        "sealed": sealed_after,
        "boundary_digest_tag": bd_tag_after,
        "boundary_digest": bd_digest_after,
        "reports": reports,
        "events": events,
    }


def reference_model(case: dict, report_code: int) -> dict:
    """Independent Python specification of #115 0x27606d0/0x2760bc0 + 0x27605d0/0x27604d0."""
    events: list[list] = []
    reports: list[list] = []

    wm = case["init_wm"]
    sealed = case["sealed"]
    bd_tag = 1 if case["init_boundary_digest"] else 0
    bd_digest = PRESET_BOUNDARY_HASH.hex() if bd_tag == 1 else None

    # 1. predicate
    pred = bool(case["pred"])
    events.append(["predicate", case["flag"]])

    # 2. pre-seal boundary digest store
    if sealed == 0 and case["height"] == case["boundary"] and pred:
        bd_tag = 1
        bd_digest = MSG_HASH.hex()

    # 3. recover + BTreeSet<[u8; 20]>::contains
    events.append(["recover"])
    signer_id = case["signer"]
    member_bytes = addr20(signer_id) if (signer_id is not None and signer_id in set(case["members"])) else None

    # 4. check + early-exit gate
    events.append(["check"])
    chk_ok = case["check_tag"] == OK_TAG
    if not chk_ok:
        events.append(["drop_check"])
        if member_bytes is None:
            if not pred:
                return {
                    "outcome": "ok",
                    "out_word": ERR_TAG,
                    "out_flag": None,
                    "out_flag_untouched_on_err": True,
                    "watermark": wm,
                    "sealed": sealed,
                    "boundary_digest_tag": bd_tag,
                    "boundary_digest": bd_digest,
                    "reports": reports,
                    "events": events,
                }
            return {
                "outcome": "ok",
                "out_word": OK_TAG,
                "out_flag": 0,
                "out_flag_untouched_on_err": None,
                "watermark": wm,
                "sealed": sealed,
                "boundary_digest_tag": bd_tag,
                "boundary_digest": bd_digest,
                "reports": reports,
                "events": events,
            }

    # 5. prior_lookup + report(107) + dealloc
    events.append(["prior", case["height"], MSG_HASH.hex()])
    cap = case["prior_cap"]
    if cap is not None:
        reports.append([report_code, 107])
        events.append(["report", report_code, 107])
        if cap != 0:
            events.append(["dealloc_prior", (cap << 5) & U64_MAX])

    # 6. insert
    blk_hex = block_payload_for(case["block_kind"]).hex()
    events.append(
        [
            "insert",
            case["height"],
            MSG_HASH.hex(),
            1 if chk_ok else 0,
            CHECK_KEY.hex() if chk_ok else None,
            1 if member_bytes is not None else 0,
            member_bytes.hex() if member_bytes is not None else None,
            blk_hex,
        ]
    )

    old_kind = case["old_kind"]
    if old_kind is not None:
        if old_hash_for(old_kind) != MSG_HASH:
            reports.append([report_code, 123])
            events.append(["report", report_code, 123])
        # 7. companion watermark_step (0x27605d0 / 0x27604d0)
        wm = max(wm, case["height"])
        if case["once"] != 0:
            events.append(["once"])
        events.append(["schedule_insert", case["height"], 174])
        if case["height"] == case["boundary"]:
            sealed = 1
            bd_tag = 0
            bd_digest = None
        cutoff = max(0, case["height"] - PRUNE_WINDOW)
        events.append(["prune_below", cutoff, 184])
        if case["prune_cap"] != 0:
            events.append(["dealloc_pruned", (case["prune_cap"] << 3) & U64_MAX])
        events.append(["drop_old"])

    return {
        "outcome": "ok",
        "out_word": OK_TAG,
        "out_flag": 1 if old_kind is not None else 0,
        "out_flag_untouched_on_err": None,
        "watermark": wm,
        "sealed": sealed,
        "boundary_digest_tag": bd_tag,
        "boundary_digest": bd_digest,
        "reports": reports,
        "events": events,
    }


def normalize_twin_b(res_b: dict) -> dict:
    """Map Twin B report code 11 -> 10 for direct twin-equality comparison."""
    out = dict(res_b)
    out["reports"] = [[10 if c == 11 else c, ln] for c, ln in res_b["reports"]]
    out["events"] = [
        ["report", 10 if ev[1] == 11 else ev[1], ev[2]] if ev[0] == "report" else ev
        for ev in res_b["events"]
    ]
    return out


def build_cases() -> list[dict]:
    cases: list[dict] = []

    def add(
        cid: str,
        *,
        tree_kind: str = "leaf",
        members: list[int] | None = None,
        signer: int | None = 5,
        pred: int = 1,
        sealed: int = 0,
        init_boundary_digest: bool = False,
        init_wm: int = 7,
        height: int = 100,
        boundary: int = 100,
        flag: int = 0x8000_0003,
        check_tag: int = OK_TAG,
        prior_cap: int | None = None,
        old_kind: str | None = None,
        old_word0: int = 0x11,
        once: int = 0,
        prune_cap: int = 0,
        block_kind: str = "a",
    ) -> None:
        if members is None:
            members = [3, 5, 9] if tree_kind == "leaf" else []
        cases.append(
            {
                "id": cid,
                "tree_kind": tree_kind,
                "members": list(members),
                "signer": signer,
                "pred": pred,
                "sealed": sealed,
                "init_boundary_digest": init_boundary_digest,
                "init_wm": init_wm,
                "height": height,
                "boundary": boundary,
                "flag": flag,
                "check_tag": check_tag,
                "prior_cap": prior_cap,
                "old_kind": old_kind,
                "old_word0": old_word0,
                "once": once,
                "prune_cap": prune_cap,
                "block_kind": block_kind,
            }
        )

    # Group A: Pre-seal boundary digest gate (8-cell truth table + non-1 sealed byte + early-exit persistence)
    for sealed in (0, 1):
        for eq in (True, False):
            for pred in (0, 1):
                add(
                    f"a_preseal_s{sealed}_eq{int(eq)}_p{pred}",
                    sealed=sealed,
                    pred=pred,
                    height=100,
                    boundary=100 if eq else 101,
                    old_kind=None,
                )
    add("a_preseal_sealed_0xff_skips", sealed=0xFF, pred=1, height=100, boundary=100, old_kind=None)
    add("a_preseal_persists_on_early_ok_false", sealed=0, pred=1, height=100, boundary=100, signer=None, check_tag=0x0020)
    add("a_preseal_skipped_on_early_err_0x95", sealed=0, pred=0, height=100, boundary=100, signer=None, check_tag=0x0020)
    add("a_preseal_overwrites_preset_digest", sealed=0, init_boundary_digest=True, pred=1, height=100, boundary=100, old_kind=None)
    add("a_preseal_keeps_preset_when_sealed", sealed=1, init_boundary_digest=True, pred=1, height=100, boundary=100, old_kind=None)

    # Group B: Recover + inlined BTreeSet<[u8; 20]> search across all tree depths & positions
    add("b_tree_recover_none", tree_kind="leaf", members=[3, 5, 9], signer=None)
    add("b_tree_null_root", tree_kind="null", members=[], signer=5)
    add("b_tree_empty_root_node", tree_kind="empty_node", members=[], signer=5)
    # 1-key leaf
    add("b_tree_leaf1_hit", tree_kind="leaf", members=[5], signer=5)
    add("b_tree_leaf1_miss_lt", tree_kind="leaf", members=[5], signer=0)
    add("b_tree_leaf1_miss_gt", tree_kind="leaf", members=[5], signer=30)
    # Full 11-key leaf
    leaf11 = list(range(1, 12))
    ord11 = sorted(leaf11, key=addr20)
    add("b_tree_leaf11_hit_first", tree_kind="leaf", members=leaf11, signer=ord11[0])
    add("b_tree_leaf11_hit_mid", tree_kind="leaf", members=leaf11, signer=ord11[5])
    add("b_tree_leaf11_hit_last", tree_kind="leaf", members=leaf11, signer=ord11[10])
    add("b_tree_leaf11_miss_lo", tree_kind="leaf", members=leaf11, signer=0)
    add("b_tree_leaf11_miss_hi", tree_kind="leaf", members=leaf11, signer=40)
    # 2-level B-tree (29 keys, fanout 4): leftmost leaf, separator, middle leaf, rightmost child, misses
    m29 = list(range(1, 30))
    ord29 = sorted(m29, key=addr20)
    add("b_tree_2lvl_hit_leftmost", tree_kind="two_level", members=m29, signer=ord29[0])
    add("b_tree_2lvl_hit_sep0", tree_kind="two_level", members=m29, signer=ord29[4])
    add("b_tree_2lvl_hit_mid_leaf", tree_kind="two_level", members=m29, signer=ord29[12])
    add("b_tree_2lvl_hit_last_sep", tree_kind="two_level", members=m29, signer=ord29[24])
    add("b_tree_2lvl_hit_rightmost_edge", tree_kind="two_level", members=m29, signer=ord29[28])
    add("b_tree_2lvl_miss_before_min", tree_kind="two_level", members=m29, signer=0)
    add("b_tree_2lvl_miss_after_max", tree_kind="two_level", members=m29, signer=60)
    # 3-level B-tree (26 keys, height=2): multi-descent internal edges + root sep + mid sep + rightmost leaf
    m26 = list(range(2, 28))
    ord26 = sorted(m26, key=addr20)
    add("b_tree_3lvl_hit_root_sep", tree_kind="three_level", members=m26, signer=ord26[8])
    add("b_tree_3lvl_hit_mid_sep", tree_kind="three_level", members=m26, signer=ord26[11])
    add("b_tree_3lvl_hit_deep_left", tree_kind="three_level", members=m26, signer=ord26[0])
    add("b_tree_3lvl_hit_deep_right", tree_kind="three_level", members=m26, signer=ord26[25])
    add("b_tree_3lvl_miss_deep", tree_kind="three_level", members=m26, signer=0)
    add("b_tree_3lvl_miss_rightmost", tree_kind="three_level", members=m26, signer=60)

    # Group C: check_key + member + pred early-exit matrix & tag boundaries
    add("c_chk_ok_member_true_p1", check_tag=OK_TAG, signer=5, pred=1)
    add("c_chk_ok_member_true_p0", check_tag=OK_TAG, signer=5, pred=0)
    add("c_chk_ok_member_false_p1", check_tag=OK_TAG, signer=0, pred=1)
    add("c_chk_ok_member_false_p0", check_tag=OK_TAG, signer=0, pred=0)
    add("c_chk_err_member_true_p1_continues", check_tag=0x0020, signer=5, pred=1, old_kind="same")
    add("c_chk_err_member_true_p0_continues", check_tag=0x0020, signer=5, pred=0, old_kind="same")
    add("c_chk_err_member_false_p0_unauth", check_tag=0x0020, signer=0, pred=0)
    add("c_chk_err_member_false_p1_ok_false", check_tag=0x0020, signer=0, pred=1)
    add("c_chk_err_recover_none_p0_unauth", check_tag=0x0020, signer=None, pred=0)
    add("c_chk_err_recover_none_p1_ok_false", check_tag=0x0020, signer=None, pred=1)
    add("c_chk_err_tag_0x1a1_neighbor", check_tag=0x01A1, signer=0, pred=0)
    add("c_chk_err_tag_0x1a3_neighbor", check_tag=0x01A3, signer=0, pred=0)

    # Group D: prior_lookup Option<Vec<[u8; 32]>> niche & dealloc capacity scaling (cap << 5)
    add("d_prior_none_niche", prior_cap=None, old_kind=None)
    add("d_prior_some_cap0_no_dealloc", prior_cap=0, old_kind=None)
    add("d_prior_some_cap1_dealloc32", prior_cap=1, old_kind=None)
    add("d_prior_some_cap3_dealloc96", prior_cap=3, old_kind="same")
    add("d_prior_some_max_unwrapped_cap", prior_cap=(1 << 59) - 1, old_kind=None)
    add("d_prior_some_above_niche_wraps_shl5", prior_cap=(1 << 63) + 1, old_kind=None)

    # Group E: insert Option<Replaced> niche, 32-byte SSE hash compare, block_payload & flags
    add("e_old_none_returns_false", old_kind=None, block_kind="b", flag=0)
    add("e_old_same_word0_0x11", old_kind="same", old_word0=0x11, flag=0xFFFF_FFFF)
    add("e_old_same_word0_zero", old_kind="same", old_word0=0, block_kind="b")
    add("e_old_same_word0_below_niche", old_kind="same", old_word0=1 << 63)
    add("e_old_diff_byte0_reports_123", old_kind="diff_b0", prior_cap=2)
    add("e_old_diff_byte15_low_lane_reports_123", old_kind="diff_b15")
    add("e_old_diff_byte16_high_lane_reports_123", old_kind="diff_b16")
    add("e_old_diff_byte31_reports_123", old_kind="diff_b31")

    # Group F: Native companion 0x27605d0/0x27604d0 watermark, Once, seal-clears-digest, prune
    add("f_wm_unsigned_high_height_beats_small_wm", init_wm=100, height=(1 << 63) + 5, boundary=0, old_kind="same")
    add("f_wm_unsigned_high_wm_beats_small_height", init_wm=(1 << 63) + 5, height=50_001, boundary=0, old_kind="same")
    add("f_wm_u64max_height", init_wm=U64_MAX - 1, height=U64_MAX, boundary=U64_MAX, old_kind="same")
    add("f_wm_u64max_preserved_on_h0", init_wm=U64_MAX, height=0, boundary=1, old_kind="same")
    add("f_prune_h0_saturates_0", init_wm=0, height=0, boundary=1, old_kind="same")
    add("f_prune_h49999_saturates_0", init_wm=0, height=49_999, boundary=1, old_kind="same")
    add("f_prune_h50000_exact_0", init_wm=0, height=50_000, boundary=1, old_kind="same")
    add("f_prune_h50001_exact_1", init_wm=0, height=50_001, boundary=1, old_kind="same")
    add("f_prune_h123456_exact_73456", init_wm=0, height=123_456, boundary=1, old_kind="same", prune_cap=5)
    add("f_prune_cap_large_dealloc", init_wm=0, height=60_000, boundary=1, old_kind="same", prune_cap=12)
    add("f_seal_clears_just_written_preseal_digest", sealed=0, pred=1, height=50_001, boundary=50_001, old_kind="same")
    add("f_seal_clears_preset_digest_when_pred0", sealed=0, init_boundary_digest=True, pred=0, height=50_001, boundary=50_001, old_kind="same")
    add("f_seal_not_triggered_by_watermark_only", sealed=0, init_boundary_digest=True, init_wm=100, height=7, boundary=100, old_kind="same")
    add("f_once_cold_path_and_prune_dealloc", init_wm=10, height=60_000, boundary=60_000, once=1, prune_cap=4, prior_cap=2, old_kind="diff_b31")

    return cases


# 20 surgical GNU-objdump-verified ELF byte-patch mutation controls across 0x27606d0, 0x2760bc0, and 0x27605d0.
# Every single mutant MUST terminate cleanly via normal ret (fault_kills=0) and be killed purely semantically!
ELF_MUTANTS = (
    ("M01_preseal_sealed_guard",       VA_TWIN_A, 0x2760749, 0, 0x75, 0x74, "a_preseal_s0_eq1_p1",                 "jne",   "je"),
    ("M02_preseal_boundary_eq",        VA_TWIN_A, 0x2760750, 1, 0x94, 0x95, "a_preseal_s0_eq1_p1",                 "sete",  "setne"),
    ("M03_preseal_pred_gate",          VA_TWIN_A, 0x2760755, 0, 0x74, 0x75, "a_preseal_s0_eq1_p1",                 "je",    "jne"),
    ("M04_recover_some_tag",           VA_TWIN_A, 0x276079F, 4, 0x01, 0x02, "c_chk_err_member_true_p0_continues",  ",0x1",  ",0x2"),
    ("M05_btree_memcmp_gt_continue",   VA_TWIN_A, 0x276084A, 1, 0x01, 0x02, "b_tree_2lvl_hit_rightmost_edge",      "al,0x1","al,0x2"),
    ("M06_btree_memcmp_eq_match",      VA_TWIN_A, 0x2760853, 0, 0x75, 0x74, "b_tree_leaf1_hit",                    "jne",   "je"),
    ("M07_check_ok_tag_0x1a2",         VA_TWIN_A, 0x27608D1, 5, 0xA2, 0xA3, "c_chk_ok_member_false_p0",            "0x1a2", "0x1a3"),
    ("M08_err_unauthorized_tag_0x95",  VA_TWIN_A, 0x2760B62, 2, 0x95, 0x96, "c_chk_err_member_false_p0_unauth",    "0x95",  "0x96"),
    ("M09_err_pred_false_gate",        VA_TWIN_A, 0x2760B6B, 0, 0x74, 0x75, "c_chk_err_member_false_p0_unauth",    "je",    "jne"),
    ("M10_prior_none_niche_jo",        VA_TWIN_A, 0x2760955, 0, 0x70, 0x71, "d_prior_some_cap0_no_dealloc",        "jo",    "jno"),
    ("M11_prior_report_code_twin_a",   VA_TWIN_A, 0x2760966, 1, 0x0A, 0x0B, "d_prior_some_cap0_no_dealloc",        "0xa",   "0xb"),
    ("M12_prior_dealloc_nonzero_cap",  VA_TWIN_A, 0x2760974, 0, 0x74, 0x75, "d_prior_some_cap3_dealloc96",         "je",    "jne"),
    ("M13_old_hash_eq_mask_0xffff",    VA_TWIN_A, 0x2760B02, 1, 0xFF, 0xFE, "e_old_same_word0_0x11",               "0xffff","0xfffe"),
    ("M14_replaced_report_code_twin_b",VA_TWIN_B, 0x2761000, 1, 0x0B, 0x0A, "e_old_diff_byte31_reports_123",       "0xb",   "0xa"),
    ("M15_ok_return_tag_0x1a2",        VA_TWIN_A, 0x2760B45, 2, 0xA2, 0xA3, "e_old_none_returns_false",            "0x1a2", "0x1a3"),
    ("M16_ok_replaced_flag_setne",     VA_TWIN_A, 0x2760B40, 2, 0x95, 0x94, "e_old_same_word0_0x11",               "setne", "sete"),
    ("M17_watermark_unsigned_cmova",   VA_TWIN_A, 0x27605EE, 2, 0x47, 0x4F, "f_wm_unsigned_high_height_beats_small_wm", "cmova", "cmovg"),
    ("M18_seal_clears_boundary_word",  VA_TWIN_A, 0x276062E, 9, 0x00, 0x01, "f_seal_clears_just_written_preseal_digest", ",0x1", ",0x101"),
    ("M19_prune_window_50000",         VA_TWIN_A, 0x276063A, 3, 0x50, 0x51, "f_prune_h50001_exact_1",              "0xc350","0xc351"),
    ("M20_prune_saturating_cmovb",     VA_TWIN_A, 0x2760641, 2, 0x42, 0x43, "f_prune_h49999_saturates_0",          "cmovb", "cmovae"),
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
    baseline_a: dict[str, dict],
    baseline_b: dict[str, dict],
) -> None:
    objdump = find_gnu_tool("objdump")
    objdump_ok = 0
    semantic_kills = 0
    fault_kills = 0

    for name, entry, insn_va, byte_off, exp_b, pat_b, cid, orig_sub, mut_sub in ELF_MUTANTS:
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
        base = baseline_a[cid] if entry == VA_TWIN_A else baseline_b[cid]
        mut_res = run_case(img, rel, entry, case, patches={patch_va: pat_b})
        if mut_res["outcome"] != "ok":
            fault_kills += 1
            raise AssertionError(f"ELF mutant {name} faulted instead of semantic kill: {mut_res}")
        require(mut_res != base, f"ELF mutant {name} SURVIVED on witness {cid}!")
        semantic_kills += 1
        print(
            f"ELF_MUTANT {name:32s} va={hex(patch_va)} {exp_b:02x}->{pat_b:02x} "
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
        "R01_preseal_ignores_sealed",
        "        if !self.seal_marker && msg.height == boundary_height && pred {\n",
        "        if msg.height == boundary_height && pred {\n",
    ),
    (
        "R02_preseal_ignores_predicate",
        "        if !self.seal_marker && msg.height == boundary_height && pred {\n",
        "        if !self.seal_marker && msg.height == boundary_height {\n",
    ),
    (
        "R03_preseal_ge_boundary",
        "        if !self.seal_marker && msg.height == boundary_height && pred {\n",
        "        if !self.seal_marker && msg.height >= boundary_height && pred {\n",
    ),
    (
        "R04_member_skips_validator_set",
        "        let member_signer = recovered.filter(|addr| validators.contains(addr));\n",
        "        let member_signer = recovered;\n",
    ),
    (
        "R05_check_err_ignores_pred",
        "                    let result = if pred {\n                        Ok(false)\n                    } else {\n                        Err(TrackerRecordVoteError::Unauthorized)\n                    };\n",
        "                    let result = Err(TrackerRecordVoteError::Unauthorized);\n",
    ),
    (
        "R06_check_err_ignores_member_fallback",
        "                if member_signer.is_none() {\n",
        "                if true {\n",
    ),
    (
        "R07_prior_swapped_twin_code",
        "        match self {\n            Self::TwinA => REPORT_CODE_TWIN_A,\n            Self::TwinB => REPORT_CODE_TWIN_B,\n        }\n",
        "        match self {\n            Self::TwinA => REPORT_CODE_TWIN_B,\n            Self::TwinB => REPORT_CODE_TWIN_A,\n        }\n",
    ),
    (
        "R08_prior_dealloc_zero_cap",
        "            if cap != 0 {\n                events.push(TrackerVoteCallEvent::DeallocPrior {\n",
        "            if true {\n                events.push(TrackerVoteCallEvent::DeallocPrior {\n",
    ),
    (
        "R09_replaced_always_reports_123",
        "        if old_hash != msg.hash {\n",
        "        if true {\n",
    ),
    (
        "R10_watermark_signed_max",
        "        self.max_watermark = self.max_watermark.max(msg.height);\n",
        "        if (msg.height as i64) > (self.max_watermark as i64) { self.max_watermark = msg.height; }\n",
    ),
    (
        "R11_seal_keeps_boundary_digest",
        "        if sealed_now {\n            self.seal_marker = true;\n            self.boundary_digest = None;\n        }\n",
        "        if sealed_now {\n            self.seal_marker = true;\n        }\n",
    ),
    (
        "R12_prune_wrapping_cutoff",
        "        let cutoff = msg.height.saturating_sub(PRUNE_WINDOW_HEIGHTS);\n",
        "        let cutoff = msg.height.wrapping_sub(PRUNE_WINDOW_HEIGHTS);\n",
    ),
)


def run_rust_mutants() -> None:
    lib_rs = (ROOT / "src" / "node115-abci" / "src" / "lib.rs").read_text()
    test_rs = TEST_RS.read_text()
    require("#![forbid(unsafe_code)]" in lib_rs, "missing #![forbid(unsafe_code)] in src/node115-abci/src/lib.rs")
    require("#![forbid(unsafe_code)]" in test_rs, f"missing #![forbid(unsafe_code)] in {TEST_RS}")

    orig = RECORD_VOTE_RS.read_text()
    for name, old, _ in RUST_MUTANTS:
        require(orig.count(old) == 1, f"Rust mutant {name} target not unique (count={orig.count(old)})")

    with tempfile.TemporaryDirectory(prefix="tracker_vote_mutants_") as td:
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

        tmp_rv = tmp_abci / "src" / "hash_signature_tracker" / "record_vote.rs"
        cmd = [
            "cargo",
            "test",
            "--offline",
            "--locked",
            "--manifest-path",
            str(tmp_abci / "Cargo.toml"),
            "--test",
            "tracker_record_vote_emulation_115",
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
            tmp_rv.write_text(orig.replace(old, new, 1))
            proc = subprocess.run(cmd, cwd=tmp, env=env, capture_output=True, text=True)
            combined = proc.stdout + "\n" + proc.stderr
            require(
                proc.returncode == 101 and "test result: FAILED." in combined,
                f"Rust mutant {name} NOT killed properly: rc={proc.returncode}\n{combined}",
            )
            print(f"RUST_MUTANT {name:38s} rc=101 test result: FAILED. KILLED")

    require(RECORD_VOTE_RS.read_text() == orig, "tracked record_vote.rs changed unexpectedly")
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

    ma = X.Machine(img)
    mb = X.Machine(img)
    reached_a: set[int] = set()
    reached_b: set[int] = set()
    baseline_a: dict[str, dict] = {}
    baseline_b: dict[str, dict] = {}
    lines: list[str] = []
    counts = {"ok_true": 0, "ok_false": 0, "err_0x95": 0}
    poison_checked = 0

    for case in cases:
        ma.seen = set()
        mb.seen = set()
        ra_a5 = run_case(img, rel, VA_TWIN_A, case, poison=0xA5, machine=ma)
        reached_a |= ma.seen
        # Caller-buffer poison independence across 0xA5 / 0x00 / 0xCC
        ra_00 = run_case(img, rel, VA_TWIN_A, case, poison=0x00, machine=ma)
        ra_cc = run_case(img, rel, VA_TWIN_A, case, poison=0xCC, machine=ma)
        require(ra_a5 == ra_00 == ra_cc, f"Poison dependence on {case['id']}:\n  A5={ra_a5}\n  00={ra_00}\n  CC={ra_cc}")
        poison_checked += 1

        rb_a5 = run_case(img, rel, VA_TWIN_B, case, poison=0xA5, machine=mb)
        reached_b |= mb.seen
        require(ra_a5 == reference_model(case, 10), f"Twin A mismatch vs model on {case['id']}:\n  got={ra_a5}\n  want={reference_model(case, 10)}")
        require(rb_a5 == reference_model(case, 11), f"Twin B mismatch vs model on {case['id']}:\n  got={rb_a5}\n  want={reference_model(case, 11)}")
        require(ra_a5 == normalize_twin_b(rb_a5), f"Twin A vs B disagreement on {case['id']}")

        baseline_a[case["id"]] = ra_a5
        baseline_b[case["id"]] = rb_a5
        if ra_a5["out_word"] == ERR_TAG:
            counts["err_0x95"] += 1
        elif ra_a5["out_flag"] == 1:
            counts["ok_true"] += 1
        else:
            counts["ok_false"] += 1

        rec = {"case": case, "observed_twin_a": ra_a5, "observed_twin_b": rb_a5}
        lines.append(json.dumps(rec, sort_keys=True, separators=(",", ":")))

    # Coverage verification: 100% of reachable non-pad/non-unwind insns across BOTH twins AND BOTH tails!
    for label, entry, seen_set in (("twin_a", VA_TWIN_A, reached_a), ("twin_b", VA_TWIN_B, reached_b)):
        lo, hi = img.exact_fde(entry)
        all_insns = X.decode_range(img, lo, hi)
        reachable = [r.va for r in all_insns if (r.va - lo) not in TWIN_UNREACHABLE_OFFSETS]
        hit = [va for va in reachable if va in seen_set]
        missed = [hex(va) for va in reachable if va not in seen_set]
        require(len(missed) == 0, f"{label} missed reachable insns: {missed}")
        print(
            f"COVERAGE {label:8s} {hex(entry)} reachable={len(hit)}/{len(reachable)} "
            f"(total={len(hit)}/{len(all_insns)}, excluded=1_pad+16_unwind)"
        )

    for label, entry, seen_set in (("tail_a", VA_TAIL_A, reached_a), ("tail_b", VA_TAIL_B, reached_b)):
        lo, hi = img.exact_fde(entry)
        all_insns = X.decode_range(img, lo, hi)
        hit = [r.va for r in all_insns if r.va in seen_set]
        missed = [hex(r.va) for r in all_insns if r.va not in seen_set]
        require(len(missed) == 0, f"{label} missed insns: {missed}")
        print(f"COVERAGE {label:8s} {hex(entry)} reachable={len(hit)}/{len(all_insns)} (100%)")

    print(
        f"EMULATION vectors={len(cases)} ok_true={counts['ok_true']} ok_false={counts['ok_false']} "
        f"err_0x95={counts['err_0x95']} twin_disagreements=0 "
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

    run_elf_mutants(img, rel, by_id, baseline_a, baseline_b)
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
