#!/usr/bin/env python3
"""Live offline x86-64 differential emulator for node #115 consensus behavior (Issue #3926).

Interprets pinned Linux x86-64 node #115 `.text` bytes directly inside `tools/x86_115.py`
(never executing the captured binary) across 7 core consensus entry points:
  1. `strict_two_thirds_quorum_u128` (`0x4d3e1a0..0x4d3e30d`, 365 B)
  2. `signed_msg_serialize` (`0x5823db0..0x58241e1`, 1,073 B) + live `#115` Vote (`0x5966b90`),
     Timeout (`0x5967d90`), PeerMsg (`0x5b5b360`), and varint encoders (`0x58221e0`/`0x5822260`/
     `0x5821f30`/`0x5822910`)
  3. `admit_signed_block_b` (`0x2786870..0x2786a19`, 425 B)
  4. `admit_signed_block_a` (`0x57e8970..0x57e8bc5`, 597 B, incl. 20-byte SIMD signer equality)
  5. `admit_signed_timeout` (`0x2786a20..0x2786d57`, 823 B)
  6. `verify_block_rules` (`0x59d6b80..0x59d70ab`, 1,323 B)
  7. `verify_tc_outer` (`0x5960390..0x59608a8`, 1,304 B)

Complements the existing live `#115` consensus emulators (`advance_round` `0x2e19920`,
`qc_consume`/`record` `0x2e08750`/`0x2e1fe30`, `vote_time` `0x2e07a00`).
"""
from __future__ import annotations

import argparse
import hashlib
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    BINARY,
    RAX,
    RBP,
    RBX,
    RCX,
    RDI,
    RDX,
    RSI,
    RSP,
    R8,
    R9,
    R10,
    R11,
    R12,
    R13,
    R14,
    R15,
    SHA256,
    Image,
    Machine,
)

VECTORS_PATH = HERE / "vectors.tsv"
NICHE_ABSENT = 0x8000000000000001
TREE_TAG = 0x8000000000000000
TAG_OK = 0x2E



ARG_REGS = (RDI, RSI, RDX, RCX, R8, R9)

def _call(m: Machine, entry: int, args_list: list[int]) -> None:
    m.run(entry, {ARG_REGS[i]: v for i, v in enumerate(args_list)})


def _hook_slot(m: Machine, slot_va: int, fn) -> None:
    cur = m.memory.read(slot_va, 8)
    if cur == 0:
        m.memory.statics[slot_va] = slot_va
        m.slots[slot_va] = fn
    else:
        m.slots[cur] = fn

def _new_machine(img: Image) -> Machine:
    m = Machine(img)
    # Standard bump allocator / free / memcpy / memcmp hooks on GLOB_DAT slots
    heap_cursor = [0x600100000]
    freed: list[tuple[int, int]] = []

    def stub_alloc(m: Machine) -> None:
        size = m.regs[RDI]
        ptr = heap_cursor[0]
        heap_cursor[0] = (ptr + max(size, 16) + 15) & ~15
        m.regs[RAX] = ptr

    def stub_free(m: Machine) -> None:
        freed.append((m.regs[RDI], m.regs[RSI]))
        m.regs[RAX] = 0

    def stub_memcpy(m: Machine) -> None:
        dst, src, n = m.regs[RDI], m.regs[RSI], m.regs[RDX]
        if n:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
        m.regs[RAX] = dst

    def stub_memcmp(m: Machine) -> None:
        a, b, n = m.regs[RDI], m.regs[RSI], m.regs[RDX]
        ba = m.memory.bytes_at(a, n)
        bb = m.memory.bytes_at(b, n)
        if ba < bb:
            m.regs[RAX] = 0xFFFFFFFFFFFFFFFF
        elif ba > bb:
            m.regs[RAX] = 1
        else:
            m.regs[RAX] = 0

    _hook_slot(m, 0x64DF480, stub_alloc)
    _hook_slot(m, 0x64DF4A0, stub_free)
    _hook_slot(m, 0x64DF508, stub_memcpy)
    _hook_slot(m, 0x64DFB50, stub_memcmp)
    m._freed = freed  # type: ignore[attr-defined]
    m._heap_cursor = heap_cursor  # type: ignore[attr-defined]
    return m


def _alloc(m: Machine, size: int, data: bytes | None = None) -> int:
    cur = m._heap_cursor[0]  # type: ignore[attr-defined]
    m._heap_cursor[0] = (cur + max(size, 16) + 15) & ~15  # type: ignore[attr-defined]
    if data is not None:
        assert len(data) <= size
        m.memory.put_bytes(cur, data + b"\x00" * (size - len(data)))
    else:
        m.memory.put_bytes(cur, b"\x00" * size)
    return cur


# ---------------------------------------------------------------------------
# 1. strict_two_thirds_quorum_u128 (0x4d3e1a0..0x4d3e30d)
# ---------------------------------------------------------------------------
def emul_quorum_u128(img: Image) -> list[str]:
    rows: list[str] = []
    cases = [
        ("zero_zero_ring", "ring", 0, 0),
        ("zero_one_ring", "ring", 0, 1),
        ("one_one_ring", "ring", 1, 1),
        ("one_two_ring", "ring", 1, 2),
        ("two_two_ring", "ring", 2, 2),
        ("two_three_tie_ring", "ring", 2, 3),
        ("three_three_ring", "ring", 3, 3),
        ("exact_two_thirds_300_ring", "ring", 200, 300),
        ("just_over_two_thirds_300_ring", "ring", 201, 300),
        ("666_of_1000_ring", "ring", 666, 1000),
        ("667_of_1000_ring", "ring", 667, 1000),
        ("exact_two_thirds_1e18_ring", "ring", 2_000_000_000_000_000_000, 3_000_000_000_000_000_000),
        ("over_two_thirds_1e18_ring", "ring", 2_000_000_000_000_000_001, 3_000_000_000_000_000_000),
        ("u64_highbit_below_ring", "ring", 0x5555555555555555, 0x8000000000000000),
        ("u64_highbit_above_ring", "ring", 0x5555555555555556, 0x8000000000000000),
        ("u64_max_exact_tie_ring", "ring", 0xAAAAAAAAAAAAAAAA, 0xFFFFFFFFFFFFFFFF),
        ("u64_max_just_over_ring", "ring", 0xAAAAAAAAAAAAAAAB, 0xFFFFFFFFFFFFFFFF),
        ("u64_max_all_ring", "ring", 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF),
        ("zero_of_u64_max_ring", "ring", 0, 0xFFFFFFFFFFFFFFFF),
        ("subset_gt_total_ring", "ring", 10, 5),
        # B-tree L1Map representation (+0x00 == 0x8000000000000000)
        ("zero_zero_tree", "tree", 0, 0),
        ("two_three_tie_tree", "tree", 2, 3),
        ("666_of_1000_tree", "tree", 666, 1000),
        ("667_of_1000_tree", "tree", 667, 1000),
        ("u64_highbit_below_tree", "tree", 0x5555555555555555, 0x8000000000000000),
        ("u64_highbit_above_tree", "tree", 0x5555555555555556, 0x8000000000000000),
        ("u64_max_exact_tie_tree", "tree", 0xAAAAAAAAAAAAAAAA, 0xFFFFFFFFFFFFFFFF),
        ("u64_max_just_over_tree", "tree", 0xAAAAAAAAAAAAAAAB, 0xFFFFFFFFFFFFFFFF),
    ]
    for name, layout, subset, total in cases:
        m = _new_machine(img)
        stake_set = _alloc(m, 0x40)
        signers = _alloc(m, 0x40)
        if layout == "tree":
            m.memory.put_bytes(stake_set, struct.pack("<QQQQ", TREE_TAG, 0, 0, 0))
        else:
            m.memory.put_bytes(stake_set, struct.pack("<QQQQ", 4, _alloc(m, 0x80), 0, 0))
        m.memory.put_bytes(signers, struct.pack("<QQQ", 0, 0, 0))

        def stub_subset_sum(m: Machine, val=subset) -> None:
            m.regs[RAX] = val

        def stub_total_sum(m: Machine, val=total) -> None:
            m.regs[RAX] = val

        m.calls[0x4E44C00] = stub_subset_sum
        m.calls[0x4E406F0] = stub_total_sum

        _call(m, 0x4D3E1A0, [stake_set, signers])
        got = m.regs[RAX] & 0xFF
        expect = 1 if (3 * subset > 2 * total) else 0
        assert got == expect, f"quorum_u128 {name}: got {got}, expected {expect}"
        rows.append(f"quorum_u128\t{name}\t{layout}:{subset}:{total}\tok\t{got}")
    return rows


# ---------------------------------------------------------------------------
# 2. signed_msg_serialize (0x5823db0) with live #115 varint + variant encoders
# ---------------------------------------------------------------------------
def _run_signed_msg_serialize(img: Image, variant_tag: int, payload_bytes: bytes) -> bytes:
    m = _new_machine(img)
    sret = _alloc(m, 0x30)
    payload_ptr = _alloc(m, max(len(payload_bytes), 0x80), payload_bytes)
    outer_enum = _alloc(m, 0x20, struct.pack("<QQ", variant_tag, payload_ptr))
    outer_ref = _alloc(m, 0x10, struct.pack("<Q", outer_enum))

    m.real = frozenset({
        0x5821F30, 0x58221E0, 0x5822260, 0x5822370, 0x58223A0, 0x5822910,
        0x5822B90, 0x5963650, 0x5963A10, 0x5966B90, 0x5966CD0, 0x5967D90,
        0x5967E80, 0x5B5B360,
    })
    _call(m, 0x5823DB0, [sret, outer_ref])
    tag, cap, ptr, length = struct.unpack("<QQQQ", m.memory.bytes_at(sret, 32))
    assert tag == 8, f"expected Ok tag 8, got {hex(tag)}"
    assert 0x600000000 <= ptr < 0x600400000 and length <= cap, f"bad Vec: {(tag, cap, hex(ptr), length)}"
    return m.memory.bytes_at(ptr, length)


def emul_signed_msg_serialize(img: Image) -> list[str]:
    rows: list[str] = []

    # Variant 1: Vote (0x5966b90)
    # Memory layout verified from 0x5966b90 disassembly:
    #   +0x00..+0x20: block_hash [u8; 32]
    #   +0x20..+0x48: 5x u64 (hf_ver, hf_round, round, parent_round, vset_round)
    #   +0x48..+0x5c: voter [u8; 20]
    vote_cases = [
        ("vote_zeros", bytes(20), (0, 0, 0, 0, 0), bytes(32)),
        ("vote_small", bytes([0x11] * 20), (1, 2, 3, 4, 5), bytes([0xAA] * 32)),
        ("vote_varint_250_251", bytes(range(1, 21)), (250, 251, 252, 253, 255), bytes(range(32))),
        ("vote_varint_u16_edge", bytes([0x22] * 20), (256, 65535, 65536, 0xFFFE, 0xFFFF), bytes([0x55] * 32)),
        ("vote_varint_u32_edge", bytes([0x33] * 20), (0xFFFFFFFF, 0x100000000, 1000, 999, 998), bytes([0x77] * 32)),
        ("vote_u64_max", bytes([0xFF] * 20), (0xFFFFFFFFFFFFFFFF, 0, 0xFFFFFFFFFFFFFFFF, 1, 250), bytes([0xFE] * 32)),
        ("vote_mixed_1", bytes([i * 7 & 0xFF for i in range(20)]), (115, 0, 424242, 424241, 420000), bytes([i * 11 & 0xFF for i in range(32)])),
        ("vote_mixed_2", bytes([0xAB] * 20), (251, 65536, 0x100000000, 250, 0), bytes([0xCD] * 32)),
    ]
    for name, voter, u64s, bhash in vote_cases:
        buf = bhash + struct.pack("<5Q", *u64s) + voter
        out = _run_signed_msg_serialize(img, 1, buf)
        inp = f"{voter.hex()}:{','.join(str(x) for x in u64s)}:{bhash.hex()}"
        rows.append(f"wire_vote\t{name}\t{inp}\tok\t{out.hex()}")

    # Variant 2: Timeout (0x5967d90)
    # Memory layout verified from 0x5967d90 disassembly:
    #   +0x00..+0x20: 4x u64 (hf_ver, hf_round, timeout_round, high_qc_round)
    #   +0x20..+0x34: signer [u8; 20]
    timeout_cases = [
        ("timeout_zeros", bytes(20), (0, 0, 0, 0)),
        ("timeout_small", bytes([0x01] * 20), (1, 10, 25, 24)),
        ("timeout_varint_250_251", bytes(range(20)), (250, 251, 252, 65535)),
        ("timeout_varint_u16_u32", bytes([0x44] * 20), (65536, 0xFFFFFFFF, 0x100000000, 0)),
        ("timeout_u64_max", bytes([0xEE] * 20), (0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 251, 250)),
        ("timeout_mixed", bytes([i * 13 & 0xFF for i in range(20)]), (115, 100000, 500000, 499999)),
        ("timeout_high_round", bytes([0x99] * 20), (0, 251, 0x123456789ABCDEF0, 0x123456789ABCDEEF)),
        ("timeout_one_zero", bytes([0x0A] * 20), (1, 0, 1, 0)),
    ]
    for name, signer, u64s in timeout_cases:
        buf = struct.pack("<4Q", *u64s) + signer
        out = _run_signed_msg_serialize(img, 2, buf)
        inp = f"{signer.hex()}:{','.join(str(x) for x in u64s)}"
        rows.append(f"wire_timeout\t{name}\t{inp}\tok\t{out.hex()}")

    # Variant 4: PeerMsg (0x5b5b360)
    # Memory layout verified from 0x5b5b360 disassembly:
    #   +0x00..+0x08: value (u64)
    #   +0x08..+0x1c: addr1 ([u8; 20])
    #   +0x1c..+0x30: addr2 ([u8; 20])
    #   +0x30..+0x34: code (u32)
    peer_cases = [
        ("peer_zeros", bytes(20), bytes(20), 0, 0),
        ("peer_small", bytes([0x11] * 20), bytes([0x22] * 20), 7, 42),
        ("peer_u32_250_251", bytes(range(20)), bytes(range(20, 40)), 250, 251),
        ("peer_u32_65535_65536", bytes([0xAA] * 20), bytes([0xBB] * 20), 65535, 65536),
        ("peer_u32_max", bytes([0xCC] * 20), bytes([0xDD] * 20), 0xFFFFFFFF, 0x100000000),
        ("peer_u64_max", bytes([0x01] * 20), bytes([0xFF] * 20), 251, 0xFFFFFFFFFFFFFFFF),
        ("peer_mixed", bytes([i * 5 & 0xFF for i in range(20)]), bytes([i * 9 & 0xFF for i in range(20)]), 65536, 9876543210),
        ("peer_same_addr", bytes([0x7F] * 20), bytes([0x7F] * 20), 252, 250),
    ]
    for name, a1, a2, code, val in peer_cases:
        buf = struct.pack("<Q", val) + a1 + a2 + struct.pack("<I", code)
        out = _run_signed_msg_serialize(img, 4, buf)
        inp = f"{a1.hex()}:{a2.hex()}:{code}:{val}"
        rows.append(f"wire_peer\t{name}\t{inp}\tok\t{out.hex()}")

    return rows


# ---------------------------------------------------------------------------
# 3. admit_signed_block_b (0x2786870..0x2786a19)
# ---------------------------------------------------------------------------
def emul_admit_signed_block_b(img: Image) -> list[str]:
    rows: list[str] = []
    # Cases test: niche round selection (all 4 combinations of +0x18 / +0xa8),
    # missing stake set (0x28), invalid signature (al=0 -> tag 1 without calling block rules),
    # block rules rejection (0x0d, 0x29, 0x2a), and valid acceptance (0x178-byte copy).
    cases = [
        # (name, tag_18, tag_a8, r_18_plus_40, r_20_plus_40, r_a8_plus_40, stake_tag, sig_ok, rules_tag)
        ("ok_qc_niche", NICHE_ABSENT, NICHE_ABSENT, 111, 222, 333, TAG_OK, 1, TAG_OK),
        ("ok_tc_only", 0, NICHE_ABSENT, 111, 222, 333, TAG_OK, 1, TAG_OK),
        ("ok_tc_with_agg", 0, 0, 111, 222, 333, TAG_OK, 1, TAG_OK),
        ("ok_niche18_agg_present", NICHE_ABSENT, 0, 111, 222, 333, TAG_OK, 1, TAG_OK),
        ("missing_stake_qc", NICHE_ABSENT, NICHE_ABSENT, 111, 222, 333, 0x28, 1, TAG_OK),
        ("missing_stake_tc", 0, NICHE_ABSENT, 111, 222, 333, 0x28, 1, TAG_OK),
        ("missing_stake_agg", 0, 0, 111, 222, 333, 0x28, 1, TAG_OK),
        ("invalid_sig_qc", NICHE_ABSENT, NICHE_ABSENT, 111, 222, 333, TAG_OK, 0, TAG_OK),
        ("invalid_sig_tc", 0, NICHE_ABSENT, 111, 222, 333, TAG_OK, 0, TAG_OK),
        ("invalid_sig_agg", 0, 0, 111, 222, 333, TAG_OK, 0, TAG_OK),
        ("rules_wrong_proposer", NICHE_ABSENT, NICHE_ABSENT, 111, 222, 333, TAG_OK, 1, 0x0D),
        ("rules_too_many_txs", NICHE_ABSENT, NICHE_ABSENT, 111, 222, 333, TAG_OK, 1, 0x29),
        ("rules_dup_tx", 0, NICHE_ABSENT, 111, 222, 333, TAG_OK, 1, 0x2A),
        ("rules_bad_tc_quorum", 0, 0, 111, 222, 333, TAG_OK, 1, 0x08),
    ]
    for name, t18, ta8, r18, r20, ra8, stake_tag, sig_ok, rules_tag in cases:
        m = _new_machine(img)
        sret = _alloc(m, 0x180)
        blk = _alloc(m, 0x180)
        ctx = _alloc(m, 0x80)

        # Fill block with recognizable marker bytes, then write niche tags and cert rounds
        # Note: +0x00 is tx_hashes Vec cap (0 so drop doesn't free), +0x18/+0xa8 are niche tags
        marker = bytes([(i * 3 + 7) & 0xFF for i in range(0x178)])
        m.memory.put_bytes(blk, marker)
        m.memory.put_bytes(blk + 0x00, struct.pack("<QQQ", 0, 0, 0))
        m.memory.put_bytes(blk + 0x18, struct.pack("<Q", t18))
        m.memory.put_bytes(blk + 0xA8, struct.pack("<Q", ta8))
        # Certificate round at +0x40 relative to chosen base (+0x18 -> +0x58, +0x20 -> +0x60, +0xa8 -> +0xe8)
        m.memory.put_bytes(blk + 0x18 + 0x40, struct.pack("<Q", r18))
        m.memory.put_bytes(blk + 0x20 + 0x40, struct.pack("<Q", r20))
        m.memory.put_bytes(blk + 0xA8 + 0x40, struct.pack("<Q", ra8))
        expected_blk_bytes = m.memory.bytes_at(blk, 0x178)

        queried_rounds: list[int] = []
        sig_called = [0]
        rules_called = [0]
        fake_stake_ptr = _alloc(m, 0x40)

        def stub_stake_lookup(m: Machine, st=stake_tag) -> None:
            out = m.regs[RDI]
            queried_rounds.append(m.regs[RDX])
            m.memory.put_bytes(out, b"\x00" * 0x48)
            m.memory.put_bytes(out, bytes([st]))
            if st == TAG_OK:
                m.memory.put_bytes(out + 8, struct.pack("<Q", fake_stake_ptr))
            else:
                m.memory.put_bytes(out + 8, struct.pack("<Q", m.regs[RDX]))

        def stub_sig_verify(m: Machine, ok=sig_ok) -> None:
            sig_called[0] += 1
            # Verify digest variant tag is 0 (DIGEST_VARIANT_BLOCK)
            vtag = struct.unpack("<Q", m.memory.bytes_at(m.regs[RDI], 8))[0]
            assert vtag == 0, f"expected variant 0, got {vtag}"
            m.regs[RAX] = ok

        def stub_block_rules(m: Machine, rt=rules_tag) -> None:
            rules_called[0] += 1
            out = m.regs[RDI]
            m.memory.put_bytes(out, b"\x00" * 0x48)
            m.memory.put_bytes(out, bytes([rt]))

        def stub_drop_block_tail(m: Machine) -> None:
            m.regs[RAX] = 0

        _hook_slot(m, 0x64E64B0, stub_stake_lookup)
        _hook_slot(m, 0x64E64B8, stub_sig_verify)
        _hook_slot(m, 0x64E64C0, stub_block_rules)
        m.calls[0x2780350] = stub_drop_block_tail

        _call(m, 0x2786870, [sret, blk, ctx])
        first_qword = struct.unpack("<Q", m.memory.bytes_at(sret, 8))[0]
        if first_qword == TREE_TAG:
            err_tag = m.memory.bytes_at(sret + 8, 1)[0]
            outcome = f"err:{hex(err_tag)}"
        else:
            assert m.memory.bytes_at(sret, 0x178) == expected_blk_bytes
            outcome = "ok"
        assert len(queried_rounds) == 1
        inp = f"{1 if t18 == NICHE_ABSENT else 0}:{1 if ta8 == NICHE_ABSENT else 0}:{r18}:{r20}:{ra8}:{hex(stake_tag)}:{sig_ok}:{hex(rules_tag)}"
        out_str = f"{outcome}:q={queried_rounds[0]}:sig={sig_called[0]}:rules={rules_called[0]}"
        rows.append(f"admit_block_b\t{name}\t{inp}\tok\t{out_str}")
    return rows


# ---------------------------------------------------------------------------
# 4. admit_signed_block_a (0x57e8970..0x57e8bc5) — 20-byte SIMD signer match
# ---------------------------------------------------------------------------
def emul_admit_signed_block_a(img: Image) -> list[str]:
    rows: list[str] = []
    proposer = bytes([0x10 + i for i in range(20)])

    cases: list[tuple[str, int, int, int, bytes | None, int]] = [
        # (name, stake_tag, member_found, rec_ok, recovered_addr, rules_tag)
        ("ok_exact_match", TAG_OK, 1, 1, proposer, TAG_OK),
        ("missing_stake_set", 0x28, 1, 1, proposer, TAG_OK),
        ("signer_not_in_stake_set", TAG_OK, 0, 1, proposer, TAG_OK),
        ("secp256k1_recovery_failed", TAG_OK, 1, 0, None, TAG_OK),
        ("valid_sig_rules_reject_0x0d", TAG_OK, 1, 1, proposer, 0x0D),
        ("valid_sig_rules_reject_0x29", TAG_OK, 1, 1, proposer, 0x29),
    ]
    # Flip 1 bit in EVERY single byte position 0..19 of the 20-byte recovered address!
    for pos in range(20):
        bad = bytearray(proposer)
        bad[pos] ^= 0x01
        cases.append((f"recovered_mismatch_byte_{pos:02d}", TAG_OK, 1, 1, bytes(bad), TAG_OK))

    for name, stake_tag, member_found, rec_ok, rec_addr, rules_tag in cases:
        m = _new_machine(img)
        sret = _alloc(m, 0x50)
        blk = _alloc(m, 0x180)
        ctx = _alloc(m, 0x80)
        m.memory.put_bytes(blk + 0x18, struct.pack("<Q", NICHE_ABSENT))
        m.memory.put_bytes(blk + 0xA8, struct.pack("<Q", NICHE_ABSENT))
        m.memory.put_bytes(blk + 0x20 + 0x40, struct.pack("<Q", 500))
        m.memory.put_bytes(blk + 0x11C, proposer)
        m.memory.put_bytes(blk + 0x130, bytes([0x5A] * 65))

        # Ring-mode stake_set (+0x00 != TREE_TAG) so membership goes through 0x57f54e0
        fake_stake_ptr = _alloc(m, 0x40, struct.pack("<QQQQ", 4, 0, 0, 0))
        rules_called = [0]

        def stub_stake_lookup(m: Machine, st=stake_tag) -> None:
            out = m.regs[RDI]
            m.memory.put_bytes(out, b"\x00" * 0x48)
            m.memory.put_bytes(out, bytes([st]))
            if st == TAG_OK:
                m.memory.put_bytes(out + 8, struct.pack("<Q", fake_stake_ptr))

        def stub_ring_member(m: Machine, found=member_found) -> None:
            # 0x57e8b2d: test rax, rax; jne 0x57e8b9a (reject!) -> 0 means FOUND, non-zero means MISSING!
            m.regs[RAX] = 0 if found else 1

        def stub_digest(m: Machine) -> None:
            # Writes 32-byte digest into [rdi]
            m.memory.put_bytes(m.regs[RDI], bytes([0xAB] * 32))

        def stub_recover(m: Machine, ok=rec_ok, addr=rec_addr) -> None:
            out = m.regs[RDI]
            if not ok:
                # Error tag 1 + fake boxed error vtable whose drop is a no-op
                vt = _alloc(m, 0x10)
                noop_drop = 0x4D3E30C  # `ret` instruction in .text
                m.memory.put_bytes(vt, struct.pack("<Q", noop_drop))
                err_obj = _alloc(m, 0x10, struct.pack("<Q", vt))
                m.memory.put_bytes(out, bytes([1]) + b"\x00" * 7 + struct.pack("<Q", err_obj))
            else:
                assert addr is not None
                m.memory.put_bytes(out, bytes([0]) + addr)

        def stub_block_rules(m: Machine, rt=rules_tag) -> None:
            rules_called[0] += 1
            out = m.regs[RDI]
            m.memory.put_bytes(out, b"\x00" * 0x48)
            m.memory.put_bytes(out, bytes([rt]))

        _hook_slot(m, 0x64E64B0, stub_stake_lookup)
        m.calls[0x57F54E0] = stub_ring_member
        m.calls[0x57E8D40] = stub_digest
        _hook_slot(m, 0x64E0AD8, stub_recover)
        _hook_slot(m, 0x64E64C0, stub_block_rules)

        m.real = frozenset({0x4D3E30C})
        _call(m, 0x57E8970, [sret, blk, ctx])
        tag = m.memory.bytes_at(sret, 1)[0]
        inp = f"{hex(stake_tag)}:{member_found}:{rec_ok}:{rec_addr.hex() if rec_addr else 'none'}:{hex(rules_tag)}"
        rows.append(f"admit_block_a\t{name}\t{inp}\tok\ttag={hex(tag)}:rules={rules_called[0]}")
    return rows


# ---------------------------------------------------------------------------
# 5. admit_signed_timeout (0x2786a20..0x2786d57)
# ---------------------------------------------------------------------------
def emul_admit_signed_timeout(img: Image) -> list[str]:
    rows: list[str] = []
    # Memory layout of SignedTimeout (`0xe0` B):
    #   +0x00..+0x68: high_qc (Certificate; +0x30 = high_qc_round, +0x40 = stake_set_round)
    #   +0x68: hardfork_version (u64)
    #   +0x70: hardfork_round (u64)
    #   +0x78: timeout_round (u64)
    #   +0x80..+0x94: signer ([u8; 20])
    #   +0x98..+0xd9: signature (65 B)
    # ctx+0x50: expected hardfork_version, ctx+0x58: expected hardfork_round
    cases = [
        # (name, stake_tag, sig_ok, hf_v, hf_r, ctx_v, ctx_r, hqc_r, to_r, nested_tag)
        ("ok_valid_timeout", TAG_OK, 1, 115, 10, 115, 10, 50, 51, TAG_OK),
        ("ok_large_gap", TAG_OK, 1, 115, 10, 115, 10, 10, 500, TAG_OK),
        ("ok_zero_hqc_round", TAG_OK, 1, 0, 0, 0, 0, 0, 1, TAG_OK),
        ("missing_stake_set", 0x28, 1, 115, 10, 115, 10, 50, 51, TAG_OK),
        ("invalid_sig", TAG_OK, 0, 115, 10, 115, 10, 50, 51, TAG_OK),
        ("hardfork_version_mismatch", TAG_OK, 1, 114, 10, 115, 10, 50, 51, TAG_OK),
        ("hardfork_round_mismatch", TAG_OK, 1, 115, 9, 115, 10, 50, 51, TAG_OK),
        ("hardfork_both_mismatch", TAG_OK, 1, 1, 2, 3, 4, 50, 51, TAG_OK),
        ("round_eq_violation", TAG_OK, 1, 115, 10, 115, 10, 51, 51, TAG_OK),
        ("round_gt_violation", TAG_OK, 1, 115, 10, 115, 10, 52, 51, TAG_OK),
        ("round_zero_zero_violation", TAG_OK, 1, 115, 10, 115, 10, 0, 0, TAG_OK),
        ("nested_qc_rejected_0x07", TAG_OK, 1, 115, 10, 115, 10, 50, 51, 0x07),
        ("nested_qc_rejected_0x02", TAG_OK, 1, 115, 10, 115, 10, 50, 51, 0x02),
        ("nested_qc_rejected_0x2c", TAG_OK, 1, 115, 10, 115, 10, 50, 51, 0x2C),
    ]
    for name, stake_tag, sig_ok, hf_v, hf_r, ctx_v, ctx_r, hqc_r, to_r, nested_tag in cases:
        m = _new_machine(img)
        sret = _alloc(m, 0xF0)
        msg = _alloc(m, 0xE0)
        ctx = _alloc(m, 0x80)
        signer = bytes([0x30 + i for i in range(20)])

        # Ring cap=0 at +0x00 so error-path drop does not free
        m.memory.put_bytes(msg, b"\x00" * 0xE0)
        m.memory.put_bytes(msg + 0x30, struct.pack("<Q", hqc_r))
        m.memory.put_bytes(msg + 0x40, struct.pack("<Q", 777))
        m.memory.put_bytes(msg + 0x68, struct.pack("<QQQ", hf_v, hf_r, to_r))
        m.memory.put_bytes(msg + 0x80, signer)
        m.memory.put_bytes(msg + 0x98, bytes([0x66] * 65))
        m.memory.put_bytes(ctx + 0x50, struct.pack("<QQ", ctx_v, ctx_r))
        expected_msg = m.memory.bytes_at(msg, 0xE0)

        fake_stake_ptr = _alloc(m, 0x40)
        nested_called = [0]
        captured_payload = [b""]

        def stub_stake_lookup(m: Machine, st=stake_tag) -> None:
            out = m.regs[RDI]
            m.memory.put_bytes(out, b"\x00" * 0x48)
            m.memory.put_bytes(out, bytes([st]))
            if st == TAG_OK:
                m.memory.put_bytes(out + 8, struct.pack("<Q", fake_stake_ptr))

        def stub_sig_verify(m: Machine, ok=sig_ok) -> None:
            vtag, pptr = struct.unpack("<QQ", m.memory.bytes_at(m.regs[RDI], 16))
            assert vtag == 2, f"expected DIGEST_VARIANT_TIMEOUT (2), got {vtag}"
            captured_payload[0] = m.memory.bytes_at(pptr, 0x34)
            m.regs[RAX] = ok

        def stub_decide_nested(m: Machine, nt=nested_tag) -> None:
            nested_called[0] += 1
            out = m.regs[RDI]
            m.memory.put_bytes(out, b"\x00" * 0x48)
            m.memory.put_bytes(out, bytes([nt]))

        _hook_slot(m, 0x64E64B0, stub_stake_lookup)
        _hook_slot(m, 0x64E64B8, stub_sig_verify)
        m.calls[0x595FD20] = stub_decide_nested

        _call(m, 0x2786A20, [sret, msg, ctx])
        first_qword = struct.unpack("<Q", m.memory.bytes_at(sret, 8))[0]
        if first_qword == NICHE_ABSENT:
            err_tag = m.memory.bytes_at(sret + 8, 1)[0]
            outcome = f"err:{hex(err_tag)}"
        else:
            assert m.memory.bytes_at(sret, 0xE0) == expected_msg
            outcome = "ok"
        if stake_tag == TAG_OK:
            assert captured_payload[0] == struct.pack("<4Q", hf_v, hf_r, to_r, hqc_r) + signer
        inp = f"{hex(stake_tag)}:{sig_ok}:{hf_v}:{hf_r}:{ctx_v}:{ctx_r}:{hqc_r}:{to_r}:{hex(nested_tag)}"
        rows.append(f"admit_timeout\t{name}\t{inp}\tok\t{outcome}:nested={nested_called[0]}")
    return rows


# ---------------------------------------------------------------------------
# 6. verify_block_rules (0x59d6b80..0x59d70ab)
# ---------------------------------------------------------------------------
def emul_verify_block_rules(img: Image) -> list[str]:
    rows: list[str] = []
    proposer = bytes([0x20 + i for i in range(20)])
    other_prop = bytes([0x20 + i for i in range(19)] + [0xFF])

    cases = [
        # (name, kind, parent_r, agg_r, tx_count, dup_idx, prop_tag, prop_addr, nested_qc_tag, nested_tc_tag)
        ("ok_qc_0_txs", "qc", 10, 0, 0, -1, TAG_OK, proposer, TAG_OK, TAG_OK),
        ("ok_qc_1_tx", "qc", 10, 0, 1, -1, TAG_OK, proposer, TAG_OK, TAG_OK),
        ("ok_qc_100_txs_cap", "qc", 10, 0, 100, -1, TAG_OK, proposer, TAG_OK, TAG_OK),
        ("err_qc_101_txs_over_cap", "qc", 10, 0, 101, -1, TAG_OK, proposer, TAG_OK, TAG_OK),
        ("err_qc_1000_txs_over_cap", "qc", 10, 0, 1000, -1, TAG_OK, proposer, TAG_OK, TAG_OK),
        ("err_dup_tx_at_1", "qc", 10, 0, 3, 1, TAG_OK, proposer, TAG_OK, TAG_OK),
        ("err_dup_tx_at_99", "qc", 10, 0, 100, 99, TAG_OK, proposer, TAG_OK, TAG_OK),
        ("err_proposer_lookup_0x28", "qc", 10, 0, 0, -1, 0x28, proposer, TAG_OK, TAG_OK),
        ("err_wrong_proposer_last_byte", "qc", 10, 0, 0, -1, TAG_OK, other_prop, TAG_OK, TAG_OK),
        ("err_wrong_proposer_first_byte", "qc", 10, 0, 0, -1, TAG_OK, bytes([0xFF]) + proposer[1:], TAG_OK, TAG_OK),
        ("err_qc_nested_reject_0x07", "qc", 10, 0, 0, -1, TAG_OK, proposer, 0x07, TAG_OK),
        ("ok_tc_no_agg", "tc", 20, 0, 2, -1, TAG_OK, proposer, TAG_OK, TAG_OK),
        ("err_tc_no_agg_verify_fail", "tc", 20, 0, 0, -1, TAG_OK, proposer, TAG_OK, 0x09),
        ("ok_tc_with_valid_agg", "tc_agg", 20, 15, 0, -1, TAG_OK, proposer, TAG_OK, TAG_OK),
        ("err_tc_agg_eq_high_qc", "tc_agg", 20, 10, 0, -1, TAG_OK, proposer, TAG_OK, TAG_OK),
        ("err_tc_agg_lt_high_qc", "tc_agg", 20, 9, 0, -1, TAG_OK, proposer, TAG_OK, TAG_OK),
        ("err_tc_agg_eq_tc_round", "tc_agg", 20, 20, 0, -1, TAG_OK, proposer, TAG_OK, TAG_OK),
        ("err_tc_agg_gt_tc_round", "tc_agg", 20, 21, 0, -1, TAG_OK, proposer, TAG_OK, TAG_OK),
        ("err_tc_agg_tc_fails", "tc_agg", 20, 15, 0, -1, TAG_OK, proposer, TAG_OK, 0x0B),
        ("err_tc_agg_qc_fails", "tc_agg", 20, 15, 0, -1, TAG_OK, proposer, 0x07, TAG_OK),
        ("ok_saturating_u64_max_round", "qc", 0xFFFFFFFFFFFFFFFF, 0, 0, -1, TAG_OK, proposer, TAG_OK, TAG_OK),
    ]
    for name, kind, parent_r, agg_r, tx_count, dup_idx, prop_tag, prop_addr, nqc_tag, ntc_tag in cases:
        m = _new_machine(img)
        sret = _alloc(m, 0x60)
        blk = _alloc(m, 0x180)
        ctx = _alloc(m, 0x80)
        m.memory.put_bytes(ctx + 0x20, struct.pack("<Q", 0))
        m.memory.put_bytes(ctx + 0x60, struct.pack("<Q", 0))

        # Populate tx_hashes Vec at +0x00 (cap, ptr, len)
        tx_buf = _alloc(m, max(tx_count, 1) * 32)
        for i in range(tx_count):
            h = struct.pack("<Q24x", i if i != dup_idx else 0)
            m.memory.put_bytes(tx_buf + i * 32, h)
        m.memory.put_bytes(blk + 0x00, struct.pack("<QQQ", tx_count, tx_buf, tx_count))

        # Configure justification kind
        if kind == "qc":
            m.memory.put_bytes(blk + 0x18, struct.pack("<Q", NICHE_ABSENT))
            m.memory.put_bytes(blk + 0xA8, struct.pack("<Q", NICHE_ABSENT))
            m.memory.put_bytes(blk + 0x50, struct.pack("<Q", parent_r))  # qc.round
            m.memory.put_bytes(blk + 0x60, struct.pack("<Q", 300))       # qc.stake_round
        elif kind == "tc":
            m.memory.put_bytes(blk + 0x18, struct.pack("<Q", 0))         # TC present
            m.memory.put_bytes(blk + 0xA8, struct.pack("<Q", NICHE_ABSENT))
            m.memory.put_bytes(blk + 0x48, struct.pack("<Q", 10))        # tc.high_qc.round
            m.memory.put_bytes(blk + 0x58, struct.pack("<Q", 300))       # tc.high_qc.stake_round
            m.memory.put_bytes(blk + 0xA0, struct.pack("<Q", parent_r))  # tc.round
        else:  # tc_agg
            m.memory.put_bytes(blk + 0x18, struct.pack("<Q", 0))
            m.memory.put_bytes(blk + 0xA8, struct.pack("<Q", 0))
            m.memory.put_bytes(blk + 0x48, struct.pack("<Q", 10))        # tc.high_qc.round = 10
            m.memory.put_bytes(blk + 0xA0, struct.pack("<Q", parent_r))  # tc.round = 20
            m.memory.put_bytes(blk + 0xD8, struct.pack("<Q", agg_r))     # agg_qc.round
            m.memory.put_bytes(blk + 0xE8, struct.pack("<Q", 300))       # agg_qc.stake_round

        m.memory.put_bytes(blk + 0x11C, proposer)

        seen_hashes: set[bytes] = set()
        queried_round = [0]

        def stub_proposer(m: Machine, pt=prop_tag, pa=prop_addr) -> None:
            out = m.regs[RDI]
            queried_round[0] = m.regs[RDX]
            m.memory.put_bytes(out, b"\x00" * 0x50)
            m.memory.put_bytes(out, bytes([pt]) + pa)

        def stub_hash_insert(m: Machine) -> None:
            # 0x51d28d0: returns 1 if ALREADY PRESENT (duplicate!), 0 if newly inserted
            h = m.memory.bytes_at(m.regs[RSI], 32)
            if h in seen_hashes:
                m.regs[RAX] = 1
            else:
                seen_hashes.add(h)
                m.regs[RAX] = 0

        def stub_decide_nested(m: Machine, nt=nqc_tag) -> None:
            out = m.regs[RDI]
            m.memory.put_bytes(out, b"\x00" * 0x48)
            m.memory.put_bytes(out, bytes([nt]))

        def stub_verify_tc(m: Machine, nt=ntc_tag) -> None:
            out = m.regs[RDI]
            m.memory.put_bytes(out, b"\x00" * 0x48)
            m.memory.put_bytes(out, bytes([nt]))

        def stub_noop(m: Machine) -> None:
            m.regs[RAX] = 0

        _hook_slot(m, 0x64E86F0, stub_proposer)
        m.calls[0x57E8D40] = stub_noop
        _hook_slot(m, 0x64E0B18, stub_noop)
        m.calls[0x51D28D0] = stub_hash_insert
        m.calls[0x595FD20] = stub_decide_nested
        m.calls[0x5960390] = stub_verify_tc
        m.calls[0x5246B60] = stub_noop

        _call(m, 0x59D6B80, [sret, blk, ctx])
        tag = m.memory.bytes_at(sret, 1)[0]
        extra = ""
        if tag == 0x29:
            extra = f":len={struct.unpack('<Q', m.memory.bytes_at(sret + 8, 8))[0]}"
        elif tag == 0x2A:
            extra = f":dup={struct.unpack('<Q', m.memory.bytes_at(sret + 1, 8))[0]}"
        inp = f"{kind}:{parent_r}:{agg_r}:{tx_count}:{dup_idx}:{hex(prop_tag)}:{1 if prop_addr == proposer else 0}:{hex(nqc_tag)}:{hex(ntc_tag)}"
        rows.append(f"block_rules\t{name}\t{inp}\tok\ttag={hex(tag)}:qr={queried_round[0]}{extra}")
    return rows


# ---------------------------------------------------------------------------
# 7. verify_tc_outer (0x5960390..0x59608a8)
# ---------------------------------------------------------------------------
def emul_verify_tc_outer(img: Image) -> list[str]:
    rows: list[str] = []
    # TC layout (`0x90` B):
    #   +0x00..+0x68: high_qc (Certificate; +0x30 = high_qc_round, +0x40 = stake_set_round)
    #   +0x68: signatures L1Map<Address, (u64, Sig)>:
    #     +0x68: cap (ring if != TREE_TAG), +0x70: ptr, +0x78: head, +0x80: len
    #     each ring row is 0x68 B: +0x00..+0x14 signer (20B), +0x18 high_qc_round (u64), +0x20 sig (65B)
    #   +0x88: tc.round (u64)
    cases = [
        # (name, stake_tag, signers_known, sig_rounds, hqc_r, tc_r, quorum_ok, nested_tag, inner_tag)
        ("ok_2_signers", TAG_OK, True, [10, 12], 12, 13, 1, TAG_OK, TAG_OK),
        ("ok_3_signers_tie_max", TAG_OK, True, [12, 12, 8], 12, 15, 1, TAG_OK, TAG_OK),
        ("ok_single_signer", TAG_OK, True, [0], 0, 1, 1, TAG_OK, TAG_OK),
        ("err_missing_stake_set", 0x28, True, [10], 10, 11, 1, TAG_OK, TAG_OK),
        ("err_unknown_signer", TAG_OK, False, [10], 10, 11, 1, TAG_OK, TAG_OK),
        ("err_empty_signatures", TAG_OK, True, [], 10, 11, 1, TAG_OK, TAG_OK),
        ("err_hqc_round_lt_max", TAG_OK, True, [10, 12], 11, 13, 1, TAG_OK, TAG_OK),
        ("err_hqc_round_gt_max", TAG_OK, True, [10, 12], 13, 14, 1, TAG_OK, TAG_OK),
        ("err_max_eq_tc_round", TAG_OK, True, [10, 13], 13, 13, 1, TAG_OK, TAG_OK),
        ("err_max_gt_tc_round", TAG_OK, True, [10, 14], 14, 13, 1, TAG_OK, TAG_OK),
        ("err_quorum_failed", TAG_OK, True, [10, 12], 12, 13, 0, TAG_OK, TAG_OK),
        ("err_nested_high_qc_0x07", TAG_OK, True, [10, 12], 12, 13, 1, 0x07, TAG_OK),
        ("err_nested_high_qc_0x2c", TAG_OK, True, [10, 12], 12, 13, 1, 0x2C, TAG_OK),
        ("err_bad_timeout_sig_0x09", TAG_OK, True, [10, 12], 12, 13, 1, TAG_OK, 0x09),
    ]
    for name, stake_tag, signers_known, sig_rounds, hqc_r, tc_r, quorum_ok, nested_tag, inner_tag in cases:
        m = _new_machine(img)
        sret = _alloc(m, 0x60)
        tc = _alloc(m, 0xA0)
        ctx = _alloc(m, 0x80)
        m.memory.put_bytes(ctx + 0x50, struct.pack("<QQ", 115, 1000))

        n = len(sig_rounds)
        cap = max(n, 1)
        ring_buf = _alloc(m, cap * 0x68)
        for idx, sr in enumerate(sig_rounds):
            row_off = ring_buf + idx * 0x68
            m.memory.put_bytes(row_off, bytes([idx + 1] * 20))
            m.memory.put_bytes(row_off + 0x18, struct.pack("<Q", sr))
            m.memory.put_bytes(row_off + 0x20, bytes([0x77] * 65))

        m.memory.put_bytes(tc + 0x30, struct.pack("<Q", hqc_r))
        m.memory.put_bytes(tc + 0x40, struct.pack("<Q", 400))
        m.memory.put_bytes(tc + 0x68, struct.pack("<QQQQ", cap, ring_buf, 0, n))
        m.memory.put_bytes(tc + 0x88, struct.pack("<Q", tc_r))

        fake_stake_ptr = _alloc(m, 0x40)
        inner_called = [0]

        def stub_stake_lookup(m: Machine, st=stake_tag) -> None:
            out = m.regs[RDI]
            m.memory.put_bytes(out, b"\x00" * 0x48)
            m.memory.put_bytes(out, bytes([st]))
            if st == TAG_OK:
                m.memory.put_bytes(out + 8, struct.pack("<Q", fake_stake_ptr))

        def stub_collect_signers(m: Machine, known=signers_known) -> None:
            # 0x4dffc40: writes Result<BTreeSet<Address>, Error> to [rdi].
            # Tag at +0x00: 0x2e = Ok (set at +0x08..+0x20 zero-init empty), else error (0x2c UnknownSigner)
            out = m.regs[RDI]
            m.memory.put_bytes(out, b"\x00" * 0x48)
            if known:
                m.memory.put_bytes(out, bytes([TAG_OK]))
            else:
                m.memory.put_bytes(out, bytes([0x2C]))

        def stub_quorum(m: Machine, ok=quorum_ok) -> None:
            m.regs[RAX] = ok

        def stub_decide_nested(m: Machine, nt=nested_tag) -> None:
            out = m.regs[RDI]
            m.memory.put_bytes(out, b"\x00" * 0x48)
            m.memory.put_bytes(out, bytes([nt]))

        def stub_par_iter(m: Machine) -> None:
            out = m.regs[RDI]
            m.memory.put_bytes(out, b"\x00" * 0x20)

        def stub_verify_tc_inner(m: Machine, it=inner_tag) -> None:
            inner_called[0] += 1
            out = m.regs[RDI]
            m.memory.put_bytes(out, b"\x00" * 0x48)
            m.memory.put_bytes(out, bytes([it]))

        def stub_drop_noop(m: Machine) -> None:
            m.regs[RAX] = 0

        def stub_drain_empty(m: Machine) -> None:
            m.memory.put_bytes(m.regs[RDI], struct.pack("<Q", 0))

        _hook_slot(m, 0x64E64B0, stub_stake_lookup)
        m.calls[0x4DFFC40] = stub_collect_signers
        _hook_slot(m, 0x64E8780, stub_quorum)
        m.calls[0x595FD20] = stub_decide_nested
        m.calls[0x4DA8E80] = stub_par_iter
        m.calls[0x564B510] = stub_verify_tc_inner
        m.calls[0x5242510] = stub_drop_noop
        m.calls[0x51DC470] = stub_drain_empty

        _call(m, 0x5960390, [sret, tc, ctx])
        tag = m.memory.bytes_at(sret, 1)[0]
        sr_str = ",".join(str(x) for x in sig_rounds)
        inp = f"{hex(stake_tag)}:{1 if signers_known else 0}:[{sr_str}]:{hqc_r}:{tc_r}:{quorum_ok}:{hex(nested_tag)}:{hex(inner_tag)}"
        rows.append(f"verify_tc\t{name}\t{inp}\tok\ttag={hex(tag)}:inner={inner_called[0]}")
    return rows



# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# 8. jailed_validators_lookup (0x595c3a0..0x595c5f3)
# ---------------------------------------------------------------------------
def emul_jailed_validators_lookup(img: Image) -> list[str]:
    rows: list[str] = []
    # History layout (rsi):
    #   +0x48: base_jailed (u64) — fast window = base_jailed + 2000 (0x7d0)
    #   +0x20: base_warn (u64)   — warn threshold = max(base_warn + 2000, exec_round + 201)
    #   +0x60: exec_round (u64)
    #   +0x68: warn_counter (AtomicU64, incremented when query_round >= warn threshold)
    cases = [
        # (name, base_warn, exec_round, base_jailed, query_r, found_entry)
        ("within_2000_clamped_to_base_jailed", 1000, 1000, 1000, 1500, True),
        ("at_1999_clamped_to_base_jailed", 1000, 1000, 1000, 2999, True),
        ("at_2000_exact_uses_r_minus_200", 1000, 1000, 1000, 3000, True),
        ("above_2000_uses_r_minus_200", 1000, 1000, 1000, 3500, True),
        ("distinct_base_jailed_500_no_warn", 1000, 1000, 500, 2500, True),
        ("distinct_base_jailed_2000_clamps", 1000, 1000, 2000, 3500, True),
        ("above_exec_201_warns", 1000, 3200, 1000, 3401, True),
        ("below_exec_201_no_warn", 1000, 3200, 1000, 3400, True),
        ("query_below_base_clamped", 1000, 1000, 1000, 500, True),
        ("zero_all_zero_query", 0, 0, 0, 0, True),
        ("zero_all_at_2000", 0, 0, 0, 2000, True),
        ("missing_entry_returns_0x28", 1000, 1000, 1000, 1500, False),
        ("u64_max_query_saturates_warn", 1000, 1000, 1000, 0xFFFFFFFFFFFFFFFF, True),
        ("base_near_max_no_overflow", 0xFFFFFFFFFFFFF900, 0, 0xFFFFFFFFFFFFF900, 0xFFFFFFFFFFFFFA00, True),
    ]
    for name, base_warn, exec_r, base_jailed, query_r, found in cases:
        m = _new_machine(img)
        sret = _alloc(m, 0x20)
        hist = _alloc(m, 0x80)
        m.memory.put_bytes(hist + 0x48, struct.pack("<Q", base_jailed))
        m.memory.put_bytes(hist + 0x20, struct.pack("<Q", base_warn))
        m.memory.put_bytes(hist + 0x60, struct.pack("<Q", exec_r))
        m.memory.put_bytes(hist + 0x68, struct.pack("<Q", 0))

        effective_q = [-1]
        fake_entry = _alloc(m, 0x40)

        def stub_log(m: Machine) -> None:
            m.regs[RAX] = 0

        def stub_range_lookup(m: Machine, ok=found) -> None:
            out = m.regs[RDI]
            effective_q[0] = m.regs[RDX]
            if ok:
                m.memory.put_bytes(out, struct.pack("<QQQQQ", 1, 0, 0, fake_entry, fake_entry + 0x20))
            else:
                m.memory.put_bytes(out, struct.pack("<QQQQQ", 0, 0, 0, 0, 0))

        _hook_slot(m, 0x64E0B18, stub_log)
        m.calls[0x4DCE7B0] = stub_range_lookup

        _call(m, 0x595C3A0, [sret, hist, query_r])
        tag = m.memory.bytes_at(sret, 1)[0]
        warn_cnt = struct.unpack("<Q", m.memory.bytes_at(hist + 0x68, 8))[0]
        inp = f"{base_warn}:{exec_r}:{base_jailed}:{query_r}:{1 if found else 0}"
        rows.append(f"jailed_lookup\t{name}\t{inp}\tok\ttag={hex(tag)}:eff={effective_q[0]}:warn={warn_cnt}")
    return rows


# ---------------------------------------------------------------------------
# 9. local_timeout_broadcast (0x2e154e0..0x2e157b2)
# ---------------------------------------------------------------------------
def emul_local_timeout_broadcast(img: Image) -> list[str]:
    rows: list[str] = []
    # State layout (rdi):
    #   +0x3c0: outbound Vec<OutboundMessage> (cap, ptr, len; elem size = 0x178)
    #   +0x720..+0x740: high_qc.signatures L1Map (TREE_TAG + len=0 -> empty fast path)
    #   +0x7d8..+0x7e8: hardfork (version, round)
    #   +0x838: stored_tc niche (NICHE_ABSENT => absent; else present)
    #   +0x8d0: timed_out_current_round (u8 -> set to 1!)
    #   +0xae0: current_round (u64)
    #   +0xbc0..+0xbd4: self_address ([u8; 20])
    cases = [
        ("no_tc_round_10", 10, False, 0),
        ("with_tc_round_10", 10, True, 0),
        ("no_tc_round_0", 0, False, 0),
        ("with_tc_round_500_existing_1", 500, True, 1),
        ("no_tc_existing_2", 999, False, 2),
        ("with_tc_u64_max", 0xFFFFFFFFFFFFFFFF, True, 0),
    ]
    for name, cur_round, has_tc, init_len in cases:
        m = _new_machine(img)
        state = _alloc(m, 0xC00)
        out_buf = _alloc(m, 8 * 0x178)
        m.memory.put_bytes(state + 0x3C0, struct.pack("<QQQ", 8, out_buf, init_len))
        # Empty tree high_qc signatures (+0x720 = TREE_TAG, +0x738 = 0)
        m.memory.put_bytes(state + 0x720, struct.pack("<QQQQ", TREE_TAG, 0, 0, 0))
        m.memory.put_bytes(state + 0x7D8, struct.pack("<QQ", 115, 1000))
        m.memory.put_bytes(state + 0x838, struct.pack("<Q", 0 if has_tc else NICHE_ABSENT))
        m.memory.put_bytes(state + 0x8D0, bytes([0]))
        m.memory.put_bytes(state + 0xAE0, struct.pack("<Q", cur_round))
        m.memory.put_bytes(state + 0xBC0, bytes([0x42] * 20))

        signed_round = [-1]
        tc_cloned = [0]

        def stub_sign_timeout(m: Machine) -> None:
            # rsi = timeout struct; +0x78 = current_round (copied from r12 to 0xe0(%rsp) = 0x68 + 0x78)
            signed_round[0] = struct.unpack("<Q", m.memory.bytes_at(m.regs[RSI] + 0x78, 8))[0]
            m.memory.put_bytes(m.regs[RDI], bytes([0x99] * 0xE0))

        def stub_clone_tc(m: Machine) -> None:
            tc_cloned[0] += 1
            m.memory.put_bytes(m.regs[RDI], bytes([0x88] * 0x90))

        m.calls[0x2786260] = stub_sign_timeout
        m.calls[0x2E30150] = stub_clone_tc

        _call(m, 0x2E154E0, [state])
        flag = m.memory.bytes_at(state + 0x8D0, 1)[0]
        new_len = struct.unpack("<Q", m.memory.bytes_at(state + 0x3D0, 8))[0]
        pushed_tags = []
        for idx in range(init_len, new_len):
            tag_word = struct.unpack("<Q", m.memory.bytes_at(out_buf + idx * 0x178, 8))[0]
            pushed_tags.append(hex(tag_word))
        inp = f"{cur_round}:{1 if has_tc else 0}:{init_len}"
        rows.append(
            f"local_timeout\t{name}\t{inp}\tok\tflag={flag}:len={new_len}:tags={','.join(pushed_tags)}:sr={signed_round[0]}:clone={tc_cloned[0]}"
        )
    return rows


def generate() -> str:
    raw = BINARY.read_bytes()
    actual = hashlib.sha256(raw).hexdigest()
    if actual != SHA256:
        raise ValueError(f"target sha256 mismatch: {actual}")
    img = Image(raw)
    rows = ["kind\tcase\tinput\tstatus\toutput"]
    rows.extend(emul_quorum_u128(img))
    rows.extend(emul_signed_msg_serialize(img))
    rows.extend(emul_admit_signed_block_b(img))
    rows.extend(emul_admit_signed_block_a(img))
    rows.extend(emul_admit_signed_timeout(img))
    rows.extend(emul_verify_block_rules(img))
    rows.extend(emul_verify_tc_outer(img))
    rows.extend(emul_jailed_validators_lookup(img))
    rows.extend(emul_local_timeout_broadcast(img))
    return "\n".join(rows) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    out = generate()
    n_vec = len(out.splitlines()) - 1
    if args.write:
        VECTORS_PATH.write_text(out)
        print(f"WROTE: {n_vec} emulated #115 consensus vectors -> {VECTORS_PATH.name}")
        return 0
    committed = VECTORS_PATH.read_text()
    if committed != out:
        raise SystemExit("MISMATCH: live emulated #115 consensus vectors differ from vectors.tsv")
    print(f"OK: {n_vec} emulated #115 consensus vectors match")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
