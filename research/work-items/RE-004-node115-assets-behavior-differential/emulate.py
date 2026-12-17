#!/usr/bin/env python3
"""RE-004 node #115: live emulated #115 machine-code differential vectors for `assets`.

Runs pinned Linux x86-64 node #115 machine code inside the shared offline interpreter
`tools/x86_115.py` (the binary is never executed; its bytes are read as data after
the SHA-256 check in x86_115):

  1.  0x2ccdd80  qtys::sub256_borrow                   (256-bit unsigned subtraction w/ borrow)
  2.  0x269d520  qtys::five_significant_digits         (5-sig-digit price rounding across 16 decades)
  3.  0x46a6aa0  qtys::scale_nonneg_i64_by_f64_clamped (non-neg i64*f64 clamp, NaN/Inf/neg panic)
  4.  0x2c6f290  perp::mixed_tuple_threshold           (signed/unsigned 3-tuple + saturating +5000)
  5.  0x41c57f0  wire_qty::decimal96_normalize         (i64 -> Decimal96(scale=8) trailing-10 strip)
  6.  0x3c4b280  SpotToken::wei_per_sz                 (10^(wei-sz) ladder, underflow/overflow panic)
  7.  0x3c4b1a0  SpotMeta::checked_sz_to_wei           (checked raw_sz * 10^(wei-sz) + OOB/overflow)
  8.  0x3c49360  SpotMeta::usdc_wei_per_base_sz        (10^(usdc.wei - base.sz) + empty/OOB/underflow)
  9.  0x3c49df0  SpotMeta::has_usdc_spot               (token.spots scan for quote==0 + OOB panics)
  10. 0x50be9e0  SpotMeta::px_to_f64                   (spot Px -> f64 via POW10_F64 0x91b7c0)
  11. 0x50bebc0  SpotMeta::sz_to_f64_zero_fast         (zero-fast spot Sz -> f64 via POW10_F64)
  12. 0x50bea90  PerpMeta::px_to_f64                   (perp Px -> f64, pdi/10000, sz_dec<7, POW10_F64)
  13. 0x50beb30  PerpMeta::sz_to_f64_zero_fast         (zero-fast perp Sz -> f64, pdi/10000, POW10_F64)
  14. 0x2c58880  SpotMeta::set_deployer_trading_fee_share (<=100k, decreasing, legacy Mainnet rule)

Usage:
    python3 research/work-items/RE-004-node115-assets-behavior-differential/emulate.py --write
    python3 research/work-items/RE-004-node115-assets-behavior-differential/emulate.py --self-test
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

OUT_TSV = HERE / "vectors.tsv"
OUT_JSON = HERE / "summary.json"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# Target #115 FDE entry addresses
VA_SUB256 = 0x2CCDD80
VA_FIVE_SIG = 0x269D520
VA_SCALE_NONNEG = 0x46A6AA0
VA_MIXED_TUPLE = 0x2C6F290
VA_WIRE_QTY_NORM = 0x41C57F0
VA_WEI_PER_SZ = 0x3C4B280
VA_CHECKED_SZ_TO_WEI = 0x3C4B1A0
VA_USDC_WEI_PER_BASE_SZ = 0x3C49360
VA_HAS_USDC_SPOT = 0x3C49DF0
VA_SPOT_PX_TO_F64 = 0x50BE9E0
VA_SPOT_SZ_TO_F64_ZERO_FAST = 0x50BEBC0
VA_PERP_PX_TO_F64 = 0x50BEA90
VA_PERP_SZ_TO_F64_ZERO_FAST = 0x50BEB30
VA_SET_DEPLOYER_FEE_SHARE = 0x2C58880

# Panic / display GOT slots in #115
SLOT_PANIC_BOUNDS = 0x64DF620
SLOT_PANIC_UNWRAP = 0x64DF6A0
SLOT_PANIC_OPTION = 0x64DF830
SLOT_PANIC_CONST = 0x64DF848
SLOT_DECIMAL_DISPLAY_FMT = 0x64E95C8

U64_MAX = (1 << 64) - 1
I64_MAX = (1 << 63) - 1
I64_MIN = -(1 << 63)


def u64(v: int) -> int:
    return v & U64_MAX


def make_machine(img: X.Image, patches: dict[int, int] | None = None) -> X.Machine:
    m = X.Machine(img, patches=patches)

    def bind_panic(slot_va: int, label: str, sid: int) -> None:
        target = 0xF0000000 + sid * 0x10
        m.memory.statics[slot_va] = target

        def _hook(_m: X.Machine):
            raise X.Panicked(label)

        m.slots[target] = _hook

    bind_panic(SLOT_PANIC_BOUNDS, "panic_bounds", 1)
    bind_panic(SLOT_PANIC_UNWRAP, "panic_unwrap", 2)
    bind_panic(SLOT_PANIC_OPTION, "panic_option", 3)
    bind_panic(SLOT_PANIC_CONST, "panic_const", 4)
    return m


# ---------------------------------------------------------------------------
# 1. 0x2ccdd80: sub256_borrow
# ---------------------------------------------------------------------------
def run_sub256(img: X.Image, patches: dict[int, int] | None = None) -> list[str]:
    cases = [
        ((0, 0, 0, 0), (0, 0, 0, 0)),
        ((10, 0, 0, 0), (3, 0, 0, 0)),
        ((0, 0, 0, 0), (1, 0, 0, 0)),
        ((0, 1, 0, 0), (1, 0, 0, 0)),
        ((0, 0, 0, 1), (1, 0, 0, 0)),
        ((U64_MAX, U64_MAX, U64_MAX, U64_MAX), (U64_MAX, U64_MAX, U64_MAX, U64_MAX)),
        ((5, 0, 10, 2), (6, 0, 10, 2)),
        ((0x123456789ABCDEF0, 0, 0xFEDCBA9876543210, 7), (0x123456789ABCDEF1, 0, 0xFEDCBA9876543210, 6)),
        ((1, 2, 3, 4), (2, 2, 3, 4)),
        ((0x8000000000000000, 0, 0, 0), (0x8000000000000000, 0, 0, 0)),
        ((0x7FFFFFFFFFFFFFFF, 1, 0, 0), (0x8000000000000000, 0, 0, 0)),
        ((0, 0, 0, 0), (U64_MAX, U64_MAX, U64_MAX, U64_MAX)),
    ]
    rows = []
    for a, b in cases:
        m = make_machine(img, patches)
        out_p = X.HEAP_BASE + 0x100
        lhs_p = X.HEAP_BASE + 0x200
        rhs_p = X.HEAP_BASE + 0x300
        m.memory.put_bytes(lhs_p, struct.pack("<4Q", *a))
        m.memory.put_bytes(rhs_p, struct.pack("<4Q", *b))
        m.run(VA_SUB256, {X.RDI: out_p, X.RSI: lhs_p, X.RDX: rhs_p})
        raw = m.memory.bytes_at(out_p, 33)
        res = struct.unpack_from("<4Q", raw, 0)
        borrow = raw[32]
        inp = f"{a[0]},{a[1]},{a[2]},{a[3]};{b[0]},{b[1]},{b[2]},{b[3]}"
        out = f"{res[0]},{res[1]},{res[2]},{res[3]},{borrow}"
        rows.append(f"sub256_borrow\t0x2ccdd80\t{inp}\tok\t{out}")
    return rows


# ---------------------------------------------------------------------------
# 2. 0x269d520: five_significant_digits
# ---------------------------------------------------------------------------
def run_five_sig(img: X.Image, patches: dict[int, int] | None = None) -> list[str]:
    values = [
        0, 1, 42, 99_999,
        100_000, 100_001, 123_456, 999_999,
        1_000_000, 1_234_567, 9_999_999,
        10_000_000, 12_345_678, 99_999_999,
        100_000_000, 123_456_789, 999_999_999,
        1_000_000_000, 9_999_999_999,
        10_000_000_000, 99_999_999_999,
        100_000_000_000, 999_999_999_999,
        1_000_000_000_000, 9_999_999_999_999,
        10_000_000_000_000, 99_999_999_999_999,
        100_000_000_000_000, 999_999_999_999_999,
        1_000_000_000_000_000, 9_999_999_999_999_999,
        10_000_000_000_000_000, 99_999_999_999_999_999,
        100_000_000_000_000_000, 999_999_999_999_999_999,
        1_000_000_000_000_000_000, 9_999_999_999_999_999_999,
        10_000_000_000_000_000_000, 12_345_678_901_234_567_890, U64_MAX,
    ]
    rows = []
    for v in values:
        m = make_machine(img, patches)
        out = m.run(VA_FIVE_SIG, {X.RDI: v})
        rows.append(f"five_significant_digits\t0x269d520\t{v}\tok\t{out}")
    return rows


# ---------------------------------------------------------------------------
# 3. 0x46a6aa0: scale_nonneg_i64_by_f64_clamped
# ---------------------------------------------------------------------------
def run_scale_nonneg(img: X.Image, patches: dict[int, int] | None = None) -> list[str]:
    cases: list[tuple[int, int]] = [
        (0, X.to_bits(0.0)),
        (0, X.to_bits(1.5)),
        (100, X.to_bits(1.0)),
        (100, X.to_bits(0.25)),
        (1_000_000, X.to_bits(1.234567)),
        (1_000_000, X.to_bits(0.0)),
        (1_000_000, X.to_bits(-0.0)),
        (1_000_000, X.to_bits(-1.5)),
        (1_000_000, 0x7FF8000000000000),  # quiet NaN
        (1_000_000, 0x7FF0000000000000),  # +inf
        (1_000_000, 0xFFF0000000000000),  # -inf
        (I64_MAX, X.to_bits(1.0)),
        (I64_MAX, X.to_bits(2.0)),
        (I64_MAX, X.to_bits(0.5)),
        (1, 0x43DFFFFFFFFFFFFF),  # 9223372036854774784.0 (max exact f64 < 2^63)
        (1, 0x43E0000000000000),  # 2^63 -> saturates to i64::MAX
        (1, 0x4400000000000000),  # 2^65 -> saturates to i64::MAX
        (1, 0x7FEFFFFFFFFFFFFF),  # f64::MAX -> saturates to i64::MAX
        (1, 0xFFEFFFFFFFFFFFFF),  # -f64::MAX -> clamps to 0
        (-1, X.to_bits(1.0)),
        (-42, X.to_bits(0.0)),
        (I64_MIN, X.to_bits(1.0)),
    ]
    rows = []
    for raw_i64, fbits in cases:
        m = make_machine(img, patches)
        m.xmm[0] = fbits
        try:
            res = m.run(VA_SCALE_NONNEG, {X.RDI: u64(raw_i64)})
            rows.append(f"scale_nonneg_i64_by_f64_clamped\t0x46a6aa0\t{raw_i64},{fbits:016x}\tok\t{res}")
        except X.Panicked as exc:
            rows.append(f"scale_nonneg_i64_by_f64_clamped\t0x46a6aa0\t{raw_i64},{fbits:016x}\tpanic\t{exc}")
    return rows


# ---------------------------------------------------------------------------
# 4. 0x2c6f290: mixed_tuple_threshold
# ---------------------------------------------------------------------------
def run_mixed_tuple(img: X.Image, patches: dict[int, int] | None = None) -> list[str]:
    # Layout at rdi:
    # +0x10: base_x (u64)
    # +0x28: cur (u64)
    # +0x60: a0 (i32), +0x64: a1 (u32), +0x68: a2 (u32)
    # +0x4228: primary_threshold (u64)
    # +0x4294: b0 (i32), +0x4298: b1 (u32), +0x429c: b2 (u32)
    cases = [
        # (a0, a1, a2, b0, b1, b2, base_x, cur, prim_thr)
        (-1, 10, 10, 0, 0, 0, 100, 6000, 50),        # a0 < b0 (signed!) -> fallback: 6000 >= 5100 -> 1
        (-1, 10, 10, 0, 0, 0, 100, 5099, 50),        # a0 < b0 -> fallback: 5099 < 5100 -> 0
        (0, 10, 10, -1, 0, 0, 100, 50, 50),          # a0 > b0 -> primary: 50 >= 50 -> 2
        (5, 1, 100, 5, 2, 0, 100, 5099, 50),         # a0==b0, a1 < b1 -> fallback -> 0
        (5, 3, 0, 5, 2, 100, 100, 50, 50),           # a0==b0, a1 > b1 -> primary -> 2
        (5, 2, 9, 5, 2, 10, 100, 5100, 50),          # a0==b0, a1==b1, a2 < b2 -> fallback -> 1
        (5, 2, 10, 5, 2, 10, 100, 50, 50),           # equal tuple -> primary -> 2
        (5, 2, 10, 5, 2, 10, 100, 49, 50),           # equal tuple, cur < prim_thr -> fallback (49 < 5100 -> 0)
        (5, 2, 10, 5, 2, 10, 0, 5000, 9999),         # equal tuple, cur < prim_thr -> fallback (5000 >= 5000 -> 1)
        (0, 0, 0, 0, 0, 0, U64_MAX - 4999, U64_MAX, U64_MAX),  # prim hit -> 2
        (-5, 0, 0, 0, 0, 0, U64_MAX - 4999, U64_MAX, 0),       # fallback sat -> U64_MAX >= U64_MAX -> 1
        (-5, 0, 0, 0, 0, 0, U64_MAX - 4999, U64_MAX - 1, 0),   # fallback sat -> U64_MAX-1 < U64_MAX -> 0
        (-5, 0, 0, 0, 0, 0, U64_MAX - 5000, U64_MAX, 0),       # exact non-sat U64_MAX -> 1
        (0, 0x80000000, 0, 0, 0x7FFFFFFF, 0, 0, 10, 10),       # unsigned lane 1 -> primary -> 2
        (0, 0, 0x80000000, 0, 0, 0x7FFFFFFF, 0, 10, 10),       # unsigned lane 2 -> primary -> 2
    ]
    rows = []
    for a0, a1, a2, b0, b1, b2, base_x, cur, prim_thr in cases:
        m = make_machine(img, patches)
        buf = X.HEAP_BASE + 0x1000
        m.memory.put_bytes(buf, bytes(0x4300))
        m.memory.write(buf + 0x10, 8, base_x)
        m.memory.write(buf + 0x28, 8, cur)
        m.memory.put_bytes(buf + 0x60, struct.pack("<iII", a0, a1, a2))
        m.memory.write(buf + 0x4228, 8, prim_thr)
        m.memory.put_bytes(buf + 0x4294, struct.pack("<iII", b0, b1, b2))
        res = m.run(VA_MIXED_TUPLE, {X.RDI: buf}) & 0xFF
        inp = f"{a0},{a1},{a2},{b0},{b1},{b2},{base_x},{cur},{prim_thr}"
        rows.append(f"mixed_tuple_threshold\t0x2c6f290\t{inp}\tok\t{res}")
    return rows


# ---------------------------------------------------------------------------
# 5. 0x41c57f0: wire_qty_decimal96_normalize
# ---------------------------------------------------------------------------
def run_wire_qty_norm(img: X.Image, patches: dict[int, int] | None = None) -> list[str]:
    values = [
        0, 1, 5, 10, 100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000, 100_000_000,
        1_000_000_000, 123_450_000, 123_456_789, 50_000_000, 999_999_999_999_999_999,
        1_000_000_000_000_000_000, I64_MAX, -1, -100, I64_MIN,
    ]
    rows = []
    for raw_i64 in values:
        m = make_machine(img, patches)
        captured: dict[str, tuple[int, int, int, int]] = {}
        disp_target = 0xF0000100
        m.memory.statics[SLOT_DECIMAL_DISPLAY_FMT] = disp_target

        def _hook_display(mm: X.Machine):
            dec_ptr = mm.regs[X.RDI]
            captured["words"] = struct.unpack("<4I", mm.memory.bytes_at(dec_ptr, 16))
            mm.regs[X.RAX] = 0

        m.slots[disp_target] = _hook_display
        out_str_p = X.HEAP_BASE + 0x100
        try:
            m.run(VA_WIRE_QTY_NORM, {X.RDI: out_str_p, X.RSI: u64(raw_i64)})
            w = captured["words"]
            rows.append(f"wire_qty_decimal96_normalize\t0x41c57f0\t{raw_i64}\tok\t{w[0]:08x},{w[1]},{w[2]},{w[3]}")
        except X.Panicked as exc:
            rows.append(f"wire_qty_decimal96_normalize\t0x41c57f0\t{raw_i64}\tpanic\t{exc}")
    return rows


# ---------------------------------------------------------------------------
# Helper: build SpotMeta & PerpMeta layouts in Machine heap
# ---------------------------------------------------------------------------
def build_spot_meta(
    m: X.Machine,
    base: int,
    universe: list[tuple[int, int]],
    tokens: list[tuple[int, int, list[int], int]],
    chain_tag: int = 3,
    for_set_fee_share: bool = False,
) -> int:
    """Write SpotMeta struct matching #115 offsets.
    Standard SpotMeta (0x3c49360, 0x3c49df0, 0x3c4b1a0, 0x50be9e0, 0x50bebc0):
      +0x08: universe.ptr, +0x10: universe.len (stride 0x20: +0x00 base, +0x08 quote)
      +0x20: tokens.ptr,   +0x28: tokens.len   (stride 0x158: +0x48 sz_dec, +0x49 wei_dec,
                                                +0x58 spots.ptr, +0x60 spots.len, +0x118 fee_share)
    Outer Exchange/SpotMeta wrapper for 0x2c58880 (set_deployer_trading_fee_share):
      +0xb0: tokens.ptr, +0xb8: tokens.len, +0xb9a: chain_tag
    """
    meta_va = base
    uni_va = base + 0x1000
    tok_va = base + 0x2000
    spots_va = base + 0x8000

    m.memory.put_bytes(meta_va, bytes(0xC00))
    for i, (b_tok, q_tok) in enumerate(universe):
        row = bytearray(0x20)
        struct.pack_into("<QQ", row, 0x00, b_tok, q_tok)
        m.memory.put_bytes(uni_va + i * 0x20, bytes(row))

    cur_spots = spots_va
    for i, (sz_dec, wei_dec, spots, fee_share) in enumerate(tokens):
        row = bytearray(0x158)
        row[0x48] = sz_dec & 0xFF
        row[0x49] = wei_dec & 0xFF
        struct.pack_into("<QQ", row, 0x58, cur_spots, len(spots))
        struct.pack_into("<Q", row, 0x118, fee_share)
        m.memory.put_bytes(tok_va + i * 0x158, bytes(row))
        if spots:
            m.memory.put_bytes(cur_spots, struct.pack(f"<{len(spots)}Q", *spots))
            cur_spots += len(spots) * 8

    if for_set_fee_share:
        m.memory.write(meta_va + 0xB0, 8, tok_va)
        m.memory.write(meta_va + 0xB8, 8, len(tokens))
        m.memory.write(meta_va + 0xB9A, 1, chain_tag)
    else:
        m.memory.write(meta_va + 0x08, 8, uni_va)
        m.memory.write(meta_va + 0x10, 8, len(universe))
        m.memory.write(meta_va + 0x20, 8, tok_va)
        m.memory.write(meta_va + 0x28, 8, len(tokens))
    return meta_va


def build_perp_meta(m: X.Machine, base: int, pdi: int, sz_decimals_list: list[int]) -> int:
    """Write PerpMeta struct matching #115 0x50bea90 & 0x50beb30:
      +0x08: universe.ptr, +0x10: universe.len (stride 0x20: +0x1d sz_decimals)
      +0x50: pdi (u64)
    """
    meta_va = base
    uni_va = base + 0x1000
    m.memory.put_bytes(meta_va, bytes(0x80))
    for i, sz_dec in enumerate(sz_decimals_list):
        row = bytearray(0x20)
        row[0x1D] = sz_dec & 0xFF
        m.memory.put_bytes(uni_va + i * 0x20, bytes(row))
    m.memory.write(meta_va + 0x08, 8, uni_va)
    m.memory.write(meta_va + 0x10, 8, len(sz_decimals_list))
    m.memory.write(meta_va + 0x50, 8, pdi)
    return meta_va


# ---------------------------------------------------------------------------
# 6. 0x3c4b280: SpotToken::wei_per_sz
# ---------------------------------------------------------------------------
def run_wei_per_sz(img: X.Image, patches: dict[int, int] | None = None) -> list[str]:
    cases = [(0, d) for d in range(20)] + [
        (2, 2), (2, 5), (3, 11), (8, 8), (5, 24),
        (5, 4), (1, 0), (0, 20), (0, 21), (0, 31), (0, 255),
    ]
    rows = []
    for sz_dec, wei_dec in cases:
        m = make_machine(img, patches)
        tok_va = X.HEAP_BASE + 0x100
        m.memory.put_bytes(tok_va, bytes(0x40))
        m.memory.write(tok_va + 0x18, 1, sz_dec)
        m.memory.write(tok_va + 0x19, 1, wei_dec)
        try:
            res = m.run(VA_WEI_PER_SZ, {X.RDI: tok_va})
            rows.append(f"spot_token_wei_per_sz\t0x3c4b280\t{sz_dec},{wei_dec}\tok\t{res}")
        except X.Panicked as exc:
            rows.append(f"spot_token_wei_per_sz\t0x3c4b280\t{sz_dec},{wei_dec}\tpanic\t{exc}")
    return rows


# ---------------------------------------------------------------------------
# 7. 0x3c4b1a0: SpotMeta::checked_sz_to_wei
# ---------------------------------------------------------------------------
def run_checked_sz_to_wei(img: X.Image, patches: dict[int, int] | None = None) -> list[str]:
    tokens = [
        (0, 0, [], 0),    # tok 0: diff 0 (x1)
        (2, 8, [], 0),    # tok 1: diff 6 (x1e6)
        (0, 19, [], 0),   # tok 2: diff 19 (x1e19)
        (5, 3, [], 0),    # tok 3: underflow (3 < 5)
        (0, 20, [], 0),   # tok 4: pow10 overflow (20)
        (1, 10, [], 0),   # tok 5: diff 9 (x1e9)
    ]
    cases = [
        (0, 0), (0, 12345), (0, U64_MAX),
        (1, 0), (1, 1), (1, 12_345_678), (1, U64_MAX // 1_000_000), (1, U64_MAX // 1_000_000 + 1),
        (2, 0), (2, 1), (2, 2),  # 2 * 10^19 > u64::MAX -> None
        (5, 18_446_744_073), (5, 18_446_744_074),
        (3, 1),  # underflow panic
        (4, 1),  # pow10 overflow panic
        (6, 1),  # OOB token panic
    ]
    rows = []
    for tok_idx, raw_sz in cases:
        m = make_machine(img, patches)
        meta_va = build_spot_meta(m, X.HEAP_BASE + 0x100, [], tokens)
        try:
            tag = m.run(VA_CHECKED_SZ_TO_WEI, {X.RDI: meta_va, X.RSI: tok_idx, X.RDX: raw_sz})
            val = m.regs[X.RDX]
            out = f"some:{val}" if tag == 1 else "none"
            rows.append(f"spot_checked_sz_to_wei\t0x3c4b1a0\t{tok_idx},{raw_sz}\tok\t{out}")
        except X.Panicked as exc:
            rows.append(f"spot_checked_sz_to_wei\t0x3c4b1a0\t{tok_idx},{raw_sz}\tpanic\t{exc}")
    return rows


# ---------------------------------------------------------------------------
# 8. 0x3c49360: SpotMeta::usdc_wei_per_base_sz
# ---------------------------------------------------------------------------
def run_usdc_wei_per_base_sz(img: X.Image, patches: dict[int, int] | None = None) -> list[str]:
    rows = []
    # Empty tokens table -> panic
    m = make_machine(img, patches)
    meta_va = build_spot_meta(m, X.HEAP_BASE + 0x100, [], [])
    try:
        res = m.run(VA_USDC_WEI_PER_BASE_SZ, {X.RDI: meta_va, X.RSI: 0})
        rows.append(f"spot_usdc_wei_per_base_sz\t0x3c49360\tempty,0\tok\t{res}")
    except X.Panicked as exc:
        rows.append(f"spot_usdc_wei_per_base_sz\t0x3c49360\tempty,0\tpanic\t{exc}")

    # Sweep diffs 0..19, underflow, pow10 overflow, and OOB
    configs = [
        (8, 8), (8, 7), (8, 6), (8, 5), (8, 4), (8, 3), (8, 2), (8, 1), (8, 0),
        (19, 0), (19, 1), (19, 4), (19, 11), (19, 19),
        (8, 9),   # underflow
        (20, 0),  # pow10 overflow
        (25, 0),  # pow10 overflow
    ]
    for usdc_wei, base_sz in configs:
        m = make_machine(img, patches)
        tokens = [(0, usdc_wei, [], 0), (base_sz, 8, [], 0)]
        meta_va = build_spot_meta(m, X.HEAP_BASE + 0x100, [], tokens)
        try:
            res = m.run(VA_USDC_WEI_PER_BASE_SZ, {X.RDI: meta_va, X.RSI: 1})
            rows.append(f"spot_usdc_wei_per_base_sz\t0x3c49360\t{usdc_wei},{base_sz},1\tok\t{res}")
        except X.Panicked as exc:
            rows.append(f"spot_usdc_wei_per_base_sz\t0x3c49360\t{usdc_wei},{base_sz},1\tpanic\t{exc}")

    # OOB base token
    m = make_machine(img, patches)
    meta_va = build_spot_meta(m, X.HEAP_BASE + 0x100, [], [(0, 8, [], 0)])
    try:
        res = m.run(VA_USDC_WEI_PER_BASE_SZ, {X.RDI: meta_va, X.RSI: 1})
        rows.append(f"spot_usdc_wei_per_base_sz\t0x3c49360\t8,0,oob1\tok\t{res}")
    except X.Panicked as exc:
        rows.append(f"spot_usdc_wei_per_base_sz\t0x3c49360\t8,0,oob1\tpanic\t{exc}")
    return rows


# ---------------------------------------------------------------------------
# 9. 0x3c49df0: SpotMeta::has_usdc_spot
# ---------------------------------------------------------------------------
def run_has_usdc_spot(img: X.Image, patches: dict[int, int] | None = None) -> list[str]:
    universe = [
        (1, 2),  # pair 0: base=1, quote=2 (non-USDC)
        (1, 0),  # pair 1: base=1, quote=0 (USDC)
        (2, 3),  # pair 2: base=2, quote=3 (non-USDC)
        (3, 0),  # pair 3: base=3, quote=0 (USDC)
    ]
    tokens = [
        (0, 8, [], 0),        # tok 0: USDC, no spots -> false
        (2, 8, [0, 1], 0),    # tok 1: pair 0 (non-USDC) then pair 1 (USDC) -> true
        (2, 8, [2], 0),       # tok 2: only non-USDC pair 2 -> false
        (4, 8, [3], 0),       # tok 3: direct USDC pair 3 -> true
        (4, 8, [0, 99], 0),   # tok 4: invalid pair idx 99 -> panic_bounds
    ]
    rows = []
    for tok_idx in [0, 1, 2, 3, 4, 5]:  # tok 5 is OOB -> panic_option
        m = make_machine(img, patches)
        meta_va = build_spot_meta(m, X.HEAP_BASE + 0x100, universe, tokens)
        try:
            res = m.run(VA_HAS_USDC_SPOT, {X.RDI: meta_va, X.RSI: tok_idx}) & 0xFF
            rows.append(f"spot_has_usdc_spot\t0x3c49df0\t{tok_idx}\tok\t{res}")
        except X.Panicked as exc:
            rows.append(f"spot_has_usdc_spot\t0x3c49df0\t{tok_idx}\tpanic\t{exc}")
    return rows


# ---------------------------------------------------------------------------
# 10. 0x50be9e0: SpotMeta::px_to_f64
# ---------------------------------------------------------------------------
def run_spot_px_to_f64(img: X.Image, patches: dict[int, int] | None = None) -> list[str]:
    universe = [
        (1, 0),   # pair 0: base=1 (sz=2), quote=0 (wei=8) -> exp=6
        (2, 0),   # pair 1: base=2 (sz=8), quote=0 (wei=8) -> exp=0
        (3, 0),   # pair 2: base=3 (sz=9), quote=0 (wei=8) -> underflow!
        (1, 99),  # pair 3: quote OOB
        (99, 0),  # pair 4: base OOB
    ]
    tokens = [
        (0, 8, [], 0),  # tok 0: USDC wei=8
        (2, 8, [], 0),  # tok 1: sz=2
        (8, 8, [], 0),  # tok 2: sz=8
        (9, 8, [], 0),  # tok 3: sz=9 (> quote wei=8)
    ]
    cases = [
        (0, 0), (0, 1), (0, 1_500_000), (0, 123_456_789_012), (0, (1 << 54) + 12345), (0, U64_MAX),
        (1, 0), (1, 42), (1, 987_654_321_098),
        (2, 100),   # underflow panic
        (3, 100),   # quote OOB panic
        (4, 100),   # base OOB panic
        (5, 100),   # pair OOB panic
    ]
    rows = []
    for pair_idx, raw_px in cases:
        m = make_machine(img, patches)
        meta_va = build_spot_meta(m, X.HEAP_BASE + 0x100, universe, tokens)
        try:
            m.run(VA_SPOT_PX_TO_F64, {X.RDI: raw_px, X.RSI: pair_idx, X.RDX: meta_va})
            fbits = m.xmm[0] & U64_MAX
            rows.append(f"spot_px_to_f64\t0x50be9e0\t{pair_idx},{raw_px}\tok\t{fbits:016x}")
        except X.Panicked as exc:
            rows.append(f"spot_px_to_f64\t0x50be9e0\t{pair_idx},{raw_px}\tpanic\t{exc}")
    return rows


# ---------------------------------------------------------------------------
# 11. 0x50bebc0: SpotMeta::sz_to_f64_zero_fast
# ---------------------------------------------------------------------------
def run_spot_sz_to_f64_zero_fast(img: X.Image, patches: dict[int, int] | None = None) -> list[str]:
    universe = [
        (0, 0),   # pair 0: base=0 (sz=0)
        (1, 0),   # pair 1: base=1 (sz=2)
        (2, 0),   # pair 2: base=2 (sz=6)
        (3, 0),   # pair 3: base=3 (sz=8)
        (99, 0),  # pair 4: base OOB
    ]
    tokens = [
        (0, 8, [], 0),
        (2, 8, [], 0),
        (6, 8, [], 0),
        (8, 8, [], 0),
    ]
    cases = [
        (0, 0), (999, 0), (4, 0),  # zero short-circuits even for invalid pair/base!
        (0, 123), (1, 12345), (2, 1_500_000), (3, 100_000_000), (3, (1 << 55) + 777),
        (4, 1),    # base OOB panic
        (5, 1),    # pair OOB panic
    ]
    rows = []
    for pair_idx, raw_sz in cases:
        m = make_machine(img, patches)
        meta_va = build_spot_meta(m, X.HEAP_BASE + 0x100, universe, tokens)
        try:
            m.run(VA_SPOT_SZ_TO_F64_ZERO_FAST, {X.RDI: raw_sz, X.RSI: pair_idx, X.RDX: meta_va})
            fbits = m.xmm[0] & U64_MAX
            rows.append(f"spot_sz_to_f64_zero_fast\t0x50bebc0\t{pair_idx},{raw_sz}\tok\t{fbits:016x}")
        except X.Panicked as exc:
            rows.append(f"spot_sz_to_f64_zero_fast\t0x50bebc0\t{pair_idx},{raw_sz}\tpanic\t{exc}")
    return rows


# ---------------------------------------------------------------------------
# 12. 0x50bea90: PerpMeta::px_to_f64
# ---------------------------------------------------------------------------
def run_perp_px_to_f64(img: X.Image, patches: dict[int, int] | None = None) -> list[str]:
    # PerpMeta with pdi=2, universe sz_decimals = [0, 1, 2, 3, 4, 5, 6, 7]
    sz_decs = [0, 1, 2, 3, 4, 5, 6, 7]
    cases = [
        (2, 20000, 0),
        (2, 20000, 1_234_567),   # sz_dec=0 -> px_dec=6
        (2, 20001, 1_234_567),   # sz_dec=1 -> px_dec=5
        (2, 20002, 1_234_567),   # sz_dec=2 -> px_dec=4
        (2, 20003, 1_234_567),   # sz_dec=3 -> px_dec=3
        (2, 20004, 1_234_567),   # sz_dec=4 -> px_dec=2
        (2, 20005, 1_234_567),   # sz_dec=5 -> px_dec=1
        (2, 20006, 1_234_567),   # sz_dec=6 -> px_dec=0
        (2, 20000, (1 << 54) + 99),
        (0, 0, 50_000_000_000),  # pdi=0
        (2, 20007, 100),         # sz_dec=7 >= 7 -> panic_const
        (2, 20008, 100),         # local OOB -> panic_option
        (2, 10000, 100),         # pdi mismatch (1 != 2) -> panic_option
        (2, 30000, 100),         # pdi mismatch (3 != 2) -> panic_option
    ]
    rows = []
    for pdi, perp_id, raw_px in cases:
        m = make_machine(img, patches)
        meta_va = build_perp_meta(m, X.HEAP_BASE + 0x100, pdi, sz_decs)
        try:
            m.run(VA_PERP_PX_TO_F64, {X.RDI: raw_px, X.RSI: perp_id, X.RDX: meta_va})
            fbits = m.xmm[0] & U64_MAX
            rows.append(f"perp_px_to_f64\t0x50bea90\t{pdi},{perp_id},{raw_px}\tok\t{fbits:016x}")
        except X.Panicked as exc:
            rows.append(f"perp_px_to_f64\t0x50bea90\t{pdi},{perp_id},{raw_px}\tpanic\t{exc}")
    return rows


# ---------------------------------------------------------------------------
# 13. 0x50beb30: PerpMeta::sz_to_f64_zero_fast
# ---------------------------------------------------------------------------
def run_perp_sz_to_f64_zero_fast(img: X.Image, patches: dict[int, int] | None = None) -> list[str]:
    sz_decs = [0, 1, 2, 3, 4, 5, 6, 8]
    cases = [
        (2, 99999, 0),   # zero short-circuits even for wrong PDI & OOB!
        (0, 999, 0),
        (2, 20000, 42),
        (2, 20002, 12345),
        (2, 20006, 1_500_000),
        (2, 20007, 100_000_000),  # sz_dec=8 works on sz_to_f64 (uses full table, no <7 check)
        (2, 20003, (1 << 54) + 55),
        (2, 20008, 1),   # local OOB panic
        (2, 10000, 1),   # PDI mismatch panic
    ]
    rows = []
    for pdi, perp_id, raw_sz in cases:
        m = make_machine(img, patches)
        meta_va = build_perp_meta(m, X.HEAP_BASE + 0x100, pdi, sz_decs)
        try:
            m.run(VA_PERP_SZ_TO_F64_ZERO_FAST, {X.RDI: raw_sz, X.RSI: perp_id, X.RDX: meta_va})
            fbits = m.xmm[0] & U64_MAX
            rows.append(f"perp_sz_to_f64_zero_fast\t0x50beb30\t{pdi},{perp_id},{raw_sz}\tok\t{fbits:016x}")
        except X.Panicked as exc:
            rows.append(f"perp_sz_to_f64_zero_fast\t0x50beb30\t{pdi},{perp_id},{raw_sz}\tpanic\t{exc}")
    return rows


# ---------------------------------------------------------------------------
# 14. 0x2c58880: SpotMeta::set_deployer_trading_fee_share
# ---------------------------------------------------------------------------
def run_set_deployer_fee_share(img: X.Image, patches: dict[int, int] | None = None) -> list[str]:
    # (tok_idx, cur_share, new_share, chain_tag, n_tokens)
    cases = [
        (10, 50_000, 100_001, 3, 200),  # exceeds max -> err
        (10, 0, 100_000, 3, 200),       # legacy mainnet init 0 -> 100_000 -> ok
        (10, 0, 0, 3, 200),             # legacy mainnet init 0 -> 0 -> ok
        (195, 0, 50_000, 3, 200),       # boundary tok 195 legacy mainnet -> ok
        (196, 0, 50_000, 3, 200),       # boundary tok 196 NOT legacy -> err (cannot increase)
        (10, 0, 50_000, 2, 200),        # chain != 3 NOT legacy -> err (cannot increase)
        (10, 50_000, 25_000, 3, 200),   # legacy mainnet decrease nonzero -> ok
        (10, 50_000, 0, 3, 200),        # legacy mainnet reset to 0 -> err (cannot reset legacy)
        (10, 50_000, 50_000, 3, 200),   # legacy mainnet equal -> err (cannot increase)
        (10, 50_000, 60_000, 3, 200),   # legacy mainnet increase -> err
        (196, 50_000, 0, 3, 200),       # non-legacy decrease to 0 -> ok!
        (196, 50_000, 49_999, 3, 200),  # non-legacy decrease -> ok
        (196, 50_000, 50_000, 3, 200),  # non-legacy equal -> err
        (10, 50_000, 0, 2, 200),        # non-mainnet chain decrease to 0 -> ok!
        (200, 0, 10_000, 3, 200),       # OOB token -> panic_option
    ]
    rows = []
    for tok_idx, cur_share, new_share, chain_tag, n_tokens in cases:
        m = make_machine(img, patches)
        tokens = [(0, 8, [], 0) for _ in range(n_tokens)]
        if tok_idx < n_tokens:
            tokens[tok_idx] = (0, 8, [], cur_share)
        meta_va = build_spot_meta(
            m, X.HEAP_BASE + 0x100, [], tokens, chain_tag=chain_tag, for_set_fee_share=True
        )
        ret_va = X.HEAP_BASE + 0x40
        m.memory.put_bytes(ret_va, bytes(0x20))
        try:
            m.run(VA_SET_DEPLOYER_FEE_SHARE, {X.RDI: ret_va, X.RSI: meta_va, X.RDX: tok_idx, X.RCX: new_share})
            tag = m.memory.read(ret_va, 2)
            tok_va = m.memory.read(meta_va + 0xB0, 8)
            final_share = m.memory.read(tok_va + tok_idx * 0x158 + 0x118, 8)
            if tag == 0x1A2:
                rows.append(
                    f"spot_set_deployer_fee_share\t0x2c58880\t{tok_idx},{cur_share},{new_share},{chain_tag},{n_tokens}\tok\t{final_share}"
                )
            elif tag == 0xEE:
                msg_ptr = m.memory.read(ret_va + 8, 8)
                msg_len = m.memory.read(ret_va + 16, 8)
                msg = m.memory.bytes_at(msg_ptr, msg_len).decode("utf-8")
                rows.append(
                    f"spot_set_deployer_fee_share\t0x2c58880\t{tok_idx},{cur_share},{new_share},{chain_tag},{n_tokens}\terr\t{final_share}|{msg}"
                )
            else:
                raise RuntimeError(f"unexpected tag {hex(tag)}")
        except X.Panicked as exc:
            rows.append(
                f"spot_set_deployer_fee_share\t0x2c58880\t{tok_idx},{cur_share},{new_share},{chain_tag},{n_tokens}\tpanic\t{exc}"
            )
    return rows


ALL_RUNNERS = [
    ("sub256_borrow", VA_SUB256, run_sub256),
    ("five_significant_digits", VA_FIVE_SIG, run_five_sig),
    ("scale_nonneg_i64_by_f64_clamped", VA_SCALE_NONNEG, run_scale_nonneg),
    ("mixed_tuple_threshold", VA_MIXED_TUPLE, run_mixed_tuple),
    ("wire_qty_decimal96_normalize", VA_WIRE_QTY_NORM, run_wire_qty_norm),
    ("spot_token_wei_per_sz", VA_WEI_PER_SZ, run_wei_per_sz),
    ("spot_checked_sz_to_wei", VA_CHECKED_SZ_TO_WEI, run_checked_sz_to_wei),
    ("spot_usdc_wei_per_base_sz", VA_USDC_WEI_PER_BASE_SZ, run_usdc_wei_per_base_sz),
    ("spot_has_usdc_spot", VA_HAS_USDC_SPOT, run_has_usdc_spot),
    ("spot_px_to_f64", VA_SPOT_PX_TO_F64, run_spot_px_to_f64),
    ("spot_sz_to_f64_zero_fast", VA_SPOT_SZ_TO_F64_ZERO_FAST, run_spot_sz_to_f64_zero_fast),
    ("perp_px_to_f64", VA_PERP_PX_TO_F64, run_perp_px_to_f64),
    ("perp_sz_to_f64_zero_fast", VA_PERP_SZ_TO_F64_ZERO_FAST, run_perp_sz_to_f64_zero_fast),
    ("spot_set_deployer_fee_share", VA_SET_DEPLOYER_FEE_SHARE, run_set_deployer_fee_share),
]

# 10 real #115 machine-code byte-patch corruption controls:
# Each patches a single instruction/immediate in artifacts/node/115/hl-node in-memory
# and asserts that the live emulated output diverges from the unpatched baseline.
CORRUPTION_CONTROLS: list[tuple[str, str, dict[int, int]]] = [
    ("sub256_sbb_to_sub", "sub256_borrow", {0x2CCDD8B: 0x29}),                  # 48 19 46 08 (sbb) -> 48 29 46 08 (sub)
    ("five_sig_threshold_tamper", "five_significant_digits", {0x269D52B: 0xA2}),  # 0x186a0 -> 0x186a2 (100_001 unrounded)
    ("scale_nonneg_js_to_jns", "scale_nonneg_i64_by_f64_clamped", {0x46A6AA3: 0x79}),  # js -> jns
    ("mixed_tuple_setl_to_setb", "mixed_tuple_threshold", {0x2C6F29E: 0x92}),   # 0f 9c (setl) -> 0f 92 (setb)
    ("wire_qty_js_to_jns", "wire_qty_decimal96_normalize", {0x41C57FF: 0x89}),  # 0f 88 (js) -> 0f 89 (jns)
    ("wei_per_sz_pow10_10_to_11", "spot_token_wei_per_sz", {0x3C4B29A: 0x0B}),  # mov $0xa -> mov $0xb
    ("checked_sz_setno_to_seto", "spot_checked_sz_to_wei", {0x3C4B1D9: 0x90}),  # 40 0f 91 (setno) -> 40 0f 90 (seto)
    ("usdc_wei_pow10_10_to_11", "spot_usdc_wei_per_base_sz", {0x3C493A3: 0x0B}),  # mov $0xa -> mov $0xb
    ("perp_px_szdec_limit_7_to_6", "perp_px_to_f64", {0x50BEAD3: 0x06}),        # cmp $7 -> cmp $6
    ("fee_share_chain_3_to_4", "spot_set_deployer_fee_share", {0x2C588D7: 0x04}),  # cmpb $3 -> cmpb $4
]


def generate(img: X.Image) -> tuple[str, dict]:
    header = "func\tva\tinput\tstatus\toutput"
    all_rows = [header]
    per_func = {}
    for name, va, fn in ALL_RUNNERS:
        start, end = img.exact_fde(va)
        rows = fn(img)
        all_rows.extend(rows)
        per_func[name] = {
            "va": hex(va),
            "fde_start": hex(start),
            "fde_end": hex(end),
            "fde_size": end - start,
            "vectors": len(rows),
        }
    tsv = "\n".join(all_rows) + "\n"
    summary = {
        "schema_version": 1,
        "work_item": HERE.name,
        "component": "assets",
        "issue": 3908,
        "target_binary": {
            "path": "artifacts/node/115/hl-node",
            "sha256": TARGET_SHA256,
        },
        "functions_emulated": len(ALL_RUNNERS),
        "total_vectors": len(all_rows) - 1,
        "corruption_controls": len(CORRUPTION_CONTROLS),
        "vectors_tsv_sha256": hashlib.sha256(tsv.encode()).hexdigest(),
        "functions": per_func,
    }
    return tsv, summary


def run_controls(img: X.Image) -> list[str]:
    runner_map = {name: fn for name, _va, fn in ALL_RUNNERS}
    passed = []
    for ctrl_name, func_name, patches in CORRUPTION_CONTROLS:
        fn = runner_map[func_name]
        baseline = fn(img)
        try:
            mutated = fn(img, patches=patches)
        except (X.Halt, X.EvidenceError, RuntimeError):
            passed.append(ctrl_name)
            continue
        if mutated == baseline:
            raise AssertionError(f"corruption control {ctrl_name} did not alter emulated output!")
        passed.append(ctrl_name)
    return passed


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    img = X.load_image()
    tsv, summary = generate(img)
    if args.write:
        OUT_TSV.write_text(tsv)
        OUT_JSON.write_text(json.dumps(summary, indent=2) + "\n")

    committed_tsv = OUT_TSV.read_text()
    if committed_tsv != tsv:
        raise ValueError("vectors.tsv does not match live #115 emulation output")
    committed_json = json.loads(OUT_JSON.read_text())
    if committed_json.get("vectors_tsv_sha256") != summary["vectors_tsv_sha256"]:
        raise ValueError("summary.json vectors_tsv_sha256 mismatch")

    controls = run_controls(img)
    print(
        f"OK: {summary['total_vectors']} emulated #115 assets vectors match across "
        f"{summary['functions_emulated']} functions ({len(controls)}/{len(CORRUPTION_CONTROLS)} byte-patch controls rejected)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
