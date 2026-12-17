#!/usr/bin/env python3
"""RE-010 node #115: emulated #115 machine-code differential vectors for l1-shared behavior closure.

Runs pinned node #115 machine code inside the shared offline interpreter tools/x86_115.py
(the binary is never executed; its bytes are read as data after SHA-256 verification):

  1. slice20_equal (0x5436860..0x54368b6, l1/src/raw_signature_tracker.rs / src/node115-slice20-equal):
     empty, length-mismatch, equal 1/2/4 records, and single-byte mismatch at every offset 0..19.
  2. chain_ext_config (0x46f3fc0..0x46f40b0) & chain_ext_tag3_wrap (0x46f40b0..0x46f411d, l1/src/chain_ext.rs):
     all 4 Chain tags (Local panic "invalid chain" len=0x1b>>1=13 @ 0x7de6a6 / Loc 0x6493830;
     Sandbox/Mainnet/Testnet fast + cold Once paths; tag-3 wrapper static 0x64fdb90 vs tail-call).
  3. hyperliquidity::funding_cost (0x38bcb80..0x38bcbee, l1/src/hyperliquidity.rs):
     empty, take=0, take<len, take==len, take>len, exact 0x7ffffffffffffffe boundary pass vs
     0x7fffffffffffffff reject, mul overflow, and accumulator sum overflow (returning partial sum).
  4. hyperliquidity::market_cap_band (0x38bcaa0..0x38bcb74, l1/src/hyperliquidity.rs):
     exact lo*70_000_000 and hi*130_000_000 boundaries, overflow rejection, and cold Once slow path.
  5. hyperliquidity::price_tick (0x3be2a50..0x3be2d77, l1/src/hyperliquidity.rs):
     special-token fixed-1000 path + 5-significant-digit tick rounding across all magnitude tiers
     and decimals_diff caps (0, 2, 4, 6, 8).
  6. nonce_set expanded address checks: expanded_set_a (0x421a520), expanded_set_b (0x421a3c0),
     and nonce_set_admit_wrapper (0x4228310) inline 3-address check across all 19/19 expanded
     addresses + 19 single-bit-flip adversarial mutations + boundary addresses.
  7. nonce_set::check (0x4228080..0x4228309, l1/src/nonce_set.rs):
     all 7 admission rules (ring floor 0xcb, upper bound +86400s/+86280s 0xcc, lower bound
     -172800s/-172680s 0xcb, live #115 binary search 0x4551530 duplicate 0xcd, normal admit 0x1a2,
     100 vs 400 window, ring wrap-around, leap-year / pre-epoch / sub-second calendar dates).
  8. decimal_scaler_core (0x421e9d0..0x421ecb4) & decimal_scaler_w1 (0x46aa250..0x46aa2d8):
     full real #115 rust_decimal execution across all 3 ScalerModes (0=Exact, 1=Tolerant,
     2=RoundHalfEven), scale shifts, half-to-even ties, negative/overflow rejection, MAX_SCALED_U64
     boundary, and USDC w1 6-digit wrapper.
  9. event_context_id (0x421dc00..0x421e171, src/node115-event-context-id):
     modes 0, 1, 2 (all 3 a-threshold branches: <0xdf59bc0 real #115 ABI+Keccak-256,
     0xdf59bc0..=0x19067a34 real #115 l1/utils rmp_keccak256 0x38d3100+Keccak-256,
     >0x19067a34 arithmetic), and modes 3/255 with 10-byte tail overlay.
 10. simulate_panic gate (0x2bdf87f..0x2bdf8a2 inside begin_block 0x2bdf270, l1/src/simulate_panic.rs):
     allow_continue=false exact panic "explicit panic" (len=14 @ 0x7db393, Loc 0x6492ef0)
     vs allow_continue=true branch to normal block-start path (0x2bdf342).

Usage:
    python3 research/work-items/RE-010-node115-l1-shared-behavior-emulation/emulate.py          # verify
    python3 research/work-items/RE-010-node115-l1-shared-behavior-emulation/emulate.py --write  # regenerate
"""
from __future__ import annotations

import hashlib
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

OUT = HERE / "vectors.tsv"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# Function VAs
VA_SLICE20_EQUAL = 0x5436860
VA_CHAIN_EXT_CONFIG = 0x46F3FC0
VA_CHAIN_EXT_TAG3_WRAP = 0x46F40B0
VA_FUNDING_COST = 0x38BCB80
VA_MARKET_CAP_BAND = 0x38BCAA0
VA_PRICE_TICK = 0x3BE2A50
VA_EXPANDED_SET_A = 0x421A520
VA_EXPANDED_SET_B = 0x421A3C0
VA_NONCE_ADMIT_WRAPPER = 0x4228310
VA_NONCE_CHECK = 0x4228080
VA_DECIMAL_SCALER_CORE = 0x421E9D0
VA_DECIMAL_SCALER_W1 = 0x46AA250
VA_EVENT_CONTEXT_ID = 0x421DC00
VA_SIMULATE_PANIC_GATE = 0x2BDF87F

# GOT / static slots
SLOT_ALLOC = 0x64DF480
SLOT_REALLOC = 0x64DF490
SLOT_DEALLOC = 0x64DF4A0
SLOT_MEMCPY = 0x64DF508
SLOT_PANIC_FMT_COMPACT = 0x64DF6B8
SLOT_PANIC_STR = 0x64DF730
SLOT_ONCE_FORCE = 0x64DF9F0
SLOT_CHAIN_EXT_CONFIG = 0x64E5BE8
SLOT_EXPANDED_SET_A = 0x64E5AE8
SLOT_EXPANDED_SET_B = 0x64E6A80
SLOT_DECIMAL_SCALER_CORE = 0x64E6468

# 19 expanded-window addresses (8 in set A, 8 in set B, 3 inline in 0x4228310)
EXPANDED_ADDRESSES_HEX = [
    "010461c14e146ac35fe42271bdc1134ee31c703a",
    "07bed5c08306e026797e5ea93c293abc5673c2ad",
    "31ca8395cf837de08b24da3f660e77761dfb974b",
    "768484f7e2ebb675c57838366c02ae99ba2a9b08",
    "93e2551d821dda1080a372f0b04b86468320333d",
    "a15099a30bbf2e68942d6f4c43d70d04faeab0a0",
    "c64cc00b46101bd40aa1c3121195e85c0b0918d8",
    "dfc24b077bc1425ad1dea75bcb6f8158e10df303",
    "2e3d94f0562703b25c83308a05046ddaf9a8dd14",
    "2ed5c4484ea3ff8b57d5f2fb152a40d9f2b68308",
    "4fbe634d3328b1d56f105b887ed25dcb2c71b88d",
    "5e177e5e39c0f4e421f5865a6d8beed8d921cb70",
    "6a8750a4cccffdb394a7bbe9d4d0dcef23fb1417",
    "b0a55f13d22f66e6d495ac98113841b2326e9540",
    "cbf4dfba8cdf9558e81553b08f0d7c910b8c4e90",
    "d0761c281945ec084d324415bb0606be2c8df382",
    "677d831aef5328190852e24f13c46cac05f984e7",
    "3c83a5cae32a05e88ca6a0350edb540194851a76",
    "4dbf394da4b348b88e8090d22051af83e4cbaef4",
]


def bind_slot(m: X.Machine, slot_va: int, hook, sentinel_id: int) -> None:
    target = 0xF0000000 + sentinel_id * 0x10
    m.memory.statics[slot_va] = target
    m.slots[target] = hook


def run_slice20_equal(img: X.Image) -> list[tuple]:
    rows = []
    rec0 = bytes(range(1, 21))
    rec1 = bytes(range(101, 121))
    rec2 = bytes([0xAA] * 20)
    rec3 = bytes([0x55] * 20)

    cases: list[tuple[str, bytes, bytes, int, int]] = [
        ("empty_eq", b"", b"", 0, 0),
        ("empty_vs_1", b"", rec0, 0, 1),
        ("1_vs_empty", rec0, b"", 1, 0),
        ("len_1_vs_2", rec0, rec0 + rec1, 1, 2),
        ("len_2_vs_1", rec0 + rec1, rec0, 2, 1),
        ("1_eq", rec0, rec0, 1, 1),
        ("2_eq", rec0 + rec1, rec0 + rec1, 2, 2),
        ("4_eq", rec0 + rec1 + rec2 + rec3, rec0 + rec1 + rec2 + rec3, 4, 4),
    ]
    # Single-byte mismatch at EVERY byte offset 0..19
    for off in range(20):
        mut = bytearray(rec0)
        mut[off] ^= 0x01
        cases.append((f"diff_rec0_off{off}", rec0, bytes(mut), 1, 1))
    # Multi-record mismatch in later records
    for idx, off in [(1, 0), (1, 15), (1, 16), (1, 19), (3, 19)]:
        base = bytearray(rec0 + rec1 + rec2 + rec3)
        mut = bytearray(base)
        mut[idx * 20 + off] ^= 0x80
        n = 2 if idx == 1 else 4
        cases.append((f"diff_rec{idx}_off{off}", bytes(base[: n * 20]), bytes(mut[: n * 20]), n, n))

    for name, a, b, na, nb in cases:
        m = X.Machine(img)
        pa, pb = X.HEAP_BASE + 0x1000, X.HEAP_BASE + 0x2000
        if a:
            m.memory.put_bytes(pa, a)
        if b:
            m.memory.put_bytes(pb, b)
        m.run(VA_SLICE20_EQUAL, {X.RDI: pa, X.RSI: na, X.RDX: pb, X.RCX: nb})
        eq = m.regs[X.RAX] & 1
        rows.append(("slice20_equal", f"{na}:{nb}:{a.hex()}:{b.hex()}", "ok", str(eq), name))
    return rows


def run_chain_ext(img: X.Image) -> list[tuple]:
    rows = []
    # 1. chain_ext_config (0x46f3fc0) fast path for tags 0..3
    for tag in range(4):
        m = X.Machine(img)
        for once_va in (0x64FDB48, 0x64FDB68, 0x64FDB88):
            m.memory.statics[once_va] = 0
        panicked = {}

        def hook_panic(mm):
            ptr = mm.regs[X.RDI]
            raw_len = mm.regs[X.RSI]
            # Rust 1.95 compact fmt::Arguments single-str encoding: (len << 1) | 1
            str_len = raw_len >> 1
            panicked["msg"] = mm.memory.bytes_at(ptr, str_len).decode("utf-8")
            panicked["raw_len"] = raw_len
            panicked["loc"] = mm.regs[X.RDX]
            raise X.Panicked(panicked["msg"])

        bind_slot(m, SLOT_PANIC_FMT_COMPACT, hook_panic, 1)
        try:
            m.run(VA_CHAIN_EXT_CONFIG, {X.RDI: tag})
            rows.append(("chain_ext_config", f"fast:{tag}", "ok", hex(m.regs[X.RAX]), ""))
        except X.Panicked:
            rows.append(
                (
                    "chain_ext_config",
                    f"fast:{tag}",
                    "panic",
                    panicked["msg"],
                    f"raw_len=0x{panicked['raw_len']:x},loc=0x{panicked['loc']:x}",
                )
            )

    # 2. chain_ext_config cold Once::call_once_force path for tags 1..3
    for tag, once_va in [(1, 0x64FDB68), (2, 0x64FDB88), (3, 0x64FDB48)]:
        m = X.Machine(img)
        for ov in (0x64FDB48, 0x64FDB68, 0x64FDB88):
            m.memory.statics[ov] = 1 if ov == once_va else 0
        forced = {}

        def hook_once(mm):
            forced["once_va"] = mm.regs[X.RDI]
            forced["vtable"] = mm.regs[X.RCX]
            forced["loc"] = mm.regs[X.R8]
            mm.memory.statics[once_va] = 0

        bind_slot(m, SLOT_ONCE_FORCE, hook_once, 2)
        m.run(VA_CHAIN_EXT_CONFIG, {X.RDI: tag})
        assert forced["once_va"] == once_va
        rows.append(
            (
                "chain_ext_config_once",
                f"cold:{tag}",
                "ok",
                hex(m.regs[X.RAX]),
                f"once=0x{forced['once_va']:x},vtable=0x{forced['vtable']:x}",
            )
        )

    # 3. chain_ext_tag3_wrap (0x46f40b0) for tags 0..3 (tag 3 -> 0x64fdb90; others tail-call 0x46f3fc0)
    for tag in range(4):
        m = X.Machine(img)
        m.real = frozenset({VA_CHAIN_EXT_CONFIG})
        m.memory.statics[SLOT_CHAIN_EXT_CONFIG] = VA_CHAIN_EXT_CONFIG
        for ov in (0x64FDB48, 0x64FDB68, 0x64FDB88, 0x64FDBA8):
            m.memory.statics[ov] = 0
        panicked = {}

        def hook_panic2(mm):
            ptr = mm.regs[X.RDI]
            raw_len = mm.regs[X.RSI]
            panicked["msg"] = mm.memory.bytes_at(ptr, raw_len >> 1).decode("utf-8")
            panicked["loc"] = mm.regs[X.RDX]
            raise X.Panicked(panicked["msg"])

        bind_slot(m, SLOT_PANIC_FMT_COMPACT, hook_panic2, 3)
        try:
            m.run(VA_CHAIN_EXT_TAG3_WRAP, {X.RDI: tag})
            rows.append(("chain_ext_tag3_wrap", f"fast:{tag}", "ok", hex(m.regs[X.RAX]), ""))
        except X.Panicked:
            rows.append(("chain_ext_tag3_wrap", f"fast:{tag}", "panic", panicked["msg"], f"loc=0x{panicked['loc']:x}"))

    # 4. chain_ext_tag3_wrap cold Once for tag 3
    m = X.Machine(img)
    m.memory.statics[0x64FDBA8] = 1
    forced3 = {}

    def hook_once3(mm):
        forced3["once_va"] = mm.regs[X.RDI]
        forced3["vtable"] = mm.regs[X.RCX]
        mm.memory.statics[0x64FDBA8] = 0

    bind_slot(m, SLOT_ONCE_FORCE, hook_once3, 4)
    m.run(VA_CHAIN_EXT_TAG3_WRAP, {X.RDI: 3})
    rows.append(
        (
            "chain_ext_tag3_wrap_once",
            "cold:3",
            "ok",
            hex(m.regs[X.RAX]),
            f"once=0x{forced3['once_va']:x},vtable=0x{forced3['vtable']:x}",
        )
    )
    return rows


def run_funding_cost(img: X.Image) -> list[tuple]:
    rows = []
    max_prod = 0x7FFFFFFFFFFFFFFE
    cases = [
        ("empty_take0", [], 0, 100),
        ("empty_take5", [], 5, 100),
        ("take0_nonempty", [100, 200], 0, 5),
        ("take1_of_3", [10, 20, 30], 1, 7),
        ("take2_of_3", [10, 20, 30], 2, 5),
        ("take3_of_3", [10, 20, 30], 3, 5),
        ("take10_of_3", [10, 20, 30], 10, 5),
        ("size_zero", [10**12, 10**12], 2, 0),
        ("price_zero_mixed", [0, 50, 0, 75], 4, 4),
        ("exact_max_prod_ok", [max_prod], 1, 1),
        ("max_prod_plus1_err", [max_prod + 1], 1, 1),
        ("two_max_prod_sum_ok", [max_prod, max_prod], 2, 1),
        ("three_max_prod_sum_ovf", [max_prod, max_prod, 4], 3, 1),
        ("mul_ovf_first", [1 << 40], 1, 1 << 30),
        ("mul_ovf_second_partial", [100, 1 << 40, 200], 3, 1 << 30),
        ("prod_cap_second_partial", [10, max_prod + 1, 20], 3, 1),
        ("sum_ovf_exact_u64_max", [max_prod, max_prod, 3], 3, 1),
        ("sum_ovf_by_1", [max_prod, max_prod, 4], 3, 1),
        ("sum_exact_u64_max_ok", [max_prod, max_prod, 3], 3, 1),
        ("five_levels", [1000, 1003, 1006, 1009, 1012], 5, 12345),
        ("take_capped_before_bad", [10, 20, max_prod + 1], 2, 1),
        ("large_valid_mul", [1_000_000_000, 2_000_000_000], 2, 1_000_000),
    ]
    seen_cases = set()
    for name, prices, take, size in cases:
        if name in seen_cases:
            continue
        seen_cases.add(name)
        m = X.Machine(img)
        p_arr = X.HEAP_BASE + 0x1000
        for i, px in enumerate(prices):
            m.memory.put_bytes(p_arr + i * 24, struct.pack("<QQQ", 0, 0, px))
        p_vec = X.HEAP_BASE + 0x2000
        m.memory.put_bytes(p_vec, struct.pack("<QQQ", len(prices), p_arr, len(prices)))
        p_n = X.HEAP_BASE + 0x2100
        m.memory.put_bytes(p_n, struct.pack("<Q", take))
        p_sz = X.HEAP_BASE + 0x2110
        m.memory.put_bytes(p_sz, struct.pack("<Q", size))
        p_ctx = X.HEAP_BASE + 0x2200
        m.memory.put_bytes(p_ctx, struct.pack("<QQQ", p_vec, p_n, p_sz))
        m.run(VA_FUNDING_COST, {X.RDI: p_ctx})
        ok = m.regs[X.RAX] & 1
        total = m.regs[X.RDX]
        px_csv = ",".join(str(x) for x in prices)
        rows.append(("funding_cost", f"{px_csv}|{take}|{size}", "ok" if ok else "err", str(total), name))
    return rows


def run_market_cap_band(img: X.Image) -> list[tuple]:
    rows = []
    u64_max = (1 << 64) - 1
    max_lo_ok = u64_max // 70_000_000
    max_hi_ok = u64_max // 130_000_000
    cases = [
        ("zero_all", 0, 0, 0),
        ("zero_cap_above", 0, 0, 1),
        ("unit_below_lo", 1, 1, 69_999_999),
        ("unit_exact_lo", 1, 1, 70_000_000),
        ("unit_mid", 1, 1, 100_000_000),
        ("unit_exact_hi", 1, 1, 130_000_000),
        ("unit_above_hi", 1, 1, 130_000_001),
        ("inverted_band", 10, 5, 700_000_000),
        ("wide_below", 10, 20, 699_999_999),
        ("wide_lo", 10, 20, 700_000_000),
        ("wide_hi", 10, 20, 2_600_000_000),
        ("wide_above", 10, 20, 2_600_000_001),
        ("lo_max_ok_match", max_lo_ok, max_hi_ok, max_lo_ok * 70_000_000),
        ("lo_max_ok_below", max_lo_ok, max_hi_ok, max_lo_ok * 70_000_000 - 1),
        ("hi_max_ok_match", 1, max_hi_ok, max_hi_ok * 130_000_000),
        ("hi_max_ok_above", 1, max_hi_ok, max_hi_ok * 130_000_000 + 1),
        ("lo_ovf_mul100", max_lo_ok + 1, max_hi_ok, u64_max),
        ("lo_ovf_mul700k", (u64_max // 700_000) + 1, 1, 0),
        ("hi_ovf_mul100", 0, max_hi_ok + 1, 0),
        ("hi_ovf_mul1300k", 0, (u64_max // 1_300_000) + 1, 0),
        ("all_u64_max", u64_max, u64_max, u64_max),
        ("cap_u64_max_small_hi", 0, 100, u64_max),
        ("zero_lo_pos_hi", 0, 1, 0),
        ("zero_lo_pos_hi_max", 0, 1, 130_000_000),
        ("zero_lo_pos_hi_over", 0, 1, 130_000_001),
    ]
    for name, lo, hi, cap in cases:
        m = X.Machine(img)
        m.memory.statics[0x64F01D8] = 0
        m.run(VA_MARKET_CAP_BAND, {X.RDI: lo, X.RSI: hi, X.RDX: cap})
        res = m.regs[X.RAX] & 1
        rows.append(("market_cap_band", f"{lo}:{hi}:{cap}", "ok", str(res), name))

    # Cold Once path at 0x38bcafd
    m = X.Machine(img)
    m.memory.statics[0x64F01D8] = 1
    forced = {}

    def hook_once(mm):
        forced["once_va"] = mm.regs[X.RDI]
        forced["vtable"] = mm.regs[X.RCX]
        mm.memory.statics[0x64F01D8] = 0

    bind_slot(m, SLOT_ONCE_FORCE, hook_once, 5)
    m.run(VA_MARKET_CAP_BAND, {X.RDI: 1, X.RSI: 1, X.RDX: 100_000_000})
    rows.append(
        (
            "market_cap_band_once",
            "1:1:100000000",
            "ok",
            str(m.regs[X.RAX] & 1),
            f"once=0x{forced['once_va']:x},vtable=0x{forced['vtable']:x}",
        )
    )
    return rows


def run_price_tick(img: X.Image) -> list[tuple]:
    rows = []
    cases = [
        # Special token always returns 1000 regardless of price or decimals_diff
        ("special_small", 50, 8, True),
        ("special_large", 999_999_999, 2, True),
        # Non-special magnitude tiers across decimals_diff=8 (unclipped up to 10^8)
        ("px_0_dd8", 0, 8, False),
        ("px_1_dd8", 1, 8, False),
        ("px_99999_dd8", 99_999, 8, False),
        ("px_100000_dd8", 100_000, 8, False),
        ("px_999999_dd8", 999_999, 8, False),
        ("px_1000000_dd8", 1_000_000, 8, False),
        ("px_9999999_dd8", 9_999_999, 8, False),
        ("px_10000000_dd8", 10_000_000, 8, False),
        ("px_99999999_dd8", 99_999_999, 8, False),
        ("px_100000000_dd8", 100_000_000, 8, False),
        ("px_999999999_dd8", 999_999_999, 8, False),
        ("px_1000000000_dd8", 1_000_000_000, 8, False),
        ("px_10e9_dd8", 10_000_000_000, 8, False),
        ("px_10e10_dd8", 100_000_000_000, 8, False),
        ("px_10e11_dd8", 1_000_000_000_000, 8, False),
        ("px_10e12_dd8", 10_000_000_000_000, 8, False),
        ("px_10e13_dd8", 100_000_000_000_000, 8, False),
        ("px_10e14_dd8", 1_000_000_000_000_000, 8, False),
        # decimals_diff caps (0, 1, 2, 4, 6)
        ("px_10e9_dd0", 1_000_000_000, 0, False),
        ("px_10e9_dd1", 1_000_000_000, 1, False),
        ("px_10e9_dd2", 1_000_000_000, 2, False),
        ("px_10e9_dd4", 1_000_000_000, 4, False),
        ("px_10e9_dd6", 1_000_000_000, 6, False),
        ("px_10e14_dd6", 1_000_000_000_000_000, 6, False),
        ("px_10e14_dd10", 1_000_000_000_000_000, 10, False),
        ("px_10e15_dd12", 10_000_000_000_000_000, 12, False),
    ]
    for name, px, dd, is_special in cases:
        m = X.Machine(img)
        meta_va = X.HEAP_BASE + 0x1000
        spots_va = X.HEAP_BASE + 0x1200
        toks_va = X.HEAP_BASE + 0x1400
        spec_va = X.HEAP_BASE + 0x2000
        m.memory.put_bytes(meta_va, b"\x00" * 0x100)
        m.memory.put_bytes(spots_va, struct.pack("<QQQQ", 0, 1, 0, 0))
        m.memory.put_bytes(toks_va, b"\x00" * (2 * 0x158))
        m.memory.put_bytes(toks_va + 0x48, bytes([0]))
        m.memory.put_bytes(toks_va + 0x158 + 0x49, bytes([dd]))
        m.memory.put_bytes(spec_va, struct.pack("<QQ", 0, 0))
        m.memory.put_bytes(meta_va + 0x08, struct.pack("<QQ", spots_va, 1))
        m.memory.put_bytes(meta_va + 0x20, struct.pack("<QQ", toks_va, 2))
        m.memory.put_bytes(meta_va + 0x50, struct.pack("<QQ", spec_va, 1 if is_special else 0))
        m.run(VA_PRICE_TICK, {X.RDI: meta_va, X.RSI: 0, X.RDX: px})
        tick = m.regs[X.RAX]
        rows.append(("price_tick", f"{px}:{dd}:{int(is_special)}", "ok", str(tick), name))
    return rows


def _pack_date(year: int, ordinal: int) -> int:
    return ((year & 0x7FFFF) << 13) | ((ordinal & 0x1FF) << 4)


def run_nonce_expanded_and_check(img: X.Image) -> list[tuple]:
    rows = []
    # A. Verify all 19 EXPANDED_WINDOW_ADDRESSES + 19 1-bit-flipped mutations + 6 boundary addrs
    # Run expanded_set_a (0x421a520), expanded_set_b (0x421a3c0), AND full wrapper 0x4228310!
    test_addrs: list[tuple[str, bytes]] = []
    for i, h in enumerate(EXPANDED_ADDRESSES_HEX):
        raw = bytes.fromhex(h)
        test_addrs.append((f"expanded_{i}", raw))
        mut = bytearray(raw)
        mut[i % 20] ^= 0x01
        test_addrs.append((f"mutated_{i}", bytes(mut)))
    for name, raw in [
        ("all_zero", b"\x00" * 20),
        ("all_ff", b"\xff" * 20),
        ("seq_00_13", bytes(range(20))),
        ("prefix_match_a0", bytes.fromhex(EXPANDED_ADDRESSES_HEX[0])[:16] + b"\x00\x00\x00\x00"),
        ("prefix_match_b0", bytes.fromhex(EXPANDED_ADDRESSES_HEX[8])[:16] + b"\x00\x00\x00\x00"),
        ("prefix_match_inline0", bytes.fromhex(EXPANDED_ADDRESSES_HEX[16])[:16] + b"\x00\x00\x00\x00"),
    ]:
        test_addrs.append((name, raw))

    for name, addr20 in test_addrs:
        ma = X.Machine(img)
        ma.memory.put_bytes(X.HEAP_BASE + 0x100, addr20)
        ma.run(VA_EXPANDED_SET_A, {X.RDI: X.HEAP_BASE + 0x100})
        ra = ma.regs[X.RAX] & 1

        mb = X.Machine(img)
        mb.memory.put_bytes(X.HEAP_BASE + 0x100, addr20)
        mb.run(VA_EXPANDED_SET_B, {X.RDI: X.HEAP_BASE + 0x100})
        rb = mb.regs[X.RAX] & 1

        # Also execute 0x4228310 through the expanded-window decision up to its call into 0x4228080!
        # At 0x42283d3, r14b holds the exact combined expanded_window flag (set_a || set_b || 3 inline).
        mw = X.Machine(img)
        mw.real = frozenset({VA_EXPANDED_SET_A, VA_EXPANDED_SET_B})
        mw.memory.statics[SLOT_EXPANDED_SET_A] = VA_EXPANDED_SET_A
        mw.memory.statics[SLOT_EXPANDED_SET_B] = VA_EXPANDED_SET_B
        captured_flag = {}

        def stop_at_nonce_check(mm):
            req_ptr = mm.regs[X.RDX]
            captured_flag["expanded"] = mm.memory.bytes_at(req_ptr + 0x1C, 1)[0]
            # Write a clean rejection tag so 0x4228310 returns immediately without touching ring
            mm.memory.put_bytes(mm.regs[X.RDI], struct.pack("<H", 0xCD))

        mw.calls[VA_NONCE_CHECK] = stop_at_nonce_check
        out_va = X.HEAP_BASE + 0x1000
        ring_va = X.HEAP_BASE + 0x1100
        time_va = X.HEAP_BASE + 0x1200
        addr_va = X.HEAP_BASE + 0x1300
        mw.memory.put_bytes(out_va, b"\x00" * 64)
        mw.memory.put_bytes(ring_va, b"\x00" * 32)
        mw.memory.put_bytes(time_va, b"\x00" * 16)
        mw.memory.put_bytes(addr_va, addr20)
        mw.run(
            VA_NONCE_ADMIT_WRAPPER,
            {X.RDI: out_va, X.RSI: ring_va, X.RDX: time_va, X.RCX: addr_va, X.R8: 1000, X.R9: 0},
        )
        rw = captured_flag["expanded"]
        rows.append(("nonce_expanded", addr20.hex(), "ok", f"{ra}:{rb}:{rw}", name))

    # B. nonce_set_check (0x4228080) across all 7 admission rules & calendar conversions
    # 2025-01-01 00:00:00.000 UTC = 1735689600000 ms
    base_ms = 1735689600000
    # 2024-02-29 12:34:56.789 UTC (leap day! ordinal=60, sec=45296, nanos=789_000_000) -> 1709210096789 ms
    leap_ms = 1709210096789
    # 2000-01-01 00:00:00.000 UTC (leap century! ordinal=1) -> 946684800000 ms
    y2k_ms = 946684800000
    # 1969-12-31 23:59:59.000 UTC (pre-epoch clamps to 0 ms)

    ring100 = [base_ms - 500 + i for i in range(100)]
    ring400 = [base_ms - 500 + i for i in range(400)]

    check_cases = [
        ("empty_admit", [], 0, base_ms, 2025, 1, 0, 0, 0, 0),
        ("insert_front", [base_ms - 10, base_ms + 10], 0, base_ms - 20, 2025, 1, 0, 0, 0, 0),
        ("insert_mid", [base_ms - 10, base_ms + 10], 0, base_ms, 2025, 1, 0, 0, 0, 0),
        ("insert_end", [base_ms - 10, base_ms + 10], 0, base_ms + 20, 2025, 1, 0, 0, 0, 0),
        ("dup_first", [base_ms - 10, base_ms, base_ms + 10], 0, base_ms - 10, 2025, 1, 0, 0, 0, 0),
        ("dup_mid", [base_ms - 10, base_ms, base_ms + 10], 0, base_ms, 2025, 1, 0, 0, 0, 0),
        ("dup_last", [base_ms - 10, base_ms, base_ms + 10], 0, base_ms + 10, 2025, 1, 0, 0, 0, 0),
        ("upper_exact_normal", [], 0, base_ms + 86_400_000, 2025, 1, 0, 0, 0, 0),
        ("upper_over1_normal", [], 0, base_ms + 86_400_001, 2025, 1, 0, 0, 0, 0),
        ("upper_exact_tight", [], 0, base_ms + 86_280_000, 2025, 1, 0, 0, 0, 1),
        ("upper_over1_tight", [], 0, base_ms + 86_280_001, 2025, 1, 0, 0, 0, 1),
        ("lower_exact_normal", [], 0, base_ms - 172_800_000, 2025, 1, 0, 0, 0, 0),
        ("lower_under1_normal", [], 0, base_ms - 172_800_001, 2025, 1, 0, 0, 0, 0),
        ("lower_exact_tight", [], 0, base_ms - 172_680_000, 2025, 1, 0, 0, 0, 1),
        ("lower_under1_tight", [], 0, base_ms - 172_680_001, 2025, 1, 0, 0, 0, 1),
        ("ring100_below_floor", ring100, 0, base_ms - 501, 2025, 1, 0, 0, 0, 0),
        ("ring100_at_floor_dup", ring100, 0, base_ms - 500, 2025, 1, 0, 0, 0, 0),
        ("ring100_above_all", ring100, 0, base_ms, 2025, 1, 0, 0, 0, 0),
        ("ring100_expanded_no_floor", ring100, 0, base_ms - 501, 2025, 1, 0, 0, 1, 0),
        ("ring400_below_floor", ring400, 0, base_ms - 501, 2025, 1, 0, 0, 1, 0),
        ("ring400_normal_floor_300", ring400, 0, base_ms - 201, 2025, 1, 0, 0, 0, 0),
        ("ring400_normal_above_300", ring400, 0, base_ms, 2025, 1, 0, 0, 0, 0),
        # Ring wrap-around with non-zero head
        ("wrap_head5_ok", [base_ms - 50, base_ms - 40, base_ms - 30, base_ms - 20], 5, base_ms - 35, 2025, 1, 0, 0, 0, 0),
        ("wrap_head5_dup", [base_ms - 50, base_ms - 40, base_ms - 30, base_ms - 20], 5, base_ms - 30, 2025, 1, 0, 0, 0, 0),
        # Leap day & sub-second nanos
        ("leap_day_exact_upper", [], 0, leap_ms + 86_400_000, 2024, 60, 45296, 789_000_000, 0, 0),
        ("leap_day_over1_upper", [], 0, leap_ms + 86_400_001, 2024, 60, 45296, 789_000_000, 0, 0),
        ("y2k_exact_lower", [], 0, y2k_ms - 172_800_000, 2000, 1, 0, 0, 0, 0),
        ("y2k_under1_lower", [], 0, y2k_ms - 172_800_001, 2000, 1, 0, 0, 0, 0),
        ("pre_epoch_clamped_zero_ok", [], 0, 86_400_000, 1969, 365, 86399, 0, 0, 0),
        ("pre_epoch_clamped_zero_high", [], 0, 86_400_001, 1969, 365, 86399, 0, 0, 0),
    ]
    for name, rvals, head, nonce, yr, ord_, sec, nanos, exp, tight in check_cases:
        m = X.Machine(img)
        m.real = frozenset({0x4551530, 0x450C430})
        out_va = X.HEAP_BASE + 0x1000
        buf_va = X.HEAP_BASE + 0x2000
        ring_va = X.HEAP_BASE + 0x4000
        req_va = X.HEAP_BASE + 0x4100
        m.memory.put_bytes(out_va, b"\x00" * 64)
        cap = max(len(rvals) + 8, 16)
        m.memory.put_bytes(buf_va, b"\x00" * (cap * 8))
        for i, v in enumerate(rvals):
            slot = (head + i) % cap
            m.memory.put_bytes(buf_va + slot * 8, struct.pack("<Q", v))
        m.memory.put_bytes(ring_va, struct.pack("<QQQQ", cap, buf_va, head, len(rvals)))
        m.memory.put_bytes(req_va, struct.pack("<QQIIIBB", nonce, 0, _pack_date(yr, ord_), sec, nanos, exp, tight))
        m.run(VA_NONCE_CHECK, {X.RDI: out_va, X.RSI: ring_va, X.RDX: req_va})
        raw = m.memory.bytes_at(out_va, 24)
        tag = struct.unpack_from("<H", raw, 0)[0]
        w1, w2 = struct.unpack_from("<QQ", raw, 8)
        r_desc = f"n={len(rvals)}" if len(rvals) > 5 else ",".join(str(x) for x in rvals)
        inp = f"{r_desc}|{head}|{nonce}|{yr}:{ord_}:{sec}:{nanos}|{exp}:{tight}"
        rows.append(("nonce_set_check", inp, f"0x{tag:x}", f"{w1}:{w2}", name))
    return rows


def run_decimal_scaler(img: X.Image) -> list[tuple]:
    rows = []
    rel = {sl: ad for sl, k, ad, _ in img.relocations() if k == 8}
    got_slots = [SLOT_DECIMAL_SCALER_CORE, 0x64EA6A0, 0x64EA6A8, 0x64EA6B0]
    real_fns = {
        VA_DECIMAL_SCALER_CORE,
        0x5C45560,
        0x5C456C0,
        0x5C46390,
        0x5C465C0,
        0x5C46BB0,
    }
    for s in got_slots:
        real_fns.add(rel[s])

    def eval_dec(mantissa: int, scale: int, neg: bool, mode: int, digits: int, via_w1: bool = False):
        m = X.Machine(img)
        m.real = frozenset(real_fns)
        for s in got_slots:
            m.memory.statics[s] = rel[s]
        touched = [False]

        def hook_lazy_global(mm):
            touched[0] = True
            mm.regs[X.RAX] = 0

        bind_slot(m, 0x64E0B20, hook_lazy_global, 9)
        out_va = X.HEAP_BASE + 0x1000
        dec_va = X.HEAP_BASE + 0x1100
        lo = mantissa & 0xFFFFFFFF
        mid = (mantissa >> 32) & 0xFFFFFFFF
        hi = (mantissa >> 64) & 0xFFFFFFFF
        flags = ((1 if neg else 0) << 31) | ((scale & 0xFF) << 16)
        m.memory.put_bytes(out_va, b"\x00" * 0x80)
        m.memory.put_bytes(dec_va, struct.pack("<IIII", flags, hi, lo, mid))
        if via_w1:
            m.run(VA_DECIMAL_SCALER_W1, {X.RDI: out_va, X.RSI: dec_va})
        else:
            m.run(VA_DECIMAL_SCALER_CORE, {X.RDI: out_va, X.RSI: dec_va, X.RDX: mode, X.RCX: digits})
        raw = m.memory.bytes_at(out_va, 16)
        return struct.unpack_from("<H", raw, 0)[0], struct.unpack_from("<Q", raw, 8)[0], touched[0]

    max_u64 = 0x7FFFFFFFFFFFFFFE
    cases = [
        ("zero_exact", 0, 0, False, 0, 6),
        ("zero_neg_exact", 0, 0, True, 0, 6),
        ("neg_one_refused", 1, 0, True, 0, 6),
        ("neg_round_refused", 1, 2, True, 2, 6),
        ("exact_up_scale", 123456, 2, False, 0, 6),
        ("exact_same_scale", 123456, 6, False, 0, 6),
        ("exact_trailing_zeros", 12345600, 8, False, 0, 6),
        ("exact_frac_refused", 123456, 8, False, 0, 6),
        ("tolerant_large_frac_refused", 123456, 8, False, 1, 6),
        ("tolerant_tiny_frac_ok", 1000001, 10, False, 1, 6),
        ("tolerant_0009_ok", 10000009, 10, False, 1, 6),
        ("tolerant_0010_refused", 10000010, 10, False, 1, 6),
        ("round_half_up_odd", 15, 1, False, 2, 0),
        ("round_half_even_down", 25, 1, False, 2, 0),
        ("round_half_up_odd3", 35, 1, False, 2, 0),
        ("round_half_even_down4", 45, 1, False, 2, 0),
        ("round_gt_half", 251, 2, False, 2, 0),
        ("round_lt_half", 249, 2, False, 2, 0),
        ("round_mode3_same_as_2", 123456, 8, False, 3, 6),
        ("round_scale8_d6", 123456, 8, False, 2, 6),
        ("max_scaled_exact_ok", max_u64, 0, False, 0, 0),
        ("max_scaled_plus1_err", max_u64 + 1, 0, False, 0, 0),
        ("digits_0_int", 987654321, 0, False, 0, 0),
        ("digits_8_spot", 12345, 2, False, 0, 8),
        ("digits_18_small", 1, 0, False, 0, 18),
        ("digits_18_ovf", 100, 0, False, 0, 18),
        ("scale_28_tiny_round_zero", 1, 28, False, 2, 6),
        ("scale_28_exact_refused", 1, 28, False, 0, 6),
        ("mantissa_96bit_downscale", (1 << 70), 10, False, 2, 0),
        ("mantissa_96bit_ovf", (1 << 90), 0, False, 2, 0),
    ]
    for name, mant, sc, neg, mode, digits in cases:
        tag, val, touched = eval_dec(mant, sc, neg, mode, digits, via_w1=False)
        rows.append(
            ("decimal_scaler", f"{mant}:{sc}:{int(neg)}:{mode}:{digits}", f"0x{tag:x}", f"{val}:{int(touched)}", name)
        )

    # Also exercise decimal_scaler_w1 (0x46aa250 -> mode=2, digits=6)
    w1_cases = [
        ("w1_zero", 0, 0, False),
        ("w1_1234_56", 123456, 2, False),
        ("w1_round_half_even", 25, 7, False),
        ("w1_round_half_odd", 15, 7, False),
        ("w1_neg_refused", 100, 2, True),
        ("w1_overflow_refused", max_u64, 0, False),
    ]
    for name, mant, sc, neg in w1_cases:
        tag, val, _ = eval_dec(mant, sc, neg, 2, 6, via_w1=True)
        rows.append(("decimal_scaler_w1", f"{mant}:{sc}:{int(neg)}", f"0x{tag:x}", str(val), name))
    return rows


def run_event_context_id(img: X.Image) -> list[tuple]:
    rows = []
    rel = {sl: ad for sl, k, ad, _ in img.relocations() if k == 8}
    got_slots = [0x64E0140, 0x64E0148, 0x64E0150, 0x64ECB70]
    real_fns = {
        0x169BF30, 0x169C190, 0x169DCC0, 0x169E1D0, 0x169E350, 0x169E5A0, 0x169E650, 0x169E6D0,
        0x38D3100, 0x3D50270, 0x3D517E0, 0x3D51D10, 0x3D51F40, 0x3D520D0, 0x3D52310, 0x3D8FAE0,
        0x41D2670, 0x41D3F60, 0x41D4EB0, 0x43BD550, 0x44E6AF0,
        0x5CDA380, 0x5CDA910, 0x5CDAD40,
    }
    for s in got_slots:
        real_fns.add(rel[s])

    cases = [
        ("m0_zero", 0, 0, 0, 0),
        ("m0_small", 0, 1, 2, 3),
        ("m0_max", 0, (1 << 64) - 1, 0x123456789ABCDEF0, 42),
        ("m1_zero", 1, 0, 0, 0),
        ("m1_small", 1, 1, 2, 3),
        ("m1_high", 1, 0xDEADBEEF, 0xCAFEBABE, 0x1122334455667788),
        # Mode 2: < 0xdf59bc0 -> MessagePack + Keccak-256 (0x44e6af0)
        ("m2_low_zero", 2, 0, 0, 0),
        ("m2_low_100", 2, 100, 2, 3),
        ("m2_low_max_minus1", 2, 0xDF59BBF, 77, 99),
        ("m2_low_large_bc", 2, 42, 0x123456789, 0x987654321),
        # Mode 2: 0xdf59bc0..=0x19067a34 -> l1/utils rmp_keccak256 (0x38d3100) + Keccak-256
        ("m2_mid_lo_edge", 2, 0xDF59BC0, 2, 3),
        ("m2_mid_center", 2, 0x12000000, 0xABCD, 0xEF01),
        ("m2_mid_hi_edge", 2, 0x19067A34, 0, 0),
        ("m2_mid_big_bc", 2, 0x10000000, (1 << 64) - 1, 1 << 40),
        # Mode 2: > 0x19067a34 -> arithmetic words
        ("m2_high_edge", 2, 0x19067A35, 2, 3),
        ("m2_high_max", 2, (1 << 64) - 1, 1, 2),
        # Mode >= 3 -> ABI + Keccak-256 (same as 0x421de1b)
        ("m3_zero", 3, 0, 0, 0),
        ("m3_small", 3, 1, 2, 3),
        ("m3_mid_a", 3, 0x10000000, 5, 9),
        ("m255_vals", 255, 10, 20, 30),
    ]
    for name, mode, a, b, c in cases:
        m = X.Machine(img)
        m.real = frozenset(real_fns)
        for s in got_slots:
            m.memory.statics[s] = rel[s]
        bump = [X.HEAP_BASE + 0x20000]

        def hook_alloc(mm):
            sz = mm.regs[X.RDI]
            p = bump[0]
            bump[0] += ((max(sz, 1) + 31) // 32) * 32
            mm.memory.put_bytes(p, b"\x00" * max(sz, 1))
            mm.regs[X.RAX] = p

        def hook_dealloc(mm):
            pass

        def hook_memcpy(mm):
            dst, src, n = mm.regs[X.RDI], mm.regs[X.RSI], mm.regs[X.RDX]
            if n:
                mm.memory.put_bytes(dst, mm.memory.bytes_at(src, n))
            mm.regs[X.RAX] = dst

        def hook_realloc(mm):
            old_p, new_sz = mm.regs[X.RDI], mm.regs[X.RSI]
            p = bump[0]
            bump[0] += ((max(new_sz, 1) + 31) // 32) * 32
            mm.memory.put_bytes(p, b"\x00" * max(new_sz, 1))
            if old_p:
                for off in range(min(new_sz, 512)):
                    try:
                        mm.memory.put_bytes(p + off, mm.memory.bytes_at(old_p + off, 1))
                    except Exception:
                        break
            mm.regs[X.RAX] = p

        bind_slot(m, SLOT_ALLOC, hook_alloc, 10)
        bind_slot(m, SLOT_DEALLOC, hook_dealloc, 11)
        bind_slot(m, SLOT_MEMCPY, hook_memcpy, 12)
        bind_slot(m, SLOT_REALLOC, hook_realloc, 13)
        bind_slot(m, 0x64DF580, hook_realloc, 14)
        bind_slot(m, 0x64DF588, hook_realloc, 15)
        out_va = X.HEAP_BASE + 0x1000
        m.memory.put_bytes(out_va, b"\x00" * 32)
        m.run(VA_EVENT_CONTEXT_ID, {X.RDI: out_va, X.RSI: mode, X.RDX: a, X.RCX: b, X.R8: c})
        digest = m.memory.bytes_at(out_va, 32).hex()
        rows.append(("event_context_id", f"{mode}:{a}:{b}:{c}", "ok", digest, name))
    return rows


def run_simulate_panic_gate(img: X.Image) -> list[tuple]:
    rows = []
    # Execute directly at 0x2bdf87f (`mov ecx, edx; test cl, cl; jne 0x2bdf342; panic("explicit panic")`)
    for allow_val in (0, 1, 2, 255):
        m = X.Machine(img)
        panicked = {}

        def hook_panic_str(mm):
            ptr = mm.regs[X.RDI]
            ln = mm.regs[X.RSI]
            panicked["msg"] = mm.memory.bytes_at(ptr, ln).decode("utf-8")
            panicked["loc"] = mm.regs[X.RDX]
            raise X.Panicked(panicked["msg"])

        bind_slot(m, SLOT_PANIC_STR, hook_panic_str, 20)
        if allow_val == 0:
            try:
                m.run(VA_SIMULATE_PANIC_GATE, {X.RDX: allow_val})
                raise AssertionError("expected explicit panic for allow=0")
            except X.Panicked:
                rows.append(
                    (
                        "simulate_panic_gate",
                        str(allow_val),
                        "panic",
                        panicked["msg"],
                        f"loc=0x{panicked['loc']:x}",
                    )
                )
        else:
            # Step 3 instructions (`mov ecx, edx; test cl, cl; jne 0x2bdf342`) and verify exact branch target
            m.regs[X.RDX] = allow_val
            pc = VA_SIMULATE_PANIC_GATE
            for _ in range(3):
                row = X.decode(m.read_code, pc)
                pc = m.step(row)
            assert pc == 0x2BDF342, f"expected normal path 0x2bdf342, got {hex(pc)}"
            rows.append(("simulate_panic_gate", str(allow_val), "ok", hex(pc), "normal_continue"))
    return rows


def generate() -> str:
    blob = Path(X.BINARY).read_bytes()
    actual_sha = hashlib.sha256(blob).hexdigest()
    if actual_sha != TARGET_SHA256:
        raise ValueError(f"target sha256 mismatch: {actual_sha}")
    img = X.Image(blob)

    all_rows: list[tuple] = []
    all_rows.extend(run_slice20_equal(img))
    all_rows.extend(run_chain_ext(img))
    all_rows.extend(run_funding_cost(img))
    all_rows.extend(run_market_cap_band(img))
    all_rows.extend(run_price_tick(img))
    all_rows.extend(run_nonce_expanded_and_check(img))
    all_rows.extend(run_decimal_scaler(img))
    all_rows.extend(run_event_context_id(img))
    all_rows.extend(run_simulate_panic_gate(img))

    lines = ["kind\tinput\tstatus\toutput\tnote"]
    for row in all_rows:
        lines.append("\t".join(str(x) for x in row))
    return "\n".join(lines) + "\n"


def main() -> int:
    text = generate()
    count = len(text.splitlines()) - 1
    if "--write" in sys.argv:
        OUT.write_text(text)
        print(f"WROTE: {count} emulated #115 l1-shared vectors to {OUT.relative_to(ROOT)}")
        return 0
    committed = OUT.read_text()
    if committed != text:
        raise SystemExit(f"FAIL: committed {OUT} differs from live #115 emulation")
    print(f"OK: {count} emulated #115 l1-shared vectors match")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
