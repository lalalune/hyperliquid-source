#!/usr/bin/env python3
"""RE-010 node #115: emulated #115 machine-code differential vectors for `exchange`.

Runs pinned Linux x86-64 node #115 machine code inside the shared offline interpreter
`tools/x86_115.py` (the captured binary is never executed; its bytes are read as data
after the SHA-256 check). Executes real `#115` internal runtime helpers via `.rela.dyn`
(`__udivti3` 0x63efec0, `Time` calendar helpers 0x16290d0 & 0x162a9a0) with ZERO
arithmetic or business-logic stubs across 13 core `exchange` FDEs (6,593 B):

  1. 0x369ff10 (302 B)  BoleReserve::utilization_scaled
  2. 0x36a0040 (441 B)  BoleReserve::protocol_equity_and_solvency_check
  3. 0x36a08b0 (312 B)  BoleReserve::utilization_bps
  4. 0x36a09f0 (309 B)  BoleReserve::utilization_f64
  5. 0x36a0b30 (578 B)  BoleReserve::yearly_borrow_rate_bps
  6. 0x36a0d80 (598 B)  BoleReserve::yearly_borrow_rate_f64
  7. 0x36a0fe0 (839 B)  BoleReserve::max_delta_wei_for_target_utilization
  8. 0x36a0200 (1709 B) BoleReserve::accrue_interest
  9. 0x2c59360 (273 B)  StakeRequirement::disabled_cooldown_183d
 10. 0x44811d0 (224 B)  SpotDeploy::scale_deploy_rate
 11. 0x434f660 (297 B)  TokenScaling::scaled_mul_div
 12. 0x434f790 (369 B)  TokenScaling::scaled_percent_div
 13. 0x4217e60 (299 B)  TokenScaling::scale_div_rounded

Usage:
  python3 research/work-items/RE-010-node115-exchange-behavior-emulation/emulate.py              # verify
  python3 research/work-items/RE-010-node115-exchange-behavior-emulation/emulate.py --write      # regenerate
  python3 research/work-items/RE-010-node115-exchange-behavior-emulation/emulate.py --self-test  # verify + 5 controls
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

OUT = HERE / "vectors.tsv"
MIRROR = ROOT / "src/exchange/tests/data/behavior_emulation_115.tsv"
SCALE = 100_000_000_000_000  # 10^14
PERCENT_DIV_BOUND = 0x028F_5C28_F5C2_8F5C

TARGET_FDES = (
    ("utilization_scaled", 0x369FF10, 302),
    ("protocol_equity_solvency", 0x36A0040, 441),
    ("utilization_bps", 0x36A08B0, 312),
    ("utilization_f64", 0x36A09F0, 309),
    ("yearly_borrow_rate_bps", 0x36A0B30, 578),
    ("yearly_borrow_rate_f64", 0x36A0D80, 598),
    ("max_delta_wei", 0x36A0FE0, 839),
    ("accrue_interest", 0x36A0200, 1709),
    ("disabled_cooldown_183d", 0x2C59360, 273),
    ("scale_deploy_rate", 0x44811D0, 224),
    ("token_scaled_mul_div", 0x434F660, 297),
    ("token_scaled_percent_div", 0x434F790, 369),
    ("token_scale_div_rounded", 0x4217E60, 299),
)

HEADER = "group\tva\tinputs\tstatus\toutput"


def _make_machine(img: X.Image, rel: dict[int, int]) -> X.Machine:
    m = X.Machine(img)
    reals = {rel[slot] for slot in (0x64DFAF8, 0x64E0AA0, 0x64E0F78)}
    m.real = frozenset(m.real | reals)
    for slot in (0x64DFAF8, 0x64E0AA0, 0x64E0F78):
        m.memory.statics[slot] = rel[slot]
    # 0x64e4ea8 -> 0x4524e40 only logs saturating-add overflow warnings and returns unit
    log_va = 0xF0000010
    m.memory.statics[0x64E4EA8] = log_va
    m.slots[log_va] = lambda _mach: None
    return m


def _pack_reserve(
    *,
    oracle_px: int = 1_000_000,
    pool_cash: int = 500_000,
    realized_fee: int = 10,
    pending_fee: int = 20,
    borrow_shares: int = 300_000,
    borrow_idx: int = SCALE,
    supply_shares: int = 800_000,
    supply_idx: int = SCALE,
    base_rate: int = 2_000_000_000_000,
    max_rate: int = 100_000_000_000_000,
    kink_rate: int = 10_000_000_000_000,
    opt_util: int = 80_000_000_000_000,
    time_words: tuple[int, int, int] = ((2025 << 13) | (1 << 4) | 3, 0, 111),
) -> bytes:
    buf = bytearray(0xB0)
    struct.pack_into("<Q", buf, 0x10, oracle_px)
    struct.pack_into("<Q", buf, 0x18, pool_cash)
    struct.pack_into("<Q", buf, 0x20, realized_fee)
    struct.pack_into("<Q", buf, 0x28, pending_fee)
    struct.pack_into("<Q", buf, 0x40, borrow_shares)
    struct.pack_into("<Q", buf, 0x58, borrow_idx)
    struct.pack_into("<Q", buf, 0x60, supply_shares)
    struct.pack_into("<Q", buf, 0x78, supply_idx)
    struct.pack_into("<QQQQ", buf, 0x80, base_rate, max_rate, kink_rate, opt_util)
    struct.pack_into("<III", buf, 0xA0, *time_words)
    return bytes(buf)


def _fmt_res_inputs(bs, bi, ss, si) -> str:
    return f"{bs},{bi},{ss},{si}"


def _run_utilization_family(img: X.Image, rel: dict[int, int]) -> list[tuple[str, str, str, str, str]]:
    rows = []
    cases = [
        (0, SCALE, 0, SCALE),
        (0, SCALE, 1_000_000, SCALE),
        (100, SCALE, 0, SCALE),
        (1, SCALE, 1_000_000, SCALE),
        (300_000, SCALE, 800_000, SCALE),
        (400_000, SCALE, 500_000, SCALE),
        (800_000, SCALE, 1_000_000, SCALE),
        (999_999, SCALE, 1_000_000, SCALE),
        (1_000_000, SCALE, 1_000_000, SCALE),
        (1_500_000, SCALE, 1_000_000, SCALE),
        (123_456, 125_000_000_000_000, 500_000, 110_000_000_000_000),
        (1, 1, 100, SCALE),
        (999, 100_000_000_000_001, 1000, 99_999_999_999_999),
        (10**12, 150_000_000_000_000, 3 * 10**12, 120_000_000_000_000),
        (7, 3 * SCALE // 2, 11, 5 * SCALE // 4),
        (1 << 63, 2 * SCALE, 1 << 60, SCALE),
        (100, SCALE, 1 << 63, 2 * SCALE),
        (1 << 50, SCALE, 1, SCALE),
    ]
    out_va, res_va = X.HEAP_BASE + 0x100, X.HEAP_BASE + 0x200
    for bs, bi, ss, si in cases:
        res = _pack_reserve(borrow_shares=bs, borrow_idx=bi, supply_shares=ss, supply_idx=si)
        inp = _fmt_res_inputs(bs, bi, ss, si)

        for grp, va, is_f64 in (
            ("utilization_scaled", 0x369FF10, False),
            ("utilization_bps", 0x36A08B0, False),
            ("utilization_f64", 0x36A09F0, True),
        ):
            m = _make_machine(img, rel)
            m.memory.put_bytes(out_va, bytes(16))
            m.memory.put_bytes(res_va, res)
            m.run(va, {X.RDI: out_va, X.RSI: res_va})
            out = m.memory.bytes_at(out_va, 16)
            if out[0] == 0:
                val = struct.unpack_from("<Q", out, 8)[0]
                rows.append((grp, hex(va), inp, "ok", f"{val:016x}" if is_f64 else str(val)))
            else:
                rows.append((grp, hex(va), inp, "err", hex(out[1])))
    return rows


def _run_solvency(img: X.Image, rel: dict[int, int]) -> list[tuple[str, str, str, str, str]]:
    rows = []
    cases = [
        (500_000, 10, 0, 300_000, SCALE, 800_000, SCALE),
        (500_100, 10, 20, 300_000, SCALE, 800_000, SCALE),
        (500_000, 10, 20, 300_000, SCALE, 800_000, SCALE),
        (499_999, 0, 0, 300_000, SCALE, 800_000, SCALE),
        (0, 0, 0, 0, SCALE, 0, SCALE),
        (1_000, 50, 25, 0, SCALE, 975, SCALE),
        (1_000, 50, 26, 0, SCALE, 975, SCALE),
        (100, 5, 10, 1, 1, 100, SCALE),
        (109, 5, 10, 1, 1, 100, SCALE),
        (900_000, 123, 456, 250_000, 120_000_000_000_000, 1_000_000, 110_000_000_000_000),
        (100, 0, 0, 1 << 63, 2 * SCALE, 100, SCALE),
        (100, 0, 0, 100, SCALE, 1 << 63, 2 * SCALE),
        ((1 << 64) - 5, 10, 20, 100, SCALE, 100, SCALE),
        (500, (1 << 64) - 2, 10, 0, SCALE, 400, SCALE),
    ]
    out_va, res_va = X.HEAP_BASE + 0x100, X.HEAP_BASE + 0x200
    for cash, rf, pf, bs, bi, ss, si in cases:
        res = _pack_reserve(
            pool_cash=cash, realized_fee=rf, pending_fee=pf,
            borrow_shares=bs, borrow_idx=bi, supply_shares=ss, supply_idx=si,
        )
        m = _make_machine(img, rel)
        m.memory.put_bytes(out_va, bytes(16))
        m.memory.put_bytes(res_va, res)
        m.run(0x36A0040, {X.RDI: out_va, X.RSI: res_va})
        out = m.memory.bytes_at(out_va, 16)
        inp = f"{cash},{rf},{pf},{bs},{bi},{ss},{si}"
        if out[0] == 0:
            rows.append(("protocol_equity_solvency", "0x36a0040", inp, "ok", str(struct.unpack_from("<Q", out, 8)[0])))
        else:
            rows.append(("protocol_equity_solvency", "0x36a0040", inp, "err", hex(out[1])))
    return rows


def _run_rate_curves(img: X.Image, rel: dict[int, int]) -> list[tuple[str, str, str, str, str]]:
    rows = []
    bps = 10_000_000_000
    cases = [
        (0, 1000, 200, 1000, 10000, 8000),
        (375, 1000, 200, 1000, 10000, 8000),
        (799, 1000, 200, 1000, 10000, 8000),
        (800, 1000, 200, 1000, 10000, 8000),
        (801, 1000, 200, 1000, 10000, 8000),
        (900, 1000, 200, 1000, 10000, 8000),
        (1000, 1000, 200, 1000, 10000, 8000),
        (1500, 1000, 200, 1000, 10000, 8000),
        (0, 0, 200, 1000, 10000, 8000),
        (500, 1000, 0, 500, 5000, 0),
        (500, 1000, 100, 900, 5000, 10000),
        (1000, 1000, 100, 900, 5000, 10000),
        (400, 1000, 1000, 500, 5000, 8000),
        (900, 1000, 200, 5000, 1000, 8000),
        (123, 777, 150, 825, 7500, 7500),
        (700, 777, 150, 825, 7500, 7500),
    ]
    res_va = X.HEAP_BASE + 0x200
    for bs, ss, b, k, mx, opt in cases:
        res = _pack_reserve(
            borrow_shares=bs, supply_shares=ss,
            base_rate=b * bps, kink_rate=k * bps, max_rate=mx * bps, opt_util=opt * bps,
        )
        inp = f"{bs},{ss},{b},{k},{mx},{opt}"

        m = _make_machine(img, rel)
        m.memory.put_bytes(res_va, res)
        m.run(0x36A0B30, {X.RDI: res_va})
        rows.append(("yearly_borrow_rate_bps", "0x36a0b30", inp, "ok", str(m.regs[X.RAX])))

        m = _make_machine(img, rel)
        m.memory.put_bytes(res_va, res)
        m.run(0x36A0D80, {X.RDI: res_va})
        bits = m.xmm[0] & ((1 << 64) - 1)
        rows.append(("yearly_borrow_rate_f64", "0x36a0d80", inp, "ok", f"{bits:016x}"))
    return rows


def _run_max_delta_wei(img: X.Image, rel: dict[int, int]) -> list[tuple[str, str, str, str, str]]:
    rows = []
    cases = [
        (300_000, SCALE, 800_000, SCALE, 1, 80_000_000_000_000),
        (300_000, SCALE, 800_000, SCALE, 0, 80_000_000_000_000),
        (640_000, SCALE, 800_000, SCALE, 1, 80_000_000_000_000),
        (640_000, SCALE, 800_000, SCALE, 0, 80_000_000_000_000),
        (700_000, SCALE, 800_000, SCALE, 1, 80_000_000_000_000),
        (700_000, SCALE, 800_000, SCALE, 0, 80_000_000_000_000),
        (0, SCALE, 1_000_000, SCALE, 1, 50_000_000_000_000),
        (0, SCALE, 1_000_000, SCALE, 0, 50_000_000_000_000),
        (0, SCALE, 0, SCALE, 1, 80_000_000_000_000),
        (0, SCALE, 0, SCALE, 0, 80_000_000_000_000),
        (300_000, SCALE, 800_000, SCALE, 1, SCALE),
        (300_000, SCALE, 800_000, SCALE, 0, SCALE),
        (300_000, SCALE, 800_000, SCALE, 1, 0),
        (300_000, SCALE, 800_000, SCALE, 0, 0),
        (100_000, 125_000_000_000_000, 500_000, 110_000_000_000_000, 1, 75_000_000_000_000),
        (100_000, 125_000_000_000_000, 500_000, 110_000_000_000_000, 0, 75_000_000_000_000),
        (100_000, 0, 500_000, SCALE, 1, 80_000_000_000_000),
        (100_000, SCALE, 500_000, 0, 0, 80_000_000_000_000),
        (1 << 63, 2 * SCALE, 500_000, SCALE, 1, 80_000_000_000_000),
        (100_000, SCALE, 1 << 63, 2 * SCALE, 0, 80_000_000_000_000),
    ]
    out_va, res_va = X.HEAP_BASE + 0x100, X.HEAP_BASE + 0x200
    for bs, bi, ss, si, is_b, tgt in cases:
        res = _pack_reserve(borrow_shares=bs, borrow_idx=bi, supply_shares=ss, supply_idx=si)
        m = _make_machine(img, rel)
        m.memory.put_bytes(out_va, bytes(16))
        m.memory.put_bytes(res_va, res)
        m.run(0x36A0FE0, {X.RDI: out_va, X.RSI: res_va, X.RDX: is_b, X.RCX: tgt})
        out = m.memory.bytes_at(out_va, 16)
        inp = f"{bs},{bi},{ss},{si},{is_b},{tgt}"
        if out[0] == 0:
            rows.append(("max_delta_wei", "0x36a0fe0", inp, "ok", str(struct.unpack_from("<Q", out, 8)[0])))
        else:
            rows.append(("max_delta_wei", "0x36a0fe0", inp, "err", hex(out[1])))
    return rows


def _run_accrue_interest(img: X.Image, rel: dict[int, int]) -> list[tuple[str, str, str, str, str]]:
    rows = []
    jan1 = (2025 << 13) | (1 << 4) | 3
    jan2 = (2025 << 13) | (2 << 4) | 4
    cases = [
        (500_000, 10, 20, 300_000, SCALE, 800_000, SCALE, (jan1, 0, 111), (jan1, 0, 111), 10_000_000_000_000),
        (500_000, 10, 20, 300_000, SCALE, 800_000, SCALE, (jan1, 0, 111), (jan1, 0, 500_000), 10_000_000_000_000),
        (500_000, 10, 20, 300_000, SCALE, 800_000, SCALE, (jan1, 3600, 0), (jan1, 1800, 0), 10_000_000_000_000),
        (500_000, 10, 20, 300_000, SCALE, 800_000, SCALE, (jan1, 0, 111), (jan1, 3600, 111), 10_000_000_000_000),
        (500_000, 10, 20, 300_000, SCALE, 800_000, SCALE, (jan1, 0, 111), (jan1, 3600, 111), 0),
        (500_000, 10, 20, 300_000, SCALE, 800_000, SCALE, (jan1, 0, 111), (jan1, 3600, 111), SCALE),
        (500_000, 10, 20, 300_000, SCALE, 800_000, SCALE, (jan1, 0, 0), (jan2, 0, 0), 10_000_000_000_000),
        (5, 10, 20, 300_000, SCALE, 800_000, SCALE, (jan1, 0, 0), (jan1, 3600, 0), 10_000_000_000_000),
        (0, 10, 20, 300_000, SCALE, 800_000, SCALE, (jan1, 0, 0), (jan2, 0, 0), 20_000_000_000_000),
        (100_000, 0, 0, 900_000, SCALE, 1_000_000, SCALE, (jan1, 0, 0), (jan2, 0, 0), 15_000_000_000_000),
        (1_000_000, 0, 0, 0, SCALE, 1_000_000, SCALE, (jan1, 0, 0), (jan2, 0, 0), 10_000_000_000_000),
        (2_000_000, 100, 50, 400_000, 123_456_789_000_000, 1_000_000, 111_222_333_000_000, (jan1, 100, 0), (jan2, 5000, 500_000_000), 10_000_000_000_000),
    ]
    res_va, now_va = X.HEAP_BASE + 0x200, X.HEAP_BASE + 0x400
    for cash, rf, pf, bs, bi, ss, si, t0, t1, fee_rate in cases:
        res = _pack_reserve(
            pool_cash=cash, realized_fee=rf, pending_fee=pf,
            borrow_shares=bs, borrow_idx=bi, supply_shares=ss, supply_idx=si,
            time_words=t0,
        )
        m = _make_machine(img, rel)
        m.memory.put_bytes(res_va, res)
        m.memory.put_bytes(now_va, struct.pack("<III", *t1))
        m.run(0x36A0200, {X.RDI: res_va, X.RSI: now_va, X.RDX: fee_rate})
        after = m.memory.bytes_at(res_va, 0xB0)
        out_fields = (
            struct.unpack_from("<Q", after, 0x58)[0],
            struct.unpack_from("<Q", after, 0x78)[0],
            struct.unpack_from("<Q", after, 0x18)[0],
            struct.unpack_from("<Q", after, 0x20)[0],
            struct.unpack_from("<Q", after, 0x28)[0],
            *struct.unpack_from("<III", after, 0xA0),
        )
        inp = f"{cash},{rf},{pf},{bs},{bi},{ss},{si},{t0[0]}/{t0[1]}/{t0[2]},{t1[0]}/{t1[1]}/{t1[2]},{fee_rate}"
        out_str = ",".join(str(x) for x in out_fields)
        rows.append(("accrue_interest", "0x36a0200", inp, "ok", out_str))
    return rows


def _packed_date(year: int, ordinal: int) -> int:
    y = year % 400
    start = 365 * y + (y + 3) // 4 - (y + 99) // 100 + (y + 399) // 400
    leap = (y % 4 == 0) and (y % 100 != 0 or y == 0)
    common = 0 if leap else 8
    flags = common | ((start + 3) % 7 + 1)
    return (year << 13) | (ordinal << 4) | flags


def _run_cooldown_183d(img: X.Image, rel: dict[int, int]) -> list[tuple[str, str, str, str, str]]:
    """Emulate 0x2c59360 (StakeRequirement::disabled_cooldown_183d, 183d = 0xf14280 s)."""
    d2024 = lambda o: _packed_date(2024, o)
    d2025 = lambda o: _packed_date(2025, o)
    d2026 = lambda o: _packed_date(2026, o)

    cases = [
        ((d2025(1), 0, 0), (d2025(1), 0, 0)),
        ((d2025(1), 0, 0), (d2025(1), 1000, 0)),
        ((d2025(1), 0, 0), (d2025(183), 86399, 999_999_999)),
        ((d2025(1), 0, 0), (d2025(184), 0, 0)),
        ((d2025(1), 0, 0), (d2025(184), 0, 1)),
        ((d2025(1), 0, 0), (d2025(184), 1, 0)),
        ((d2025(1), 43200, 500), (d2025(184), 43200, 499)),
        ((d2025(1), 43200, 500), (d2025(184), 43200, 500)),
        ((d2025(1), 43200, 500), (d2025(184), 43200, 501)),
        ((d2025(181), 86399, 999_999_999), (d2025(364), 86399, 999_999_999)),
        ((d2025(181), 86399, 999_999_999), (d2025(365), 0, 0)),
        ((d2025(183), 0, 0), (d2025(365), 86399, 999_999_999)),
        ((d2025(183), 0, 0), (d2026(1), 0, 0)),
        ((d2025(183), 0, 0), (d2026(1), 0, 1)),
        ((d2025(200), 12345, 67890), (d2026(18), 12345, 67890)),
        ((d2025(200), 12345, 67890), (d2026(18), 12345, 67891)),
        ((d2024(60), 0, 0), (d2024(243), 0, 0)),      # 2024 leap year Feb 29 + 183d exact -> false
        ((d2024(60), 0, 0), (d2024(243), 0, 1)),      # 2024 leap year Feb 29 + 183d + 1ns -> true
        ((d2024(200), 0, 0), (d2025(17), 0, 0)),      # 2024 leap (366d): 200+183-366=17 exact -> false
        ((d2024(200), 0, 0), (d2025(17), 0, 1)),      # +1ns -> true
    ]
    ctx_va, dis_va = X.HEAP_BASE + 0x100, X.HEAP_BASE + 0x200
    rows = []
    for dis, now in cases:
        m = _make_machine(img, rel)
        ctx = bytearray(0x80)
        struct.pack_into("<III", ctx, 0x60, *now)
        m.memory.put_bytes(ctx_va, bytes(ctx))
        m.memory.put_bytes(dis_va, struct.pack("<III", *dis))
        m.run(0x2C59360, {X.RDI: ctx_va, X.RSI: dis_va})
        res = m.regs[X.RAX] & 0xFF
        inp = f"{dis[0]}/{dis[1]}/{dis[2]},{now[0]}/{now[1]}/{now[2]}"
        rows.append(("disabled_cooldown_183d", "0x2c59360", inp, "ok", str(res)))
    return rows


def _run_scale_deploy_rate(img: X.Image, rel: dict[int, int]) -> list[tuple[str, str, str, str, str]]:
    rows = []
    cases = [
        (0, 0.0),
        (0, 1.5),
        (1000, 0.0),
        (1000, 0.5),
        (1000, 1.0),
        (1000, 1.5),
        (1000, 2.75),
        (1001, 0.5),
        (999_999, 0.123456789),
        (PERCENT_DIV_BOUND, 1.0),
        (PERCENT_DIV_BOUND, 0.5),
        (PERCENT_DIV_BOUND, 2.0),
        (PERCENT_DIV_BOUND + 1, 0.5),
        (PERCENT_DIV_BOUND + 1, 0.0),
        (1 << 60, 0.25),
        (1000, -1.0),
        (1000, -0.0),
        (1000, float("nan")),
        (1000, float("inf")),
        (1000, float("-inf")),
        (1000, 1e30),
        (1_000_000_000, 1e12),
    ]
    ctx_va = X.HEAP_BASE + 0x500
    for raw, mult in cases:
        m = _make_machine(img, rel)
        ctx = bytearray(0x500)
        struct.pack_into("<d", ctx, 0x4E0, mult)
        bits = struct.unpack("<Q", struct.pack("<d", mult))[0]
        m.memory.put_bytes(ctx_va, bytes(ctx))
        m.run(0x44811D0, {X.RDI: ctx_va, X.RSI: raw})
        rows.append(("scale_deploy_rate", "0x44811d0", f"{raw},{bits:016x}", "ok", str(m.regs[X.RAX])))
    return rows


def _run_token_scaling(img: X.Image, rel: dict[int, int]) -> list[tuple[str, str, str, str, str]]:
    rows = []
    meta_va = X.HEAP_BASE + 0x600
    toks_va = X.HEAP_BASE + 0x700
    dec_specs = [
        (0, 0),
        (2, 2),
        (2, 3),
        (2, 4),
        (2, 8),
        (0, 8),
        (6, 18),
        (0, 18),
        (0, 19),
        (5, 8),
    ]
    meta = bytearray(0x30)
    struct.pack_into("<QQ", meta, 0x20, toks_va, len(dec_specs))
    toks = bytearray(len(dec_specs) * 0x158)
    for i, (sz_d, wei_d) in enumerate(dec_specs):
        toks[i * 0x158 + 0x48] = sz_d
        toks[i * 0x158 + 0x49] = wei_d
    meta_b, toks_b = bytes(meta), bytes(toks)

    mul_cases = [
        (0, 0, 100),
        (12345, 0, 100),
        (12345, 1, 100),
        (12345, 2, 100),
        (123_456_789, 4, 100),
        (123_456_789, 5, 1000),
        (10**15, 6, 50),
        (10**18, 7, 7),
        (10**19, 8, 1),
        (1 << 60, 4, 1 << 10),
        (999_999, 9, 3),
        (1, 4, 999_999),
    ]
    for amt, tidx, sc in mul_cases:
        m = _make_machine(img, rel)
        m.memory.put_bytes(meta_va, meta_b)
        m.memory.put_bytes(toks_va, toks_b)
        m.run(0x434F660, {X.RDI: amt, X.RSI: tidx, X.RDX: sc, X.RCX: meta_va})
        sz_d, wei_d = dec_specs[tidx]
        inp = f"{amt},{tidx},{sz_d},{wei_d},{sc}"
        if m.regs[X.RAX] == 1:
            rows.append(("token_scaled_mul_div", "0x434f660", inp, "some", str(m.regs[X.RDX])))
        else:
            rows.append(("token_scaled_mul_div", "0x434f660", inp, "none", ""))

    pct_cases = [
        (0, 4, 25, 0),
        (0, 4, 25, 1),
        (123_456_789, 4, 25, 0),
        (123_456_789, 4, 25, 1),
        (100_000_000, 4, 100, 0),
        (100_000_000, 4, 100, 1),
        (100_000_001, 4, 100, 0),
        (100_000_001, 4, 100, 1),
        (12345, 1, 33, 0),
        (12345, 1, 33, 1),
        (10**16, 6, 75, 0),
        (10**16, 6, 75, 1),
        (10**18, 7, 1, 0),
        (10**18, 7, 1, 1),
        (PERCENT_DIV_BOUND, 1, 100, 0),
        (PERCENT_DIV_BOUND + 1, 1, 100, 0),
        (1 << 63, 1, 50, 0),
        (1, 4, 1, 1),
    ]
    for amt, tidx, pct, ru in pct_cases:
        m = _make_machine(img, rel)
        m.memory.put_bytes(meta_va, meta_b)
        m.memory.put_bytes(toks_va, toks_b)
        m.run(0x434F790, {X.RDI: amt, X.RSI: tidx, X.RDX: pct, X.RCX: ru, X.R8: meta_va})
        sz_d, wei_d = dec_specs[tidx]
        inp = f"{amt},{tidx},{sz_d},{wei_d},{pct},{ru}"
        if m.regs[X.RAX] == 1:
            rows.append(("token_scaled_percent_div", "0x434f790", inp, "some", str(m.regs[X.RDX])))
        else:
            rows.append(("token_scaled_percent_div", "0x434f790", inp, "none", ""))

    div_cases = [
        (0, 4, 1_000_000, 0),
        (0, 4, 1_000_000, 1),
        (100_000_000, 4, 1_000_000, 0),
        (100_000_000, 4, 1_000_000, 1),
        (100_000_000, 4, 3_000_000, 0),
        (100_000_000, 4, 3_000_000, 1),
        (12345, 1, 100, 0),
        (12345, 1, 100, 1),
        (100_000_000, 5, 250_000, 0),
        (100_000_000, 5, 250_000, 1),
        (10**9, 6, 777_777, 0),
        (10**9, 6, 777_777, 1),
        (1, 7, 10**18, 0),
        (1, 7, 10**18 + 1, 0),
        (1, 7, 10**18 + 1, 1),
        (1 << 60, 7, 1, 0),
        (1 << 60, 7, 1, 1),
        ((1 << 64) - 1, 1, 1, 0),
    ]
    for amt, tidx, px, ru in div_cases:
        m = _make_machine(img, rel)
        m.memory.put_bytes(meta_va, meta_b)
        m.memory.put_bytes(toks_va, toks_b)
        m.run(0x4217E60, {X.RDI: amt, X.RSI: tidx, X.RDX: px, X.RCX: ru, X.R8: meta_va})
        sz_d, wei_d = dec_specs[tidx]
        inp = f"{amt},{tidx},{sz_d},{wei_d},{px},{ru}"
        if m.regs[X.RAX] == 1:
            rows.append(("token_scale_div_rounded", "0x4217e60", inp, "some", str(m.regs[X.RDX])))
        else:
            rows.append(("token_scale_div_rounded", "0x4217e60", inp, "none", ""))

    return rows


def generate_all(img: X.Image) -> list[tuple[str, str, str, str, str]]:
    for _name, va, want_sz in TARGET_FDES:
        s, e = img.exact_fde(va)
        if e - s != want_sz:
            raise ValueError(f"FDE size mismatch at {hex(va)}: got {e-s}, want {want_sz}")
    rel = {sl: ad for sl, k, ad, _ in img.relocations() if k == 8}
    rows: list[tuple[str, str, str, str, str]] = []
    rows.extend(_run_utilization_family(img, rel))
    rows.extend(_run_solvency(img, rel))
    rows.extend(_run_rate_curves(img, rel))
    rows.extend(_run_max_delta_wei(img, rel))
    rows.extend(_run_accrue_interest(img, rel))
    rows.extend(_run_cooldown_183d(img, rel))
    rows.extend(_run_scale_deploy_rate(img, rel))
    rows.extend(_run_token_scaling(img, rel))
    return rows


def format_tsv(rows: list[tuple[str, str, str, str, str]]) -> str:
    return "\n".join([HEADER] + ["\t".join(r) for r in rows]) + "\n"


def verify_tsv(live_tsv: str, committed_tsv: str) -> None:
    if live_tsv != committed_tsv:
        raise ValueError("committed vectors.tsv does not match live #115 emulation output")
    groups = {ln.split("\t", 1)[0] for ln in committed_tsv.splitlines()[1:] if ln.strip()}
    expected_groups = {g for g, _, _ in TARGET_FDES}
    missing = expected_groups - groups
    if missing:
        raise ValueError(f"missing emulated function groups: {sorted(missing)}")


def run_negative_controls(live_tsv: str, img: X.Image) -> list[str]:
    passed = []
    lines = live_tsv.splitlines()

    # Control 1: tampered numeric output in first row
    parts = lines[1].split("\t")
    parts[4] = str(int(parts[4]) + 1)
    try:
        verify_tsv(live_tsv, "\n".join([lines[0], "\t".join(parts)] + lines[2:]) + "\n")
        raise AssertionError("control 1 accepted tampered numeric output")
    except ValueError:
        passed.append("tampered_numeric_output")

    # Control 2: tampered f64 bit in utilization_f64 row
    f64_idx = next(i for i, ln in enumerate(lines) if ln.startswith("utilization_f64\t") and "\tok\t" in ln)
    parts = lines[f64_idx].split("\t")
    parts[4] = f"{int(parts[4], 16) ^ 1:016x}"
    try:
        verify_tsv(live_tsv, "\n".join(lines[:f64_idx] + ["\t".join(parts)] + lines[f64_idx + 1 :]) + "\n")
        raise AssertionError("control 2 accepted tampered f64 bit")
    except ValueError:
        passed.append("tampered_f64_bit")

    # Control 3: tampered error code in solvency insolvency row
    err_idx = next(i for i, ln in enumerate(lines) if ln.startswith("protocol_equity_solvency\t") and "\terr\t" in ln)
    parts = lines[err_idx].split("\t")
    parts[4] = "0x99"
    try:
        verify_tsv(live_tsv, "\n".join(lines[:err_idx] + ["\t".join(parts)] + lines[err_idx + 1 :]) + "\n")
        raise AssertionError("control 3 accepted tampered error tag")
    except ValueError:
        passed.append("tampered_error_tag")

    # Control 4: dropped entire function group (disabled_cooldown_183d)
    dropped = "\n".join(ln for ln in lines if not ln.startswith("disabled_cooldown_183d\t")) + "\n"
    try:
        verify_tsv(live_tsv, dropped)
        raise AssertionError("control 4 accepted dropped function group")
    except ValueError:
        passed.append("dropped_function_group")

    # Control 5: mutated machine-code byte in scale_deploy_rate (0x44811d0) changes output
    mutated_blob = bytearray(img.blob)
    patch_off = img.offset(0x44811DD)
    assert mutated_blob[patch_off] == 0x76
    mutated_blob[patch_off] = 0xEB
    mut_img = X.Image(bytes(mutated_blob))
    mut_rel = {sl: ad for sl, k, ad, _ in mut_img.relocations() if k == 8}
    mut_rows = _run_scale_deploy_rate(mut_img, mut_rel)
    orig_rows = [tuple(ln.split("\t")) for ln in lines[1:] if ln.startswith("scale_deploy_rate\t")]
    if mut_rows == orig_rows:
        raise AssertionError("control 5 failed to detect mutated #115 instruction byte")
    passed.append("mutated_target_instruction_byte")

    return passed


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    blob = X.BINARY.read_bytes()
    actual_sha = hashlib.sha256(blob).hexdigest()
    if actual_sha != X.SHA256:
        raise ValueError(f"target binary sha256 mismatch: {actual_sha}")

    img = X.Image(blob)
    rows = generate_all(img)
    live_tsv = format_tsv(rows)

    if args.write:
        OUT.write_text(live_tsv)
        MIRROR.parent.mkdir(parents=True, exist_ok=True)
        MIRROR.write_text(live_tsv)

    committed = OUT.read_text()
    verify_tsv(live_tsv, committed)
    if MIRROR.is_file() and MIRROR.read_text() != committed:
        raise ValueError("src/exchange/tests/data/behavior_emulation_115.tsv drifted from vectors.tsv")

    if args.self_test:
        controls = run_negative_controls(live_tsv, img)
        print(
            f"OK: {len(rows)} emulated #115 exchange vectors match across {len(TARGET_FDES)} FDEs "
            f"(controls={len(controls)}/5 rejected)"
        )
    else:
        print(f"OK: {len(rows)} emulated #115 exchange vectors match across {len(TARGET_FDES)} FDEs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
