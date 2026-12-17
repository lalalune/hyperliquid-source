#!/usr/bin/env python3
"""Live offline x86-64 differential emulation of node #115 staking functions.

Reads pinned Linux x86-64 node #115 (artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301) and executes
real machine instructions inside tools/x86_115.py (never executing the captured
ELF) across all core staking subsystems (11 entrypoints / 13 live executed FDEs):
  1. action_class (0x36c2030)
  2. admit_narrow (0x4d907c0 -> live 0x36c2030 + live 0x36c8430)
  3. is_active_validator (0x36c8430)
  4. signer_key (0x36ca5b0)
  5. stake_req_category (0x294ceb0)
  6. saturating_stake_sum (0x4351de0)
  7. validate_profile (0x469b540)
  8. reward_rate (0x3c38360 -> live 0x434f110)
  9. free_balance (0x3c3bf50)
 10. request_withdrawal (0x3c3bbd0 -> live 0x3c3bf50)
 11. gov_vote (0x3c33f10)
 12. jail_signer (0x3c35a10)

Plus 6 byte-patch corruption controls proving each emulated path executes the
pinned #115 instruction stream.
"""
from __future__ import annotations

import argparse
import hashlib
import math
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402
from x86_115 import (  # noqa: E402
    HEAP_BASE,
    INDEFINITE,
    QUIET_BIT,
    R8,
    R9,
    RAX,
    RCX,
    RDI,
    RDX,
    RSI,
    SHA256,
    Insn,
    Machine,
    load_image,
    to_bits,
    to_float,
)


class StakingMachine(Machine):
    """Extends shared x86_115.Machine locally with SSE2 sqrtsd (F2 0F 51) for 0x3c38360."""

    def step(self, row):
        if row.op == "sqrtsd":
            bits = self.low(row.b)
            if (bits >> 52) & 0x7FF == 0x7FF and bits & ((1 << 52) - 1):
                self.set_low(row.a[1], bits | QUIET_BIT)
            elif bits == 0x8000000000000000:
                self.set_low(row.a[1], bits)
            else:
                val = to_float(bits)
                self.set_low(row.a[1], INDEFINITE if val < 0.0 else to_bits(math.sqrt(val)))
            return row.next
        return super().step(row)

    def run(self, entry, args, stack=()):
        orig_decode = x86_115.decode

        def decode_with_sqrtsd(read, va):
            win = read(va, 8)
            # F2 [REX] 0F 51 ModRM (reg-reg: C0..FF)
            if win[0] == 0xF2 and win[1] == 0x0F and win[2] == 0x51 and (win[3] & 0xC0) == 0xC0:
                reg = (win[3] >> 3) & 7
                rm = win[3] & 7
                return Insn(va, 4, "sqrtsd", ("x", reg), ("x", rm), 8)
            if win[0] == 0xF2 and 0x40 <= win[1] <= 0x4F and win[2] == 0x0F and win[3] == 0x51 and (win[4] & 0xC0) == 0xC0:
                rex = win[1]
                reg = ((win[4] >> 3) & 7) | ((rex & 4) << 1)
                rm = (win[4] & 7) | ((rex & 1) << 3)
                return Insn(va, 5, "sqrtsd", ("x", reg), ("x", rm), 8)
            return orig_decode(read, va)

        x86_115.decode = decode_with_sqrtsd
        try:
            return super().run(entry, args, stack=stack)
        finally:
            x86_115.decode = orig_decode

VECTORS_PATH = HERE / "vectors.tsv"
HEADER = "fn\tcase\tinputs\texpected\tactual\tstatus"


def new_machine(image, patches=None):
    m = StakingMachine(image, patches=patches)
    m.memory.statics.update(image.relative())
    return m


class BumpAlloc:
    def __init__(self, base=HEAP_BASE + 0x1000):
        self.ptr = base

    def alloc(self, size, align=16):
        self.ptr = (self.ptr + align - 1) & ~(align - 1)
        out = self.ptr
        self.ptr += size
        return out


def pack_l1map_small(mem, alloc, entries_bytes, cap=None, head=0):
    n = len(entries_bytes)
    if cap is None:
        cap = max(n, 4)
    elem_sz = len(entries_bytes[0]) if n else 1
    buf = alloc.alloc(max(cap * elem_sz, 16), 16)
    for i, eb in enumerate(entries_bytes):
        slot = (head + i) % cap
        mem.put_bytes(buf + slot * elem_sz, eb)
    return struct.pack("<QQQQ", cap, buf, head, n)


def addr_of(b: int) -> bytes:
    return bytes([b & 0xFF] * 20)


def key32_of(b: int) -> bytes:
    return bytes([b & 0xFF] * 32)


def pack_moment(day: int, secs: int, nanos: int) -> bytes:
    return struct.pack("<iII", day, secs, nanos)


# --- 1. action_class (0x36c2030) -------------------------------------------

def run_action_class(image, patches=None):
    rows = []
    ro_off = image.offset(0x79DD60)
    tbl = list(image.blob[ro_off : ro_off + 92])
    test_tags = [0x00, 0x50, 0x85] + list(range(0x86, 0xE2))
    for tag in test_tags:
        m = new_machine(image, patches=patches)
        a = BumpAlloc()
        act = a.alloc(16)
        m.memory.write(act, 8, tag)
        got = m.run(0x36C2030, {RDI: act}) & 0xFF
        exp = tbl[0x14] if tag < 0x86 else tbl[tag - 0x86]
        assert got == exp, f"action_class({hex(tag)}): got {got} != {exp}"
        rows.append(("action_class", f"tag_{tag:#04x}", f"tag={tag:#x}", f"class={exp}", f"class={got}", "MATCH"))
    return rows


# --- 2. stake_req_category (0x294ceb0) -------------------------------------

STAKE_ROWS = [
    [100_000, 10_000_000_000, 10_000_000_000, 50_000_000_000_000],
    [50_000, 20_000_000_000_000, 5_000_000_000, 20_000_000_000_000],
    [200_000, 50_000_000_000_000, 10_000_000_000, 50_000_000_000_000],
    [100_000, 10_000_000_000, 10_000_000_000, 50_000_000_000_000],
]


def run_stake_req_category(image, patches=None):
    rows = []
    cases = []
    for cat in range(4):
        for chain in range(4):
            cases.append((f"c{cat}_ch{chain}_inc", cat, cat, chain, 2))
            cases.append((f"c{cat}_ch{chain}_same", cat, (cat + 1) % 4, chain, 3))
    cases.extend([
        ("zero_no_inc", 0, 1, 0, 0),
        ("zero_with_inc", 0, 0, 0, 0),
        ("overflow_cat0_ch3", 0, 1, 3, (1 << 64) // 50_000_000_000_000 + 1),
        ("overflow_cat1_ch1", 1, 1, 1, (1 << 64) // 20_000_000_000_000),
        ("overflow_cat2_ch1", 2, 0, 1, (1 << 64) // 50_000_000_000_000 + 1),
        ("max_count_saturate_inc", 0, 0, 0, (1 << 64) - 1),
        ("exact_max_fit_c0_ch0", 0, 1, 0, (1 << 64) // 100_000),
        ("one_over_fit_c0_ch0", 0, 0, 0, (1 << 64) // 100_000),
    ])

    for name, cat, target_cat, chain, existing in cases:
        m = new_machine(image, patches=patches)
        a = BumpAlloc()
        p_tcat = a.alloc(16)
        m.memory.write(p_tcat, 1, target_cat)
        p_exch = a.alloc(0xC00)
        m.memory.write(p_exch + 0xB9A, 1, chain)
        p_user = a.alloc(32)
        m.memory.put_bytes(p_user, addr_of(0x11))
        p_flag = a.alloc(16)
        m.memory.write(p_flag, 1, 0)
        p_iter = a.alloc(64)
        m.memory.write(p_iter + 0x00, 8, p_tcat)
        m.memory.write(p_iter + 0x08, 8, p_exch)
        m.memory.write(p_iter + 0x10, 8, p_user)
        m.memory.write(p_iter + 0x18, 8, p_flag)
        m.memory.write(p_iter + 0x20, 8, cat)
        m.memory.write(p_iter + 0x28, 8, 0)
        p_err = a.alloc(128)
        m.memory.write(p_err, 2, 0x1A2)

        def stub_cat_count(mach, _ex=existing, _cat=cat):
            assert (mach.regs[RDI] & 0xFF) == _cat
            mach.regs[RAX] = _ex

        m.calls[0x2C58C70] = stub_cat_count
        m.calls[0x29EC3C0] = lambda mach: None
        tag_ret = m.run(0x294CEB0, {RDI: p_iter, RDX: p_err})
        val_ret = m.regs[RDX]
        err_tag = m.memory.read(p_err, 2)

        eff = min((1 << 64) - 1, existing + (1 if cat == target_cat else 0))
        unit = STAKE_ROWS[cat][chain]
        prod = eff * unit
        if prod >= (1 << 64):
            exp = "err=0xc5"
            got = f"err={err_tag:#x}" if tag_ret == 0 else f"ok={val_ret}"
        else:
            exp = f"ok={prod}"
            got = f"ok={val_ret}" if tag_ret == 1 else f"err={err_tag:#x}"
        assert got == exp, f"stake_req {name}: got {got} != {exp}"
        rows.append((
            "stake_req_category",
            name,
            f"cat={cat},target={target_cat},chain={chain},existing={existing}",
            exp,
            got,
            "MATCH",
        ))
    return rows


# --- 3. saturating_stake_sum (0x4351de0) -----------------------------------

def run_saturating_stake_sum(image, patches=None):
    rows = []
    U64_MAX = (1 << 64) - 1
    cases = [
        ("empty", [], 0, 4),
        ("single_zero", [0], 0, 4),
        ("single_val", [123_456_789], 0, 4),
        ("three_normal", [100, 250, 650], 0, 4),
        ("wrapped_ring", [10, 20, 30, 40], 3, 4),
        ("wrapped_partial", [500, 700, 900], 6, 8),
        ("exact_max", [U64_MAX - 10, 10], 0, 4),
        ("overflow_by_1", [U64_MAX, 1], 0, 4),
        ("overflow_mid", [U64_MAX - 5, 10, 100], 0, 4),
        ("overflow_wrapped", [1 << 63, 1 << 63], 2, 4),
        ("all_max", [U64_MAX, U64_MAX, U64_MAX], 1, 4),
        ("zero_then_max", [0, U64_MAX, 0], 0, 4),
    ]
    for name, stakes, head, cap in cases:
        m = new_machine(image, patches=patches)
        a = BumpAlloc()
        buf = a.alloc(cap * 32, 16)
        for i, st in enumerate(stakes):
            slot = (head + i) % cap
            m.memory.put_bytes(buf + slot * 32, addr_of(i + 1) + struct.pack("<IQ", 0, st))
        n = len(stakes)
        first_len = min(n, cap - head)
        second_len = n - first_len
        s1_ptr = buf + head * 32
        s1_end = s1_ptr + first_len * 32
        s2_ptr = buf
        s2_end = buf + second_len * 32
        p_it = a.alloc(0x50, 16)
        m.memory.write(p_it + 0x00, 8, 2)
        m.memory.write(p_it + 0x08, 8, s1_ptr)
        m.memory.write(p_it + 0x10, 8, s1_end)
        m.memory.write(p_it + 0x18, 8, s2_ptr)
        m.memory.write(p_it + 0x20, 8, s2_end)
        got = m.run(0x4351DE0, {RDI: p_it})
        exp = min(U64_MAX, sum(stakes))
        assert got == exp, f"saturating_stake_sum {name}: got {got} != {exp}"
        rows.append((
            "saturating_stake_sum",
            name,
            f"stakes={','.join(str(x) for x in stakes)},head={head},cap={cap}",
            f"sum={exp}",
            f"sum={got}",
            "MATCH",
        ))
    return rows


# --- 4. validate_profile (0x469b540) ---------------------------------------

def _is_global_v4(o):
    a, b, c, d = o
    if a == 0 or a == 10 or a == 127:
        return False
    if a == 172 and 16 <= b <= 31:
        return False
    if a == 192 and b == 168:
        return False
    if a == 169 and b == 254:
        return False
    if a == 192 and b == 0 and c == 0 and d not in (9, 10):
        return False
    if (a == 192 and b == 0 and c == 2) or (a == 198 and b == 51 and c == 100) or (a == 203 and b == 0 and c == 113):
        return False
    if a == 255 and b == 255 and c == 255 and d == 255:
        return False
    return True


def _expected_validate_profile(ip, allow_priv, name_len, desc_len, bps, prev):
    if not (allow_priv or _is_global_v4(ip)):
        return 0x12F
    if name_len == 0 or name_len > 50:
        return 0x130
    if desc_len == 0 or desc_len > 1000:
        return 0x131
    if bps > 10000:
        return 0x132
    prev_val = 10000 if prev is None else prev
    if bps > prev_val and bps > 100:
        return 0x132
    return 0x1A2


def run_validate_profile(image, patches=None):
    rows = []
    cases = [
        ("ok_public", (8, 8, 8, 8), False, 10, 20, 500, None),
        ("ip_zero_deny", (0, 1, 2, 3), False, 10, 20, 500, None),
        ("ip_zero_allow_priv", (0, 1, 2, 3), True, 10, 20, 500, None),
        ("ip_10_priv_deny", (10, 0, 0, 1), False, 10, 20, 500, None),
        ("ip_10_priv_allow", (10, 0, 0, 1), True, 10, 20, 500, None),
        ("ip_127_loopback", (127, 0, 0, 1), False, 10, 20, 500, None),
        ("ip_169_254_linklocal", (169, 254, 1, 1), False, 10, 20, 500, None),
        ("ip_172_15_global", (172, 15, 0, 1), False, 10, 20, 500, None),
        ("ip_172_16_priv", (172, 16, 0, 1), False, 10, 20, 500, None),
        ("ip_172_31_priv", (172, 31, 255, 254), False, 10, 20, 500, None),
        ("ip_172_32_global", (172, 32, 0, 1), False, 10, 20, 500, None),
        ("ip_192_168_priv", (192, 168, 1, 1), False, 10, 20, 500, None),
        ("ip_192_0_0_8_deny", (192, 0, 0, 8), False, 10, 20, 500, None),
        ("ip_192_0_0_9_ok", (192, 0, 0, 9), False, 10, 20, 500, None),
        ("ip_192_0_0_10_ok", (192, 0, 0, 10), False, 10, 20, 500, None),
        ("ip_192_0_0_11_deny", (192, 0, 0, 11), False, 10, 20, 500, None),
        ("ip_192_0_2_doc", (192, 0, 2, 1), False, 10, 20, 500, None),
        ("ip_198_51_100_doc", (198, 51, 100, 1), False, 10, 20, 500, None),
        ("ip_203_0_113_doc", (203, 0, 113, 1), False, 10, 20, 500, None),
        ("ip_255_broadcast", (255, 255, 255, 255), False, 10, 20, 500, None),
        ("name_len_0", (1, 1, 1, 1), False, 0, 20, 500, None),
        ("name_len_1", (1, 1, 1, 1), False, 1, 20, 500, None),
        ("name_len_50", (1, 1, 1, 1), False, 50, 20, 500, None),
        ("name_len_51", (1, 1, 1, 1), False, 51, 20, 500, None),
        ("desc_len_0", (1, 1, 1, 1), False, 5, 0, 500, None),
        ("desc_len_1", (1, 1, 1, 1), False, 5, 1, 500, None),
        ("desc_len_1000", (1, 1, 1, 1), False, 5, 1000, 500, None),
        ("desc_len_1001", (1, 1, 1, 1), False, 5, 1001, 500, None),
        ("bps_0_none", (1, 1, 1, 1), False, 5, 10, 0, None),
        ("bps_10000_none", (1, 1, 1, 1), False, 5, 10, 10000, None),
        ("bps_10001_none", (1, 1, 1, 1), False, 5, 10, 10001, None),
        ("bps_100_over_prev_50_ok", (1, 1, 1, 1), False, 5, 10, 100, 50),
        ("bps_101_over_prev_50_deny", (1, 1, 1, 1), False, 5, 10, 101, 50),
        ("bps_101_over_prev_100_deny", (1, 1, 1, 1), False, 5, 10, 101, 100),
        ("bps_500_eq_prev_500_ok", (1, 1, 1, 1), False, 5, 10, 500, 500),
        ("bps_501_over_prev_500_deny", (1, 1, 1, 1), False, 5, 10, 501, 500),
        ("bps_499_under_prev_500_ok", (1, 1, 1, 1), False, 5, 10, 499, 500),
        ("precedence_ip_before_name", (127, 0, 0, 1), False, 0, 0, 99999, 0),
    ]
    for name, ip, allow_priv, nlen, dlen, bps, prev in cases:
        m = new_machine(image, patches=patches)
        a = BumpAlloc()
        p_out = a.alloc(128, 16)
        p_prof = a.alloc(0x60, 16)
        m.memory.write(p_prof + 0x00, 8, 0)
        m.memory.write(p_prof + 0x08, 8, 0)
        m.memory.write(p_prof + 0x10, 8, nlen)
        m.memory.write(p_prof + 0x18, 8, 0)
        m.memory.write(p_prof + 0x20, 8, 0)
        m.memory.write(p_prof + 0x28, 8, dlen)
        m.memory.write(p_prof + 0x30, 8, bps)
        m.memory.put_bytes(p_prof + 0x38, bytes(ip))
        m.memory.put_bytes(p_prof + 0x3C, addr_of(0xAA))
        m.slots[0x635DE30] = lambda mach: None
        m.run(0x469B540, {
            RDI: p_out,
            RSI: p_prof,
            RDX: 1 if allow_priv else 0,
            RCX: 0 if prev is None else 1,
            R8: 0 if prev is None else prev,
        })
        got = m.memory.read(p_out, 2)
        exp = _expected_validate_profile(ip, allow_priv, nlen, dlen, bps, prev)
        assert got == exp, f"validate_profile {name}: got {hex(got)} != {hex(exp)}"
        ip_s = ".".join(str(x) for x in ip)
        prev_s = "none" if prev is None else str(prev)
        rows.append((
            "validate_profile",
            name,
            f"ip={ip_s},allow_priv={int(allow_priv)},nlen={nlen},dlen={dlen},bps={bps},prev={prev_s}",
            f"tag={exp:#x}",
            f"tag={got:#x}",
            "MATCH",
        ))
    return rows


# --- 5. reward_rate (0x3c38360 -> live 0x434f110) --------------------------

def _expected_reward_rate(has_round, stakes, supply, step_millis):
    if not has_round:
        return None
    if supply is None or supply == 0:
        return 0.0
    total = 0
    for s in stakes:
        total += s
        if total >= (1 << 64):
            return 0.0
    step_secs = float(step_millis) / 1000.0
    if step_secs == 0.0:
        steps = 0.0
    else:
        steps = 31_557_600.0 / step_secs
    staked_share = float(total) / float(supply)
    denom = max(math.sqrt(staked_share), 0.015)
    rate = 0.015 / denom
    return (rate + rate * rate * -0.5) / steps if steps != 0.0 else math.copysign(math.inf, rate + rate * rate * -0.5)


def run_reward_rate(image, patches=None):
    rows = []
    U64_MAX = (1 << 64) - 1
    cases = [
        ("missing_round", False, [1000], 10000, 60000),
        ("supply_none", True, [1000], None, 60000),
        ("supply_zero", True, [1000], 0, 60000),
        ("total_overflow", True, [U64_MAX, 1], 10000, 60000),
        ("zero_staked", True, [0], 10_000_000, 60000),
        ("empty_stakes", True, [], 10_000_000, 60000),
        ("tiny_clamped", True, [100], 10_000_000, 60000),
        ("clamp_edge_below", True, [224], 1_000_000, 60000),
        ("clamp_edge_above", True, [226], 1_000_000, 60000),
        ("share_1pct", True, [10_000], 1_000_000, 60000),
        ("share_10pct", True, [50_000, 50_000], 1_000_000, 60000),
        ("share_25pct", True, [100_000, 150_000], 1_000_000, 60000),
        ("share_50pct", True, [250_000, 250_000], 1_000_000, 60000),
        ("share_100pct", True, [1_000_000], 1_000_000, 60000),
        ("share_200pct", True, [2_000_000], 1_000_000, 60000),
        ("step_1s", True, [250_000], 1_000_000, 1000),
        ("step_1h", True, [250_000], 1_000_000, 3_600_000),
        ("step_1d", True, [250_000], 1_000_000, 86_400_000),
        ("step_zero_inf", True, [250_000], 1_000_000, 0),
        ("large_u64_values", True, [10**16, 2 * 10**16], 10**17, 60000),
    ]
    for name, has_round, stakes, supply, step_millis in cases:
        m = new_machine(image, patches=patches)
        a = BumpAlloc()
        p_st = a.alloc(0x300, 16)
        m.memory.write(p_st + 0x80, 8, 42)
        m.memory.write(p_st + 0x2B8, 8, step_millis)

        p_round = a.alloc(0x80, 16)
        p_rk = a.alloc(16)
        m.memory.write(p_rk, 8, 42)
        entries = [addr_of(i + 1) + struct.pack("<IQQ", 0, 0, s) for i, s in enumerate(stakes)]
        l1_hdr = pack_l1map_small(m.memory, a, entries, cap=max(len(entries), 4), head=0)
        m.memory.put_bytes(p_round + 0x10, l1_hdr)

        def stub_rounds_at(mach, _has=has_round, _rk=p_rk, _rnd=p_round):
            mach.keep_rdx = True
            if _has:
                mach.regs[RAX] = _rk
                mach.regs[RDX] = _rnd
            else:
                mach.regs[RAX] = 0
                mach.regs[RDX] = 0

        m.calls[0x3BE6F50] = stub_rounds_at
        m.real = frozenset({0x434F110})
        got_some = m.run(0x3C38360, {
            RDI: p_st,
            RSI: 0 if supply is None else 1,
            RDX: 0 if supply is None else supply,
        }) & 0xFF
        got_bits = m.xmm[0] & ((1 << 64) - 1)
        exp_val = _expected_reward_rate(has_round, stakes, supply, step_millis)
        if exp_val is None:
            assert got_some == 0, f"reward_rate {name}: expected None, got Some"
            exp_s, got_s = "none", "none"
        else:
            exp_bits = struct.unpack("<Q", struct.pack("<d", exp_val))[0]
            assert got_some == 1, f"reward_rate {name}: expected Some, got None"
            assert got_bits == exp_bits, f"reward_rate {name}: got {got_bits:#018x} != {exp_bits:#018x}"
            exp_s, got_s = f"some:{exp_bits:#018x}", f"some:{got_bits:#018x}"
        rows.append((
            "reward_rate",
            name,
            f"has_round={int(has_round)},stakes={','.join(str(x) for x in stakes)},supply={'none' if supply is None else supply},step_ms={step_millis}",
            exp_s,
            got_s,
            "MATCH",
        ))
    return rows


# --- 6. is_active_validator (0x36c8430) & signer_key (0x36ca5b0) -----------

def _build_snapshots_struct(mem, alloc, epoch_validators: dict[int, list[tuple[bytes, bytes]]], current_epoch: int, head_val=0):
    """Pack Snapshots { by_epoch: L1Map<u64, Snapshot>, middle: [u64;7], epoch: u64 }."""
    sorted_epochs = sorted(epoch_validators.keys())
    ep_entries = []
    for ep in sorted_epochs:
        vals = epoch_validators[ep]
        # Validator entry stride 0x68: key[32] + stake[32] + signer[20] + tail[20]
        v_bytes = []
        for k32, signer20 in vals:
            v_bytes.append(k32 + bytes(32) + signer20 + bytes(20))
        v_hdr = pack_l1map_small(mem, alloc, v_bytes, cap=max(len(v_bytes), 4), head=head_val)
        # Snapshot entry stride 0x38: epoch(8) + validators_hdr(32) + tail(16)
        ep_entries.append(struct.pack("<Q", ep) + v_hdr + bytes(16))
    ep_hdr = pack_l1map_small(mem, alloc, ep_entries, cap=max(len(ep_entries), 4), head=0)
    p_snaps = alloc.alloc(0x68, 16)
    mem.put_bytes(p_snaps, ep_hdr)
    mem.write(p_snaps + 0x58, 8, current_epoch)
    return p_snaps, sorted_epochs


def _install_epoch_search_stub(m, sorted_epochs):
    def stub_search(mach, _eps=sorted_epochs):
        mach.keep_rdx = True
        want = mach.memory.read(mach.regs[RSI], 8)
        if want in _eps:
            mach.regs[RAX] = 0
            mach.regs[RDX] = _eps.index(want)
        else:
            mach.regs[RAX] = 1
            mach.regs[RDX] = 0

    m.calls[0x4551810] = stub_search
    m.calls[0x36DAE30] = lambda mach: None


def run_snapshot_queries(image, patches=None):
    rows = []
    epochs_full = {
        10: [(key32_of(1), addr_of(0x11)), (key32_of(2), addr_of(0x22)), (key32_of(3), addr_of(0x22))],
        11: [],
    }
    active_cases = [
        ("active_first", epochs_full, 10, addr_of(0x11), 0, True),
        ("active_dup_signer", epochs_full, 10, addr_of(0x22), 0, True),
        ("active_wrapped_ring", epochs_full, 10, addr_of(0x11), 2, True),
        ("inactive_signer", epochs_full, 10, addr_of(0x99), 0, False),
        ("empty_epoch", epochs_full, 11, addr_of(0x11), 0, False),
        ("missing_epoch", epochs_full, 99, addr_of(0x11), 0, False),
    ]
    for name, emap, cur_ep, signer, head_val, exp in active_cases:
        m = new_machine(image, patches=patches)
        a = BumpAlloc()
        p_snaps, seps = _build_snapshots_struct(m.memory, a, emap, cur_ep, head_val=head_val)
        p_sig = a.alloc(32)
        m.memory.put_bytes(p_sig, signer)
        _install_epoch_search_stub(m, seps)
        got = bool(m.run(0x36C8430, {RDI: p_snaps, RSI: p_sig}) & 0xFF)
        assert got == exp, f"is_active_validator {name}: got {got} != {exp}"
        rows.append((
            "is_active_validator",
            name,
            f"epoch={cur_ep},signer={signer[0]:#x},head={head_val}",
            f"active={int(exp)}",
            f"active={int(got)}",
            "MATCH",
        ))

    key_cases = [
        ("unique_hit", epochs_full, 10, addr_of(0x11), "ok:01"),
        ("dup_signer_last_wins", epochs_full, 10, addr_of(0x22), "ok:03"),
        ("not_active_err_0x2b", epochs_full, 10, addr_of(0x99), "err:0x2b"),
        ("empty_epoch_err_0x2b", epochs_full, 11, addr_of(0x11), "err:0x2b"),
        ("missing_epoch_err_0x9b", epochs_full, 99, addr_of(0x11), "err:0x9b"),
    ]
    for name, emap, ep, signer, exp in key_cases:
        m = new_machine(image, patches=patches)
        a = BumpAlloc()
        p_snaps, seps = _build_snapshots_struct(m.memory, a, emap, ep)
        p_out = a.alloc(128, 16)
        p_sig = a.alloc(32)
        m.memory.put_bytes(p_sig, signer)
        _install_epoch_search_stub(m, seps)
        m.run(0x36CA5B0, {RDI: p_out, RSI: p_snaps, RDX: p_sig, RCX: ep})
        tag = m.memory.read(p_out, 2)
        if tag == 0x1A2:
            got_key = m.memory.bytes_at(p_out + 2, 32)
            got = f"ok:{got_key[0]:02x}"
        else:
            got = f"err:{tag:#x}"
        assert got == exp, f"signer_key {name}: got {got} != {exp}"
        rows.append((
            "signer_key",
            name,
            f"epoch={ep},signer={signer[0]:#x}",
            exp,
            got,
            "MATCH",
        ))
    return rows


# --- 7. admit_narrow (0x4d907c0 -> live 0x36c2030 + live 0x36c8430) --------

def run_admit_narrow(image, patches=None):
    rows = []
    epochs = {1: [(key32_of(1), addr_of(0x11))]}
    # (case, raw_action, user_byte, chain, is_listed_ret, known_ret, exp_tag, exp_out_byte)
    # Class 0: 0x9f (ValidatorOnly), Class 1: 0x9a (ValidatorOrListed), Class 2: 0x87 (AnySigner),
    # Class 3: 0x86 (KnownUser), Class 4: 0xbe (Refused)
    cases = [
        ("c0_active_val_ok", 0x9F, 0x11, 3, False, None, 0x1A2, 0x11),
        ("c0_nonval_even_if_listed_deny", 0x9F, 0x22, 3, True, None, 0x7F, 0),
        ("c1_active_val_ok", 0x9A, 0x11, 3, False, None, 0x1A2, 0x11),
        ("c1_listed_nonval_ok", 0x9A, 0x22, 3, True, None, 0x1A2, 0x22),
        ("c1_listed_other_chain_ok", 0x9A, 0x22, 0, True, None, 0x1A2, 0x22),
        ("c1_unlisted_nonval_deny", 0x9A, 0x22, 3, False, None, 0x7F, 0),
        ("c1_low_tag_0x50_unlisted_deny", 0x50, 0x22, 3, False, None, 0x7F, 0),
        ("c2_any_signer_ok", 0x87, 0x77, 3, False, None, 0x1A2, 0x77),
        ("c3_known_user_direct_ok", 0x86, 0x33, 3, False, (0x1A2, 0x33), 0x1A2, 0x33),
        ("c3_known_agent_resolves_owner", 0x86, 0x44, 3, False, (0x1A2, 0x55), 0x1A2, 0x55),
        ("c3_unknown_user_err_0x5b", 0x86, 0x66, 3, False, (0x5B, 0), 0x5B, 0),
        ("c4_refused_0xbe_err_0x81", 0xBE, 0x11, 3, True, None, 0x81, 0),
        ("c4_refused_0xcd_err_0x81", 0xCD, 0x11, 3, True, None, 0x81, 0),
    ]
    for name, raw_act, ubyte, chain, is_listed, known_ret, exp_tag, exp_out in cases:
        m = new_machine(image, patches=patches)
        a = BumpAlloc()
        p_out = a.alloc(128, 16)
        p_act = a.alloc(16)
        m.memory.write(p_act, 8, raw_act)
        p_user = a.alloc(32)
        m.memory.put_bytes(p_user, addr_of(ubyte))
        p_exch = a.alloc(0x4100, 16)
        m.memory.write(p_exch + 0xB9A, 1, chain)

        p_snaps, seps = _build_snapshots_struct(m.memory, a, epochs, 1)
        m.memory.put_bytes(p_exch + 0x3F08, m.memory.bytes_at(p_snaps, 0x60))
        _install_epoch_search_stub(m, seps)

        # Fake initialized OnceLock<BTreeSet<Address>> at GOT 0x64dfff8 and 0x64e0000
        # 0x4d90908 reads [r15+0x28] == 0 (initialized), [r15+0x00] = root (non-null if listed), [r15+0x08] = height
        m.memory.overlay = bytearray(0x60)
        m.memory.statics[0x64DFFF8] = 0x64EFC80
        m.memory.statics[0x64E0000] = 0x64EFCB0
        for bss_set in (0x64EFC80, 0x64EFCB0):
            m.memory.write(bss_set + 0x00, 8, 0x1000 if is_listed else 0)
            m.memory.write(bss_set + 0x08, 8, 1)
            m.memory.write(bss_set + 0x28, 4, 0)

        # Live GOT dispatch to real 0x36c2030 and real 0x36c8430!
        m.real = frozenset({0x36C2030, 0x36C8430})

        def stub_listed_search(mach, _listed=is_listed):
            # 0x149e4b0 writes byte 0 at [rdi] if found, 1 if not found
            mach.memory.write(mach.regs[RDI], 1, 0 if _listed else 1)

        def stub_known_user(mach, _kr=known_ret):
            assert _kr is not None
            ktag, kout = _kr
            out = mach.regs[RDI]
            mach.memory.write(out, 2, ktag)
            if ktag == 0x1A2:
                mach.memory.put_bytes(out + 2, addr_of(kout))

        m.calls[0x149E4B0] = stub_listed_search
        m.calls[0x55FEDB0] = stub_known_user

        m.run(0x4D907C0, {RDI: p_out, RSI: p_act, RDX: p_user, RCX: p_exch})
        got_tag = m.memory.read(p_out, 2)
        got_out = m.memory.read(p_out + 2, 1) if got_tag == 0x1A2 else 0
        assert (got_tag, got_out) == (exp_tag, exp_out), f"admit_narrow {name}: got ({hex(got_tag)},{hex(got_out)}) != ({hex(exp_tag)},{hex(exp_out)})"
        exp_s = f"ok:{exp_out:#x}" if exp_tag == 0x1A2 else f"err:{exp_tag:#x}"
        got_s = f"ok:{got_out:#x}" if got_tag == 0x1A2 else f"err:{got_tag:#x}"
        rows.append((
            "admit_narrow",
            name,
            f"act={raw_act:#x},user={ubyte:#x},chain={chain},listed={int(is_listed)}",
            exp_s,
            got_s,
            "MATCH",
        ))
    return rows


# --- 8. free_balance (0x3c3bf50) & request_withdrawal (0x3c3bbd0 -> live 0x3c3bf50) ---

def _setup_staking_accounts_pending(mem, alloc, accounts_list, pending_list):
    """Pack Staking with accounts (+0x228, stride 0x30) and pending (+0x268, stride 0x28)."""
    p_st = alloc.alloc(0x300, 16)
    acc_bytes = []
    for ubyte, wei, lock_opt in accounts_list:
        if lock_opt is None:
            lk = pack_moment(0, 0, 0)
        else:
            lk = pack_moment(*lock_opt)
        acc_bytes.append(addr_of(ubyte) + struct.pack("<IQ", 0, wei) + lk + bytes(4))
    acc_hdr = pack_l1map_small(mem, alloc, acc_bytes, cap=max(len(acc_bytes), 4), head=0)
    mem.put_bytes(p_st + 0x228, acc_hdr)

    pend_bytes = []
    for ubyte, pwei, pcnt in pending_list:
        pend_bytes.append(addr_of(ubyte) + struct.pack("<IQQ", 0, pwei, pcnt))
    pend_hdr = pack_l1map_small(mem, alloc, pend_bytes, cap=max(len(pend_bytes), 4), head=0)
    mem.put_bytes(p_st + 0x268, pend_hdr)
    return p_st


def _install_addr_search(m, call_va, key_bytes_list):
    def stub_search(mach, _ks=key_bytes_list):
        mach.keep_rdx = True
        want = mach.memory.bytes_at(mach.regs[RSI], 20)
        if want in _ks:
            mach.regs[RAX] = 0
            mach.regs[RDX] = _ks.index(want)
        else:
            mach.regs[RAX] = 1
            mach.regs[RDX] = 0
    m.calls[call_va] = stub_search


def run_free_balance_and_withdrawal(image, patches=None):
    rows = []
    U64_MAX = (1 << 64) - 1

    # free_balance cases: (name, accs, pends, user_b, deleg_wei, ignore_pending, exp_opt)
    fb_cases = [
        ("unknown_user_zero", [], [], 0x11, 0, False, 0),
        ("liquid_only", [(0x11, 500, None)], [], 0x11, 0, False, 500),
        ("liquid_plus_deleg", [(0x11, 500, None)], [], 0x11, 700, False, 1200),
        ("sub_pending", [(0x11, 500, None)], [(0x11, 300, 1)], 0x11, 700, False, 900),
        ("ignore_pending_true", [(0x11, 500, None)], [(0x11, 300, 1)], 0x11, 700, True, 1200),
        ("pending_exceeds_saturates_zero", [(0x11, 100, None)], [(0x11, 999, 2)], 0x11, 200, False, 0),
        ("exact_max_no_overflow", [(0x11, U64_MAX - 10, None)], [], 0x11, 10, False, U64_MAX),
        ("overflow_returns_none", [(0x11, U64_MAX, None)], [], 0x11, 1, False, None),
        ("overflow_even_ignore_pending", [(0x11, U64_MAX, None)], [], 0x11, 5, True, None),
    ]
    for name, accs, pends, ub, dwei, ign, exp in fb_cases:
        m = new_machine(image, patches=patches)
        a = BumpAlloc()
        p_st = _setup_staking_accounts_pending(m.memory, a, accs, pends)
        p_u = a.alloc(32)
        m.memory.put_bytes(p_u, addr_of(ub))
        _install_addr_search(m, 0x4556850, [addr_of(x[0]) for x in accs])
        _install_addr_search(m, 0x4557AD0, [addr_of(x[0]) for x in pends])
        m.slots[0x4221A90] = lambda mach, _dw=dwei: setattr(mach, "regs", mach.regs[:RAX] + [_dw] + mach.regs[RAX + 1:])

        def stub_deleg(mach, _dw=dwei):
            mach.regs[RAX] = _dw

        m.slots[0x4221A90] = stub_deleg
        tag = m.run(0x3C3BF50, {RDI: p_st, RSI: p_u, RDX: 1 if ign else 0}) & 0xFF
        val = m.regs[RDX]
        got = val if tag == 1 else None
        assert got == exp, f"free_balance {name}: got {got} != {exp}"
        exp_s = "none" if exp is None else f"some:{exp}"
        got_s = "none" if got is None else f"some:{got}"
        rows.append((
            "free_balance",
            name,
            f"user={ub:#x},deleg={dwei},ignore_pending={int(ign)}",
            exp_s,
            got_s,
            "MATCH",
        ))

    # request_withdrawal cases (0x3c3bbd0 -> live 0x3c3bf50!)
    # (name, accs, pends, dwei, wei, fee, now, enq_tag, exp_tag, exp_lock_cleared)
    rw_cases = [
        ("locked_day_lt_err_0x141", [(0x11, 1000, (100, 0, 0))], [], 0, 100, 0, (99, 86399, 0), 0x1A2, 0x141, False),
        ("locked_secs_lt_err_0x141", [(0x11, 1000, (100, 50, 0))], [], 0, 100, 0, (100, 49, 999), 0x1A2, 0x141, False),
        ("locked_nanos_lt_err_0x141", [(0x11, 1000, (100, 50, 10))], [], 0, 100, 0, (100, 50, 9), 0x1A2, 0x141, False),
        ("lock_exact_eq_clears_ok", [(0x11, 1000, (100, 50, 10))], [], 0, 100, 0, (100, 50, 10), 0x1A2, 0x1A2, True),
        ("lock_expired_clears_ok", [(0x11, 1000, (100, 50, 10))], [], 0, 100, 0, (101, 0, 0), 0x1A2, 0x1A2, True),
        ("wei_plus_fee_overflow_0x142", [(0x11, 1000, None)], [], 0, U64_MAX, 1, (100, 0, 0), 0x1A2, 0x142, False),
        ("insufficient_free_0x142", [(0x11, 500, None)], [(0x11, 200, 1)], 100, 401, 0, (100, 0, 0), 0x1A2, 0x142, False),
        ("insufficient_with_fee_0x142", [(0x11, 500, None)], [(0x11, 200, 1)], 100, 350, 51, (100, 0, 0), 0x1A2, 0x142, False),
        ("exact_free_with_fee_ok", [(0x11, 500, None)], [(0x11, 200, 1)], 100, 350, 50, (100, 0, 0), 0x1A2, 0x1A2, False),
        ("free_overflow_treated_zero_0x142", [(0x11, U64_MAX, None)], [], 1, 1, 0, (100, 0, 0), 0x1A2, 0x142, False),
        ("enqueue_too_many_0x143", [(0x11, 1000, None)], [], 0, 100, 0, (100, 0, 0), 0x143, 0x143, False),
    ]
    for name, accs, pends, dwei, wei, fee, now, enq_tag, exp_tag, exp_cleared in rw_cases:
        m = new_machine(image, patches=patches)
        a = BumpAlloc()
        p_out = a.alloc(128, 16)
        p_st = _setup_staking_accounts_pending(m.memory, a, accs, pends)
        p_u = a.alloc(32)
        m.memory.put_bytes(p_u, addr_of(0x11))
        p_now = a.alloc(16)
        m.memory.put_bytes(p_now, pack_moment(*now))
        _install_addr_search(m, 0x4556850, [addr_of(x[0]) for x in accs])
        _install_addr_search(m, 0x4557AD0, [addr_of(x[0]) for x in pends])

        def stub_deleg(mach, _dw=dwei):
            mach.regs[RAX] = _dw

        def stub_enq(mach, _et=enq_tag):
            mach.memory.write(mach.regs[RDI], 2, _et)

        m.slots[0x4221A90] = stub_deleg
        m.calls[0x36CB770] = stub_enq
        m.real = frozenset({0x3C3BF50})

        m.run(0x3C3BBD0, {RDI: p_out, RSI: p_st, RDX: 3, RCX: p_u, R8: wei, R9: fee}, stack=(p_now,))
        got_tag = m.memory.read(p_out, 2)
        assert got_tag == exp_tag, f"request_withdrawal {name}: got {hex(got_tag)} != {hex(exp_tag)}"
        # Check lock clearing in accounts[0]
        acc_buf = m.memory.read(p_st + 0x230, 8)
        lock_day_after = m.memory.read(acc_buf + 0x20, 4)
        cleared = (lock_day_after == 0) if accs[0][2] is not None else False
        assert cleared == exp_cleared, f"request_withdrawal {name}: cleared={cleared} != {exp_cleared}"
        rows.append((
            "request_withdrawal",
            name,
            f"wei={wei},fee={fee},now={now[0]}:{now[1]}:{now[2]},deleg={dwei}",
            f"tag={exp_tag:#x},cleared={int(exp_cleared)}",
            f"tag={got_tag:#x},cleared={int(cleared)}",
            "MATCH",
        ))
    return rows


# --- 9. gov_vote (0x3c33f10) -----------------------------------------------

def run_gov_vote(image, patches=None):
    rows = []
    # Cases: (name, has_prop, end_m, now_m, already_voted, deleg_w, acc_lock_opt, choice, exp_tag, exp_weight, exp_lock_cleared)
    BOOST_BOUND = 1 << 62
    cases = [
        ("missing_proposal_0x114", False, (100, 0, 0), (50, 0, 0), False, 1000, None, 1, 0x114, 0, False),
        ("ended_day_gt_0x117", True, (100, 0, 0), (101, 0, 0), False, 1000, None, 1, 0x117, 0, False),
        ("ended_secs_gt_0x117", True, (100, 50, 0), (100, 51, 0), False, 1000, None, 1, 0x117, 0, False),
        ("ended_nanos_gt_0x117", True, (100, 50, 10), (100, 50, 11), False, 1000, None, 1, 0x117, 0, False),
        ("exact_end_time_allowed", True, (100, 50, 10), (100, 50, 10), False, 1000, None, 1, 0x1A2, 1000, False),
        ("already_voted_0x115", True, (100, 0, 0), (50, 0, 0), True, 1000, None, 1, 0x115, 0, False),
        ("zero_delegation_0x116", True, (100, 0, 0), (50, 0, 0), False, 0, None, 1, 0x116, 0, False),
        ("unlocked_1x_weight", True, (100, 0, 0), (50, 0, 0), False, 2500, None, 2, 0x1A2, 2500, False),
        ("locked_active_4x_boost", True, (100, 0, 0), (50, 0, 0), False, 2500, (80, 0, 0), 1, 0x1A2, 10000, False),
        ("locked_exact_eq_clears_1x", True, (100, 0, 0), (80, 0, 0), False, 2500, (80, 0, 0), 1, 0x1A2, 2500, True),
        ("locked_expired_clears_1x", True, (100, 0, 0), (81, 0, 0), False, 2500, (80, 0, 0), 1, 0x1A2, 2500, True),
        ("boost_max_no_overflow", True, (100, 0, 0), (50, 0, 0), False, BOOST_BOUND - 1, (80, 0, 0), 1, 0x1A2, (BOOST_BOUND - 1) * 4, False),
        ("boost_overflow_2_62_unboosted", True, (100, 0, 0), (50, 0, 0), False, BOOST_BOUND, (80, 0, 0), 1, 0x1A2, BOOST_BOUND, False),
        ("boost_overflow_u64_max_unboosted", True, (100, 0, 0), (50, 0, 0), False, (1 << 64) - 1, (80, 0, 0), 1, 0x1A2, (1 << 64) - 1, False),
    ]
    for name, has_prop, end_m, now_m, voted, dwei, lock_opt, choice, exp_tag, exp_w, exp_cleared in cases:
        m = new_machine(image, patches=patches)
        a = BumpAlloc()
        p_out = a.alloc(128, 16)
        p_st = a.alloc(0x300, 16)
        p_user = a.alloc(32)
        m.memory.put_bytes(p_user, addr_of(0x11))
        p_pid = a.alloc(32)
        m.memory.put_bytes(p_pid, key32_of(0x55))
        p_now = a.alloc(16)
        m.memory.put_bytes(p_now, pack_moment(*now_m))

        # Proposal entry stride 0xa0: pid[32] + Proposal[0x80]
        # Inside Proposal: +0x30 votes L1Map<Address, Vote> (32B), +0x58 end Moment (12B)
        if has_prop:
            votes_hdr = pack_l1map_small(m.memory, a, [], cap=4, head=0)
            prop_body = bytearray(0x80)
            prop_body[0x30:0x50] = votes_hdr
            prop_body[0x58:0x64] = pack_moment(*end_m)
            prop_entries = [key32_of(0x55) + bytes(prop_body)]
        else:
            prop_entries = []
        props_hdr = pack_l1map_small(m.memory, a, prop_entries, cap=4, head=0)
        m.memory.put_bytes(p_st + 0x130, props_hdr)

        # Accounts at +0x228
        lk = pack_moment(*lock_opt) if lock_opt is not None else pack_moment(0, 0, 0)
        acc_entry = addr_of(0x11) + struct.pack("<IQ", 0, 0) + lk + bytes(4)
        acc_hdr = pack_l1map_small(m.memory, a, [acc_entry], cap=4, head=0)
        m.memory.put_bytes(p_st + 0x228, acc_hdr)

        inserted = []

        def stub_prop_search(mach, _hp=has_prop):
            mach.keep_rdx = True
            mach.regs[RAX] = 0 if _hp else 1
            mach.regs[RDX] = 0

        def stub_votes_search(mach, _v=voted):
            mach.keep_rdx = True
            mach.regs[RAX] = 0 if _v else 1
            mach.regs[RDX] = 0

        def stub_acc_search(mach):
            mach.keep_rdx = True
            mach.regs[RAX] = 0
            mach.regs[RDX] = 0

        def stub_deleg(mach, _dw=dwei):
            mach.regs[RAX] = _dw

        def stub_extend(mach):
            pass

        def stub_vote_insert(mach):
            # rdi=&votes VecDeque, rsi=idx, rdx=&(user[20], pad[4], weight:u64, choice:u8)
            vd = mach.regs[RDI]
            p_val = mach.regs[RDX]
            w = mach.memory.read(p_val + 0x18, 8)
            ch = mach.memory.read(p_val + 0x20, 1)
            inserted.append((w, ch))
            old_len = mach.memory.read(vd + 0x18, 8)
            mach.memory.write(vd + 0x18, 8, old_len + 1)

        m.calls[0x455BA20] = stub_prop_search
        m.calls[0x4557170] = stub_votes_search
        m.calls[0x4556850] = stub_acc_search
        m.slots[0x4221A90] = stub_deleg
        m.calls[0x4221CA0] = stub_extend
        m.calls[0x454C990] = stub_vote_insert

        m.run(0x3C33F10, {RDI: p_out, RSI: p_st, RDX: p_user, RCX: p_pid, R8: choice, R9: p_now})
        got_tag = m.memory.read(p_out, 2)
        assert got_tag == exp_tag, f"gov_vote {name}: got {hex(got_tag)} != {hex(exp_tag)}"
        got_w = inserted[0][0] if inserted else 0
        assert got_w == exp_w, f"gov_vote {name}: weight {got_w} != {exp_w}"
        if inserted:
            assert inserted[0][1] == choice
        acc_buf = m.memory.read(p_st + 0x230, 8)
        cleared = (m.memory.read(acc_buf + 0x20, 4) == 0) if lock_opt is not None else False
        assert cleared == exp_cleared, f"gov_vote {name}: cleared={cleared} != {exp_cleared}"
        rows.append((
            "gov_vote",
            name,
            f"has_prop={int(has_prop)},voted={int(voted)},deleg={dwei},locked={int(lock_opt is not None)}",
            f"tag={exp_tag:#x},w={exp_w},cleared={int(exp_cleared)}",
            f"tag={got_tag:#x},w={got_w},cleared={int(cleared)}",
            "MATCH",
        ))
    return rows


# --- 10. jail_signer (0x3c35a10) -------------------------------------------

def run_jail_signer(image, patches=None):
    rows = []
    # Cases: (name, protected_users, profiles_map, signer_b, may_jail_ret, until_opt, exp_jailed, exp_until_day)
    cases = [
        ("unprotected_no_until", [], [], 0x11, False, None, True, 0),
        ("unprotected_with_until", [], [], 0x11, False, (500, 10, 0), True, 500),
        ("protected_blocked_by_may_jail", [0xAA], [(0xAA, 0x11)], 0x11, False, (500, 10, 0), False, 0),
        ("protected_allowed_by_may_jail", [0xAA], [(0xAA, 0x11)], 0x11, True, (500, 10, 0), True, 500),
        ("protected_other_signer_jails", [0xAA], [(0xAA, 0x22)], 0x11, False, (600, 0, 0), True, 600),
        ("protected_no_profile_jails", [0xAA], [], 0x11, False, (700, 0, 0), True, 700),
    ]
    for name, prot_users, profs, sig_b, may_jail, until_opt, exp_jailed, exp_day in cases:
        m = new_machine(image, patches=patches)
        a = BumpAlloc()
        p_st = a.alloc(0x300, 16)
        # profiles at +0xd0 (L1Map<Address, Profile>, stride 0x18+0x58=0x70; signer at Profile+0x3c = entry+0x54)
        # Let's check exact entry stride in 0x3c35cca! Wait: if prot_users is non-empty we check it.
        # For clean BTreeMap::iter stub (0x37c5980), set protected set at p_prot with root != 0 when non-empty.
        p_prot = a.alloc(0x40, 16)
        m.memory.write(p_prot + 0x00, 8, 0x2000 if prot_users else 0)
        m.memory.write(p_prot + 0x08, 8, 1)
        m.memory.write(p_prot + 0x10, 8, len(prot_users))

        # Pack profiles Small L1Map at +0xd0; Profile stride = 0x70 (addr[20]+pad[4]+Profile[0x58], signer at +0x18+0x3c=+0x54)
        prof_entries = []
        for ub, sb in profs:
            pb = bytearray(0x58)
            pb[0x3C:0x50] = addr_of(sb)
            prof_entries.append(addr_of(ub) + bytes(4) + bytes(pb))
        prof_hdr = pack_l1map_small(m.memory, a, prof_entries, cap=max(len(prof_entries), 4), head=0)
        m.memory.put_bytes(p_st + 0xD0, prof_hdr)
        # jailed BTreeSet at +0x180 (empty: root=0)
        m.memory.write(p_st + 0x180, 8, 0)
        # until L1Map at +0x198 (Small empty)
        until_hdr = pack_l1map_small(m.memory, a, [], cap=4, head=0)
        m.memory.put_bytes(p_st + 0x198, until_hdr)

        p_sig = a.alloc(32)
        m.memory.put_bytes(p_sig, addr_of(sig_b))
        p_until = a.alloc(16)
        if until_opt is None:
            m.memory.put_bytes(p_until, pack_moment(0, 0, 0))
        else:
            m.memory.put_bytes(p_until, pack_moment(*until_opt))

        prot_ptrs = []
        for ub in prot_users:
            pu = a.alloc(32)
            m.memory.put_bytes(pu, addr_of(ub))
            prot_ptrs.append(pu)
        prot_idx = [0]

        jailed_log = []
        until_log = []

        def stub_protected(mach, _pp=p_prot):
            mach.regs[RAX] = _pp

        def stub_step(mach):
            if prot_idx[0] < len(prot_ptrs):
                mach.regs[RAX] = prot_ptrs[prot_idx[0]]
                prot_idx[0] += 1
            else:
                mach.regs[RAX] = 0

        def stub_may_jail(mach, _mj=may_jail):
            mach.regs[RAX] = 1 if _mj else 0

        def stub_warm(mach):
            pass

        def stub_jail_insert(mach):
            jailed_log.append(sig_b)

        def stub_until_insert(mach):
            # 0x3f19d50 returns pointer to &mut Moment inside until map
            p_slot = a.alloc(32)
            # initialize with passed moment or 0? 0x3f19d50 is Vacant/Occupied entry; let's inspect!
            mach.regs[RAX] = p_slot
            until_log.append(p_slot)

        m.slots[0x46F3FC0] = stub_protected
        m.calls[0x37C5980] = stub_step
        _install_addr_search(m, 0x4554CB0, [addr_of(x[0]) for x in profs])
        m.calls[0x3D08DF0] = lambda mach: None
        m.slots[0x3C377B0] = stub_may_jail
        m.slots[0x5C87D50] = stub_warm
        # Mark OnceLock at 0x64f01d8 as initialized (0) so warm isn't needed
        m.memory.statics[0x64F01D8] = 0
        m.calls[0x3CD6600] = stub_jail_insert
        m.calls[0x370BED0] = stub_jail_insert
        m.calls[0x3F19D50] = stub_until_insert

        # chain=0 so it calls GOT 0x64e5be8
        m.run(0x3C35A10, {RDI: p_st, RSI: 0, RDX: p_sig, RCX: p_until})
        got_jailed = len(jailed_log) > 0
        got_day = m.memory.read(until_log[0], 4) if until_log else 0
        assert got_jailed == exp_jailed, f"jail_signer {name}: jailed={got_jailed} != {exp_jailed}"
        assert got_day == exp_day, f"jail_signer {name}: day={got_day} != {exp_day}"
        rows.append((
            "jail_signer",
            name,
            f"prot={len(prot_users)},may_jail={int(may_jail)},until={until_opt[0] if until_opt else 0}",
            f"jailed={int(exp_jailed)},until_day={exp_day}",
            f"jailed={int(got_jailed)},until_day={got_day}",
            "MATCH",
        ))
    return rows


def run_all(image, patches=None):
    rows = []
    rows.extend(run_action_class(image, patches))
    rows.extend(run_stake_req_category(image, patches))
    rows.extend(run_saturating_stake_sum(image, patches))
    rows.extend(run_validate_profile(image, patches))
    rows.extend(run_reward_rate(image, patches))
    rows.extend(run_snapshot_queries(image, patches))
    rows.extend(run_admit_narrow(image, patches))
    rows.extend(run_free_balance_and_withdrawal(image, patches))
    rows.extend(run_gov_vote(image, patches))
    rows.extend(run_jail_signer(image, patches))
    return rows


def run_corruption_controls(image):
    """8 real byte-patch mutations of #115 instructions; each MUST fail its check."""
    controls = [
        # 1. action_class: change base 0x86 -> 0x87 at 0x36c2035
        ("action_class_base_corrupt", 0x36C2035, 0x87, run_action_class),
        # 2. stake_req_category: flip jo -> jno (0x70 -> 0x71) at 0x294cf65
        ("stake_req_mul_ovf_corrupt", 0x294CF65, 0x71, run_stake_req_category),
        # 3. validate_profile: change commission cap 10000 (0x2710) -> 0x2711 at 0x469b62b
        ("validate_profile_cap_corrupt", 0x469B62B, 0x0F, run_validate_profile),
        # 4. reward_rate: flip zero-supply branch jne -> je at 0x3c38471
        ("reward_rate_zero_guard_corrupt", 0x3C38471, 0x84, run_reward_rate),
        # 5. request_withdrawal: flip lockup cmp setl -> setg at 0x3c3bd51
        ("withdrawal_lockup_cmp_corrupt", 0x3C3BD51, 0x9F, run_free_balance_and_withdrawal),
        # 6. gov_vote: corrupt 4x boost overflow shift 0x3e -> 0x3f at 0x3c343d6
        ("gov_vote_boost_shift_corrupt", 0x3C343D6, 0x3F, run_gov_vote),
        # 7. admit_narrow: corrupt Refused tag 0x81 -> 0x82 at 0x4d908a7
        ("admit_narrow_refused_tag_corrupt", 0x4D908A7, 0x82, run_admit_narrow),
        # 8. jail_signer: flip protected may_jail guard je -> jne (0x84 -> 0x85) at 0x3c35de6
        ("jail_signer_protected_guard_corrupt", 0x3C35DE6, 0x85, run_jail_signer),
    ]
    passed = []
    for cname, va, patch_byte, fn in controls:
        orig = image.blob[image.offset(va)]
        assert orig != patch_byte, f"control {cname} patch equals original byte at {hex(va)} ({hex(orig)})"
        try:
            fn(image, patches={va: patch_byte})
            raise RuntimeError(f"corruption control {cname} did not fail!")
        except AssertionError:
            passed.append(cname)
    return passed


def format_tsv(rows):
    return "\n".join([HEADER] + ["\t".join(r) for r in rows]) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    image = load_image(ROOT / "artifacts/node/115/hl-node", SHA256)
    rows = run_all(image)
    tsv = format_tsv(rows)
    if args.write:
        VECTORS_PATH.write_text(tsv)
    else:
        committed = VECTORS_PATH.read_text()
        if committed != tsv:
            raise SystemExit("vectors.tsv drift detected against live #115 emulation")

    controls = run_corruption_controls(image)
    print(f"OK: {len(rows)} emulated #115 staking vectors match ({len(controls)}/8 corruption controls rejected)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
