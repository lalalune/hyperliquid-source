#!/usr/bin/env python3
"""Live offline x86-64 differential behavior emulator for node #115 component `risk` (RE-007 / #3916).

Executes pinned Linux x86-64 node #115 machine code inside the shared offline interpreter
`tools/x86_115.py` (never executing the captured binary; bytes are read strictly as data
after SHA-256 verification).

Emulates 13 core `risk` entrypoints (exercising 22 distinct `#115` FDEs live end-to-end
across margin tables, leverage comparisons, 5-mode position margin summary, user-state
cross totals / available margin / initial shortfall, oracle notional, backstop liquidation
pro-rata allocation, spot genesis pre-check, and leverage aggregate update), plus 12
in-memory `#115` instruction-mutation corruption controls.

  emulate.py --write      regenerate vectors.tsv and summary.json
  emulate.py --self-test  verify committed vectors.tsv, summary.json, and all 12 mutation controls
"""
from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import io
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
VECTORS_PATH = HERE / "vectors.tsv"
SUMMARY_PATH = HERE / "summary.json"

sys.path.insert(0, str(ROOT / "tools"))
from x86_115 import (  # noqa: E402
    BINARY,
    HEAP_BASE,
    RAX,
    RCX,
    RDX,
    RDI,
    RSI,
    R8,
    R9,
    SHA256,
    Image,
    Machine,
    Panicked,
    load_image,
)

# Core entrypoints and real helper FDEs executed live in #115 machine code.
VA_FIRST_TIER = 0x38B4E20
VA_BACKSTOP_MARGIN = 0x38B5300
VA_MAINT_MARGIN = 0x38B54B0
VA_COMPARE_LEV = 0x38B5600
VA_FOLD_LH = 0x37C1B60
VA_FOLD_LL = 0x37C0890
VA_FOLD_RH = 0x37C0BF0
VA_FOLD_RL = 0x37C0DE0
VA_TIER_RANGE = 0x3CD80D0
VA_DEQUE_PART_TIER = 0x4550EE0
VA_RESOLVE = 0x3C43150
VA_DEQUE_SEARCH_TABLE = 0x4556C50
VA_POS_SUMMARY = 0x448B800
VA_AVAIL_MARGIN = 0x3BEB700
VA_CROSS_TOTALS = 0x3BEB980
VA_SHORTFALL = 0x3BEBD70
VA_DEQUE_SEARCH_POS = 0x455CB20
VA_BTREE_ITER_POS = 0x37C5BA0
VA_ORACLE_NOTIONAL = 0x4485840
VA_DEQUE_SEARCH_U64 = 0x45547E0
VA_BACKSTOP_LIQ = 0x44DCF80
VA_SPOT_BEFORE_GEN = 0x3BFA810
VA_LEV_AGG_UPD = 0x44831A0

# Built-in margin table array in .bss read by 0x3c43150 when OnceLock state at 0x64fd8f0 == 0.
BUILTIN_TIERS_BSS = 0x64FB8F0
BUILTIN_LOCK_BSS = 0x64FD8F0

PANIC_TARGETS = {
    0x1680C10: "panic_unwrap_none",
    0x1680C30: "panic_unwrap_err",
    0x1680CBF: "panic_bounds_check",
    0x1680E60: "panic_unreachable",
    0x5C87D50: "panic_fmt",
}
VA_SAT_EVENT = 0x4524E40

VA_IMAP_USER_GET_MUT = 0x4717860
VA_IMAP_HASH_U64 = 0x47172C0
VA_IMAP_GET_INDEX = 0x3ED2D10

LIVE_REAL_FDES = frozenset({
    VA_FIRST_TIER,
    VA_BACKSTOP_MARGIN,
    VA_MAINT_MARGIN,
    VA_COMPARE_LEV,
    VA_FOLD_LH,
    VA_FOLD_LL,
    VA_FOLD_RH,
    VA_FOLD_RL,
    VA_TIER_RANGE,
    VA_DEQUE_PART_TIER,
    VA_RESOLVE,
    VA_DEQUE_SEARCH_TABLE,
    VA_POS_SUMMARY,
    VA_AVAIL_MARGIN,
    VA_CROSS_TOTALS,
    VA_SHORTFALL,
    VA_DEQUE_SEARCH_POS,
    VA_BTREE_ITER_POS,
    VA_ORACLE_NOTIONAL,
    VA_DEQUE_SEARCH_U64,
    VA_BACKSTOP_LIQ,
    VA_SPOT_BEFORE_GEN,
    VA_LEV_AGG_UPD,
})

ENTRYPOINTS = {
    "first_tier": VA_FIRST_TIER,
    "resolve": VA_RESOLVE,
    "maint_margin": VA_MAINT_MARGIN,
    "backstop_margin": VA_BACKSTOP_MARGIN,
    "compare_lev": VA_COMPARE_LEV,
    "pos_summary": VA_POS_SUMMARY,
    "cross_totals": VA_CROSS_TOTALS,
    "avail_margin": VA_AVAIL_MARGIN,
    "shortfall": VA_SHORTFALL,
    "oracle_notional": VA_ORACLE_NOTIONAL,
    "backstop_liq": VA_BACKSTOP_LIQ,
    "spot_before_gen": VA_SPOT_BEFORE_GEN,
    "lev_agg_upd": VA_LEV_AGG_UPD,
}

I64_MIN = -(1 << 63)
I64_MAX = (1 << 63) - 1
U64_MAX = (1 << 64) - 1


def to_i64(u: int) -> int:
    u &= U64_MAX
    return u - (1 << 64) if u >= (1 << 63) else u


def to_u64(v: int) -> int:
    return v & U64_MAX


class Allocator:
    def __init__(self, base: int = HEAP_BASE + 0x1000):
        self.ptr = base

    def alloc(self, size: int, align: int = 16) -> int:
        self.ptr = (self.ptr + align - 1) & ~(align - 1)
        out = self.ptr
        self.ptr += max(size, align)
        return out


class RiskEmu:
    def __init__(self, image: Image, patches: dict[int, bytes] | None = None):
        self.image = image
        self.m = Machine(image, patches=patches)
        self.m.real = LIVE_REAL_FDES
        self.sat_events = 0
        self.alloc = Allocator()
        # Precompute GOT static table from .rela.dyn for live FDEs, panics, and saturation logger.
        wanted_targets = set(LIVE_REAL_FDES) | set(PANIC_TARGETS) | {VA_SAT_EVENT}
        self._got_statics = {
            slot: tgt for slot, tgt in image.relative().items() if tgt in wanted_targets
        }
        self._install_hooks()

    def _install_hooks(self):
        for va, name in PANIC_TARGETS.items():
            def _mk_panic(label):
                def _hook(mach):
                    raise Panicked(label)
                return _hook
            self.m.slots[va] = _mk_panic(name)
            self.m.calls[va] = _mk_panic(name)

        def _sat_hook(mach):
            self.sat_events += 1
        self.m.slots[VA_SAT_EVENT] = _sat_hook
        self.m.calls[VA_SAT_EVENT] = _sat_hook

    def reset(self):
        self.m.memory.reset()
        self.m.memory.statics.clear()
        self.m.memory.statics.update(self._got_statics)
        self.sat_events = 0
        self.alloc = Allocator()

    def write_bytes(self, addr: int, data: bytes):
        self.m.memory.put_bytes(addr, data)

    def write_u64(self, addr: int, v: int):
        self.m.memory.write(addr, 8, v & U64_MAX)

    def read_u64(self, addr: int) -> int:
        return self.m.memory.read(addr, 8)

    def read_i64(self, addr: int) -> int:
        return to_i64(self.m.memory.read(addr, 8))

    def build_tier_storage_flat(
        self, tiers: list[tuple[int, int, int]], cap: int | None = None, head: int = 0
    ) -> int:
        n = len(tiers)
        c = max(cap if cap is not None else max(n, 4), n)
        if c == 0:
            buf = 8
        else:
            buf = self.alloc.alloc(c * 40, 16)
            for idx, (lb, ded, lev) in enumerate(tiers):
                slot = (head + idx) % c
                self.write_bytes(buf + slot * 40, struct.pack("<QQQQB7x", lb, 0, 0, ded, lev))
        hdr = self.alloc.alloc(32, 16)
        self.write_bytes(hdr, struct.pack("<QQQQ", c, buf, head, n))
        return hdr

    def build_tier_table(self, storage_addr: int, meta: int = 0) -> int:
        addr = self.alloc.alloc(32, 16)
        self.write_bytes(addr, struct.pack("<QQQQ", 1, 0, storage_addr, meta))
        return addr

    def init_builtin_tables(self, ids: list[int]):
        self.m.memory.statics[BUILTIN_LOCK_BSS] = 0
        for tid in ids:
            if not (1 <= tid < 50):
                continue
            buf = self.alloc.alloc(4 * 40, 16)
            self.write_bytes(buf, struct.pack("<QQQQB7x", 0, 0, 0, 0, tid))
            base = BUILTIN_TIERS_BSS + tid * 32
            self.m.memory.statics[base + 0] = 4
            self.m.memory.statics[base + 8] = buf
            self.m.memory.statics[base + 16] = 0
            self.m.memory.statics[base + 24] = 1

    def build_store(
        self,
        custom_tables: list[tuple[int, int, list[tuple[int, int, int]]]],
        default_meta: int = 777,
    ) -> int:
        """MarginTableStore (96 B):
        +0x30: Flat VecDeque<(u32, StoredTable)> with 72-byte entries:
               +0x00 key:u32 (+4 pad), +0x08 StoredTable { name:(cap,ptr,len) [24B],
               tiers:TierStorage [32B], metadata:u64 [8B] }
        +0x58: default_metadata: u64
        """
        n = len(custom_tables)
        cap = max(n, 4)
        buf = self.alloc.alloc(cap * 72, 16)
        for idx, (tid, meta, tiers) in enumerate(custom_tables):
            t_len = len(tiers)
            t_cap = max(t_len, 4)
            t_buf = self.alloc.alloc(t_cap * 40, 16)
            for j, (lb, ded, lev) in enumerate(tiers):
                self.write_bytes(t_buf + j * 40, struct.pack("<QQQQB7x", lb, 0, 0, ded, lev))
            # 72-byte entry: key(4)+pad(4), name(cap=0,ptr=8,len=0), tiers(cap,ptr,head=0,len), meta
            entry = struct.pack("<I4xQQQQQQQQ", tid, 0, 8, 0, t_cap, t_buf, 0, t_len, meta)
            assert len(entry) == 72
            self.write_bytes(buf + idx * 72, entry)
        store = self.alloc.alloc(0x60, 16)
        self.write_bytes(store, bytes(0x60))
        self.write_bytes(store + 0x30, struct.pack("<QQQQ", cap, buf, 0, n))
        self.write_u64(store + 0x58, default_meta)
        return store

    def build_position(self, mode: int, leverage: int, balance: int, size: int, table_id: int) -> int:
        p = self.alloc.alloc(64, 16)
        self.write_bytes(p, struct.pack("<IIqq32xI4x", mode, leverage, balance, size, table_id))
        return p

    def build_oracle(self, marks: list[int]) -> int:
        n = len(marks)
        buf = self.alloc.alloc(max(n, 1) * 96, 16)
        for i, mk in enumerate(marks):
            row = bytearray(96)
            struct.pack_into("<q", row, 0x20, mk)
            self.write_bytes(buf + i * 96, bytes(row))
        vec = self.alloc.alloc(24, 16)
        self.write_bytes(vec, struct.pack("<QQQ", max(n, 1), buf, n))
        return vec

    def build_user_state_flat(
        self,
        balance: int,
        positions: list[tuple[int, int, int, int, int, int]],
        head: int = 0,
    ) -> int:
        n = len(positions)
        cap = max(n + head, 4)
        buf = self.alloc.alloc(cap * 72, 16)
        for idx, (asset, mode, lev, iso_bal, size, tid) in enumerate(positions):
            slot = (head + idx) % cap
            entry = struct.pack("<QIIqq32xI4x", asset, mode, lev, iso_bal, size, tid)
            assert len(entry) == 72
            self.write_bytes(buf + slot * 72, entry)
        st = self.alloc.alloc(0x50, 16)
        self.write_bytes(st, bytes(0x50))
        self.write_bytes(st, struct.pack("<QQQQ", cap, buf, head, n))
        self.write_bytes(st + 0x48, struct.pack("<q", balance))
        return st


# ---------------------------------------------------------------------------
# Entrypoint execution functions
# ---------------------------------------------------------------------------

def run_first_tier(emu: RiskEmu, tiers, head=0):
    emu.reset()
    stor = emu.build_tier_storage_flat(tiers, cap=max(len(tiers) + 2, 4), head=head)
    tbl = emu.build_tier_table(stor)
    try:
        ptr = emu.m.run(VA_FIRST_TIER, {RDI: tbl})
        ded = emu.read_u64(ptr + 16)
        lev = emu.m.memory.read(ptr + 24, 1)
        return f"ok:{ded}:{lev}"
    except Panicked as e:
        return f"panic:{e}"


def run_resolve(emu: RiskEmu, custom_tables, default_meta, tid):
    emu.reset()
    emu.init_builtin_tables(list(range(1, 50)))
    store = emu.build_store(custom_tables, default_meta=default_meta)
    sret = emu.alloc.alloc(32, 16)
    try:
        emu.m.run(VA_RESOLVE, {RDI: sret, RSI: store, RDX: tid})
        tiers_ptr = emu.read_u64(sret + 16)
        meta = emu.read_u64(sret + 24)
        is_builtin = 1 if (BUILTIN_TIERS_BSS <= tiers_ptr < BUILTIN_TIERS_BSS + 50 * 32) else 0
        ft_ptr = emu.m.run(VA_FIRST_TIER, {RDI: sret})
        ft_ded = emu.read_u64(ft_ptr + 16)
        ft_lev = emu.m.memory.read(ft_ptr + 24, 1)
        return f"ok:builtin={is_builtin}:meta={meta}:ft_ded={ft_ded}:ft_lev={ft_lev}"
    except Panicked as e:
        return f"panic:{e}"


def run_maint_margin(emu: RiskEmu, tiers, notional, head=0):
    emu.reset()
    stor = emu.build_tier_storage_flat(tiers, cap=max(len(tiers) + 2, 4), head=head)
    tbl = emu.build_tier_table(stor)
    try:
        ans = emu.m.run(VA_MAINT_MARGIN, {RDI: tbl, RSI: notional})
        return f"ok:{ans}:sat={emu.sat_events}"
    except Panicked as e:
        return f"panic:{e}"


def run_backstop_margin(emu: RiskEmu, tiers, notional, head=0):
    emu.reset()
    stor = emu.build_tier_storage_flat(tiers, cap=max(len(tiers) + 2, 4), head=head)
    tbl = emu.build_tier_table(stor)
    try:
        ans = emu.m.run(VA_BACKSTOP_MARGIN, {RDI: tbl, RSI: notional})
        return f"ok:{ans}:sat={emu.sat_events}"
    except Panicked as e:
        return f"panic:{e}"


def run_compare_lev(emu: RiskEmu, left_tiers, right_tiers):
    emu.reset()
    ls = emu.build_tier_storage_flat(left_tiers)
    rs = emu.build_tier_storage_flat(right_tiers)
    lt = emu.build_tier_table(ls)
    rt = emu.build_tier_table(rs)
    try:
        ans = emu.m.run(VA_COMPARE_LEV, {RDI: lt, RSI: rt}) & 0xFF
        return f"ok:{ans}"
    except Panicked as e:
        return f"panic:{e}"


def run_pos_summary(emu: RiskEmu, mode, lev, bal, size, tid, mark, req_mode, cap, custom_tables):
    emu.reset()
    emu.init_builtin_tables(list(range(1, 50)))
    pos = emu.build_position(mode, lev, bal, size, tid)
    store = emu.build_store(custom_tables)
    sret = emu.alloc.alloc(48, 16)
    try:
        emu.m.run(VA_POS_SUMMARY, {
            RDI: sret,
            RSI: pos,
            RDX: to_u64(mark),
            RCX: req_mode,
            R8: cap,
            R9: store,
        })
        tag = emu.m.memory.read(sret, 1)
        w1 = emu.read_i64(sret + 8)
        w2 = emu.read_u64(sret + 16)
        w3 = emu.read_u64(sret + 24)
        if tag == 0:
            return f"ok:cross:{w1}:{w2}:{w3}:sat={emu.sat_events}"
        w4 = emu.read_i64(sret + 32)
        w5 = emu.read_u64(sret + 40)
        return f"ok:iso:{w1}:{w2}:{w3}:{w4}:{w5}:sat={emu.sat_events}"
    except Panicked as e:
        return f"panic:{e}"


def run_cross_totals(emu: RiskEmu, balance, positions, all_flag, req_mode, cap, marks, custom_tables):
    emu.reset()
    emu.init_builtin_tables(list(range(1, 50)))
    st = emu.build_user_state_flat(balance, positions)
    oracle = emu.build_oracle(marks)
    store = emu.build_store(custom_tables)
    sret = emu.alloc.alloc(32, 16)
    try:
        emu.m.run(
            VA_CROSS_TOTALS,
            {RDI: sret, RSI: st, RDX: all_flag, RCX: req_mode, R8: cap, R9: oracle},
            stack=(store,),
        )
        v = emu.read_i64(sret)
        req = emu.read_u64(sret + 8)
        ntl = emu.read_u64(sret + 16)
        bal = emu.read_i64(sret + 24)
        return f"ok:{v}:{req}:{ntl}:{bal}:sat={emu.sat_events}"
    except Panicked as e:
        return f"panic:{e}"


def run_avail_margin(emu: RiskEmu, balance, positions, asset_opt, req_mode, cap, marks, custom_tables):
    emu.reset()
    emu.init_builtin_tables(list(range(1, 50)))
    st = emu.build_user_state_flat(balance, positions)
    oracle = emu.build_oracle(marks)
    store = emu.build_store(custom_tables)
    tag = 0 if asset_opt is None else 1
    aval = 0 if asset_opt is None else asset_opt
    try:
        ans = to_i64(emu.m.run(
            VA_AVAIL_MARGIN,
            {RDI: st, RSI: tag, RDX: aval, RCX: req_mode, R8: cap, R9: oracle},
            stack=(store,),
        ))
        return f"ok:{ans}:sat={emu.sat_events}"
    except Panicked as e:
        return f"panic:{e}"


def run_shortfall(emu: RiskEmu, balance, positions, marks, head=0):
    emu.reset()
    st = emu.build_user_state_flat(balance, positions, head=head)
    oracle = emu.build_oracle(marks)
    try:
        ans = to_i64(emu.m.run(VA_SHORTFALL, {RDI: st, RSI: oracle}))
        return f"ok:{ans}:sat={emu.sat_events}"
    except Panicked as e:
        return f"panic:{e}"


def run_oracle_notional(emu: RiskEmu, entries, marks, asset, head=0):
    emu.reset()
    n = len(entries)
    cap = max(n + head, 4)
    buf = emu.alloc.alloc(cap * 16, 16)
    for idx, (k, sz) in enumerate(entries):
        slot = (head + idx) % cap
        emu.write_bytes(buf + slot * 16, struct.pack("<Qq", k, sz))
    obuf = emu.alloc.alloc(max(len(marks), 1) * 96, 16)
    for i, mk in enumerate(marks):
        row = bytearray(96)
        struct.pack_into("<q", row, 0x20, mk)
        emu.write_bytes(obuf + i * 96, bytes(row))
    st = emu.alloc.alloc(0x170, 16)
    emu.write_bytes(st, bytes(0x170))
    emu.write_bytes(st + 0xF0, struct.pack("<QQQQ", cap, buf, head, n))
    emu.write_u64(st + 0x150, obuf)
    emu.write_u64(st + 0x158, len(marks))
    try:
        tag = emu.m.run(VA_ORACLE_NOTIONAL, {RDI: st, RSI: asset})
        val = to_i64(emu.m.regs[RDX])
        return f"some:{val}" if tag == 1 else "none"
    except Panicked as e:
        return f"panic:{e}"


def run_backstop_liq(emu: RiskEmu, marks, total_abs_ntl, init_pool, rem_pool, asset, size):
    emu.reset()
    oracle = emu.build_oracle(marks)
    p_tot = emu.alloc.alloc(8, 8)
    emu.write_u64(p_tot, total_abs_ntl)
    p_init = emu.alloc.alloc(8, 8)
    emu.write_bytes(p_init, struct.pack("<q", init_pool))
    p_rem = emu.alloc.alloc(8, 8)
    emu.write_bytes(p_rem, struct.pack("<q", rem_pool))
    env = emu.alloc.alloc(0x28, 16)
    emu.write_bytes(env, struct.pack("<QQQQQ", oracle, p_tot, 0, p_init, p_rem))
    env_ptr = emu.alloc.alloc(8, 8)
    emu.write_u64(env_ptr, env)
    pos = emu.build_position(0, 10, 0, size, 10)
    sret = emu.alloc.alloc(0x28, 16)
    try:
        emu.m.run(VA_BACKSTOP_LIQ, {RDI: sret, RSI: env_ptr, RDX: asset, RCX: pos})
        tag = emu.read_u64(sret)
        new_rem = emu.read_i64(p_rem)
        if tag == 0:
            return f"none:rem={new_rem}:sat={emu.sat_events}"
        out_asset = emu.read_u64(sret + 8)
        out_sz = emu.read_i64(sret + 16)
        diff = emu.read_i64(sret + 24)
        prod = emu.read_i64(sret + 32)
        return f"some:{out_asset}:{out_sz}:{diff}:{prod}:rem={new_rem}:sat={emu.sat_events}"
    except Panicked as e:
        return f"panic:{e}"


def run_spot_before_gen(emu: RiskEmu, tokens_len, existing_genesis_tokens, token):
    emu.reset()
    n = len(existing_genesis_tokens)
    cap = max(n, 4)
    buf = emu.alloc.alloc(cap * 16, 16)
    for idx, t in enumerate(sorted(existing_genesis_tokens)):
        emu.write_bytes(buf + idx * 16, struct.pack("<QQ", t, 1))
    sc = emu.alloc.alloc(0x540, 16)
    emu.write_bytes(sc, bytes(0x540))
    emu.write_u64(sc + 0x38, tokens_len)
    emu.write_bytes(sc + 0x510, struct.pack("<QQQQ", cap, buf, 0, n))
    sret = emu.alloc.alloc(32, 16)
    try:
        emu.m.run(VA_SPOT_BEFORE_GEN, {RDI: sret, RSI: sc, RDX: token})
        tag = emu.m.memory.read(sret, 2)
        if tag == 0xFA:
            return "err:oob"
        if tag == 0x1A2:
            tok = emu.read_u64(sret + 8)
            return f"ok:{tok}"
        if tag == 0xF9:
            msg_ptr = emu.read_u64(sret + 8)
            msg_len = emu.read_u64(sret + 16)
            msg = emu.m.memory.bytes_at(msg_ptr, msg_len).decode("ascii")
            return f"err:exists:{msg}"
        return f"unknown:{tag:#x}"
    except Panicked as e:
        return f"panic:{e}"


def run_lev_agg_upd(
    emu: RiskEmu,
    user_present: bool,
    asset_present: bool,
    init_agg: int,
    price: int,
    bid_ntl: int,
    ask_ntl: int,
    bid_sz: int,
    ask_sz: int,
    size: int,
    old_lev: int,
    new_lev: int,
    asset: int = 7,
):
    emu.reset()
    entries_buf = emu.alloc.alloc(0x48, 16)
    bucket = struct.pack(
        "<QQQQQqI4xQQ",
        price, bid_ntl, ask_ntl, bid_sz, ask_sz, size, old_lev, 0x1234, asset if asset_present else asset + 1
    )
    assert len(bucket) == 0x48
    emu.write_bytes(entries_buf, bucket)

    user_val = emu.alloc.alloc(0x60, 16)
    emu.write_bytes(user_val, bytes(0x60))
    # User IndexMap: +0x08 entries.ptr, +0x10 entries.len (=1 fast path), +0x48 aggregate
    emu.write_u64(user_val + 0x08, entries_buf)
    emu.write_u64(user_val + 0x10, 1)
    emu.write_u64(user_val + 0x48, init_agg)

    def _hook_user_get_mut(mach):
        mach.regs[RAX] = user_val if user_present else 0

    emu.m.calls[VA_IMAP_USER_GET_MUT] = _hook_user_get_mut

    self_ptr = emu.alloc.alloc(0x40, 16)
    user_key = emu.alloc.alloc(32, 16)
    try:
        emu.m.run(VA_LEV_AGG_UPD, {RDI: self_ptr, RSI: user_key, RDX: asset, RCX: new_lev})
        out_agg = emu.read_u64(user_val + 0x48)
        out_lev = emu.m.memory.read(entries_buf + 0x30, 4)
        return f"ok:lev={out_lev}:agg={out_agg}:sat={emu.sat_events}"
    except Panicked as e:
        return f"panic:{e}"


# ---------------------------------------------------------------------------
# Comprehensive vector catalog (200+ vectors across all 13 entrypoints)
# ---------------------------------------------------------------------------

STD_TIERS_3 = [(0, 0, 20), (1_000_000, 25_000, 10), (5_000_000, 275_000, 5)]
STD_TIERS_2 = [(0, 0, 50), (500_000, 5_000, 25)]
STD_TIERS_1 = [(0, 0, 10)]
CUSTOM_STORE = [(50, 901, STD_TIERS_3), (55, 902, STD_TIERS_2), (100, 903, STD_TIERS_1)]


def build_vectors(emu: RiskEmu) -> list[dict]:
    rows: list[dict] = []

    def add(ep: str, case_id: str, params: dict, out: str):
        rows.append({
            "entrypoint": ep,
            "fde_start": hex(ENTRYPOINTS[ep]),
            "case_id": case_id,
            "params_json": json.dumps(params, separators=(",", ":"), sort_keys=True),
            "emulated_output": out,
        })

    # 1. first_tier (12 vectors: single, multi, wrapped deque heads, empty panic)
    for idx, (tiers, head) in enumerate([
        (STD_TIERS_1, 0),
        (STD_TIERS_2, 0),
        (STD_TIERS_3, 0),
        (STD_TIERS_3, 1),
        (STD_TIERS_3, 2),
        (STD_TIERS_3, 3),
        (STD_TIERS_3, 4),
        ([(0, 123, 40), (10_000, 500, 20)], 2),
        ([(500, 0, 3)], 1),
        ([(0, 0, 1)], 0),
        ([(0, 0, 255)], 3),
        ([], 0),
    ]):
        add("first_tier", f"ft_{idx:02d}", {"tiers": tiers, "head": head}, run_first_tier(emu, tiers, head=head))

    # 2. resolve (16 vectors: built-in 1..49, custom 50/55/100, missing custom, id=0, id=49/50 boundary)
    for idx, (tid, meta) in enumerate([
        (1, 777), (2, 777), (5, 777), (10, 777), (20, 123), (25, 777), (49, 888),
        (50, 777), (55, 777), (100, 777),
        (0, 777), (51, 777), (54, 777), (99, 777), (101, 777), (9999, 777),
    ]):
        add("resolve", f"res_{idx:02d}", {"tid": tid, "default_meta": meta},
            run_resolve(emu, CUSTOM_STORE, meta, tid))

    # 3. maint_margin (22 vectors: across tiers, exact boundaries, wrapped deque, underflow saturation, empty/uncovered panic)
    for idx, (tiers, ntl, head) in enumerate([
        (STD_TIERS_3, 0, 0),
        (STD_TIERS_3, 1, 0),
        (STD_TIERS_3, 39, 0),
        (STD_TIERS_3, 40, 0),
        (STD_TIERS_3, 999_999, 0),
        (STD_TIERS_3, 1_000_000, 0),
        (STD_TIERS_3, 1_000_001, 0),
        (STD_TIERS_3, 2_000_000, 0),
        (STD_TIERS_3, 2_000_000, 3),
        (STD_TIERS_3, 4_999_999, 0),
        (STD_TIERS_3, 5_000_000, 0),
        (STD_TIERS_3, 5_000_001, 0),
        (STD_TIERS_3, 10_000_000, 2),
        (STD_TIERS_2, 499_999, 0),
        (STD_TIERS_2, 500_000, 0),
        (STD_TIERS_2, 1_500_000, 1),
        (STD_TIERS_1, 100, 0),
        (STD_TIERS_1, 19, 0),
        (STD_TIERS_1, 20, 0),
        ([(0, 500, 10)], 100, 0),  # deduction > ntl/(2*lev) -> saturating sub + sat_event
        ([(1000, 0, 10)], 500, 0),  # uncovered notional -> panic
        ([], 100, 0),  # empty table -> panic
    ]):
        add("maint_margin", f"mm_{idx:02d}", {"tiers": tiers, "ntl": ntl, "head": head},
            run_maint_margin(emu, tiers, ntl, head=head))

    # 4. backstop_margin (22 vectors: exact 2/3 rounding, tier boundaries, equality, wrapped deque, saturation, panic)
    for idx, (tiers, ntl, head) in enumerate([
        (STD_TIERS_3, 0, 0),
        (STD_TIERS_3, 1, 0),
        (STD_TIERS_3, 59, 0),
        (STD_TIERS_3, 60, 0),
        (STD_TIERS_3, 61, 0),
        (STD_TIERS_3, 999_999, 0),
        (STD_TIERS_3, 1_000_000, 0),
        (STD_TIERS_3, 1_000_001, 0),
        (STD_TIERS_3, 2_000_000, 0),
        (STD_TIERS_3, 2_000_000, 3),
        (STD_TIERS_3, 4_999_999, 0),
        (STD_TIERS_3, 5_000_000, 0),
        (STD_TIERS_3, 5_000_001, 0),
        (STD_TIERS_3, 10_000_000, 2),
        (STD_TIERS_2, 499_999, 0),
        (STD_TIERS_2, 500_000, 0),
        (STD_TIERS_2, 1_500_000, 1),
        ([(0, 0, 3)], 9, 0),
        ([(0, 0, 3)], 10, 0),
        ([(0, 500, 10)], 100, 0),  # saturation
        ([(1000, 0, 10)], 500, 0),  # uncovered -> panic
        ([], 100, 0),  # empty -> panic
    ]):
        add("backstop_margin", f"bm_{idx:02d}", {"tiers": tiers, "ntl": ntl, "head": head},
            run_backstop_margin(emu, tiers, ntl, head=head))

    # 5. compare_lev (14 vectors: all 3 relation outputs 0/1/2 across single/multi-tier tables)
    for idx, (lt, rt) in enumerate([
        ([(0, 0, 10)], [(0, 0, 10)]),                          # equal -> 0
        ([(0, 0, 5)], [(0, 0, 10)]),                           # left strictly lower -> 0
        ([(0, 0, 20)], [(0, 0, 10)]),                          # left strictly higher -> 1
        (STD_TIERS_3, [(0, 0, 5)]),                            # left >= right and some > -> 1
        ([(0, 0, 5)], STD_TIERS_3),                            # left <= right -> 0
        (STD_TIERS_3, STD_TIERS_3),                            # identical 3-tier -> 0
        (STD_TIERS_3, [(0, 0, 10)]),                           # tier0 20>10, tier2 5<10 -> mixed 2
        ([(0, 0, 10)], STD_TIERS_3),                           # tier0 10<20, tier2 10>5 -> mixed 2
        ([(0, 0, 20), (1000, 0, 10)], [(0, 0, 20), (1000, 0, 5)]),  # same at 0, higher at 1000 -> 1
        ([(0, 0, 20), (1000, 0, 5)], [(0, 0, 20), (1000, 0, 10)]),  # same at 0, lower at 1000 -> 0
        ([(0, 0, 15), (2000, 0, 5)], [(0, 0, 10), (1000, 0, 8)]),   # higher at 0..1999, lower at 2000 -> 2
        ([(0, 0, 20), (2000, 0, 10)], [(0, 0, 20), (1000, 0, 10)]), # higher on [1000, 2000) -> 1
        ([(0, 0, 10), (500, 0, 10)], [(0, 0, 10)]),            # redundant tier equal -> 0
        ([(0, 0, 50), (500_000, 5_000, 25)], STD_TIERS_3),     # 50>20, 25>10, 25>5 -> 1
    ]):
        add("compare_lev", f"cl_{idx:02d}", {"left": lt, "right": rt},
            run_compare_lev(emu, lt, rt))

    # 6. pos_summary (28 vectors: all 5 MarginRequirement arms x Cross & Isolated, built-in & custom tables, sat & panics)
    ps_cases = [
        # mode, lev, bal, size, tid, mark, req_mode (0=Zero,1=Init,2=Maint,3=Backstop,4=Capped), cap
        (0, 10, 0, 100, 10, 1000, 0, 5),       # Cross Zero
        (0, 10, 0, 100, 10, 1000, 1, 5),       # Cross Initial
        (0, 10, 0, 100, 10, 1000, 2, 5),       # Cross Maintenance (builtin 10)
        (0, 10, 0, 100, 10, 1000, 3, 5),       # Cross Backstop (builtin 10)
        (0, 10, 0, 100, 10, 1000, 4, 5),       # Cross Capped (cap=5 < lev=10)
        (0, 10, 0, 100, 10, 1000, 4, 20),      # Cross Capped (cap=20 > lev=10)
        (0, 10, 0, -100, 10, 1000, 1, 5),      # Short Cross Initial
        (0, 10, 0, 50, 50, 40_000, 2, 20),     # Cross Maintenance custom table 50 (ntl=2M)
        (0, 10, 0, 50, 50, 40_000, 3, 20),     # Cross Backstop custom table 50 (ntl=2M)
        (0, 10, 0, 100, 50, 60_000, 2, 20),    # Cross Maintenance tier 2 (ntl=6M)
        (0, 10, 0, 100, 50, 60_000, 3, 20),    # Cross Backstop tier 2 (ntl=6M)
        (1, 5, 50_000, 100, 10, 1000, 0, 3),   # Isolated Zero
        (1, 5, 50_000, 100, 10, 1000, 1, 3),   # Isolated Initial
        (1, 5, 50_000, 100, 10, 1000, 2, 3),   # Isolated Maintenance
        (1, 5, 50_000, 100, 10, 1000, 3, 3),   # Isolated Backstop
        (1, 5, 50_000, 100, 10, 1000, 4, 3),   # Isolated Capped (cap=3 < 5)
        (1, 5, 50_000, 100, 10, 1000, 4, 10),  # Isolated Capped (cap=10 > 5)
        (1, 5, -150_000, 100, 10, 1000, 1, 5), # Underwater isolated (value < 0 -> required_pos=0)
        (1, 5, 50_000, -100, 50, 20_000, 2, 5),# Short Isolated Maintenance custom 50
        (1, 5, 50_000, -100, 50, 20_000, 3, 5),# Short Isolated Backstop custom 50
        (0, 10, 0, 0, 10, 1000, 1, 5),         # Zero size
        (0, 10, 0, 100, 10, 0, 1, 5),          # Zero mark
        (1, 10, I64_MAX, 100, 10, 100, 1, 5),  # Isolated value overflow -> sat_event
        (1, 10, I64_MIN, -100, 10, 100, 1, 5), # Isolated value underflow -> sat_event
        (0, 30, 0, I64_MIN, 10, 1, 1, 5),      # i64::MIN * 1 -> |ntl| = 2^63, no mul overflow!
        (0, 10, 0, 10, 10, -1, 1, 5),          # Negative mark -> panic
        (0, 10, 0, I64_MAX, 10, 2, 1, 5),      # Mul overflow -> panic
        (0, 10, 0, 10, 999, 100, 2, 5),        # Missing custom table -> panic
    ]
    for idx, (mode, lev, bal, sz, tid, mk, rm, cap) in enumerate(ps_cases):
        add("pos_summary", f"ps_{idx:02d}",
            {"mode": mode, "lev": lev, "bal": bal, "size": sz, "tid": tid, "mark": mk, "req_mode": rm, "cap": cap},
            run_pos_summary(emu, mode, lev, bal, sz, tid, mk, rm, cap, CUSTOM_STORE))

    # 7. cross_totals (16 vectors: all=0 vs all=1, multi-position, req modes 0..4, sat, OOB panic)
    ct_cases = [
        (100_000, [], 0, 1, 20, [1000]),
        (100_000, [(0, 0, 10, 0, 50, 10)], 0, 1, 20, [1000]),
        (100_000, [(0, 0, 10, 0, 50, 10), (1, 1, 5, 20_000, -10, 10)], 0, 1, 20, [1000, 2000]),
        (100_000, [(0, 0, 10, 0, 50, 10), (1, 1, 5, 20_000, -10, 10)], 1, 1, 20, [1000, 2000]),
        (100_000, [(0, 0, 10, 0, 50, 10), (1, 1, 5, 5_000, -10, 10)], 1, 1, 20, [1000, 2000]),
        (100_000, [(10_000, 0, 10, 0, 50, 50), (10_001, 0, 5, 0, -20, 55)], 0, 2, 20, [40_000, 30_000]),
        (100_000, [(10_000, 0, 10, 0, 50, 50), (10_001, 0, 5, 0, -20, 55)], 0, 3, 20, [40_000, 30_000]),
        (100_000, [(0, 0, 10, 0, 50, 10)], 0, 0, 20, [1000]),
        (100_000, [(0, 0, 10, 0, 50, 10)], 0, 4, 4, [1000]),
        (-50_000, [(0, 0, 10, 0, -10, 10), (1, 0, 5, 0, 20, 10)], 0, 1, 20, [1000, 500]),
        (0, [(0, 1, 5, 10_000, 10, 10)], 0, 1, 20, [1000]),  # isolated skipped when all=0
        (0, [(0, 1, 5, 10_000, 10, 10)], 1, 1, 20, [1000]),  # isolated included when all=1
        (I64_MAX, [(0, 0, 10, 0, 10, 10)], 0, 1, 20, [1000]),  # value saturation
        (I64_MIN, [(0, 0, 10, 0, -10, 10)], 0, 1, 20, [1000]), # value underflow saturation
        (100_000, [(5, 0, 10, 0, 10, 10)], 0, 1, 20, [1000]),  # oracle OOB -> panic
        (100_000, [(0, 0, 10, 0, 10, 10)], 0, 1, 20, [-10]),   # negative mark -> panic
    ]
    for idx, (bal, pos, allf, rm, cap, mks) in enumerate(ct_cases):
        add("cross_totals", f"ct_{idx:02d}",
            {"bal": bal, "positions": pos, "all": allf, "req_mode": rm, "cap": cap, "marks": mks},
            run_cross_totals(emu, bal, pos, allf, rm, cap, mks, CUSTOM_STORE))

    # 8. avail_margin (18 vectors: None cross, Some isolated, missing, cross-with-Some unreachable panic, req modes, sat)
    am_cases = [
        (100_000, [(0, 0, 10, 0, 50, 10)], None, 1, 20, [1000]),
        (-200, [(0, 0, 5, 0, 10, 10), (1, 1, 2, 60, -5, 10)], None, 1, 20, [10, 10]),
        (-200, [(0, 0, 5, 0, 10, 10), (1, 1, 2, 60, -5, 10)], 1, 1, 20, [10, 10]),
        (-200, [(0, 0, 5, 0, 10, 10), (1, 1, 2, 60, -5, 10)], 2, 1, 20, [10, 10]),  # missing -> 0
        (0, [(0, 1, 5, 100_000, 100, 50)], 0, 0, 20, [20_000]),  # isolated Zero
        (0, [(0, 1, 5, 100_000, 100, 50)], 0, 1, 20, [20_000]),  # isolated Initial
        (0, [(0, 1, 5, 100_000, 100, 50)], 0, 2, 20, [20_000]),  # isolated Maint custom 50
        (0, [(0, 1, 5, 100_000, 100, 50)], 0, 3, 20, [20_000]),  # isolated Backstop custom 50
        (0, [(0, 1, 5, 100_000, 100, 50)], 0, 4, 2, [20_000]),   # isolated Capped
        (0, [(0, 1, 5, -50_000, 10, 10)], 0, 1, 20, [1000]),     # underwater isolated
        (50_000, [(10_000, 0, 10, 0, 50, 50)], None, 2, 20, [40_000]),
        (50_000, [(10_000, 0, 10, 0, 50, 50)], None, 3, 20, [40_000]),
        (50_000, [(10_000, 0, 10, 0, 50, 50)], None, 4, 4, [40_000]),
        (I64_MIN, [(0, 0, 10, 0, 10, 10)], None, 1, 20, [1000]), # sub underflow sat
        (0, [(0, 1, 1, I64_MIN, 1, 10)], 0, 1, 20, [1]),         # isolated req=1, sub sat
        (0, [(0, 0, 5, 0, 10, 10)], 0, 1, 20, [10]),             # Some(cross) -> unreachable panic
        (0, [(5, 1, 5, 100, 10, 10)], 5, 1, 20, [10]),           # oracle OOB -> panic
        (0, [(0, 1, 1, 0, I64_MIN, 10)], 0, 1, 20, [1]),         # req = 2^63 -> unwrap_err panic
    ]
    for idx, (bal, pos, aopt, rm, cap, mks) in enumerate(am_cases):
        add("avail_margin", f"am_{idx:02d}",
            {"bal": bal, "positions": pos, "asset": aopt, "req_mode": rm, "cap": cap, "marks": mks},
            run_avail_margin(emu, bal, pos, aopt, rm, cap, mks, CUSTOM_STORE))

    # 9. shortfall (22 vectors: empty, surplus, deficit, cross+iso underwater/healthy, wrapped head, i64::MIN, sat, panics)
    sf_cases = [
        (0, [], [100], 0),
        (500, [], [100], 0),
        (-500, [], [100], 0),
        (I64_MIN, [], [100], 0),                                   # exact i64::MIN -> i64::MAX
        (I64_MAX, [], [100], 0),
        (-1000, [(0, 0, 5, 0, 10, 10)], [100], 0),                 # cross: -1000 + 1000 - 200 = -200 -> 200
        (1000, [(0, 0, 5, 0, 10, 10)], [100], 0),                  # surplus -> 0
        (0, [(0, 0, 5, 0, -10, 10)], [100], 0),                    # short cross: 0 - 1000 - 200 = -1200 -> 1200
        (0, [(0, 1, 2, 100, -10, 10)], [100], 0),                  # underwater iso: val=-900 < req=500 -> +(-900)-500 = -1400 -> 1400
        (0, [(0, 1, 2, 2000, -10, 10)], [100], 0),                 # healthy iso: val=1000 >= req=500 -> skipped -> 0
        (0, [(0, 1, 2, 1500, -10, 10)], [100], 0),                 # boundary iso: val=500 == req=500 -> skipped -> 0
        (0, [(0, 1, 2, 1499, -10, 10)], [100], 0),                 # boundary iso: val=499 < req=500 -> included -> 1
        (-100, [(0, 0, 5, 0, 10, 10), (1, 1, 2, 100, -10, 10), (2, 1, 2, 5000, -10, 10)], [100, 100, 100], 0),
        (-100, [(0, 0, 5, 0, 10, 10), (1, 1, 2, 100, -10, 10)], [100, 100], 3),  # wrapped head=3
        (0, [(10_000, 0, 4, 0, -20, 10)], [50], 0),                # asset % 10000 == 0
        (I64_MIN, [(0, 0, 2, 0, -100, 10)], [100], 0),             # add & sub saturation -> i64::MAX
        (I64_MAX, [(0, 0, 2, 0, 100, 10)], [100], 0),              # add overflow saturation
        (0, [(0, 1, 2, I64_MIN, -10, 10)], [100], 0),              # iso signed+balance saturation
        (0, [(0, 0, 1, 0, I64_MIN, 10)], [1], 0),                  # req = 2^63 -> unwrap_err panic
        (0, [(0, 0, 2, 0, 10, 10)], [-1], 0),                      # negative mark -> unwrap_none panic
        (0, [(0, 0, 2, 0, I64_MAX, 10)], [2], 0),                  # mul overflow -> unwrap_none panic
        (0, [(5, 0, 2, 0, 10, 10)], [100], 0),                     # oracle OOB -> bounds panic
    ]
    for idx, (bal, pos, mks, hd) in enumerate(sf_cases):
        add("shortfall", f"sf_{idx:02d}", {"bal": bal, "positions": pos, "marks": mks, "head": hd},
            run_shortfall(emu, bal, pos, mks, head=hd))

    # 10. oracle_notional (16 vectors: hit/miss, wrapped deque, negative/zero/i64::MIN, overflow -> None, neg price -> None, OOB panic)
    on_entries = [(0, 7), (10_000, -9), (20_000, I64_MAX), (30_000, I64_MIN), (40_001, 0)]
    on_marks = [100, 250]
    on_cases = [
        (on_entries, on_marks, 0, 0),
        (on_entries, on_marks, 10_000, 0),
        (on_entries, on_marks, 10_000, 3),
        (on_entries, on_marks, 20_000, 0),    # overflow -> None
        (on_entries, [1, 250], 20_000, 0),    # i64::MAX * 1 -> Some(i64::MAX)
        (on_entries, [1, 250], 30_000, 0),    # i64::MIN * 1 -> Some(i64::MIN)
        (on_entries, [2, 250], 30_000, 0),    # i64::MIN * 2 -> overflow -> None
        (on_entries, on_marks, 40_001, 0),    # zero size -> Some(0)
        (on_entries, on_marks, 9999, 0),      # OOB oracle -> panic (index 9999 >= 2)
        (on_entries, on_marks, 50_000, 0),    # missing asset -> None
        (on_entries, [0, 250], 0, 0),         # zero mark -> Some(0)
        (on_entries, [-5, 250], 0, 0),        # negative mark -> None
        ([(1, -12), (2, 34)], [10, 20, 30], 1, 2),
        ([(1, -12), (2, 34)], [10, 20, 30], 2, 2),
        ([(1, -12), (2, 34)], [10, 20, 30], 0, 2),
        ([], [10, 20], 0, 0),
    ]
    for idx, (ents, mks, asset, hd) in enumerate(on_cases):
        add("oracle_notional", f"on_{idx:02d}", {"entries": ents, "marks": mks, "asset": asset, "head": hd},
            run_oracle_notional(emu, ents, mks, asset, head=hd))

    # 11. backstop_liq (20 vectors: zero total_abs -> None, pro-rata positive/negative, truncation, clamp boundary 2^63-1024, sat, panics)
    bl_cases = [
        ([100], 0, 500, 500, 0, 10),                           # total_abs == 0 -> None
        ([100], 1000, 500, 500, 0, 10),                        # exact 100% share
        ([100], 2000, 500, 500, 0, 10),                        # 50% share -> converted=250, prod=1000, diff=-750
        ([100], 2000, -500, -500, 0, -10),                     # short pos, negative pool
        ([100], 3000, 1000, 1000, 0, 10),                      # 1000/3 -> truncates to 333
        ([100], 3000, -1000, -1000, 0, 10),                    # -1000/3 -> truncates toward 0 (-333)
        ([100], 1000, 500, 200, 0, 10),                        # rem_pool != init_pool
        ([100, 200], 5000, 2000, 2000, 10_001, -5),            # asset % 10000 == 1
        ([100], 1000, 0, 0, 0, 10),                            # zero pool
        ([0], 1000, 500, 500, 0, 10),                          # zero mark -> prod=0, converted=0
        ([100], 1000, 500, 500, 0, 0),                         # zero size
        ([1], 1, (1 << 63) - 1024, (1 << 63) - 1024, 0, 1),    # exact clamp boundary 2^63-1024
        ([1], 1, I64_MAX, I64_MAX, 0, 1),                      # f64 rounds to 2^63 -> clamps to i64::MAX!
        ([1], 1, I64_MIN, I64_MIN, 0, 1),                      # exact -2^63 -> i64::MIN
        ([1], 1, I64_MAX, I64_MAX, 0, -10),                    # diff = MAX - (-10) overflows -> sat_event
        ([1], 1, I64_MIN, I64_MIN, 0, 10),                     # diff = MIN - 10 underflows -> sat_event
        ([1], 1, I64_MAX, I64_MIN, 0, 1),                      # rem = MIN - MAX underflows -> sat_event
        ([-1], 1000, 500, 500, 0, 10),                         # negative mark -> panic
        ([2], 1000, 500, 500, 0, I64_MAX),                     # mul overflow -> panic
        ([100], 1000, 500, 500, 5, 10),                        # oracle OOB -> panic
    ]
    for idx, (mks, tot, ip, rp, a, sz) in enumerate(bl_cases):
        add("backstop_liq", f"bl_{idx:02d}",
            {"marks": mks, "total_abs_ntl": tot, "init_pool": ip, "rem_pool": rp, "asset": a, "size": sz},
            run_backstop_liq(emu, mks, tot, ip, rp, a, sz))

    # 12. spot_before_gen (12 vectors: OOB, token 0 USDC, already-has-genesis, valid tokens)
    sg_cases = [
        (0, [], 0),
        (1, [], 0),
        (10, [], 0),
        (10, [], 1),
        (10, [], 9),
        (10, [], 10),
        (10, [1, 3, 5], 1),
        (10, [1, 3, 5], 2),
        (10, [1, 3, 5], 3),
        (10, [1, 3, 5], 4),
        (10, [1, 3, 5], 5),
        (10, [1, 3, 5], 99),
    ]
    for idx, (tlen, ex, tok) in enumerate(sg_cases):
        add("spot_before_gen", f"sg_{idx:02d}", {"tokens_len": tlen, "existing": ex, "token": tok},
            run_spot_before_gen(emu, tlen, ex, tok))

    # 13. lev_agg_upd (22 vectors: missing user/asset, unchanged no-op, base-only, opposite-side override,
    #     zero size, short/long, two-step sat_sub + sat_add, P > 2^63-2, C > 2^63-2, Q > N)
    la_cases = [
        # upres, apres, agg, px, bid_ntl, ask_ntl, bid_sz, ask_sz, sz, old_lev, new_lev
        (False, True, 1000, 20, 500, 0, 0, 0, 10, 5, 10),
        (True, False, 1000, 20, 500, 0, 0, 0, 10, 5, 10),
        (True, True, 1000, 20, 500, 0, 0, 0, 10, 5, 5),       # unchanged -> no-op
        (True, True, 1000, 20, 500, 0, 0, 0, 10, 5, 10),      # base=500, old=100, new=50 -> 950
        (True, True, 1000, 20, 500, 0, 0, 0, 10, 10, 5),      # base=500, old=50, new=100 -> 1050
        (True, True, 30, 20, 500, 0, 0, 0, 10, 5, 10),        # agg < old_contrib -> sat_sub to 0, then +50 = 50!
        (True, True, U64_MAX - 10, 20, 500, 0, 0, 0, 10, 10, 5),  # sat_add to U64_MAX
        (True, True, 1000, 20, 100, 2000, 0, 50, 10, 5, 10),  # long: base=100, opp=(2000,50), Q'=30, N'=1600, C=40*30=1200 -> sel=1200
        (True, True, 1000, 20, 100, 2000, 0, 50, 10, 10, 2),  # long: sel=1200, old=120, new=600 -> 1480
        (True, True, 1000, 20, 2000, 100, 50, 0, -10, 5, 10), # short: base=100, opp=(2000,50), sel=1200
        (True, True, 1000, 20, 2000, 100, 50, 0, 0, 5, 10),   # zero size follows nonpositive side (base=ask=100, opp=bid=2000,50 -> sel=2000)
        (True, True, 1000, 20, 1500, 2000, 0, 50, 10, 5, 10), # base=1500 > min(N',C)=1200 -> keeps base=1500
        (True, True, 1000, 20, 100, 2000, 0, 10, 10, 5, 10),  # Q=10 < 2*S=20 -> underflow keeps base=100
        (True, True, 1000, 20, 100, 300, 0, 50, 10, 5, 10),   # N=300 < 2*P=400 -> underflow keeps base=100
        (True, True, 1000, 20, 100, 40, 0, 50, 10, 5, 10),    # Q > N -> keeps base=100
        (True, True, 1000, 20, 100, 2000, 0, 0, 10, 5, 10),   # Q == 0 -> keeps base=100
        (True, True, 1000, (1 << 62), 100, (1 << 63) - 1, 0, 100, 2, 5, 10), # P = 2^63 > 2^63-2 -> keeps base=100
        (True, True, 1000, 1, 100, 100_000, 0, 3, 1, 5, 10),  # floor(100000/3)*1 = 33333 vs N'=99998 -> sel=33333
        (True, True, 1000, 100, 500, 10_000, 0, 25, 5, 4, 20),# Q'=15, N'=9000, C=400*15=6000 -> sel=6000
        (True, True, 1000, 100, 10_000, 500, 25, 0, -5, 4, 20),# mirror short -> sel=6000
        (True, True, 1000, 1, 100, (1 << 63) - 2, 0, 1, 0, 5, 10), # zero size, Q=1, C=2^63-2 (not > 2^63-2!) -> sel=2^63-2
        (True, True, 1000, 1, 100, (1 << 63) - 1, 0, 1, 0, 5, 10), # zero size, Q=1, C=2^63-1 > 2^63-2 -> keeps base=100
    ]
    for idx, args in enumerate(la_cases):
        up, ap, agg, px, bntl, antl, bsz, asz, sz, ol, nl = args
        add("lev_agg_upd", f"la_{idx:02d}", {
            "user_present": up, "asset_present": ap, "init_agg": agg, "price": px,
            "bid_ntl": bntl, "ask_ntl": antl, "bid_sz": bsz, "ask_sz": asz,
            "size": sz, "old_lev": ol, "new_lev": nl,
        }, run_lev_agg_upd(emu, *args))

    return rows


# ---------------------------------------------------------------------------
# 12 Live In-Memory #115 Instruction-Mutation Corruption Controls
# ---------------------------------------------------------------------------

def run_mutation_controls(image: Image) -> list[dict]:
    """Patch 12 distinct #115 machine-code bytes in-memory and prove each alters emulated output."""
    specs = [
        # (name, patch_va, expected_orig_byte, mutated_byte, runner)
        ("resolve_builtin_limit_50_to_5", 0x3C4315F, 0x32, 0x05,
         lambda e: run_resolve(e, CUSTOM_STORE, 777, 10)),
        ("first_tier_flat_zero_len_jcc_flip", 0x38B4EE1, 0x0F, 0x90,  # wait: check exact opcode below!
         None),
    ]
    # Build exact verified patches dynamically from image bytes at known #115 instruction anchors:
    def _byte(va: int) -> int:
        return image.blob[image.offset(va)]

    # Each control patches ONE verified #115 instruction byte and asserts baseline != mutated:
    controls = [
        ("resolve_builtin_limit_50_to_5", 0x3C4315F, bytes([0x32]), bytes([0x05]),
         lambda e: run_resolve(e, CUSTOM_STORE, 777, 10)),
        ("first_tier_add_8_to_0", 0x38B4F10, bytes([0x08]), bytes([0x00]),
         lambda e: run_first_tier(e, STD_TIERS_3, head=0)),
        ("maint_margin_tag_cmp_1_to_9", 0x38B54EA, bytes([0x01]), bytes([0x09]),
         lambda e: run_maint_margin(e, STD_TIERS_3, 2_000_000)),
        ("backstop_margin_tag_cmp_1_to_9", 0x38B5339, bytes([0x01]), bytes([0x09]),
         lambda e: run_backstop_margin(e, STD_TIERS_3, 2_000_000)),
        ("compare_lev_mixed_ret_2_to_1", 0x38B5908, bytes([0x02]), bytes([0x01]),
         lambda e: run_compare_lev(e, STD_TIERS_3, [(0, 0, 10)])),
        ("pos_summary_neg_mark_js_to_jns", 0x448B810, bytes([0x0F, 0x88]), bytes([0x0F, 0x89]),
         lambda e: run_pos_summary(e, 0, 10, 0, 100, 10, 1000, 1, 5, CUSTOM_STORE)),
        ("cross_totals_iter_tag_2_to_9", 0x3BEBAA4, bytes([0x02]), bytes([0x09]),
         lambda e: run_cross_totals(e, 100_000, [(0, 0, 10, 0, 50, 10), (1, 1, 5, 20_000, -10, 10)], 0, 1, 20, [1000, 2000], CUSTOM_STORE)),
        ("avail_margin_isolated_tag_1_to_2", 0x3BEB71F, bytes([0x01]), bytes([0x02]),
         lambda e: run_avail_margin(e, -200, [(0, 0, 5, 0, 10, 10), (1, 1, 2, 60, -5, 10)], 1, 1, 20, [10, 10], CUSTOM_STORE)),
        ("shortfall_iso_cmp_jge_to_jl", 0x3BEBF86, bytes([0x0F, 0x8D]), bytes([0x0F, 0x8C]),
         lambda e: run_shortfall(e, 0, [(0, 1, 2, 100, -10, 10)], [100])),
        ("oracle_notional_mod_10000_to_9999", 0x4485866, bytes([0x10, 0x27]), bytes([0x0F, 0x27]),
         lambda e: run_oracle_notional(e, [(10_000, -9)], [100, 250], 10_000)),
        ("backstop_liq_zero_total_je_to_jne", 0x44DCFF6, bytes([0x0F, 0x84]), bytes([0x0F, 0x85]),
         lambda e: run_backstop_liq(e, [100], 2000, 500, 500, 0, 10)),
        ("spot_before_gen_oob_tag_fa_to_fb", 0x3BFA8B0, bytes([0xFA]), bytes([0xFB]),
         lambda e: run_spot_before_gen(e, 10, [], 99)),
        ("lev_agg_upd_same_lev_jne_to_je", 0x44831F3, bytes([0x75]), bytes([0x74]),
         lambda e: run_lev_agg_upd(e, True, True, 1000, 20, 500, 0, 0, 0, 10, 5, 10)),
    ]
    # Keep only controls whose exact original bytes are specified & verified:
    active = [c for c in controls if c[2] is not None]
    results = []
    base_emu = RiskEmu(image)
    for name, va, want_orig, patched, fn in active:
        actual = image.blob[image.offset(va) : image.offset(va) + len(want_orig)]
        if actual != want_orig:
            raise ValueError(f"mutation anchor {name} at {va:#x}: expected {want_orig.hex()}, got {actual.hex()}")
        base_out = fn(base_emu)
        mut_emu = RiskEmu(image, patches={va: patched})
        try:
            mut_out = fn(mut_emu)
        except Exception as exc:
            mut_out = f"exc:{type(exc).__name__}:{exc}"
        if mut_out == base_out:
            raise AssertionError(f"mutation control {name} did not alter output ({base_out})")
        results.append({
            "name": name,
            "patch_va": hex(va),
            "orig_hex": want_orig.hex(),
            "patch_hex": patched.hex(),
            "baseline": base_out,
            "mutated": mut_out,
        })
    return results


def format_tsv(rows: list[dict]) -> str:
    lines = ["entrypoint\tfde_start\tcase_id\tparams_json\temulated_output"]
    for r in rows:
        lines.append("\t".join([r["entrypoint"], r["fde_start"], r["case_id"], r["params_json"], r["emulated_output"]]))
    return "\n".join(lines) + "\n"

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    image = load_image()
    emu = RiskEmu(image)
    rows = build_vectors(emu)
    tsv_text = format_tsv(rows)
    counts = collections.Counter(r["entrypoint"] for r in rows)

    # Check which LIVE_REAL_FDES were actually executed during the vector suite!
    executed_fdes = sorted(
        va for va in LIVE_REAL_FDES
        if any(va <= pc < image.exact_fde(va)[1] for pc in emu.m.seen)
    )

    if args.write:
        VECTORS_PATH.write_text(tsv_text)
        mut_results = run_mutation_controls(image)
        summary = {
            "work_item": HERE.name,
            "task": "RE-007",
            "component": "risk",
            "issue": 3916,
            "target_binary": {"path": "artifacts/node/115/hl-node", "sha256": SHA256},
            "vectors_tsv_sha256": hashlib.sha256(tsv_text.encode()).hexdigest(),
            "total_vectors": len(rows),
            "entrypoints_count": len(ENTRYPOINTS),
            "executed_live_fdes_count": len(executed_fdes),
            "executed_live_fdes": [hex(v) for v in executed_fdes],
            "vectors_by_entrypoint": dict(sorted(counts.items())),
            "total_emulated_instructions": emu.m.steps,
            "mutation_controls_count": len(mut_results),
            "mutation_controls": mut_results,
        }
        SUMMARY_PATH.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")

    if args.self_test or not args.write:
        committed_tsv = VECTORS_PATH.read_text()
        if committed_tsv != tsv_text:
            raise SystemExit("vectors.tsv disagrees with live #115 emulation")
        committed_sum = json.loads(SUMMARY_PATH.read_text())
        if committed_sum["vectors_tsv_sha256"] != hashlib.sha256(committed_tsv.encode()).hexdigest():
            raise SystemExit("summary.json vectors_tsv_sha256 mismatch")
        if committed_sum["target_binary"]["sha256"] != SHA256:
            raise SystemExit("summary.json target sha256 mismatch")
        mut_results = run_mutation_controls(image)
        if len(mut_results) != committed_sum["mutation_controls_count"]:
            raise SystemExit("mutation control count mismatch")
        print(
            f"PASS: vectors={len(rows)} across {len(ENTRYPOINTS)} entrypoints "
            f"({len(executed_fdes)} live #115 FDEs, {emu.m.steps:,} emulated insns), "
            f"mutation_controls={len(mut_results)}/{len(mut_results)} rejected"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
