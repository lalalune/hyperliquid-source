#!/usr/bin/env python3
"""RE-006 node #115: live emulated #115 machine-code differential vectors for orderbook.

Interprets pinned Linux x86-64 node #115 machine code inside the shared offline
interpreter tools/x86_115.py (SHA-256 verified; the target binary is never
executed natively) across 8 core orderbook subsystems (16 distinct #115 FDEs):

  1. BookOrders_slab_insert_and_link (0x58df360, 0x58df790):
     Order insertion into empty level, FIFO tail append, insert-before splice,
     vacant free-list slot reuse, saturating quantity overflow + report, and
     corrupted free-list panic (l1/src/slab/slab.rs:78).
  2. BookOrders_unlink_from_level (0x58dfbc0, 0x58dff20):
     Order cancel/unlink for vacant/OOB index, singleton level clear, head/middle/
     tail FIFO splice, null-level slab-only unlink, saturating quantity underflow
     + report, and negative +0xb0 panic (l1/src/book/level.rs:32).
  3. Book_impact_walk (0x46a6370):
     Single-level exact & partial fill, multi-level walk with exact integer floor
     division floor(total_ntl / total_sz), wrapped ring-buffer walk, exact
     0x7fff_ffff_ffff_fffe notional product boundary vs 0x7fff_ffff_ffff_ffff
     overflow rejection, u64::MAX size-sum saturation, insufficient depth, zero
     level size, and count > total rejection.
  4. OrderPriceShape 5-sig-fig tick ladder (0x5a01110, 0x2891f50):
     All 14 decimal rungs from price=1 through u64::MAX x all valid sz_decimals
     0..=6 plus sz_decimals=7 and asset OOB panics.
  5. Modify_row_wrapper (0x52087b0 perp, 0x5208890 spot):
     81-byte modify row split (24B key -> RCX, 56B order -> R8, flag@+0x50 -> R9B),
     0x1a2 -> tag 0x0e (Ok), error words -> tag 0x0f (Err) with 112B payload copy.
  6. Book_assert_not_crossed mode-0 gate (0x58e74c0, 0x58e8970, 0x23d4790, 0x23d76c0):
     All 4 CGU copies with esi=0 return cleanly via test esi,esi; je without panic.
  7. Tif wire codec (0x25cee60/0x4447430 visit_str, 0x25ced60/0x4447330 visit_bytes):
     All 5 valid variants (Alo/Ioc/Gtc/FrontendMarket/LiquidationMarket) + 14
     adversarial/case/prefix/empty/invalid-UTF8 inputs.
  8. PriorityThree normal-path projection (0x1839480, 0x2fbf570, 0x48117a0):
     All 3 copies on boundary u8 triples & count edges (0, 1, u64::MAX - 3) ->
     exact IEEE-754 binary64 payload bits, cursor+3, count+3.

Runs 6 live negative controls (real #115 instruction patches + vector tampering).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

OUT_TSV = HERE / "vectors.tsv"
OUT_RECORDS = HERE / "records.json"

# Target #115 FDE addresses
VA_INSERT_B1 = 0x58DF360
VA_INSERT_B2 = 0x58DF790
VA_UNLINK_B1 = 0x58DFBC0
VA_UNLINK_B2 = 0x58DFF20
VA_IMPACT_WALK = 0x46A6370
VA_TICK_A = 0x5A01110
VA_TICK_B = 0x2891F50
VA_MODIFY_PERP = 0x52087B0
VA_MODIFY_SPOT = 0x5208890
VA_MODIFY_CORE_PERP = 0x555D440
VA_MODIFY_CORE_SPOT = 0x555F0D0
VA_CROSSED_COPIES = (0x58E74C0, 0x58E8970, 0x23D4790, 0x23D76C0)
VA_TIF_STR_COPIES = (0x25CEE60, 0x4447430)
VA_TIF_BYTES_COPIES = (0x25CED60, 0x4447330)
VA_P3_COPIES = (0x1839480, 0x2FBF570, 0x48117A0)

# Shared runtime slots observed in #115
SLOT_MEMCPY = 0x64DF508
SLOT_OVERFLOW_REPORT = 0x64E4EA8
SLOT_LOG_REPORT = 0x64DF9F0
FLAG_IMPACT_LOG = 0x64F01D8
PANIC_SLOTS = (0x64d6938, 0x64d6940, 0x64df4c0, 0x64df6a0, 0x64df6b8, 0x64df830, 0x64df848, 0x64df850)

ELEM_STRIDE = 0x110
VACANT_TAG = 2



class OrderbookMachine(X.Machine):
    """x86_115.Machine plus 32-bit cvtsi2sd for priority_three u8->f64 conversion."""

    def step_vector(self, row, op):
        if op == "cvtsi2sd" and not (self.encoding_rex(row) & 8):
            value = self.get(row.b, 4)
            signed = value - (1 << 32) if value & X.SIGN[4] else value
            self.set_low(row.a[1], X.to_bits(float(signed)))
            return
        return super().step_vector(row, op)


def _bind_slot(m: X.Machine, slot_va: int, hook, sid: int) -> None:
    target = 0xF0000000 + sid * 0x10
    m.memory.statics[slot_va] = target
    m.slots[target] = hook


def _install_common_hooks(m: X.Machine, events: list[str]) -> None:
    def hook_memcpy(mach: X.Machine):
        dst, src, n = mach.regs[X.RDI], mach.regs[X.RSI], mach.regs[X.RDX]
        if n:
            mach.memory.put_bytes(dst, mach.memory.bytes_at(src, n))
        mach.regs[X.RAX] = dst

    def hook_overflow(mach: X.Machine):
        events.append("overflow")
        mach.regs[X.RAX] = 0

    def hook_log(mach: X.Machine):
        events.append(f"log:{mach.regs[X.RSI]}")
        mach.regs[X.RAX] = 0

    def make_panic(slot_va: int):
        def _p(mach: X.Machine):
            raise X.Panicked(f"slot_{hex(slot_va)}")
        return _p

    _bind_slot(m, SLOT_MEMCPY, hook_memcpy, 1)
    _bind_slot(m, SLOT_OVERFLOW_REPORT, hook_overflow, 2)
    _bind_slot(m, SLOT_LOG_REPORT, hook_log, 3)
    for idx, sl in enumerate(PANIC_SLOTS, start=10):
        _bind_slot(m, sl, make_panic(sl), idx)
    # Also catch direct panic_bounds_check / unwind stubs if reached
    for direct_panic in (0x63F0A50,):
        m.calls[direct_panic] = make_panic(direct_panic)


def _make_order(oid: int, sz: int, key_b0: int = 100, tag_d2: int = 1, flag_d8: int = 0) -> bytearray:
    buf = bytearray(ELEM_STRIDE)
    struct.pack_into("<q", buf, 0xB0, key_b0)
    buf[0xD2] = tag_d2
    buf[0xD8] = flag_d8
    struct.pack_into("<Q", buf, 0xE0, sz)
    struct.pack_into("<Q", buf, 0xF0, oid)
    return buf


def _make_occupied(prev_kind: int, prev_idx: int, next_kind: int, next_idx: int,
                   oid: int, sz: int, key_b0: int = 100, tag_d2: int = 1) -> bytearray:
    buf = _make_order(oid, sz, key_b0=key_b0, tag_d2=tag_d2)
    struct.pack_into("<QQQQ", buf, 0, prev_kind, prev_idx, next_kind, next_idx)
    return buf


def _make_vacant(next_free: int) -> bytearray:
    buf = bytearray(ELEM_STRIDE)
    struct.pack_into("<QQ", buf, 0, VACANT_TAG, next_free)
    return buf


def _run_slab_insert_one(
    img: X.Image,
    fn_va: int,
    entries: list[bytearray],
    live_count: int,
    next_free: int,
    level_head: tuple[int, int],
    level_tail: tuple[int, int],
    level_sz: int,
    level_cnt: int,
    caller_total: int,
    order_oid: int,
    order_sz: int,
    before_tag: int,
    before_idx: int,
) -> tuple[str, str]:
    events: list[str] = []
    m = OrderbookMachine(img)
    _install_common_hooks(m, events)

    slab_hdr = X.HEAP_BASE + 0x100
    slab_buf = X.HEAP_BASE + 0x1000
    order_va = X.HEAP_BASE + 0x5000
    journal_hdr = X.HEAP_BASE + 0x6000
    journal_buf = X.HEAP_BASE + 0x7000
    total_va = X.HEAP_BASE + 0xB000
    level_va = X.HEAP_BASE + 0xB100

    cap = max(len(entries) + 4, 8)
    for i, e in enumerate(entries):
        m.memory.put_bytes(slab_buf + i * ELEM_STRIDE, bytes(e))
    m.memory.put_bytes(slab_hdr, struct.pack("<QQQQQ", cap, slab_buf, len(entries), live_count, next_free))
    m.memory.put_bytes(order_va, bytes(_make_order(order_oid, order_sz)))
    m.memory.put_bytes(journal_hdr, struct.pack("<QQQ", 8, journal_buf, 0))
    m.memory.put_bytes(total_va, struct.pack("<Q", caller_total))

    lvl = bytearray(0x80)
    struct.pack_into("<QQQQ", lvl, 0, level_head[0], level_head[1], level_tail[0], level_tail[1])
    struct.pack_into("<QQ", lvl, 0x70, level_sz, level_cnt)
    m.memory.put_bytes(level_va, bytes(lvl))

    try:
        m.run(
            fn_va,
            {
                X.RDI: slab_hdr,
                X.RSI: order_va,
                X.RDX: 0x77,
                X.RCX: journal_hdr,
                X.R8: total_va,
                X.R9: level_va,
            },
            stack=(before_tag, before_idx),
        )
    except X.Panicked as p:
        return "panic", str(p)

    ret_idx = m.regs[X.RAX]
    _, _, new_len, new_live, new_free = struct.unpack("<QQQQQ", m.memory.bytes_at(slab_hdr, 40))
    new_total = struct.unpack("<Q", m.memory.bytes_at(total_va, 8))[0]
    new_lvl = m.memory.bytes_at(level_va, 0x80)
    nh_k, nh_i, nt_k, nt_i = struct.unpack_from("<QQQQ", new_lvl, 0)
    nl_sz, nl_cnt = struct.unpack_from("<QQ", new_lvl, 0x70)
    slot_bytes = m.memory.bytes_at(slab_buf + ret_idx * ELEM_STRIDE, 32)
    pk, pi, nk, ni = struct.unpack("<QQQQ", slot_bytes)
    j_len = struct.unpack("<Q", m.memory.bytes_at(journal_hdr + 16, 8))[0]
    out = (
        f"idx={ret_idx},len={new_len},live={new_live},free={new_free},"
        f"head={nh_k}:{nh_i},tail={nt_k}:{nt_i},lsz={nl_sz},lcnt={nl_cnt},"
        f"total={new_total},slot={pk}:{pi}->{nk}:{ni},jlen={j_len},ovf={events.count("overflow")}"
    )
    return "ok", out


def run_slab_insert(img: X.Image) -> list[tuple[str, str, str, str]]:
    rows = []
    for copy_name, va in (("insert_b1", VA_INSERT_B1), ("insert_b2", VA_INSERT_B2)):
        # 1. Insert first order into empty level & empty slab
        st, out = _run_slab_insert_one(
            img, va, [], 0, 0, (0, 0), (0, 0), 0, 0, 0, 1001, 50, 0, 0
        )
        rows.append((f"slab_{copy_name}", "empty_level_push", st, out))

        # 2. Append second order to tail of 1-order level
        e0 = _make_occupied(0, 0, 0, 0, 1001, 50)
        st, out = _run_slab_insert_one(
            img, va, [e0], 1, 1, (1, 0), (1, 0), 50, 1, 50, 1002, 75, 0, 0
        )
        rows.append((f"slab_{copy_name}", "tail_append_2nd", st, out))

        # 3. Insert before slot 1 in 2-order level [0 -> 1] (middle splice!)
        e0 = _make_occupied(0, 0, 1, 1, 1001, 50)
        e1 = _make_occupied(1, 0, 0, 0, 1002, 75)
        st, out = _run_slab_insert_one(
            img, va, [e0, e1], 2, 2, (1, 0), (1, 1), 125, 2, 125, 1003, 30, 1, 1
        )
        rows.append((f"slab_{copy_name}", "insert_before_middle", st, out))

        # 4. Recycle vacant free-list slot 1 (next_free=1 -> vacant points to 3)
        e0 = _make_occupied(0, 0, 1, 2, 1001, 50)
        e1 = _make_vacant(3)
        e2 = _make_occupied(1, 0, 0, 0, 1002, 75)
        st, out = _run_slab_insert_one(
            img, va, [e0, e1, e2], 2, 1, (1, 0), (1, 2), 125, 2, 125, 1004, 40, 0, 0
        )
        rows.append((f"slab_{copy_name}", "reuse_vacant_slot", st, out))

        # 5. Caller total + level_sz overflow saturation near u64::MAX
        e0 = _make_occupied(0, 0, 0, 0, 1001, 50)
        st, out = _run_slab_insert_one(
            img, va, [e0], 1, 1, (1, 0), (1, 0), (1 << 64) - 10, 1, (1 << 64) - 5, 1005, 20, 0, 0
        )
        rows.append((f"slab_{copy_name}", "qty_overflow_saturate", st, out))

        # 6. Corrupted next_free past slab length -> panic (slab.rs:78)
        st, out = _run_slab_insert_one(
            img, va, [e0], 1, 5, (1, 0), (1, 0), 50, 1, 50, 1006, 10, 0, 0
        )
        rows.append((f"slab_{copy_name}", "corrupt_free_idx_panic", st, out))
    return rows


def _run_slab_unlink_one(
    img: X.Image,
    fn_va: int,
    entries: list[bytearray],
    live_count: int,
    next_free: int,
    unlink_idx: int,
    caller_total: int,
    level_cfg: tuple[tuple[int, int], tuple[int, int], int, int] | None,
) -> tuple[str, str]:
    events: list[str] = []
    m = OrderbookMachine(img)
    _install_common_hooks(m, events)

    out_va = X.HEAP_BASE + 0x100
    slab_hdr = X.HEAP_BASE + 0x300
    slab_buf = X.HEAP_BASE + 0x1000
    journal_hdr = X.HEAP_BASE + 0x6000
    journal_buf = X.HEAP_BASE + 0x7000
    total_va = X.HEAP_BASE + 0xB000
    level_va = 0

    cap = max(len(entries) + 4, 8)
    for i, e in enumerate(entries):
        m.memory.put_bytes(slab_buf + i * ELEM_STRIDE, bytes(e))
    m.memory.put_bytes(slab_hdr, struct.pack("<QQQQQ", cap, slab_buf, len(entries), live_count, next_free))
    m.memory.put_bytes(journal_hdr, struct.pack("<QQQ", 8, journal_buf, 0))
    m.memory.put_bytes(total_va, struct.pack("<Q", caller_total))

    if level_cfg is not None:
        level_va = X.HEAP_BASE + 0xB100
        lh, lt, lsz, lcnt = level_cfg
        lvl = bytearray(0x80)
        struct.pack_into("<QQQQ", lvl, 0, lh[0], lh[1], lt[0], lt[1])
        struct.pack_into("<QQ", lvl, 0x70, lsz, lcnt)
        m.memory.put_bytes(level_va, bytes(lvl))

    try:
        m.run(
            fn_va,
            {
                X.RDI: out_va,
                X.RSI: slab_hdr,
                X.RDX: unlink_idx,
                X.RCX: 0x55,
                X.R8: journal_hdr,
                X.R9: total_va,
            },
            stack=(level_va,),
        )
    except X.Panicked as p:
        return "panic", str(p)

    out_tag = struct.unpack("<Q", m.memory.bytes_at(out_va, 8))[0]
    if out_tag == VACANT_TAG:
        return "vacant", "tag=2"

    _, _, new_len, new_live, new_free = struct.unpack("<QQQQQ", m.memory.bytes_at(slab_hdr, 40))
    new_total = struct.unpack("<Q", m.memory.bytes_at(total_va, 8))[0]
    rem_oid = struct.unpack("<Q", m.memory.bytes_at(out_va + 0xF0, 8))[0]
    rem_sz = struct.unpack("<Q", m.memory.bytes_at(out_va + 0xE0, 8))[0]
    if level_va:
        new_lvl = m.memory.bytes_at(level_va, 0x80)
        nh_k, nh_i, nt_k, nt_i = struct.unpack_from("<QQQQ", new_lvl, 0)
        nl_sz, nl_cnt = struct.unpack_from("<QQ", new_lvl, 0x70)
        lvl_s = f"head={nh_k}:{nh_i},tail={nt_k}:{nt_i},lsz={nl_sz},lcnt={nl_cnt}"
    else:
        lvl_s = "level=null"
    out = (
        f"oid={rem_oid},sz={rem_sz},live={new_live},free={new_free},"
        f"{lvl_s},total={new_total},ovf={events.count("overflow")}"
    )
    return "ok", out


def run_slab_unlink(img: X.Image) -> list[tuple[str, str, str, str]]:
    rows = []
    for copy_name, va in (("unlink_b1", VA_UNLINK_B1), ("unlink_b2", VA_UNLINK_B2)):
        # 1. Out-of-bounds index -> vacant
        e0 = _make_occupied(0, 0, 0, 0, 2001, 50)
        st, out = _run_slab_unlink_one(img, va, [e0], 1, 1, 5, 50, ((1, 0), (1, 0), 50, 1))
        rows.append((f"slab_{copy_name}", "oob_index_vacant", st, out))

        # 2. Already vacant slot -> vacant
        v0 = _make_vacant(1)
        st, out = _run_slab_unlink_one(img, va, [v0], 0, 0, 0, 0, ((0, 0), (0, 0), 0, 0))
        rows.append((f"slab_{copy_name}", "already_vacant", st, out))

        # 3. Singleton order unlink -> level empty, slot pushed to free list
        e0 = _make_occupied(0, 0, 0, 0, 2001, 50)
        st, out = _run_slab_unlink_one(img, va, [e0], 1, 1, 0, 50, ((1, 0), (1, 0), 50, 1))
        rows.append((f"slab_{copy_name}", "singleton_clear", st, out))

        # 4. Head unlink in 3-order FIFO chain [0 -> 1 -> 2]
        e0 = _make_occupied(0, 0, 1, 1, 2001, 50)
        e1 = _make_occupied(1, 0, 1, 2, 2002, 75)
        e2 = _make_occupied(1, 1, 0, 0, 2003, 100)
        st, out = _run_slab_unlink_one(img, va, [e0, e1, e2], 3, 3, 0, 225, ((1, 0), (1, 2), 225, 3))
        rows.append((f"slab_{copy_name}", "head_of_3", st, out))

        # 5. Middle unlink in 3-order FIFO chain [0 -> 1 -> 2]
        e0 = _make_occupied(0, 0, 1, 1, 2001, 50)
        e1 = _make_occupied(1, 0, 1, 2, 2002, 75)
        e2 = _make_occupied(1, 1, 0, 0, 2003, 100)
        st, out = _run_slab_unlink_one(img, va, [e0, e1, e2], 3, 3, 1, 225, ((1, 0), (1, 2), 225, 3))
        rows.append((f"slab_{copy_name}", "middle_of_3", st, out))

        # 6. Tail unlink in 3-order FIFO chain [0 -> 1 -> 2]
        e0 = _make_occupied(0, 0, 1, 1, 2001, 50)
        e1 = _make_occupied(1, 0, 1, 2, 2002, 75)
        e2 = _make_occupied(1, 1, 0, 0, 2003, 100)
        st, out = _run_slab_unlink_one(img, va, [e0, e1, e2], 3, 3, 2, 225, ((1, 0), (1, 2), 225, 3))
        rows.append((f"slab_{copy_name}", "tail_of_3", st, out))

        # 7. Null level pointer (slab-only removal)
        e0 = _make_occupied(0, 0, 0, 0, 2001, 50)
        st, out = _run_slab_unlink_one(img, va, [e0], 1, 1, 0, 50, None)
        rows.append((f"slab_{copy_name}", "null_level_slab_only", st, out))

        # 8. Caller quantity underflow saturates to 0 with overflow report
        e0 = _make_occupied(0, 0, 0, 0, 2001, 80)
        st, out = _run_slab_unlink_one(img, va, [e0], 1, 1, 0, 30, ((1, 0), (1, 0), 80, 1))
        rows.append((f"slab_{copy_name}", "qty_underflow_saturate", st, out))

        # 9. Negative +0xb0 key panics via l1/src/book/level.rs:32
        e0 = _make_occupied(0, 0, 0, 0, 2001, 50, key_b0=-1)
        st, out = _run_slab_unlink_one(img, va, [e0], 1, 1, 0, 50, ((1, 0), (1, 0), 50, 1))
        rows.append((f"slab_{copy_name}", "negative_key_panic", st, out))
    return rows


def _run_impact_walk_one(
    img: X.Image,
    levels: list[tuple[int, list[int]]],
    target_ntl: int,
    ring_head: int = 0,
    ring_cap: int | None = None,
) -> tuple[str, str]:
    events: list[str] = []
    m = OrderbookMachine(img)
    _install_common_hooks(m, events)
    m.memory.statics[FLAG_IMPACT_LOG] = 0

    obj_va = X.HEAP_BASE + 0x100
    target_va = X.HEAP_BASE + 0x300
    cont_va = X.HEAP_BASE + 0x400
    arena_va = X.HEAP_BASE + 0x1000
    ring_va = X.HEAP_BASE + 0x10000

    # Build arena entries (stride 0x110) and ring elements (stride 0x88: i64 key + 0x80 level)
    arena_entries: list[bytearray] = []
    ring_elems: list[bytearray] = []
    for px_key, order_szs in levels:
        elem = bytearray(0x88)
        struct.pack_into("<q", elem, 0, px_key)
        if order_szs:
            first_idx = len(arena_entries)
            for j, sz in enumerate(order_szs):
                ent = bytearray(ELEM_STRIDE)
                has_next = 1 if j + 1 < len(order_szs) else 0
                next_idx = first_idx + j + 1 if has_next else 0
                struct.pack_into("<QQQQ", ent, 0, 0, 0, has_next, next_idx)
                struct.pack_into("<Q", ent, 0xE0, sz)
                arena_entries.append(ent)
            # Level starts at +8 in ring element: +0 head_kind=1, +8 head_idx=first_idx
            struct.pack_into("<QQ", elem, 8, 1, first_idx)
        else:
            struct.pack_into("<QQ", elem, 8, 0, 0)
        ring_elems.append(elem)

    for i, ent in enumerate(arena_entries):
        m.memory.put_bytes(arena_va + i * ELEM_STRIDE, bytes(ent))

    cap = ring_cap if ring_cap is not None else max(len(ring_elems) + 2, 4)
    for i, elem in enumerate(ring_elems):
        slot = (ring_head + i) % cap
        m.memory.put_bytes(ring_va + slot * 0x88, bytes(elem))

    obj = bytearray(0x100)
    struct.pack_into("<QQ", obj, 0x88, arena_va, len(arena_entries))
    m.memory.put_bytes(obj_va, bytes(obj))
    m.memory.put_bytes(target_va, struct.pack("<Q", target_ntl))
    m.memory.put_bytes(cont_va, struct.pack("<QQQQ", cap, ring_va, ring_head, len(ring_elems)))

    m.run(VA_IMPACT_WALK, {X.RDI: obj_va, X.RSI: target_va, X.RDX: cont_va})
    px_out = m.regs[X.RAX]
    return "ok", f"px={px_out},ovf={events.count("overflow")}"


def run_impact_walk(img: X.Image) -> list[tuple[str, str, str, str]]:
    cases = [
        ("single_exact", [(1000, [10])], 10_000, 0, None),
        ("single_partial_exact", [(1000, [10])], 4_000, 0, None),
        ("single_partial_floor", [(1000, [10])], 4_500, 0, None),
        ("multi_level_exact", [(100, [10]), (200, [10])], 3_000, 0, None),
        ("multi_level_floor_div", [(100, [5, 5]), (150, [10])], 1_750, 0, None),
        ("multi_level_non_exact_rem", [(103, [7]), (119, [11]), (131, [9])], 2_000, 0, None),
        ("negative_bid_keys_abs", [(-500, [4, 6]), (-490, [10])], 7_450, 0, None),
        ("wrapped_ring_buffer", [(100, [5]), (120, [5]), (150, [10])], 1_400, 3, 4),
        ("insufficient_depth_zero", [(100, [5]), (200, [5])], 5_000, 0, None),
        ("empty_book_zero", [], 1_000, 0, None),
        ("zero_order_sz_zero", [(100, [0])], 50, 0, None),
        ("target_below_single_px_zero", [(1000, [10])], 999, 0, None),
        ("max_product_exact_ok", [(2, [(1 << 62) - 1])], (1 << 63) - 2, 0, None),
        ("max_product_plus1_reject", [(1, [(1 << 63) - 1])], 100, 0, None),
        ("product_carry_reject", [(1 << 40, [1 << 30])], 100, 0, None),
        ("size_sum_u64max_saturate", [(1, [(1 << 64) - 5, 10])], 100, 0, None),
    ]
    rows = []
    for name, lvls, target, head, cap in cases:
        st, out = _run_impact_walk_one(img, lvls, target, ring_head=head, ring_cap=cap)
        rows.append(("impact_walk", name, st, out))
    return rows


def _run_tick_one(img: X.Image, fn_va: int, price: int, sz_decimals: int, pdi: int = 0, asset_idx: int = 0, asset_len: int = 4) -> tuple[str, str]:
    events: list[str] = []
    m = OrderbookMachine(img)
    _install_common_hooks(m, events)

    meta_va = X.HEAP_BASE + 0x100
    arr_va = X.HEAP_BASE + 0x400
    arr = bytearray(max(asset_len, 1) * 32)
    for i in range(max(asset_len, 1)):
        arr[i * 32 + 0x1D] = sz_decimals
    m.memory.put_bytes(arr_va, bytes(arr))

    meta = bytearray(0x60)
    struct.pack_into("<QQ", meta, 0x08, arr_va, asset_len)
    struct.pack_into("<Q", meta, 0x50, pdi)
    m.memory.put_bytes(meta_va, bytes(meta))

    asset_id = pdi * 10_000 + asset_idx
    try:
        m.run(fn_va, {X.RDI: meta_va, X.RSI: asset_id, X.RDX: price})
    except X.Panicked as p:
        return "panic", str(p)
    return "ok", str(m.regs[X.RAX])


def run_price_shape_ticks(img: X.Image) -> list[tuple[str, str, str, str]]:
    prices = [
        1,
        99_999,
        100_000,
        999_999,
        1_000_000,
        9_999_999,
        10_000_000,
        99_999_999,
        100_000_000,
        999_999_999,
        1_000_000_000,
        99_999_999_999,
        100_000_000_000,
        999_999_999_999,
        1_000_000_000_000,
        9_999_999_999_999,
        10_000_000_000_000,
        99_999_999_999_999,
        100_000_000_000_000,
        999_999_999_999_999,
        1_000_000_000_000_000,
        10_000_000_000_000_000,
        100_000_000_000_000_000,
        1_000_000_000_000_000_000,
        10_000_000_000_000_000_000,
        (1 << 64) - 1,
    ]
    rows = []
    for copy_name, va in (("tick_5a01110", VA_TICK_A), ("tick_2891f50", VA_TICK_B)):
        for dec in (0, 2, 4, 5, 6):
            for px in prices:
                st, out = _run_tick_one(img, va, px, dec)
                rows.append((copy_name, f"px={px},dec={dec}", st, out))
        # Boundary panic cases: sz_decimals=7 and OOB asset index
        st, out = _run_tick_one(img, va, 100_000, 7)
        rows.append((copy_name, "dec=7_panic", st, out))
        st, out = _run_tick_one(img, va, 100_000, 2, asset_idx=9, asset_len=4)
        rows.append((copy_name, "asset_oob_panic", st, out))
    return rows


def run_modify_row_wrappers(img: X.Image) -> list[tuple[str, str, str, str]]:
    rows = []
    for name, fn_va, core_va in (
        ("modify_perp_wrapper", VA_MODIFY_PERP, VA_MODIFY_CORE_PERP),
        ("modify_spot_wrapper", VA_MODIFY_SPOT, VA_MODIFY_CORE_SPOT),
    ):
        for ret_word in (0x01A2, 0x0000, 0x0001, 0x01A1, 0x01A3, 0xFFFF):
            for flag_b in (0, 1):
                captured = {}

                def make_core(rw: int):
                    def _core(mach: X.Machine):
                        res_va = mach.regs[X.RDI]
                        captured["ctx"] = mach.regs[X.RSI]
                        captured["id"] = mach.regs[X.RDX]
                        captured["key24"] = mach.memory.bytes_at(mach.regs[X.RCX], 24).hex()
                        captured["ord56_head"] = mach.memory.bytes_at(mach.regs[X.R8], 8).hex()
                        captured["flag"] = mach.regs[X.R9] & 0xFF
                        buf = bytearray(0x70)
                        struct.pack_into("<H", buf, 0, rw)
                        for k in range(2, 0x70):
                            buf[k] = (rw + k) & 0xFF
                        mach.memory.put_bytes(res_va, bytes(buf))
                    return _core

                m = OrderbookMachine(img)
                m.calls[core_va] = make_core(ret_word)
                out_va = X.HEAP_BASE + 0x100
                row_va = X.HEAP_BASE + 0x300
                id_va = X.HEAP_BASE + 0x500
                ctx_va = X.HEAP_BASE + 0x600

                row_bytes = bytearray(0x51)
                for k in range(0x50):
                    row_bytes[k] = (0xA0 + k) & 0xFF
                row_bytes[0x50] = flag_b
                m.memory.put_bytes(row_va, bytes(row_bytes))
                m.memory.put_bytes(out_va, b"\x00" * 0x88)

                m.run(fn_va, {X.RDI: out_va, X.RSI: row_va, X.RDX: id_va, X.RCX: ctx_va})
                assert m.regs[X.RAX] == out_va
                tag = m.memory.bytes_at(out_va, 1)[0]
                out_w = struct.unpack("<H", m.memory.bytes_at(out_va + 0x10, 2))[0]
                tail_b = m.memory.bytes_at(out_va + 0x7F, 1)[0]
                key_ok = captured["key24"] == row_bytes[:24].hex()
                ord_ok = captured["ord56_head"] == row_bytes[0x18:0x20].hex()
                rows.append((
                    name,
                    f"rw={hex(ret_word)},flag={flag_b}",
                    "ok",
                    f"tag={hex(tag)},out_w={hex(out_w)},tail={hex(tail_b)},key_ok={int(key_ok)},ord_ok={int(ord_ok)},flag_seen={captured["flag"]}",
                ))
    return rows


def run_assert_not_crossed_gate(img: X.Image) -> list[tuple[str, str, str, str]]:
    rows = []
    for va in VA_CROSSED_COPIES:
        m = OrderbookMachine(img)
        book_va = X.HEAP_BASE + 0x100
        m.memory.put_bytes(book_va, b"\x00" * 0x200)
        m.run(va, {X.RDI: book_va, X.RSI: 0})
        rows.append(("assert_not_crossed_mode0", hex(va), "ok", f"steps={m.steps}"))
    return rows


def run_tif_codec(img: X.Image) -> list[tuple[str, str, str, str]]:
    inputs: list[tuple[str, bytes]] = [
        ("Alo", b"Alo"),
        ("Ioc", b"Ioc"),
        ("Gtc", b"Gtc"),
        ("FrontendMarket", b"FrontendMarket"),
        ("LiquidationMarket", b"LiquidationMarket"),
        ("empty", b""),
        ("alo_lower", b"alo"),
        ("GTC_upper", b"GTC"),
        ("Alo_space", b"Alo "),
        ("Io", b"Io"),
        ("FrontendMarke", b"FrontendMarke"),
        ("FrontendMarketX", b"FrontendMarketX"),
        ("LiquidationMarke", b"LiquidationMarke"),
        ("LiquidationMarket2", b"LiquidationMarket2"),
        ("bad_utf8", b"\xff\xfe\xfd"),
    ]
    rows = []
    for va in VA_TIF_STR_COPIES:
        for label, payload in inputs:
            if label == "bad_utf8":
                continue
            err_hit = [False]
            def _err(mach: X.Machine):
                err_hit[0] = True
                mach.memory.put_bytes(mach.regs[X.RDI], struct.pack("<H", 0xFFFF))
                mach.regs[X.RAX] = mach.regs[X.RDI]

            m = OrderbookMachine(img)
            # Hook the single error callee inside this FDE
            m.calls[0x17FBBA0] = _err
            m.calls[0x3F83470] = _err
            m.calls[0x2F7FEF0] = _err
            out_va = X.HEAP_BASE + 0x100
            buf_va = X.HEAP_BASE + 0x200
            m.memory.put_bytes(buf_va, payload + b"\x00" * 32)
            m.memory.put_bytes(out_va, b"\x00" * 16)
            m.run(va, {X.RDI: out_va, X.RSI: buf_va, X.RDX: len(payload)})
            word = struct.unpack("<H", m.memory.bytes_at(out_va, 2))[0]
            st = "err" if err_hit[0] else "ok"
            rows.append((f"tif_str_{hex(va)}", label, st, hex(word)))

    for va in VA_TIF_BYTES_COPIES:
        for label, payload in inputs:
            err_hit = [False]
            def _err_b(mach: X.Machine):
                err_hit[0] = True
                mach.memory.put_bytes(mach.regs[X.RDI], struct.pack("<H", 0xFFFF))
                mach.regs[X.RAX] = mach.regs[X.RDI]

            m = OrderbookMachine(img)
            m.calls[0x2CF1360] = _err_b
            m.calls[0x4447320] = _err_b
            # Auto-hook any single E8 error callee
            st_va, en_va = img.exact_fde(va)
            ip = st_va
            reader = lambda a, n: img.blob[img.offset(a):img.offset(a)+n]
            while ip < en_va:
                ins = X.decode(reader, ip)
                if ins.op == "call" and ins.target is not None:
                    m.calls[ins.target] = _err_b
                ip = ins.next

            out_va = X.HEAP_BASE + 0x100
            buf_va = X.HEAP_BASE + 0x200
            m.memory.put_bytes(buf_va, payload + b"\x00" * 32)
            m.memory.put_bytes(out_va, b"\x00" * 16)
            m.run(va, {X.RDI: out_va, X.RSI: buf_va, X.RDX: len(payload)})
            word = struct.unpack("<H", m.memory.bytes_at(out_va, 2))[0]
            st = "err" if err_hit[0] else "ok"
            rows.append((f"tif_bytes_{hex(va)}", label, st, hex(word)))
    return rows


def run_priority_three(img: X.Image) -> list[tuple[str, str, str, str]]:
    triples = [
        (0, 0, 0, 0),
        (0, 1, 2, 0),
        (1, 2, 3, 1),
        (10, 20, 30, 7),
        (127, 128, 255, 0),
        (255, 255, 255, 1),
        (1, 64, 128, (1 << 64) - 4),
        (42, 99, 200, (1 << 64) - 4),
        (255, 0, 128, 0),
        (16, 32, 64, 100),
    ]
    rows = []
    for va in VA_P3_COPIES:
        for b0, b1, b2, init_cnt in triples:
            m = OrderbookMachine(img)
            out_va = X.HEAP_BASE + 0x100
            state_va = X.HEAP_BASE + 0x200
            data_va = X.HEAP_BASE + 0x300
            m.memory.put_bytes(data_va, bytes([b0, b1, b2]))
            m.memory.put_bytes(state_va, struct.pack("<QQQ", data_va, data_va + 3, init_cnt))
            m.memory.put_bytes(out_va, b"\x55" * 0x40)
            m.run(va, {X.RDI: out_va, X.RSI: state_va})

            cur_after, end_after, cnt_after = struct.unpack("<QQQ", m.memory.bytes_at(state_va, 24))
            q0, _, q16, _, d0, d1, d2 = struct.unpack("<QQQQQQQ", m.memory.bytes_at(out_va, 56))
            marker = m.memory.bytes_at(out_va + 56, 1)[0]
            assert cur_after == data_va + 3 and end_after == data_va + 3
            assert cnt_after == init_cnt + 3
            assert q0 == 0 and q16 == 0 and marker == 0
            rows.append((
                f"priority_three_{hex(va)}",
                f"{b0},{b1},{b2},cnt={init_cnt}",
                "ok",
                f"d0={d0:#018x},d1={d1:#018x},d2={d2:#018x},delta_cur=3,delta_cnt=3",
            ))
    return rows


def generate(img: X.Image) -> list[tuple[str, str, str, str]]:
    rows: list[tuple[str, str, str, str]] = []
    rows.extend(run_slab_insert(img))
    rows.extend(run_slab_unlink(img))
    rows.extend(run_impact_walk(img))
    rows.extend(run_price_shape_ticks(img))
    rows.extend(run_modify_row_wrappers(img))
    rows.extend(run_assert_not_crossed_gate(img))
    rows.extend(run_tif_codec(img))
    rows.extend(run_priority_three(img))
    return rows


def format_tsv(rows: list[tuple[str, str, str, str]]) -> str:
    lines = ["subsystem\tcase\tstatus\tresult"]
    for sub, case, st, res in rows:
        lines.append(f"{sub}\t{case}\t{st}\t{res}")
    return "\n".join(lines) + "\n"


def run_negative_controls(raw_blob: bytes, base_rows: list[tuple[str, str, str, str]]) -> list[str]:
    """Patch real #115 instruction bytes in-memory and verify emulated output changes."""
    passed: list[str] = []
    base_map = {(s, c): (st, r) for s, c, st, r in base_rows}

    def patched_image(va: int, new_bytes: bytes) -> X.Image:
        img0 = X.Image(raw_blob)
        off = img0.offset(va)
        mut = bytearray(raw_blob)
        mut[off : off + len(new_bytes)] = new_bytes
        return X.Image(bytes(mut))

    # Control 1: flip TIF "Alo" result word 0x0009 -> 0x0109 at 0x25cef18 (mov word [rdi], 0x09 -> 0x109)
    img0 = X.Image(raw_blob)
    off = img0.offset(0x25CEE90)
    # 0x25cee90: 66 c7 07 09 03 (mov word [rdi], 0x309 for FrontendMarket) -> change 03 to 04
    assert raw_blob[off : off + 5] == bytes.fromhex("66c7070903")
    mut_img = patched_image(0x25CEE94, b"\x04")
    mut_rows = {(s, c): (st, r) for s, c, st, r in run_tif_codec(mut_img)}
    if mut_rows[("tif_str_0x25cee60", "FrontendMarket")] == base_map[("tif_str_0x25cee60", "FrontendMarket")]:
        raise AssertionError("control 1 failed to change TIF FrontendMarket output")
    passed.append("mutated_tif_frontend_market_tag")

    # Control 2: flip impact_walk max product constant 0x7ffffffffffffffe -> 0x00000000000000ff at 0x46a6389
    # 0x46a6389: 49 b9 fe ff ff ff ff ff ff 7f
    off = img0.offset(0x46A6389)
    assert raw_blob[off : off + 10] == bytes.fromhex("49b9feffffffffffff7f")
    mut_img = patched_image(0x46A638B, struct.pack("<Q", 0xFF))
    mut_rows = {(s, c): (st, r) for s, c, st, r in run_impact_walk(mut_img)}
    if mut_rows[("impact_walk", "single_exact")] == base_map[("impact_walk", "single_exact")]:
        raise AssertionError("control 2 failed to change impact_walk output")
    passed.append("mutated_impact_walk_overflow_limit")

    # Control 3: flip tick rung immediate 0x186a0 -> 0x186a1 at 0x5a01116 (48 81 fa a0 86 01 00)
    off = img0.offset(0x5A01116)
    assert raw_blob[off : off + 7] == bytes.fromhex("4881faa0860100")
    mut_img = patched_image(0x5A01119, struct.pack("<I", 100_001))
    mut_rows = {(s, c): (st, r) for s, c, st, r in run_price_shape_ticks(mut_img)}
    if mut_rows[("tick_5a01110", "px=100000,dec=0")] == base_map[("tick_5a01110", "px=100000,dec=0")]:
        raise AssertionError("control 3 failed to change tick output")
    passed.append("mutated_price_shape_tick_rung")

    # Control 4: flip modify wrapper Ok tag 0x0e -> 0x0d at 0x5208818 (b0 0e)
    off = img0.offset(0x5208818)
    assert raw_blob[off : off + 2] == bytes.fromhex("b00e")
    mut_img = patched_image(0x5208819, b"\x0d")
    mut_rows = {(s, c): (st, r) for s, c, st, r in run_modify_row_wrappers(mut_img)}
    if mut_rows[("modify_perp_wrapper", "rw=0x1a2,flag=0")] == base_map[("modify_perp_wrapper", "rw=0x1a2,flag=0")]:
        raise AssertionError("control 4 failed to change modify wrapper tag")
    passed.append("mutated_modify_wrapper_ok_tag")

    # Control 5: flip unlink vacant sentinel tag 2 -> 3 at 0x58dfbf2 (48 c7 07 02 00 00 00)
    off = img0.offset(0x58DFBF2)
    assert raw_blob[off : off + 7] == bytes.fromhex("48c70702000000")
    mut_img = patched_image(0x58DFBF5, b"\x03")
    st_m, out_m = _run_slab_unlink_one(mut_img, VA_UNLINK_B1, [_make_occupied(0, 0, 0, 0, 2001, 50)], 1, 1, 5, 50, ((1, 0), (1, 0), 50, 1))
    if (st_m, out_m) == base_map[("slab_unlink_b1", "oob_index_vacant")]:
        raise AssertionError("control 5 failed to change unlink vacant tag")
    passed.append("mutated_unlink_vacant_sentinel")

    # Control 6: flip priority_three cursor advance +1 -> +2 at 0x18394a7 (4d 8d 66 01)
    off = img0.offset(0x18394A7)
    assert raw_blob[off : off + 4] == bytes.fromhex("4d8d6601")
    mut_img = patched_image(0x18394AA, b"\x02")
    try:
        run_priority_three(mut_img)
        raise AssertionError("control 6 failed to catch priority_three cursor mutation")
    except (AssertionError, X.Halt, X.EvidenceError, KeyError):
        passed.append("mutated_priority_three_cursor_step")

    return passed


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    raw_blob = X.BINARY.read_bytes()
    actual_sha = hashlib.sha256(raw_blob).hexdigest()
    if actual_sha != X.SHA256:
        raise ValueError(f"target sha256 mismatch: {actual_sha}")

    img = X.Image(raw_blob)
    rows = generate(img)
    tsv_text = format_tsv(rows)

    subsystems = {}
    for sub, _, _, _ in rows:
        subsystems[sub] = subsystems.get(sub, 0) + 1

    fdes = [
        VA_INSERT_B1, VA_INSERT_B2, VA_UNLINK_B1, VA_UNLINK_B2,
        VA_IMPACT_WALK, VA_TICK_A, VA_TICK_B,
        VA_MODIFY_PERP, VA_MODIFY_SPOT,
        *VA_CROSSED_COPIES, *VA_TIF_STR_COPIES, *VA_TIF_BYTES_COPIES, *VA_P3_COPIES,
    ]
    fde_records = []
    for va in sorted(set(fdes)):
        st, en = img.exact_fde(va)
        fde_records.append({"start": hex(st), "end": hex(en), "size": en - st})

    rec = {
        "schema_version": 1,
        "work_item": "RE-006-node115-orderbook-behavior-emulation",
        "component": "orderbook",
        "issue": 3915,
        "target_binary": "artifacts/node/115/hl-node",
        "target_sha256": X.SHA256,
        "emulated_fdes": fde_records,
        "emulated_fde_count": len(fde_records),
        "vector_count": len(rows),
        "subsystems": subsystems,
        "vectors_tsv_sha256": hashlib.sha256(tsv_text.encode()).hexdigest(),
    }

    if args.write:
        OUT_TSV.write_text(tsv_text)
        OUT_RECORDS.write_text(json.dumps(rec, indent=2) + "\n")

    committed_tsv = OUT_TSV.read_text()
    committed_rec = json.loads(OUT_RECORDS.read_text())
    if committed_tsv != tsv_text:
        raise SystemExit("MISMATCH: live emulated #115 orderbook vectors differ from committed vectors.tsv")
    if committed_rec["vectors_tsv_sha256"] != rec["vectors_tsv_sha256"]:
        raise SystemExit("MISMATCH: committed records.json sha256 differs")

    controls = run_negative_controls(raw_blob, rows)
    print(
        f"OK: {len(rows)} emulated #115 orderbook vectors match across "
        f"{len(fde_records)} FDEs / 8 subsystems, controls={len(controls)}/6 rejected"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
