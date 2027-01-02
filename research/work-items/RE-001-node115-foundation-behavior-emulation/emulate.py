#!/usr/bin/env python3
"""RE-001 node #115: emulated #115 machine-code differential vectors for foundation (base/*).

Runs pinned node #115 machine code inside the shared offline interpreter tools/x86_115.py
(the binary is never executed; its bytes are read as data after the SHA-256 check in x86_115)
spanning all 6 foundation domains (time, logging, wallets/strings, collections, guards/locking,
and runtime utilities):

  1.  short_string_pack_rec       (0x15472b0,  89 B): recursive u128 packer + bounds & overflow panics
  2.  time::unix_millis           (0x1567990, 168 B): proleptic Gregorian packed date -> u64 ms floor 0
  3.  time::hour_from_secs_of_day (0x1567ad0, 196 B): dual range guard (0xe1000 u8 / 0x15f90 25h window)
  5.  BucketGuard::restart        (0x469b7e0, 217 B): unix_millis / period quotient & field store order
  6.  BucketWindow::new           (0x36738e0, 290 B): 172,800s cap & 365-day YEAR_MILLIS floor
  7.  <&Crate as Debug>::fmt      (0x1534270,  47 B): all 13 workspace crate variant names
  8.  <&PhraseCheckError>::fmt    (0x1544470,  51 B): both error variant names
  9.  <&LogSettings as Debug>     (0x1544270, 508 B): struct name + all 7 field names & byte offsets
  10. <&LockLocation as Debug>    (0x15440e0, 221 B): struct name + both field names & byte offsets
  11. L1Map::OccupiedEntry::get   (0x2425280,  96 B): Large/Small ring dispatch + OOB panic
  12. quorum_policy weight fold   (0x422e280, 387 B): SmallMap sum + strict 3*signed > 2*total u128 + overflow
  13. wallet_result::checked      (0x43d0cc0, 237 B): 4-gate rejection precedence (147/21/96/144) + Ok/Err

    python3 research/work-items/RE-001-node115-foundation-behavior-emulation/emulate.py          # verify
    python3 research/work-items/RE-001-node115-foundation-behavior-emulation/emulate.py --write  # generate
"""
from __future__ import annotations

import datetime
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

OUT = HERE / "vectors.tsv"

VA_SHORT_STRING_PACK = 0x15472B0
VA_TIME_UNIX_MILLIS = 0x1567990
VA_TIME_HOUR = 0x1567AD0
VA_BUCKET_RESTART = 0x469B7E0
VA_BUCKET_WINDOW_NEW = 0x36738E0
VA_CRATE_FMT = 0x1534270
VA_PHRASE_ERR_FMT = 0x1544470
VA_LOG_SETTINGS_FMT = 0x1544270
VA_LOCK_LOCATION_FMT = 0x15440E0
VA_L1_MAP_OCC_GET = 0x2425280
VA_QUORUM_FOLD = 0x422E280
VA_WALLET_CHECK = 0x43D0CC0


def pack_chrono_ymdf(year: int, month: int, day: int) -> int:
    """Pack chrono 0.4 NaiveDate ymdf word: (year << 13) | (ordinal << 4) | flags."""
    if year >= 1:
        is_leap = (year % 4 == 0 and (year % 100 != 0 or year % 400 == 0))
    else:
        y400 = year % 400
        is_leap = (y400 % 4 == 0 and (y400 % 100 != 0 or y400 == 0))
    mdays = [31, 29 if is_leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    ordinal = sum(mdays[: month - 1]) + day
    # Chrono ymdf: bits 13..31 signed year, bits 4..12 ordinal (1..366), bits 0..3 flags (only year/ordinal read by #115)
    return ((year << 13) | (ordinal << 4)) & 0xFFFFFFFF


def pack_ndt(year: int, month: int, day: int, h: int, m: int, s: int, nanos: int) -> bytes:
    ymdf = pack_chrono_ymdf(year, month, day)
    secs = h * 3600 + m * 60 + s
    return struct.pack("<III", ymdf, secs, nanos)


def bind_slot(m: X.Machine, slot_va: int, hook, sid: int) -> int:
    target = 0xF0000000 + sid * 0x10
    m.memory.statics[slot_va] = target
    m.slots[target] = hook
    return target


def run_short_string(img: X.Image) -> list[tuple]:
    rows = []
    cases = [
        (b"", 0),
        (b"a", 0),
        (b"AB", 0),
        (b"xAB", 1),
        (b"xAB", 3),
        (b"BTC", 0),
        (b"USDC-PERP", 0),
        (b"0123456789abcdef", 0),
        (b"\xff" * 16, 0),
        (b"\x01" + b"\x00" * 15, 0),
        (b"\x00" * 15 + b"\x80", 0),
        ("é".encode("utf-8") * 8, 0),
        ("é".encode("utf-8") * 8 + b"\x00", 0),
        (b"\xff" * 17, 1),
        (b"\x00" * 20, 0),
        (b"0123456789abcdefX", 0),   # 17B nonzero -> shl overflow panic
        (b"\x00" * 16 + b"\x01", 0),  # 17th byte nonzero -> shl overflow panic
        (b"abc", 4),                  # idx > len -> bounds check panic
        (b"", 1),                     # idx > len on empty -> bounds check panic
    ]
    for data, idx in cases:
        m = X.Machine(img)
        # Self-recursion slot 0x64e0fe0 points directly to VA_SHORT_STRING_PACK
        m.memory.statics[0x64E0FE0] = VA_SHORT_STRING_PACK
        m.real = frozenset({VA_SHORT_STRING_PACK})
        def hook_bounds(_m):
            raise X.Panicked("bounds_check")
        def hook_overflow(_m):
            raise X.Panicked("shl_overflow")
        bind_slot(m, 0x64DF620, hook_bounds, 1)
        bind_slot(m, 0x64DF870, hook_overflow, 2)
        buf_va = X.HEAP_BASE + 0x100
        m.memory.put_bytes(buf_va, data)
        inp = f"{data.hex()}:{idx}"
        try:
            m.run(VA_SHORT_STRING_PACK, {X.RDI: buf_va, X.RSI: len(data), X.RDX: idx})
            val = (m.regs[X.RDX] << 64) | m.regs[X.RAX]
            rows.append(("short_string_pack_rec", inp, "ok", f"0x{val:x}", ""))
        except X.Panicked as exc:
            rows.append(("short_string_pack_rec", inp, "panic", str(exc), ""))
    return rows


def run_time_unix_millis(img: X.Image) -> list[tuple]:
    rows = []
    cases = [
        (1970, 1, 1, 0, 0, 0, 0),
        (1970, 1, 1, 0, 0, 0, 999_999),
        (1970, 1, 1, 0, 0, 0, 1_000_000),
        (1970, 1, 1, 0, 0, 1, 234_567_890),
        (1969, 12, 31, 23, 59, 59, 999_999_999),
        (1960, 6, 15, 12, 0, 0, 0),
        (1, 1, 1, 0, 0, 0, 0),
        (0, 6, 15, 12, 30, 0, 0),
        (-400, 2, 29, 0, 0, 0, 0),
        (-500, 6, 15, 0, 0, 0, 0),
        (1970, 1, 2, 0, 0, 0, 0),
        (1999, 12, 31, 23, 59, 59, 999_000_000),
        (2000, 2, 29, 12, 0, 0, 500_000_000),
        (2000, 3, 1, 0, 0, 0, 0),
        (2024, 2, 29, 23, 59, 59, 999_999_999),
        (2026, 12, 17, 14, 50, 0, 987_654_321),
        (2038, 1, 19, 3, 14, 7, 999_000_000),
        (2100, 3, 1, 0, 0, 0, 0),
        (2400, 2, 29, 6, 7, 8, 9_000_000),
        (9999, 12, 31, 23, 59, 59, 999_000_000),
    ]
    for y, mo, d, h, mi, s, ns in cases:
        m = X.Machine(img)
        va = X.HEAP_BASE + 0x100
        m.memory.put_bytes(va, pack_ndt(y, mo, d, h, mi, s, ns))
        m.run(VA_TIME_UNIX_MILLIS, {X.RDI: va})
        inp = f"{y}:{mo}:{d}:{h}:{mi}:{s}:{ns}"
        rows.append(("time_unix_millis", inp, "ok", str(m.regs[X.RAX]), ""))
    return rows


def run_time_hour(img: X.Image) -> list[tuple]:
    rows = []
    cases = [
        0, 1, 3599, 3600, 3601, 7199, 7200, 43200,
        82800, 86399, 86400, 89999,
        90000, 90001, 100000, 921599,
        921600, 921601, 1_000_000, 0xFFFFFFFF,
    ]
    for secs in cases:
        m = X.Machine(img)
        tag = {}
        def hook_fmt_err(mm: X.Machine):
            # 0x150d950 called only on the extended-day (>= 0x15f90) path with "hour out of range: " at 0x436682
            tag["extended_day"] = True
            mm.regs[X.RAX] = 0x1111
        def hook_unwrap(mm: X.Machine):
            if tag.get("extended_day"):
                raise X.Panicked("exceeds_extended_day_window")
            raise X.Panicked("exceeds_u8_hour_range")
        m.calls[0x150D950] = hook_fmt_err
        m.memory.statics[0x64E0AC0] = 0xF0000100
        bind_slot(m, 0x64DF6A0, hook_unwrap, 3)
        va = X.HEAP_BASE + 0x100
        m.memory.put_bytes(va, struct.pack("<III", pack_chrono_ymdf(2026, 12, 17), secs, 0))
        try:
            m.run(VA_TIME_HOUR, {X.RDI: va})
            rows.append(("time_hour_from_secs", str(secs), "ok", str(m.regs[X.RAX] & 0xFF), ""))
        except X.Panicked as exc:
            rows.append(("time_hour_from_secs", str(secs), "panic", str(exc), ""))
    return rows


def run_bucket_guard_restart(img: X.Image) -> list[tuple]:
    rows = []
    cases = [
        (1, (1970, 1, 1, 0, 0, 0, 0)),
        (1000, (1970, 1, 1, 0, 0, 0, 999_999_999)),
        (1000, (1970, 1, 1, 0, 0, 1, 0)),
        (60_000, (1969, 12, 31, 23, 59, 59, 0)),
        (60_000, (2026, 12, 17, 14, 50, 0, 0)),
        (60_000, (2026, 12, 17, 14, 50, 59, 999_000_000)),
        (60_000, (2026, 12, 17, 14, 51, 0, 0)),
        (3_600_000, (2026, 12, 17, 14, 59, 59, 999_000_000)),
        (86_400_000, (2024, 2, 29, 23, 59, 59, 999_000_000)),
        (172_800_000, (2026, 12, 17, 0, 0, 0, 0)),
        (0xFFFFFFFFFFFFFFFF, (2026, 12, 17, 14, 50, 0, 0)),
    ]
    for period_ms, ts in cases:
        m = X.Machine(img)
        guard_va = X.HEAP_BASE + 0x100
        now_va = X.HEAP_BASE + 0x200
        m.memory.put_bytes(guard_va, struct.pack("<QQ", 0xCAFE, 0xBEEF))
        m.memory.put_bytes(now_va, pack_ndt(*ts))
        m.run(VA_BUCKET_RESTART, {X.RDI: guard_va, X.RSI: period_ms, X.RDX: now_va})
        bm, lb = struct.unpack("<QQ", m.memory.bytes_at(guard_va, 16))
        inp = f"{period_ms}:{":".join(str(x) for x in ts)}"
        rows.append(("bucket_guard_restart", inp, "ok", f"{bm}:{lb}", ""))
    return rows


def run_bucket_window_new(img: X.Image) -> list[tuple]:
    rows = []
    cases = [
        (1, (1970, 1, 1, 0, 0, 0, 0)),
        (60, (1969, 12, 31, 0, 0, 0, 0)),
        (60, (1970, 6, 1, 0, 0, 0, 0)),
        (60, (1971, 1, 1, 0, 0, 0, 0)),
        (60, (2026, 12, 17, 14, 50, 0, 0)),
        (3600, (2026, 12, 17, 14, 50, 0, 0)),
        (172_800, (1970, 1, 1, 0, 0, 0, 0)),
        (172_800, (2026, 12, 17, 14, 50, 0, 0)),
        (172_801, (2026, 12, 17, 14, 50, 0, 0)),   # capped at 172,800s!
        (1_000_000, (1970, 1, 1, 0, 0, 0, 0)),     # capped at 172,800s & floored by YEAR_MILLIS!
        (0xFFFFFFFFFFFFFFFF, (2026, 12, 17, 14, 50, 0, 0)),
    ]
    for secs, ts in cases:
        m = X.Machine(img)
        out_va = X.HEAP_BASE + 0x100
        now_va = X.HEAP_BASE + 0x200
        m.memory.put_bytes(out_va, b"\xaa" * 56)
        m.memory.put_bytes(now_va, pack_ndt(*ts))
        m.run(VA_BUCKET_WINDOW_NEW, {X.RDI: out_va, X.RSI: secs, X.RDX: now_va})
        head, ptr, cap, length, bm, lb, pending = struct.unpack("<7Q", m.memory.bytes_at(out_va, 56))
        if not (cap == 0 and length == 0 and pending == 0):
            raise AssertionError()
        inp = f"{secs}:{":".join(str(x) for x in ts)}"
        rows.append(("bucket_window_new", inp, "ok", f"{bm}:{lb}:{pending}", ""))
    return rows


def run_crate_and_phrase_fmt(img: X.Image) -> list[tuple]:
    rows = []
    for tag in range(13):
        captured = {}
        def hook_write(mm: X.Machine):
            captured["name"] = mm.memory.bytes_at(mm.regs[X.RSI], mm.regs[X.RDX]).decode("utf-8")
            mm.regs[X.RAX] = 0
        m = X.Machine(img)
        vtable_va = X.HEAP_BASE + 0x300
        wt = 0xF0000050
        m.slots[wt] = hook_write
        vt = bytearray(0x40)
        struct.pack_into("<Q", vt, 0x18, wt)
        m.memory.put_bytes(vtable_va, bytes(vt))
        val_va = X.HEAP_BASE + 0x100
        ref_va = X.HEAP_BASE + 0x110
        fmt_va = X.HEAP_BASE + 0x200
        m.memory.put_bytes(val_va, bytes([tag]))
        m.memory.put_bytes(ref_va, struct.pack("<Q", val_va))
        fmt_buf = bytearray(0x40)
        struct.pack_into("<Q", fmt_buf, 0x0, X.HEAP_BASE + 0x400)
        struct.pack_into("<Q", fmt_buf, 0x8, vtable_va)
        m.memory.put_bytes(fmt_va, bytes(fmt_buf))
        m.run(VA_CRATE_FMT, {X.RDI: ref_va, X.RSI: fmt_va})
        rows.append(("crate_debug_fmt", str(tag), "ok", captured["name"], ""))

    for tag in range(2):
        captured = {}
        def hook_write(mm: X.Machine):
            captured["name"] = mm.memory.bytes_at(mm.regs[X.RSI], mm.regs[X.RDX]).decode("utf-8")
            mm.regs[X.RAX] = 0
        m = X.Machine(img)
        vtable_va = X.HEAP_BASE + 0x300
        wt = 0xF0000060
        m.slots[wt] = hook_write
        vt = bytearray(0x40)
        struct.pack_into("<Q", vt, 0x18, wt)
        m.memory.put_bytes(vtable_va, bytes(vt))
        val_va = X.HEAP_BASE + 0x100
        ref_va = X.HEAP_BASE + 0x110
        fmt_va = X.HEAP_BASE + 0x200
        m.memory.put_bytes(val_va, bytes([tag]))
        m.memory.put_bytes(ref_va, struct.pack("<Q", val_va))
        fmt_buf = bytearray(0x40)
        struct.pack_into("<Q", fmt_buf, 0x0, X.HEAP_BASE + 0x400)
        struct.pack_into("<Q", fmt_buf, 0x8, vtable_va)
        m.memory.put_bytes(fmt_va, bytes(fmt_buf))
        m.run(VA_PHRASE_ERR_FMT, {X.RDI: ref_va, X.RSI: fmt_va})
        rows.append(("phrase_check_error_fmt", str(tag), "ok", captured["name"], ""))
    return rows


def run_debug_struct_schema(img: X.Image) -> list[tuple]:
    rows = []
    for kind, va, struct_size in [
        ("log_settings_debug_schema", VA_LOG_SETTINGS_FMT, 0x60),
        ("lock_location_debug_schema", VA_LOCK_LOCATION_FMT, 0x40),
    ]:
        names = []
        fields = []
        def hook_write(mm: X.Machine):
            s = mm.memory.bytes_at(mm.regs[X.RSI], mm.regs[X.RDX]).decode("utf-8")
            names.append(s)
            mm.regs[X.RAX] = 0
        def hook_debug_field(mm: X.Machine):
            fname = mm.memory.bytes_at(mm.regs[X.RSI], mm.regs[X.RDX]).decode("utf-8")
            fields.append(fname)
            mm.regs[X.RAX] = mm.regs[X.RDI]
        def hook_debug_finish(mm: X.Machine):
            mm.regs[X.RAX] = 0

        m = X.Machine(img)
        bind_slot(m, 0x64DFAD0, hook_debug_field, 10)
        bind_slot(m, 0x64DF700, hook_debug_finish, 11)
        vtable_va = X.HEAP_BASE + 0x300
        wt = 0xF0000070
        m.slots[wt] = hook_write
        vt = bytearray(0x40)
        struct.pack_into("<Q", vt, 0x18, wt)
        m.memory.put_bytes(vtable_va, bytes(vt))

        val_va = X.HEAP_BASE + 0x100
        ref_va = X.HEAP_BASE + 0x180
        fmt_va = X.HEAP_BASE + 0x200
        m.memory.put_bytes(val_va, b"\x00" * struct_size)
        m.memory.put_bytes(ref_va, struct.pack("<Q", val_va))
        fmt_buf = bytearray(0x40)
        struct.pack_into("<Q", fmt_buf, 0x0, X.HEAP_BASE + 0x400)
        struct.pack_into("<Q", fmt_buf, 0x8, vtable_va)
        m.memory.put_bytes(fmt_va, bytes(fmt_buf))
        m.run(va, {X.RDI: ref_va, X.RSI: fmt_va})
        rows.append((kind, "schema", "ok", f"{names[0]}:{",".join(fields)}", ""))
    return rows


def run_l1_map_occ_get(img: X.Image) -> list[tuple]:
    rows = []
    # Large path: entry = [base_ptr, 0, index] -> base_ptr + index * 0x70
    large_base = 0x600100000
    for idx in (0, 1, 5, 17):
        m = X.Machine(img)
        ent_va = X.HEAP_BASE + 0x100
        m.memory.put_bytes(ent_va, struct.pack("<QQQ", large_base, 0, idx))
        m.run(VA_L1_MAP_OCC_GET, {X.RDI: ent_va})
        offset = m.regs[X.RAX] - large_base
        rows.append(("l1_map_occ_get", f"large:{idx}", "ok", str(offset), ""))

    # Small path: entry = [0, vecdeque_ptr, index]; vecdeque = [cap, buf_ptr, head, len]
    # element stride = 0x78, value offset inside entry = +8
    small_buf = 0x600200000
    small_cases = [
        # (cap, head, length, idx)
        (8, 0, 3, 0),
        (8, 0, 3, 2),
        (8, 5, 4, 0),   # physical 5
        (8, 5, 4, 2),   # physical 7
        (8, 5, 4, 3),   # wrapped physical 0!
        (16, 12, 10, 4), # wrapped physical 0
        (16, 12, 10, 9), # wrapped physical 5
        (8, 0, 0, 0),   # OOB empty -> panic
        (8, 0, 3, 3),   # OOB idx == len -> panic
        (8, 5, 4, 10),  # OOB idx > len -> panic
    ]
    for cap, head, length, idx in small_cases:
        m = X.Machine(img)
        def hook_panic(mm: X.Machine):
            msg = mm.memory.bytes_at(mm.regs[X.RDI], mm.regs[X.RSI]).decode("utf-8")
            raise X.Panicked(msg)
        bind_slot(m, 0x64DF770, hook_panic, 12)
        vd_va = X.HEAP_BASE + 0x200
        ent_va = X.HEAP_BASE + 0x100
        m.memory.put_bytes(vd_va, struct.pack("<QQQQ", cap, small_buf, head, length))
        m.memory.put_bytes(ent_va, struct.pack("<QQQ", 0, vd_va, idx))
        inp = f"small:{cap}:{head}:{length}:{idx}"
        try:
            m.run(VA_L1_MAP_OCC_GET, {X.RDI: ent_va})
            offset = m.regs[X.RAX] - small_buf
            rows.append(("l1_map_occ_get", inp, "ok", str(offset), ""))
        except X.Panicked as exc:
            rows.append(("l1_map_occ_get", inp, "panic", str(exc), ""))
    return rows


def run_quorum_policy_fold(img: X.Image) -> list[tuple]:
    rows = []
    # (w1, w2, selected_indices_into_w1_plus_w2)
    cases = [
        ([], [], []),
        ([100], [], []),
        ([66, 34], [], [0]),
        ([67, 33], [], [0]),
        ([2, 1], [], [0]),
        ([2, 1], [], [0, 1]),
        ([100, 100, 100], [], [0, 1]),
        ([101, 100, 99], [], [0, 1]),
        ([101], [100, 99], [0, 1]),                         # split across both ring slices -> true
        ([50, 50], [100, 100], [0, 1, 2]),                  # exact 2/3 across ring slices -> false
        ([51, 50], [100, 99], [0, 1, 2]),                   # > 2/3 across ring slices -> true
        ([0xFFFFFFFFFFFFFFFF, 1], [], [0, 1]),              # both signed & total overflow -> false
        ([0xFFFFFFFFFFFFFFFF, 1], [], [0]),                 # total weight u64 overflow -> false
        ([0x8000000000000000, 0x4000000000000000], [], [0]), # exact 2/3 at 2^63/2^64 boundary -> false
        ([0x8000000000000001, 0x3FFFFFFFFFFFFFFF], [], [0]), # > 2/3 with u128 carry -> true
        ([0xFFFFFFFFFFFFFFFF], [], [0]),                    # max u64 all signed -> true
        ([0xAAAAAAAAAAAAAAAB, 0x5555555555555554], [], [0]), # 3*signed > 2*u64::MAX -> true
        ([0xAAAAAAAAAAAAAAAA, 0x5555555555555555], [], [0]), # 3*signed == 2*u64::MAX -> false
    ]
    for w1, w2, sel in cases:
        all_w = w1 + w2
        s_sum = 0
        s_ok = 1
        for i in sel:
            s_sum += all_w[i]
            if s_sum > 0xFFFFFFFFFFFFFFFF:
                s_ok = 0
                s_sum = 0
                break
        m = X.Machine(img)
        def hook_signed(mm: X.Machine, ok=s_ok, wt=s_sum):
            mm.regs[X.RAX] = ok
            mm.regs[X.RDX] = wt
            mm.keep_rdx = True
        m.calls[0x43516D0] = hook_signed

        arr1_va = X.HEAP_BASE + 0x400
        for idx, w in enumerate(w1):
            m.memory.put_bytes(arr1_va + idx * 0x20, struct.pack("<QQQQ", idx, 0, 0, w))
        arr1_end = arr1_va + len(w1) * 0x20

        arr2_va = X.HEAP_BASE + 0x800
        for idx, w in enumerate(w2):
            m.memory.put_bytes(arr2_va + idx * 0x20, struct.pack("<QQQQ", idx + 100, 0, 0, w))
        arr2_end = arr2_va + len(w2) * 0x20

        iter_va = X.HEAP_BASE + 0x100
        m.memory.put_bytes(
            iter_va,
            struct.pack("<QQQQQQQQQ", 2, arr1_va, arr1_end, arr2_va, arr2_end, 0, 0, 0, 0),
        )
        m.run(VA_QUORUM_FOLD, {X.RDI: X.HEAP_BASE + 0x200, X.RSI: iter_va})
        res = m.regs[X.RAX] & 1
        inp = ",".join(map(str, w1)) + "|" + ",".join(map(str, w2)) + ";" + ",".join(map(str, sel))
        rows.append(("quorum_policy_fold", inp, "ok", str(res), ""))
    return rows


def run_wallet_result_check(img: X.Image) -> list[tuple]:
    rows = []
    # (req_marker, expected, req_num, ctx_first, ctx_num, ctx_flags, prep_ok)
    cases = [
        (1, 2, 100, 0, 100, 0, True),     # marker mismatch -> 147 (0x93)
        (1, 2, 100, 9, 999, 1, True),     # all 4 bad -> marker takes precedence (147)
        (1, 1, 100, 0, 100, 1, True),     # low bit set -> 21 (0x15)
        (1, 1, 100, 9, 999, 3, True),     # low bit + num + first bad -> low bit precedence (21)
        (1, 1, 100, 0, 200, 0, True),     # number mismatch -> 96 (0x60)
        (1, 1, 100, 9, 200, 2, True),     # number + first bad (bit 0 clear) -> number precedence (96)
        (1, 1, 100, 1, 100, 0, True),     # nonzero first word -> 144 (0x90)
        (1, 1, 100, 0, 100, 0, True),     # all pass + prepare Ok -> present=1 + payload written
        (7, 7, 42, 0, 42, 0xFE, True),    # high flag bits ignored -> present=1
        (7, 7, 42, 0, 42, 0, False),      # all pass + prepare Err -> panic
    ]
    for req_m, exp_m, req_n, c_first, c_num, c_flags, prep_ok in cases:
        m = X.Machine(img)
        seen = {}
        payload_bytes = bytes(range(0x10, 0x30))

        def hook_drop_err(mm: X.Machine):
            seen["reject"] = struct.unpack("<H", mm.memory.bytes_at(mm.regs[X.RDI], 2))[0]

        def hook_prepare(mm: X.Machine, ok=prep_ok):
            out = mm.regs[X.RDI]
            if ok:
                mm.memory.put_bytes(out, b"\x00" + payload_bytes)
            else:
                mm.memory.put_bytes(out, b"\x01" + b"\x00" * 39)

        def hook_write_payload(mm: X.Machine):
            dst = mm.regs[X.RDI]
            src = mm.regs[X.RDX]
            data = mm.memory.bytes_at(src, 32)
            mm.memory.put_bytes(dst, data)
            seen["wrote"] = data.hex()

        def hook_panic(_mm: X.Machine):
            raise X.Panicked("prepare_err_unwrap")

        m.calls[0x44E0810] = hook_drop_err
        m.calls[0x46E31E0] = hook_prepare
        bind_slot(m, 0x64E1390, hook_write_payload, 20)
        bind_slot(m, 0x64DF6A0, hook_panic, 21)

        out_va = X.HEAP_BASE + 0x100
        req_va = X.HEAP_BASE + 0x200
        ctx_va = X.HEAP_BASE + 0x300
        m.memory.put_bytes(out_va, struct.pack("<Q", 0x9999) + b"\xcc" * 32)
        req_buf = bytearray(0x40)
        struct.pack_into("<Q", req_buf, 0x20, req_n)
        req_buf[0x28] = req_m
        m.memory.put_bytes(req_va, bytes(req_buf))
        ctx_buf = bytearray(0x20)
        struct.pack_into("<QQQ", ctx_buf, 0x0, c_first, 0xDEAD, c_num)
        ctx_buf[0x18] = c_flags
        m.memory.put_bytes(ctx_va, bytes(ctx_buf))

        inp = f"{req_m}:{exp_m}:{req_n}:{c_first}:{c_num}:{c_flags}:{int(prep_ok)}"
        try:
            m.run(VA_WALLET_CHECK, {X.RDI: out_va, X.RSI: req_va, X.RDX: exp_m, X.RCX: ctx_va, X.R8: 0x1234})
            present = struct.unpack("<Q", m.memory.bytes_at(out_va, 8))[0]
            if present == 0:
                rows.append(("wallet_result_check", inp, "reject", str(seen["reject"]), f"present={present}"))
            else:
                got_hex = m.memory.bytes_at(out_va + 8, 32).hex()
                if not (got_hex == payload_bytes.hex()):
                    raise AssertionError()
                rows.append(("wallet_result_check", inp, "ok", f"present={present}", got_hex[:16]))
        except X.Panicked as exc:
            rows.append(("wallet_result_check", inp, "panic", str(exc), ""))
    return rows


def generate() -> str:
    img = X.Image(X.BINARY.read_bytes())
    import hashlib
    if not (hashlib.sha256(img.blob).hexdigest() == X.SHA256):
        raise AssertionError()
    rows = []
    rows.extend(run_short_string(img))
    rows.extend(run_time_unix_millis(img))
    rows.extend(run_time_hour(img))
    rows.extend(run_bucket_guard_restart(img))
    rows.extend(run_bucket_window_new(img))
    rows.extend(run_crate_and_phrase_fmt(img))
    rows.extend(run_debug_struct_schema(img))
    rows.extend(run_l1_map_occ_get(img))
    rows.extend(run_quorum_policy_fold(img))
    rows.extend(run_wallet_result_check(img))

    lines = ["kind\tinput\tstatus\toutput\textra"]
    for r in rows:
        lines.append("\t".join(r))
    return "\n".join(lines) + "\n"


def main() -> int:
    text = generate()
    count = len(text.splitlines()) - 1
    if "--write" in sys.argv:
        OUT.write_text(text)
        print(f"WROTE: {count} emulated #115 foundation vectors -> {OUT.relative_to(ROOT)}")
        return 0
    committed = OUT.read_text()
    if committed != text:
        print("MISMATCH: live emulated #115 vectors differ from committed vectors.tsv", file=sys.stderr)
        return 1
    print(f"OK: {count} emulated #115 foundation vectors match across 12 #115 functions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
